#pragma once
// Интеграция с Detect It Easy.
// Основной путь: отдельный процесс diec.exe (CLI), таймаут 60 секунд.
// Запасной путь: die.dll через DIE_ScanFileExW, если CLI нет.
// Результат разбирается из JSON и попадает в отчёт и на вкладку DIE.
#include <string>
#include <utility>
#include <vector>
#include "die_types.h"
#include "json_mini.h"
#include "die_api.h"
#ifdef _WIN32
#include "external_tool.h"
#endif

inline std::string die_json_field(const JVal& v, const char* key) {
    const JVal* f = v.get(key);
    return (f && f->kind == JVal::Str) ? f->s : std::string();
}

inline bool die_same_detect(const DieDetect& a, const DieDetect& b) {
    return a.type == b.type && a.name == b.name && a.version == b.version;
}

// Разбор одного объекта detection из вывода DIE.
inline void die_collect_detection(const JVal& det, std::vector<DieDetect>& out,
                                  std::string& filetype) {
    if (filetype.empty()) filetype = die_json_field(det, "filetype");

    const JVal* values = det.get("values");
    if (!values || values->kind != JVal::Arr) return;
    for (const JVal& v : values->arr) {
        DieDetect x;
        x.type = die_json_field(v, "type");
        x.name = die_json_field(v, "name");
        x.version = die_json_field(v, "version");
        x.info = die_json_field(v, "info");
        if (x.name.empty()) x.name = die_json_field(v, "string");
        if (x.type.empty() && x.name.empty()) continue;
        bool duplicate = false;
        for (const DieDetect& seen : out) {
            if (die_same_detect(seen, x)) { duplicate = true; break; }
        }
        if (!duplicate) out.push_back(std::move(x));
    }
}

// Разбор вывода `diec --json`. ok = false, если структура не распознана.
// Префикс до первой фигурной скобки (BOM, предупреждения) пропускается.
inline std::vector<DieDetect> parse_die_json(const std::string& text, bool& ok,
                                             std::string* filetype_out = nullptr) {
    std::vector<DieDetect> out;
    std::string filetype;
    ok = false;

    size_t pos = 0;
    if (text.size() >= 3 && (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF)
        pos = 3;
    pos = text.find('{', pos);
    if (pos == std::string::npos) return out;

    JVal root;
    if (!json_parse(text.substr(pos), root) || root.kind != JVal::Obj) return out;
    const JVal* detects = root.get("detects");
    if (!detects) return out;

    if (detects->kind == JVal::Arr) {
        ok = true;
        for (const JVal& det : detects->arr)
            die_collect_detection(det, out, filetype);
    } else if (detects->kind == JVal::Obj) {
        ok = true;
        die_collect_detection(*detects, out, filetype);
    }

    if (filetype_out) *filetype_out = filetype;
    return out;
}

#ifdef _WIN32
#include <windows.h>

// Конвертация UTF-16 в UTF-8 для разбора JSON.
inline std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0,
                                nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), n,
                        nullptr, nullptr);
    return out;
}

// Бэкенд 1: diec.exe в отдельном процессе с таймаутом.
inline std::string die_scan_via_cli(const std::wstring& diec_exe,
                                    const std::wstring& target,
                                    std::vector<DieDetect>& out,
                                    std::string& filetype) {
    const std::wstring cmd = L"\"" + diec_exe + L"\" --json \"" + target + L"\"";
    const ExternalResult r = run_external(cmd, 60000, 8u << 20);
    if (!r.started) return "не удалось запустить diec.exe";
    if (r.timed_out) return "diec.exe не ответил за 60 секунд";
    bool ok = false;
    out = parse_die_json(r.output, ok, &filetype);
    if (!ok) return "вывод diec.exe не распознан (проверьте версию и ключ --json)";
    return "";
}

// Бэкенд 2: die.dll. Работает в процессе Dissar, поэтому используется
// только если diec.exe рядом нет или он не запустился.
inline std::string die_scan_via_dll(const std::wstring& dll_path,
                                    const std::wstring& target,
                                    std::vector<DieDetect>& out,
                                    std::string& filetype) {
    HMODULE h = LoadLibraryW(dll_path.c_str());
    if (!h) return "не удалось загрузить die.dll";
    using ScanFn = wchar_t* (*)(wchar_t*, unsigned int);
    using FreeFn = void (*)(wchar_t*);
    auto scan = reinterpret_cast<ScanFn>(GetProcAddress(h, "DIE_ScanFileExW"));
    auto release = reinterpret_cast<FreeFn>(GetProcAddress(h, "DIE_FreeMemoryW"));
    if (!scan || !release) {
        FreeLibrary(h);
        return "в die.dll нет нужных функций";
    }

    // Функция принимает изменяемый буфер, поэтому передаём копию пути.
    std::vector<wchar_t> path(target.begin(), target.end());
    path.push_back(L'\0');
    const unsigned flags = DIE_DEEPSCAN | DIE_HEURISTICSCAN | DIE_RESULTASJSON;
    wchar_t* res = scan(path.data(), flags);
    std::string text = res ? wide_to_utf8(res) : std::string();
    if (res) release(res);
    FreeLibrary(h);

    bool ok = false;
    out = parse_die_json(text, ok, &filetype);
    if (!ok) return "вывод die.dll не распознан";
    return "";
}

inline bool die_file_exists(const std::wstring& path) {
    return !path.empty() &&
           GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Выбор бэкенда. dir — папка Dissar.exe. CMake кладёт DIE в build\Release\die,
// установщик — в {app}\die; отдельно проверяется diec.exe рядом с Dissar.exe.
inline std::string die_scan_file(const std::wstring& dir, const std::wstring& target,
                                 std::vector<DieDetect>& out, std::string& filetype) {
    out.clear();
    filetype.clear();

    struct Candidate {
        std::wstring path;
        bool dll;
    };
    std::vector<Candidate> candidates;
    const std::wstring local_die = dir + L"die\\";
    candidates.push_back({local_die + L"diec.exe", false});
    candidates.push_back({dir + L"diec.exe", false});
    candidates.push_back({local_die + L"die.dll", true});
    candidates.push_back({dir + L"die.dll", true});

    std::string last_error;
    bool found = false;
    for (const Candidate& c : candidates) {
        if (!die_file_exists(c.path)) continue;
        found = true;
        const std::string why = c.dll
            ? die_scan_via_dll(c.path, target, out, filetype)
            : die_scan_via_cli(c.path, target, out, filetype);
        if (why.empty()) return "";
        if (last_error.empty()) last_error = why;
    }
    if (!found)
        return "не найден (нужен diec.exe рядом с Dissar.exe)";
    return last_error;
}
#endif

#pragma once
// Статическая распаковка файлов, упакованных UPX.
// Работает с копией файла во временной папке, оригинал не изменяется.
// Другие упаковщики не поддерживаются: для них возвращается понятная ошибка.
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cwchar>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <utility>

#include "external_tool.h"

namespace unpack_detail {

struct TempDir {
    std::wstring path;
    ~TempDir() {
        if (path.empty()) return;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                    continue;
                const std::wstring file = path + L"\\" + fd.cFileName;
                SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(file.c_str());
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(path.c_str());
    }
    TempDir() = default;
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

inline bool file_exists(const std::wstring& path) {
    return !path.empty() &&
           GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

inline bool looks_like_pe(const std::vector<uint8_t>& d) {
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') return false;
    uint32_t off = 0;
    std::memcpy(&off, d.data() + 0x3C, sizeof(off));
    if (off > d.size() || d.size() - off < 4) return false;
    return std::memcmp(d.data() + off, "PE\0\0", 4) == 0;
}

inline bool read_file(const std::wstring& path, std::vector<uint8_t>& out,
                      size_t limit, std::string& error) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) { error = "не удалось прочитать распакованный файл"; return false; }
    const auto sz = in.tellg();
    if (sz <= 0) { error = "upx вернул пустой файл"; return false; }
    if ((uint64_t)sz > limit) {
        error = "распакованный файл слишком большой";
        return false;
    }
    in.seekg(0);
    out.resize((size_t)sz);
    in.read(reinterpret_cast<char*>(out.data()), (std::streamsize)out.size());
    if (in.gcount() != (std::streamsize)out.size()) {
        error = "не удалось прочитать распакованный файл целиком";
        return false;
    }
    return true;
}

inline std::string first_line(std::string s) {
    const size_t nl = s.find_first_of("\r\n");
    if (nl != std::string::npos) s.resize(nl);
    const size_t a = s.find_first_not_of(" \t");
    if (a == std::string::npos) return {};
    const size_t b = s.find_last_not_of(" \t");
    s = s.substr(a, b - a + 1);
    if (s.size() > 120) s.resize(120);
    return s;
}

inline std::wstring find_upx(const std::wstring& dir) {
    const std::wstring candidates[] = {
        dir + L"upx\\upx.exe",
        dir + L"upx.exe",
        dir + L"tools\\upx\\upx.exe",
    };
    for (const std::wstring& p : candidates)
        if (file_exists(p)) return p;
    return {};
}

}  // namespace unpack_detail

// Возвращает true, если UPX успешно распаковал PE-файл.
// Оригинал не изменяется: upx работает с временной копией.
inline bool unpack_with_upx(const std::wstring& dir, const std::wstring& source,
                            std::vector<uint8_t>& out, std::string& error) {
    const std::wstring upx = unpack_detail::find_upx(dir);
    if (upx.empty()) {
        error = "upx.exe не найден рядом с Dissar.exe";
        return false;
    }

    wchar_t tmp[MAX_PATH] = {};
    if (!GetTempPathW(MAX_PATH, tmp)) {
        error = "не удалось получить временную папку";
        return false;
    }
    unpack_detail::TempDir temp;
    for (int i = 0; i < 8 && temp.path.empty(); ++i) {
        std::wstring candidate = std::wstring(tmp) +
            L"DissarUnpack_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
            std::to_wstring(GetTickCount64()) + L"_" + std::to_wstring(i);
        if (CreateDirectoryW(candidate.c_str(), nullptr)) temp.path = std::move(candidate);
        else if (GetLastError() != ERROR_ALREADY_EXISTS) break;
    }
    if (temp.path.empty()) {
        error = "не удалось создать временную папку";
        return false;
    }

    const std::wstring input = temp.path + L"\\input.exe";
    const std::wstring output = temp.path + L"\\unpacked.exe";
    if (!CopyFileW(source.c_str(), input.c_str(), FALSE)) {
        error = "не удалось скопировать файл для распаковки";
        return false;
    }

    const std::wstring cmd = L"\"" + upx + L"\" -d -q -o \"" + output +
                             L"\" \"" + input + L"\"";
    const ExternalResult r = run_external(cmd, 120000, 1u << 20);
    if (!r.started) {
        error = "не удалось запустить upx.exe";
        return false;
    }
    if (r.timed_out) {
        error = "upx.exe не ответил за 120 секунд";
        return false;
    }

    const bool have_output = unpack_detail::file_exists(output);
    if (r.exit_code != 0 || !have_output) {
        std::string details = unpack_detail::first_line(r.error_output);
        if (details.empty()) details = unpack_detail::first_line(r.output);
        if (details.find("NotPackedException") != std::string::npos)
            details = "upx не поддерживает этот упаковщик";
        else if (details.find("AlreadyPackedException") != std::string::npos)
            details = "файл уже распакован";
        error = details.empty() ? "upx не распознал упаковщик" : details;
        return false;
    }

    if (!unpack_detail::read_file(output, out, 256u << 20, error))
        return false;
    if (!unpack_detail::looks_like_pe(out)) {
        error = "upx вернул файл, который не является PE";
        return false;
    }
    return true;
}
#endif

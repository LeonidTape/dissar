#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>

#include "downloader.h"

#include <algorithm>
#include <cwctype>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace {
constexpr size_t kMaxDownload = 64u << 20;

struct InternetHandle {
    HINTERNET h = nullptr;
    ~InternetHandle() { if (h) WinHttpCloseHandle(h); }
    InternetHandle() = default;
    InternetHandle(const InternetHandle&) = delete;
};

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    if (!n) throw std::runtime_error("Некорректный URL");
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::wstring safe_extension(const std::wstring& path) {
    const size_t p = path.find_last_of(L'.');
    if (p == std::wstring::npos || path.size() - p > 12) return L".bin";
    std::wstring e = path.substr(p);
    for (wchar_t& c : e) c = (wchar_t)std::towlower(c);
    for (wchar_t c : e) if (!(std::iswalnum(c) || c == L'.')) return L".bin";
    return e;
}

std::wstring destination(const std::wstring& path) {
    wchar_t appdata[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", appdata, MAX_PATH);
    if (!n || n >= MAX_PATH) throw std::runtime_error("Не найдена папка LOCALAPPDATA");
    std::wstring dir = std::wstring(appdata) + L"\\Dissar";
    CreateDirectoryW(dir.c_str(), nullptr);
    dir += L"\\downloads";
    if (!CreateDirectoryW(dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        throw std::runtime_error("Не удалось создать папку загрузок");
    wchar_t tmp[MAX_PATH] = {};
    if (!GetTempFileNameW(dir.c_str(), L"dsa", 0, tmp))
        throw std::runtime_error("Не удалось создать временный файл");
    std::wstring out = tmp;
    const std::wstring ext = safe_extension(path);
    const size_t dot = out.find_last_of(L'.');
    if (dot != std::wstring::npos) out.erase(dot);
    out += ext;
    if (!MoveFileExW(tmp, out.c_str(), MOVEFILE_REPLACE_EXISTING))
        throw std::runtime_error("Не удалось подготовить файл загрузки");
    return out;
}
}

std::wstring download_for_analysis(const std::string& url_utf8,
                                  const std::function<void(int, const std::wstring&)>& progress) {
    const std::wstring url = utf8_to_wide(url_utf8);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {}, path[2048] = {}, extra[2048] = {};
    uc.lpszHostName = host; uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 2047;
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 2047;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc) ||
        (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) ||
        !uc.dwHostNameLength)
        throw std::runtime_error("Разрешены только ссылки HTTP и HTTPS");

    const bool https = uc.nScheme == INTERNET_SCHEME_HTTPS;
    const INTERNET_PORT port = uc.nPort ? uc.nPort
                                        : (https ? INTERNET_DEFAULT_HTTPS_PORT
                                                 : INTERNET_DEFAULT_HTTP_PORT);

    if (progress) progress(2, L"Подключение к источнику");
    InternetHandle session, connect, request;
    session.h = WinHttpOpen(L"Dissar/1.0 download", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h) throw std::runtime_error("Не удалось открыть HTTP-сеанс");
    WinHttpSetTimeouts(session.h, 15000, 15000, 30000, 30000);
    connect.h = WinHttpConnect(session.h, host, port, 0);
    if (!connect.h) throw std::runtime_error("Не удалось подключиться к источнику");
    std::wstring object = uc.dwUrlPathLength ? std::wstring(path, uc.dwUrlPathLength) : L"/";
    object.append(extra, uc.dwExtraInfoLength);
    request.h = WinHttpOpenRequest(connect.h, L"GET", object.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   https ? WINHTTP_FLAG_SECURE : 0);
    if (!request.h) throw std::runtime_error("Не удалось создать HTTP-запрос");
    DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(request.h, WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects));
    if (!WinHttpSendRequest(request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.h, nullptr))
        throw std::runtime_error("HTTP-загрузка не удалась");
    DWORD status = 0, size = sizeof(status);
    if (!WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX) || status != 200)
        throw std::runtime_error("Источник вернул неуспешный HTTP-статус");
    const std::wstring out = destination(path);
    std::ofstream file(out, std::ios::binary | std::ios::trunc);
    if (!file) throw std::runtime_error("Не удалось сохранить загрузку");
    std::vector<char> buf(64 * 1024);
    size_t total = 0;
    while (true) {
        DWORD got = 0;
        if (!WinHttpReadData(request.h, buf.data(), (DWORD)buf.size(), &got)) throw std::runtime_error("Ошибка чтения HTTP-ответа");
        if (!got) break;
        if (got > kMaxDownload - total) throw std::runtime_error("Размер загрузки превышает 64 МиБ");
        file.write(buf.data(), got);
        if (!file) throw std::runtime_error("Ошибка записи загрузки");
        total += got;
        if (progress) progress(3 + (int)(90ull * total / kMaxDownload), L"Скачивание для статической проверки");
    }
    file.close();
    if (!total) throw std::runtime_error("Источник вернул пустой файл");
    if (progress) progress(100, L"Загрузка завершена; запуск запрещён");
    return out;
}

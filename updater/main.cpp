#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>
#include <winver.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <objidl.h>
#include <gdiplus.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "resources.h"
#include "trustdb.h"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr wchar_t kRepo[] = L"LeonidTape/dissar";
constexpr wchar_t kAppExe[] = L"Dissar.exe";
constexpr wchar_t kTitle[] = L"Dissar";
constexpr wchar_t kWndClass[] = L"DissarUpdaterSplash";
constexpr wchar_t kMainClass[] = L"DissarMain";
constexpr wchar_t kFontFace[] = L"Crumbline";

constexpr UINT WM_APP_PROGRESS = WM_APP + 1;
constexpr UINT WM_APP_ASK = WM_APP + 2;
constexpr UINT WM_APP_ERROR = WM_APP + 3;
constexpr UINT WM_APP_FINISH = WM_APP + 4;

constexpr double kBaseW = 250.0;
constexpr double kBaseH = 300.0;
constexpr unsigned long long kMaxApiBytes = 1ull << 20;
constexpr unsigned long long kMaxExeBytes = 256ull << 20;
constexpr unsigned long long kTrustMaxAgeSec = 12ull * 3600ull;

const COLORREF C_BG = RGB(0x18, 0x17, 0x1f);
const COLORREF C_BORDER = RGB(0x2a, 0x29, 0x33);
const COLORREF C_TRACK = RGB(0x43, 0x41, 0x4f);
const COLORREF C_LIGHT = RGB(0xd9, 0xd9, 0xd9);

using Version = std::array<unsigned long, 4>;

HINSTANCE g_inst = nullptr;
HWND g_hwnd = nullptr;
Gdiplus::Bitmap* g_image = nullptr;
HFONT g_font = nullptr;
double g_scale = 1.0;

std::mutex g_mu;
std::wstring g_stage;
std::wstring g_prompt;
std::wstring g_error;
int g_pct = 0;

int S(int v) { return (int)std::lround(v * g_scale); }

std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::wstring app_directory() {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s = path;
    return s.substr(0, s.find_last_of(L'\\'));
}

void set_progress(int pct, const std::wstring& stage) {
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_pct = std::clamp(pct, 0, 100);
        g_stage = stage;
    }
    if (g_hwnd) PostMessageW(g_hwnd, WM_APP_PROGRESS, 0, 0);
}

bool ask_user(const std::wstring& text) {
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_prompt = text;
    }
    return SendMessageW(g_hwnd, WM_APP_ASK, 0, 0) == 1;
}

void show_error(const std::wstring& text) {
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_error = text;
    }
    SendMessageW(g_hwnd, WM_APP_ERROR, 0, 0);
}

struct H {
    HINTERNET h = nullptr;
    H() = default;
    explicit H(HINTERNET x) : h(x) {}
    ~H() { if (h) WinHttpCloseHandle(h); }
    H(const H&) = delete;
    H& operator=(const H&) = delete;
    operator HINTERNET() const { return h; }
};

bool is_allowed_host(const std::wstring& host) {
    static const wchar_t* allowed[] = {
        L"api.github.com", L"github.com",
        L"objects.githubusercontent.com", L"release-assets.githubusercontent.com"};
    for (const wchar_t* a : allowed)
        if (_wcsicmp(host.c_str(), a) == 0) return true;
    return false;
}

void http_get(const std::wstring& url, const std::function<void(const char*, size_t)>& sink,
              unsigned long long maxBytes, const wchar_t* extraHeaders = nullptr,
              const std::function<void(unsigned long long, unsigned long long)>& progress = {}) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[2048]{}, extra[2048]{};
    uc.lpszHostName = host;   uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;    uc.dwUrlPathLength = 2047;
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 2047;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS)
        throw std::runtime_error("Разрешена загрузка только по HTTPS.");

    const std::wstring hostName(host, uc.dwHostNameLength);
    if (!is_allowed_host(hostName))
        throw std::runtime_error("Адрес не входит в список доверенных источников.");

    std::wstring object(path, uc.dwUrlPathLength);
    object.append(extra, uc.dwExtraInfoLength);

    H session(WinHttpOpen(L"DissarUpdater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.h) throw std::runtime_error("Не удалось открыть сетевую сессию.");
    WinHttpSetTimeouts(session, 10000, 10000, 20000, 60000);

    H connect(WinHttpConnect(session, hostName.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0));
    H request(WinHttpOpenRequest(connect, L"GET", object.c_str(), nullptr, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!connect.h || !request.h) throw std::runtime_error("Не удалось создать HTTPS-запрос.");
    if (extraHeaders)
        WinHttpAddRequestHeaders(request, extraHeaders, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request, nullptr))
        throw std::runtime_error("Нет соединения с GitHub. Проверьте интернет.");

    DWORD status = 0, size = sizeof(status);
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
    if (status != 200)
        throw std::runtime_error("GitHub ответил HTTP " + std::to_string(status) + ".");

    unsigned long long expected = 0;
    DWORD length = 0, lengthSize = sizeof(length);
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &length, &lengthSize, WINHTTP_NO_HEADER_INDEX))
        expected = length;

    std::vector<char> buf(64 * 1024);
    unsigned long long total = 0;
    for (;;) {
        DWORD got = 0;
        if (!WinHttpReadData(request, buf.data(), (DWORD)buf.size(), &got))
            throw std::runtime_error("Соединение оборвалось во время загрузки.");
        if (!got) break;
        total += got;
        if (total > maxBytes) throw std::runtime_error("Файл больше допустимого размера.");
        sink(buf.data(), got);
        if (progress) progress(total, expected);
    }
}

std::string fetch_api_json(const std::wstring& url) {
    std::string body;
    http_get(url, [&](const char* p, size_t n) { body.append(p, n); }, kMaxApiBytes,
             L"Accept: application/vnd.github+json\r\n");
    return body;
}

bool is_json_sep(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':';
}

std::string json_string(const std::string& json, const std::string& key, size_t from, size_t* endPos) {
    const std::string needle = "\"" + key + "\"";
    size_t p = json.find(needle, from);
    if (p == std::string::npos) return {};
    p += needle.size();
    while (p < json.size() && is_json_sep(json[p])) ++p;
    if (p >= json.size() || json[p] != '"') return {};
    ++p;
    const size_t e = json.find('"', p);
    if (e == std::string::npos) return {};
    if (endPos) *endPos = e;
    return json.substr(p, e - p);
}

std::wstring find_asset_url(const std::string& json, const std::string& fileName) {
    size_t pos = 0;
    for (;;) {
        size_t end = 0;
        const std::string url = json_string(json, "browser_download_url", pos, &end);
        if (url.empty()) return {};
        pos = end + 1;
        const size_t slash = url.rfind('/');
        if (slash == std::string::npos || url.substr(slash + 1) != fileName) continue;
        if (url.rfind("https://github.com/", 0) == 0 ||
            url.rfind("https://objects.githubusercontent.com/", 0) == 0)
            return to_wide(url);
    }
}

Version parse_tag(const std::string& tag) {
    Version v{};
    size_t idx = 0;
    unsigned long cur = 0;
    bool in = false;
    for (char c : tag) {
        if (c >= '0' && c <= '9') {
            cur = cur * 10 + (unsigned long)(c - '0');
            in = true;
        } else {
            if (in && idx < 4) v[idx++] = cur;
            cur = 0;
            in = false;
        }
    }
    if (in && idx < 4) v[idx] = cur;
    return v;
}

std::wstring format_version(const Version& v) {
    return std::to_wstring(v[0]) + L"." + std::to_wstring(v[1]) + L"." +
           std::to_wstring(v[2]) + L"." + std::to_wstring(v[3]);
}

Version file_version(const std::wstring& path) {
    DWORD handle = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &handle);
    if (!size) throw std::runtime_error("Не удалось прочитать версию Dissar.exe.");
    std::vector<BYTE> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data()))
        throw std::runtime_error("Не удалось прочитать версию Dissar.exe.");
    VS_FIXEDFILEINFO* info = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&info), &len) || !info)
        throw std::runtime_error("В Dissar.exe нет информации о версии.");
    return {HIWORD(info->dwFileVersionMS), LOWORD(info->dwFileVersionMS),
            HIWORD(info->dwFileVersionLS), LOWORD(info->dwFileVersionLS)};
}

bool file_fresh(const std::wstring& path, unsigned long long maxAgeSec) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return false;
    ULARGE_INTEGER written{};
    written.LowPart = d.ftLastWriteTime.dwLowDateTime;
    written.HighPart = d.ftLastWriteTime.dwHighDateTime;
    FILETIME nowFt{};
    GetSystemTimeAsFileTime(&nowFt);
    ULARGE_INTEGER now{};
    now.LowPart = nowFt.dwLowDateTime;
    now.HighPart = nowFt.dwHighDateTime;
    if (now.QuadPart <= written.QuadPart) return true;
    return (now.QuadPart - written.QuadPart) / 10000000ull <= maxAgeSec;
}

void refresh_trust_db() {
    if (file_fresh(trustdb::domains_path(), kTrustMaxAgeSec) &&
        file_fresh(trustdb::nets_path(), kTrustMaxAgeSec))
        return;
    try {
        trustdb::update([](int pct, const std::wstring& stage) {
            set_progress(pct * 35 / 100, stage);
        }, trustdb::kAutoConnectTimeoutMs);
    } catch (...) {
    }
}

std::string sha256_hex(const std::wstring& path) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        throw std::runtime_error("Не удалось инициализировать SHA-256.");
    struct Guard {
        BCRYPT_ALG_HANDLE alg;
        BCRYPT_HASH_HANDLE* hash;
        ~Guard() {
            if (*hash) BCryptDestroyHash(*hash);
            if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        }
    } guard{alg, &hash};

    DWORD objLen = 0, hashLen = 0, cb = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0);
    std::vector<UCHAR> obj(objLen), digest(hashLen);
    if (BCryptCreateHash(alg, &hash, obj.data(), objLen, nullptr, 0, 0) != 0)
        throw std::runtime_error("Не удалось создать хеш.");

    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Не удалось открыть файл для проверки.");
    std::vector<char> buf(1 << 20);
    while (f) {
        f.read(buf.data(), (std::streamsize)buf.size());
        const std::streamsize n = f.gcount();
        if (n > 0 && BCryptHashData(hash, (PUCHAR)buf.data(), (ULONG)n, 0) != 0)
            throw std::runtime_error("Ошибка при хешировании файла.");
    }
    if (BCryptFinishHash(hash, digest.data(), hashLen, 0) != 0)
        throw std::runtime_error("Ошибка при завершении хеша.");

    std::string hex;
    char tmp[3];
    for (UCHAR b : digest) {
        std::snprintf(tmp, sizeof(tmp), "%02x", b);
        hex += tmp;
    }
    return hex;
}

void close_running_app() {
    HWND h = FindWindowW(kMainClass, nullptr);
    if (!h) return;
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    PostMessageW(h, WM_CLOSE, 0, 0);
    HANDLE proc = pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr;
    if (!proc) return;
    const DWORD r = WaitForSingleObject(proc, 15000);
    CloseHandle(proc);
    if (r != WAIT_OBJECT_0)
        throw std::runtime_error("Dissar не закрылся. Закройте его и запустите обновление снова.");
}

void replace_app(const std::wstring& app, const std::wstring& fresh) {
    const std::wstring old = app + L".old";
    DeleteFileW(old.c_str());
    bool moved = false;
    for (int i = 0; i < 20 && !moved; ++i) {
        moved = MoveFileExW(app.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
        if (!moved) Sleep(500);
    }
    if (!moved) throw std::runtime_error("Не удалось заменить Dissar.exe: файл занят.");
    if (!MoveFileExW(fresh.c_str(), app.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        MoveFileExW(old.c_str(), app.c_str(), MOVEFILE_REPLACE_EXISTING);
        throw std::runtime_error("Не удалось установить новую версию. Старая восстановлена.");
    }
    DeleteFileW(old.c_str());
}

void update_if_available(const std::wstring& app) {
    const std::wstring api = L"https://api.github.com/repos/" + std::wstring(kRepo) + L"/releases/latest";
    std::string json;
    try {
        json = fetch_api_json(api);
    } catch (const std::exception&) {
        return;
    }

    const std::string tag = json_string(json, "tag_name", 0, nullptr);
    if (tag.empty()) return;

    const Version latest = parse_tag(tag);
    const Version current = file_version(app);
    if (!(current < latest)) return;

    const std::wstring exeUrl = find_asset_url(json, "Dissar.exe");
    const std::wstring shaUrl = find_asset_url(json, "Dissar.exe.sha256");
    if (exeUrl.empty() || shaUrl.empty())
        throw std::runtime_error("В релизе нет Dissar.exe или Dissar.exe.sha256.");

    const std::wstring question =
        L"Доступна версия " + format_version(latest) + L" (установлена " +
        format_version(current) + L").\n\nОбновить сейчас? Dissar будет перезапущен.";
    if (!ask_user(question)) return;

    const std::wstring fresh = app + L".new";
    DeleteFileW(fresh.c_str());
    try {
        {
            std::ofstream out(fresh, std::ios::binary | std::ios::trunc);
            if (!out) throw std::runtime_error("Нет прав на запись в папку Dissar.");
            http_get(exeUrl,
                     [&](const char* p, size_t n) { out.write(p, (std::streamsize)n); },
                     kMaxExeBytes, nullptr,
                     [](unsigned long long done, unsigned long long total) {
                         if (total) set_progress(40 + (int)(done * 50 / total), L"Загрузка обновления");
                     });
            if (!out) throw std::runtime_error("Ошибка записи загруженного файла.");
        }

        set_progress(90, L"Проверка файла");
        std::string text;
        http_get(shaUrl, [&](const char* p, size_t n) { text.append(p, n); }, 4096);
        std::istringstream in(text);
        std::string expected;
        in >> expected;
        std::transform(expected.begin(), expected.end(), expected.begin(),
                       [](unsigned char c) { return (char)std::tolower(c); });
        if (expected.size() != 64 || sha256_hex(fresh) != expected)
            throw std::runtime_error("Контрольная сумма не совпала. Обновление отменено.");
    } catch (...) {
        DeleteFileW(fresh.c_str());
        throw;
    }

    set_progress(95, L"Установка новой версии");
    close_running_app();
    replace_app(app, fresh);
}

void launch(const std::wstring& app, const std::wstring& dir) {
    ShellExecuteW(nullptr, L"open", app.c_str(), nullptr, dir.c_str(), SW_SHOWNORMAL);
}

void worker() {
    const std::wstring dir = app_directory();
    const std::wstring app = dir + L"\\" + kAppExe;

    if (GetFileAttributesW(app.c_str()) == INVALID_FILE_ATTRIBUTES) {
        show_error(L"Рядом с апдейтером не найден Dissar.exe. Переустановите программу.");
        PostMessageW(g_hwnd, WM_APP_FINISH, 0, 0);
        return;
    }

    try {
        set_progress(0, L"Проверка базы адресов");
        refresh_trust_db();
        set_progress(35, L"Проверка обновлений");
        update_if_available(app);
    } catch (const std::exception& e) {
        show_error(to_wide(e.what()));
    }

    set_progress(100, L"Запуск Dissar");
    launch(app, dir);
    PostMessageW(g_hwnd, WM_APP_FINISH, 0, 0);
}

void load_font(int id) {
    HRSRC res = FindResourceW(g_inst, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) return;
    HGLOBAL data = LoadResource(g_inst, res);
    void* ptr = LockResource(data);
    const DWORD size = SizeofResource(g_inst, res);
    if (!ptr || !size) return;
    DWORD installed = 0;
    AddFontMemResourceEx(ptr, size, nullptr, &installed);
}

void load_image() {
    HRSRC res = FindResourceW(g_inst, MAKEINTRESOURCEW(IDR_SPLASH), RT_RCDATA);
    if (!res) return;
    HGLOBAL data = LoadResource(g_inst, res);
    void* ptr = LockResource(data);
    const DWORD size = SizeofResource(g_inst, res);
    if (!ptr || !size) return;
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!mem) return;
    void* dst = GlobalLock(mem);
    std::memcpy(dst, ptr, size);
    GlobalUnlock(mem);
    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(mem, TRUE, &stream))) {
        GlobalFree(mem);
        return;
    }
    g_image = Gdiplus::Bitmap::FromStream(stream);
    stream->Release();
}

void draw_pixel_bar(HDC dc, const RECT& outer, int pct) {
    HBRUSH border = CreateSolidBrush(C_BORDER);
    HBRUSH track = CreateSolidBrush(C_TRACK);
    HBRUSH fill = CreateSolidBrush(C_LIGHT);

    FillRect(dc, &outer, border);
    const int line = std::max(1, S(1));
    RECT inner{outer.left + line, outer.top + line, outer.right - line, outer.bottom - line};
    FillRect(dc, &inner, track);

    const int block = std::max(2, S(6));
    const int gap = std::max(1, S(2));
    const int step = block + gap;
    const int slots = (inner.right - inner.left - gap) / step;
    const int filled = slots * pct / 100;
    for (int i = 0; i < filled; ++i) {
        const int x = inner.left + gap + i * step;
        RECT b{x, inner.top + gap, x + block, inner.bottom - gap};
        FillRect(dc, &b, fill);
    }

    DeleteObject(border);
    DeleteObject(track);
    DeleteObject(fill);
}

void paint(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    const int w = rc.right, h = rc.bottom;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HBITMAP oldBmp = (HBITMAP)SelectObject(mem, bmp);

    HBRUSH bg = CreateSolidBrush(C_BG);
    FillRect(mem, &rc, bg);
    DeleteObject(bg);

    if (g_image) {
        Gdiplus::Graphics g(mem);
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.DrawImage(g_image, 0, 0, w, h);
    }

    int pct = 0;
    std::wstring stage;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        pct = g_pct;
        stage = g_stage;
    }

    HFONT oldFont = (HFONT)SelectObject(mem, g_font);
    SetBkMode(mem, TRANSPARENT);
    SetTextColor(mem, C_LIGHT);
    RECT tr{0, S(236), w, S(254)};
    DrawTextW(mem, stage.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(mem, oldFont);

    RECT bar{S(20), S(262), w - S(20), S(272)};
    draw_pixel_bar(mem, bar, pct);

    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT:
        paint(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_APP_PROGRESS:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_APP_ASK: {
        std::wstring text;
        {
            std::lock_guard<std::mutex> lk(g_mu);
            text = g_prompt;
        }
        return MessageBoxW(hwnd, text.c_str(), kTitle, MB_ICONQUESTION | MB_YESNO) == IDYES ? 1 : 0;
    }
    case WM_APP_ERROR: {
        std::wstring text;
        {
            std::lock_guard<std::mutex> lk(g_mu);
            text = g_error;
        }
        MessageBoxW(hwnd, text.c_str(), kTitle, MB_ICONERROR | MB_OK);
        return 0;
    }
    case WM_APP_FINISH:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    g_inst = hInst;
    {
        HDC screen = GetDC(nullptr);
        g_scale = GetDeviceCaps(screen, LOGPIXELSX) / 96.0;
        ReleaseDC(nullptr, screen);
    }

    Gdiplus::GdiplusStartupInput gdiIn;
    ULONG_PTR gdiToken = 0;
    Gdiplus::GdiplusStartup(&gdiToken, &gdiIn, nullptr);

    load_font(IDR_FONT_REGULAR);
    load_font(IDR_FONT_BOLD);
    load_image();

    g_font = CreateFontW(-S(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, NONANTIALIASED_QUALITY,
                         DEFAULT_PITCH, kFontFace);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kWndClass;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP));
    RegisterClassExW(&wc);

    const int w = S((int)kBaseW);
    const int h = S((int)kBaseH);
    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int sh = GetSystemMetrics(SM_CYSCREEN);
    g_hwnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, kWndClass, kTitle,
                             WS_POPUP | WS_VISIBLE, (sw - w) / 2, (sh - h) / 2, w, h,
                             nullptr, nullptr, hInst, nullptr);
    if (!g_hwnd) return 1;

    std::thread worker_thread(worker);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    worker_thread.join();
    delete g_image;
    if (g_font) DeleteObject(g_font);
    Gdiplus::GdiplusShutdown(gdiToken);
    return 0;
}

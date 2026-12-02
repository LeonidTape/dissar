#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <dwmapi.h>
#include <objidl.h>
#include <gdiplus.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cstdio>
#include <cwctype>
#include <exception>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "analyzer.h"
#include "downloader.h"
#include "disasm.h"
#include "trustdb.h"
#include "resources.h"
#include "icons.h"
#include "version.h"

static const wchar_t* APP_TITLE = L"Dissar";
static const wchar_t* FONT_FACE = L"Crumbline";

static const double BASE_W = 760.0;
static const double BASE_H = 520.0;

static const int TITLE_ZONE_H = 60;          

static const COLORREF C_BG = RGB(0x18, 0x17, 0x1f);

static const COLORREF C_WINDOW_BORDER = RGB(0x2a, 0x29, 0x33);
static const COLORREF C_LIGHT = RGB(0xd9, 0xd9, 0xd9);
static const COLORREF C_BLACK = RGB(0, 0, 0);
static const COLORREF C_WAIT_BG = RGB(0x43, 0x41, 0x4f);
static const COLORREF C_TOGGLE_OFF = RGB(0x8a, 0x88, 0x98);
static const COLORREF C_WAIT_SPIN = RGB(0xd9, 0xd9, 0xd9);   
static const COLORREF C_MENU_BG = RGB(0x26, 0x24, 0x30);
static const COLORREF C_MENU_HOVER = RGB(0x43, 0x41, 0x4f);
static const COLORREF C_SHADOW = RGB(0x0a, 0x09, 0x0f);

struct LRect { int l, t, r, b; };
static const LRect ZONE_RECT{ 88, 80, 673, 130 };
static const LRect WAIT_RECT{ 88, 440, 673, 490 };
static const LRect MIN_HIT{ 625, 10, 665, 50 };
static const LRect MAX_HIT{ 665, 10, 705, 50 };
static const LRect CLOSE_HIT{ 705, 10, 745, 50 };

static const int SPIN_CELL = 6;
static const int SPIN_GAP = 2;
static const int SPIN_SIZE = SPIN_CELL * 3 + SPIN_GAP * 2;   

enum class Mode { Idle, Busy, Done };
enum class Level { Safe, Suspicious, Dangerous };
enum class ResultView { Reasons, Code, Listing, Die };

struct LevelStyle {
    COLORREF bar;     
    COLORREF text;    
    COLORREF icon;    
};

static LevelStyle style_of(Level l) {
    switch (l) {
    case Level::Suspicious: return { RGB(0xd5, 0xc7, 0x9b), RGB(0x91, 0x79, 0x17), RGB(0xd1, 0xa3, 0x1c) };
    case Level::Dangerous:  return { RGB(0xe0, 0xab, 0xab), RGB(0x99, 0x12, 0x12), RGB(0xd3, 0x2f, 0x2f) };
    default:                return { RGB(0xc4, 0xd1, 0xb8), RGB(0x37, 0x4b, 0x27), RGB(0x6a, 0xaa, 0x4f) };
    }
}

static Level level_of(int score) {
    if (score >= 15) return Level::Dangerous;
    if (score >= 7) return Level::Suspicious;
    return Level::Safe;
}

static const wchar_t* verdict_text(Level l) {
    switch (l) {
    case Level::Suspicious: return L"Подозрительный файл";
    case Level::Dangerous:  return L"Вредоносный файл";
    default:                return L"Анализ не показал ничего подозрительного";
    }
}

static const UINT WM_APP_PROGRESS = WM_APP + 1;
static const UINT WM_APP_ANALYZE_DONE = WM_APP + 2;
static const UINT WM_APP_FAILED = WM_APP + 4;
static const UINT WM_APP_DB_DONE = WM_APP + 13;

struct ProgressMsg {
    int percent = 0;
    std::wstring stage;
};

struct AnalyzeDone {
    Report rep;
    bool disassemble = false;
    bool replace_current = false;
    std::wstring source_name;
    std::wstring source_path;
};

static const wchar_t* DANGEROUS_EXT[] = {
    L".exe", L".dll", L".scr", L".com", L".sys", L".ocx", L".cpl",
    L".msi", L".msp", L".bat", L".cmd", L".ps1", L".vbs", L".vbe",
    L".js", L".jse", L".wsf", L".wsh", L".hta", L".jar", L".lnk",
    L".pif", L".reg", L".docm", L".xlsm", L".pptm",
};

static HINSTANCE g_inst = nullptr;
static HWND g_hwnd = nullptr;

static double g_s = 1.0;                
static int g_font_key = -1;
static HFONT g_f24b = nullptr, g_f16 = nullptr, g_f13 = nullptr, g_f10 = nullptr;

static std::thread g_worker;
static std::thread g_db_worker;
static std::atomic<bool> g_busy{ false };

enum class DbState { Ok, Failed, Updating };
static DbState g_db_state = DbState::Ok;
static bool g_db_hover = false;

static const LRect DB_ICON_HIT{ 24, 445, 64, 485 };

static Mode g_mode = Mode::Idle;
static bool g_has_file = false;
static std::wstring g_file_name;
static std::wstring g_file_path;   

struct HistEntry {
    std::wstring name;
    std::wstring path;
    std::shared_ptr<Report> plain;    
    std::shared_ptr<Report> disasm;   
    bool mode_disasm = false;         
    Level level = Level::Safe;
    int score = 0;                     // сохраняется вместе с историей
    std::string sha256;                // ключ файла результата на диске
};
static std::vector<HistEntry> g_history;
static size_t g_hist_idx = 0;
static const size_t HISTORY_LIMIT = 100;
static int g_copy_flash = 0;            
static size_t g_reason_scroll = 0;      
static bool g_copy_hover = false;       
static bool g_prompt_hover = false;     
static int g_prompt_flash = 0;          
static bool g_mouse_tracking = false;   
static ResultView g_view = ResultView::Reasons; 
static uint64_t g_listing_focus = 0;    
struct ResizeState {
    bool active = false;
    int edge = 0;
    POINT cursor{};
    RECT rect{};
};
static ResizeState g_rs;
static std::wstring g_busy_title = L"Анализ";
static std::wstring g_busy_stage;
static int g_busy_pct = 0;
static int g_spin_frame = 0;

static RECT g_normal_rect{};            
static bool g_is_max = false;           
static bool g_animating = false;        
static bool g_was_minimized = false;    
static const UINT WM_APP_RESTORE_ANIM = WM_APP + 12;

static std::wstring to_lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)std::towlower(c);
    return s;
}

static bool is_dangerous_ext(const std::wstring& path) {
    auto dot = path.find_last_of(L'.');
    if (dot == std::wstring::npos) return false;
    std::wstring ext = to_lower(path.substr(dot));
    for (auto* e : DANGEROUS_EXT)
        if (ext == e) return true;
    return false;
}

static std::wstring base_name(const std::wstring& path) {
    auto i = path.find_last_of(L"\\/");
    return i == std::wstring::npos ? path : path.substr(i + 1);
}

static std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

static std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

// Папка данных Dissar: %LOCALAPPDATA%\Dissar (загрузки, базы, история, настройки).
static std::wstring data_dir() {
    wchar_t appdata[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", appdata, MAX_PATH);
    if (!n || n >= MAX_PATH) return {};
    std::wstring dir = std::wstring(appdata) + L"\\Dissar";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

static const HistEntry* cur_entry() {
    return g_history.empty() ? nullptr : &g_history[g_hist_idx];
}

static HistEntry* cur_entry_mut() {
    return g_history.empty() ? nullptr : &g_history[g_hist_idx];
}

static Report* entry_report(HistEntry* e) {
    if (!e) return nullptr;
    return (e->mode_disasm ? e->disasm : e->plain).get();
}

static const Report* entry_report(const HistEntry* e) {
    if (!e) return nullptr;
    return (e->mode_disasm ? e->disasm : e->plain).get();
}

static const Report* cur_report() {
    return entry_report(cur_entry());
}

static bool url_is_http(const std::string& u) {
    return (u.size() >= 7 && _strnicmp(u.c_str(), "http://", 7) == 0) ||
           (u.size() >= 8 && _strnicmp(u.c_str(), "https://", 8) == 0);
}

static bool url_is_insecure_http(const std::string& u) {
    return u.size() >= 7 && _strnicmp(u.c_str(), "http://", 7) == 0;
}

static const DownloadCandidate* downloadable_candidate(const Report* r) {
    if (!r) return nullptr;
    for (const auto& u : r->downloads)
        if (url_is_http(u.url)) return &u;
    return nullptr;
}

static size_t view_rows(ResultView v) {
    if (v == ResultView::Listing) return 10;
    if (v == ResultView::Die) return 7;
    return 4;
}

static size_t view_count(const Report* r, ResultView v) {
    if (!r) return 0;
    if (v == ResultView::Reasons) return r->findings.size();
    if (v == ResultView::Code) return r->disasm.findings.size();
    if (v == ResultView::Die) return r->die.size();
    return r->disasm.insns.size();
}

static void jump_to_listing(const Report* r, uint64_t addr) {
    if (!r) return;
    const auto& ins = r->disasm.insns;
    size_t idx = 0;
    if (!ins.empty()) {
        auto it = std::lower_bound(ins.begin(), ins.end(), addr,
            [](const DisasmInsn& a, uint64_t v) { return a.addr < v; });
        if (it == ins.end()) {
            idx = ins.size() - 1;
        } else {
            idx = (size_t)(it - ins.begin());
            if (it->addr != addr && idx > 0) --idx;
        }
        g_listing_focus = ins[idx].addr;
    } else {
        g_listing_focus = addr;
    }
    g_reason_scroll = idx;
    g_view = ResultView::Listing;
}

static std::wstring crlf(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 16);
    for (wchar_t c : s) {
        if (c == L'\n') out += L"\r\n";
        else out += c;
    }
    return out;
}

static bool copy_text_to_clipboard(HWND hwnd, const std::wstring& text) {
    if (!OpenClipboard(hwnd)) return false;
    EmptyClipboard();
    const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!h) {
        CloseClipboard();
        return false;
    }
    void* dst = GlobalLock(h);
    if (!dst) {
        GlobalFree(h);
        CloseClipboard();
        return false;
    }
    std::memcpy(dst, text.c_str(), bytes);
    GlobalUnlock(h);

    const bool ok = SetClipboardData(CF_UNICODETEXT, h) != nullptr;
    if (!ok) GlobalFree(h);
    CloseClipboard();
    return ok;
}

static void copy_current(HWND hwnd) {
    const HistEntry* e = cur_entry();
    const Report* rep = entry_report(e);
    if (!e || !rep) return;

    const std::string text_utf8 = e->mode_disasm && rep->disasm.attempted
        ? format_disasm_report(*rep)
        : format_report(*rep);
    std::wstring text = crlf(utf8_to_wide(text_utf8));
    if (copy_text_to_clipboard(hwnd, text)) {
        g_copy_flash = 6;      
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

static std::string build_ai_prompt(const Report& r) {
    std::string p;
    p += "Ты — эксперт по анализу вредоносного ПО и обратной инженерии.\n";
    p += "Ниже результат статического анализа файла, выполненного программой Dissar. "
         "Файл не запускался: анализ основан только на его байтах, импортах, строках "
         "и адресах. Dissar начисляет баллы только за завершённые цепочки действий, "
         "а отдельные признаки показывает как пояснение.\n\n";
    p += "Задача:\n";
    p += "1. Определи, вредоносный ли файл: вредоносный, подозрительный, безопасный "
         "или недостаточно данных для вывода.\n";
    p += "2. Укажи уровень уверенности и обоснуй вывод, ссылаясь на конкретные признаки из отчёта.\n";
    p += "3. Отдельно отметь признаки, которые могут быть ложными срабатываниями "
         "(обычная упаковка, легитимная подпись, стандартные API, известные домены).\n";
    p += "4. Опиши, что файл, судя по данным, пытается сделать на машине пользователя.\n";
    p += "5. Предложи, что проверить дополнительно: песочница, поиск по SHA-256, "
         "проверка подписи и адресов.\n";
    p += "6. Если данных мало, так и скажи и перечисли, каких данных не хватает.\n\n";
    p += "=================== ОТЧЁТ DISSAR ===================\n";
    p += format_report(r);

    if (r.disasm.attempted) {
        const DisasmResult& d = r.disasm;
        p += "\n---------------- Разбор кода ----------------\n";
        if (!d.ok) {
            p += "Разбор кода не выполнен: " + d.status + "\n";
        } else {
            p += "Архитектура: " + d.arch + ", функций: " + std::to_string(d.function_count) +
                 ", инструкций: " + std::to_string(d.instruction_count) + "\n";
            if (d.partial) p += "Разбор неполный: " + d.partial_reason + "\n";
            if (d.findings.empty()) {
                p += "Находок в коде нет.\n";
            } else {
                const size_t limit = 100;
                const size_t n = std::min(d.findings.size(), limit);
                p += "Находки в коде (показано " + std::to_string(n) + " из " +
                     std::to_string(d.findings.size()) + "):\n";
                for (size_t i = 0; i < n; ++i) {
                    const DisasmFinding& f = d.findings[i];
                    char addr[32];
                    std::snprintf(addr, sizeof(addr), "0x%llX", (unsigned long long)f.addr);
                    p += "  [" + std::string(f.exact ? "точно" : "возможно") + ", баллов: " +
                         std::to_string(f.points) + "] " + f.type + " — " + addr + " в " +
                         f.function + "\n";
                    if (!f.evidence.empty()) p += "      Доказательство: " + f.evidence + "\n";
                    if (!f.explanation.empty()) p += "      " + f.explanation + "\n";
                }
            }
        }
    }
    return p;
}

static void copy_prompt(HWND hwnd) {
    const HistEntry* e = cur_entry();
    const Report* rep = entry_report(e);
    if (!e || !rep) return;
    std::wstring text = crlf(utf8_to_wide(build_ai_prompt(*rep)));
    if (copy_text_to_clipboard(hwnd, text)) {
        g_prompt_flash = 6;
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

#ifndef DWMWA_NCRENDERING_POLICY
#define DWMWA_NCRENDERING_POLICY 2
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWA_COLOR_NONE
#define DWMWA_COLOR_NONE 0xFFFFFFFE
#endif
static void tune_frame(HWND hwnd) {
    int policy = 1;   
    DwmSetWindowAttribute(hwnd, DWMWA_NCRENDERING_POLICY, &policy, sizeof(policy));
    DWORD none = DWMWA_COLOR_NONE;   
    DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &none, sizeof(none));
}

static double scale_for_client(int cw, int ch) {
    double g = std::min(cw / BASE_W, ch / BASE_H);
    g = std::floor(g * 20.0) / 20.0;
    return std::max(0.25, g);
}

static double initial_scale() {
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    double g = std::min(sw * 0.6 / BASE_W, sh * 0.75 / BASE_H);
    g = std::floor(g * 4.0) / 4.0;
    return std::clamp(g, 1.0, 3.0);
}

static int S(double v) { return (int)std::lround(v * g_s); }

static void ensure_fonts() {
    int key = (int)std::lround(g_s * 100);
    if (key == g_font_key) return;
    if (g_f24b) DeleteObject(g_f24b);
    if (g_f16) DeleteObject(g_f16);
    if (g_f13) DeleteObject(g_f13);
    if (g_f10) DeleteObject(g_f10);

    auto mk = [](double base, int weight) {
        return CreateFontW(-(int)std::lround(base * g_s), 0, 0, 0, weight, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            NONANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE, FONT_FACE);
    };
    g_f24b = mk(24, FW_BOLD);
    g_f16 = mk(16, FW_NORMAL);
    g_f13 = mk(13, FW_NORMAL);
    g_f10 = mk(10, FW_NORMAL);
    g_font_key = key;
}

static RECT dev(int l, int t, int r, int b) {
    return RECT{ S(l), S(t), S(r), S(b) };
}

static void fill_dev(HDC dc, const RECT& r, COLORREF c) {
    HBRUSH br = CreateSolidBrush(c);
    FillRect(dc, &r, br);
    DeleteObject(br);
}

static void fill_l(HDC dc, int l, int t, int r, int b, COLORREF c) {
    fill_dev(dc, dev(l, t, r, b), c);
}

static void frame_l(HDC dc, int l, int t, int r, int b, int n, COLORREF c) {
    const int d = std::max(1, S(n));
    RECT rr = dev(l, t, r, b);
    fill_dev(dc, RECT{ rr.left, rr.top, rr.right, rr.top + d }, c);
    fill_dev(dc, RECT{ rr.left, rr.bottom - d, rr.right, rr.bottom }, c);
    fill_dev(dc, RECT{ rr.left, rr.top, rr.left + d, rr.bottom }, c);
    fill_dev(dc, RECT{ rr.right - d, rr.top, rr.right, rr.bottom }, c);
}

static void text_l(HDC dc, int x, int y, int w, int h, const std::wstring& s, HFONT font, COLORREF color) {
    SelectObject(dc, font);
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    RECT r = dev(x, y, x + w, y + h);
    DrawTextW(dc, s.c_str(), (int)s.size(), &r,
              DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
}

static void draw_icon(HDC dc, const Icon& ic, int x, int y, double w, double h, COLORREF color) {
    const double ux = w / ic.vw, uy = h / ic.vh;
    for (int i = 0; i < ic.count; ++i) {
        const IconRect& q = ic.rects[i];
        int l = (int)std::lround((x + q.x * ux) * g_s);
        int t = (int)std::lround((y + q.y * uy) * g_s);
        int r = (int)std::lround((x + (q.x + q.w) * ux) * g_s);
        int b = (int)std::lround((y + (q.y + q.h) * uy) * g_s);
        if (r <= l) r = l + 1;
        if (b <= t) b = t + 1;
        fill_dev(dc, RECT{ l, t, r, b }, color);
    }
}

static void draw_pixel_spinner(HDC dc, int x, int y, COLORREF head, COLORREF bg, int frame) {
    static const int pos[8][2] = { {0,0},{1,0},{2,0},{2,1},{2,2},{1,2},{0,2},{0,1} };
    static const int level[8] = { 100, 78, 56, 38, 24, 14, 6, 0 };
    const int step = SPIN_CELL + SPIN_GAP;
    for (int i = 0; i < 8; ++i) {
        int age = ((frame - i) % 8 + 8) % 8;
        int p = level[age];
        COLORREF c = RGB(
            GetRValue(bg) + (GetRValue(head) - GetRValue(bg)) * p / 100,
            GetGValue(bg) + (GetGValue(head) - GetGValue(bg)) * p / 100,
            GetBValue(bg) + (GetBValue(head) - GetBValue(bg)) * p / 100);
        int px = x + pos[i][0] * step, py = y + pos[i][1] * step;
        fill_l(dc, px, py, px + SPIN_CELL, py + SPIN_CELL, c);
    }
}

struct View { double g; int ox, oy; };

static View view_for(int cw, int ch) {
    View v;
    v.g = scale_for_client(cw, ch);
    v.ox = std::max(0, (int)std::lround((cw - BASE_W * v.g) / 2));
    v.oy = std::max(0, (int)std::lround((ch - BASE_H * v.g) / 2));
    return v;
}

static View view_of_window(HWND hwnd) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    return view_for(rc.right, rc.bottom);
}

static POINT to_logical(HWND hwnd, LPARAM lp) {
    View v = view_of_window(hwnd);
    int px = GET_X_LPARAM(lp), py = GET_Y_LPARAM(lp);
    return POINT{ (int)std::floor((px - v.ox) / v.g), (int)std::floor((py - v.oy) / v.g) };
}

static bool in_lrect(const POINT& p, const LRect& r) {
    return p.x >= r.l && p.x < r.r && p.y >= r.t && p.y < r.b;
}

static const LRect NAV_PREV{ 530, 452, 552, 478 };
static const LRect NAV_NEXT{ 604, 452, 626, 478 };
static const LRect COPY_BTN{ 633, 452, 659, 478 };

static const LRect PROMPT_BTN{ 633, 176, 659, 202 };
static const LRect DOWNLOAD_BTN{ 470, 406, 659, 430 };

static const LRect TAB_REASONS{ 88, 178, 160, 200 };
static const LRect TAB_DIE{ 166, 178, 212, 200 };
static const LRect TAB_CODE{ 218, 178, 262, 200 };
static const LRect TAB_LISTING{ 268, 178, 348, 200 };
static const LRect MENU_BTN{ 126, 16, 212, 46 };
static const LRect MENU_PANEL{ 118, 52, 342, 196 };
static const LRect HIST_PANEL{ 100, 76, 660, 436 };
static const LRect ENABLE_DISASM_BOX{ 102, 210, 122, 230 };

static void draw_chevron(HDC dc, const LRect& box, bool left, COLORREF c) {
    const int cx = (box.l + box.r) / 2, cy = (box.t + box.b) / 2;
    const int dx = left ? -3 : 3;
    POINT pts[3] = {
        { S(cx - dx), S(cy - 6) },
        { S(cx + dx), S(cy) },
        { S(cx - dx), S(cy + 6) },
    };
    HPEN pen = CreatePen(PS_SOLID, std::max(1, S(2)), c);
    HGDIOBJ old = SelectObject(dc, pen);
    Polyline(dc, pts, 3);
    SelectObject(dc, old);
    DeleteObject(pen);
}

static void draw_copy_button(HDC dc, const LRect& box, const LevelStyle& st, bool flash) {
    const COLORREF fg = flash ? st.bar : st.text;
    const COLORREF bg = flash ? st.text : st.bar;
    fill_l(dc, box.l, box.t, box.r, box.b, bg);
    frame_l(dc, box.l, box.t, box.r, box.b, 2, fg);

    frame_l(dc, box.l + 10, box.t + 6, box.l + 22, box.t + 18, 2, fg);
    fill_l(dc, box.l + 5, box.t + 10, box.l + 17, box.t + 22, bg);
    frame_l(dc, box.l + 5, box.t + 10, box.l + 17, box.t + 22, 2, fg);
}

static void draw_download_button(HDC dc, const LRect& box) {
    fill_l(dc, box.l, box.t, box.r, box.b, C_LIGHT);
    frame_l(dc, box.l, box.t, box.r, box.b, 1, C_TOGGLE_OFF);
    text_l(dc, box.l + 8, box.t + 5, box.r - box.l - 12, 14,
           L"Скачать и проверить", g_f10, C_BLACK);
}

static bool g_toggle_on = false;
static bool g_menu_open = false;
static int g_menu_hover = -1;
static bool g_menu_btn_hover = false;
static bool g_history_open = false;
static int g_history_hover = -1;
static size_t g_hist_scroll = 0;

static void set_disasm_mode(bool on);

static std::wstring config_path() {
    const std::wstring dir = data_dir();
    if (dir.empty()) return {};
    return dir + L"\\settings.ini";
}

static std::wstring history_path() {
    const std::wstring dir = data_dir();
    if (dir.empty()) return {};
    return dir + L"\\history.txt";
}

static void load_settings() {
    const std::wstring path = config_path();
    if (path.empty()) return;
    g_toggle_on = GetPrivateProfileIntW(L"Main", L"disasm", 0, path.c_str()) != 0;
}

static void save_disasm_setting(bool on) {
    const std::wstring path = config_path();
    if (path.empty()) return;
    WritePrivateProfileStringW(L"Main", L"disasm", on ? L"1" : L"0", path.c_str());
}

// История сканирования хранится в %LOCALAPPDATA%\Dissar\history.txt:
// на каждой строке score, level, disasm, sha256 и путь, разделённые табуляцией.
static void save_history() {
    const std::wstring path = history_path();
    if (path.empty()) return;
    std::string out;
    for (const auto& e : g_history) {
        out += std::to_string(e.score);
        out += '\t';
        out += std::to_string((int)e.level);
        out += '\t';
        out += e.mode_disasm ? '1' : '0';
        out += '\t';
        out += e.sha256;
        out += '\t';
        out += wide_to_utf8(e.path);
        out += '\n';
    }
    std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
    if (f) f.write(out.data(), (std::streamsize)out.size());
}

static void load_history() {
    g_history.clear();
    const std::wstring path = history_path();
    if (path.empty()) return;
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return;
    std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());

    size_t pos = 0;
    while (pos < data.size()) {
        size_t nl = data.find('\n', pos);
        if (nl == std::string::npos) nl = data.size();
        std::string line = data.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;

        const size_t t1 = line.find('\t');
        if (t1 == std::string::npos) continue;
        const size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;
        const size_t t3 = line.find('\t', t2 + 1);
        if (t3 == std::string::npos) continue;
        const size_t t4 = line.find('\t', t3 + 1);
        if (t4 == std::string::npos) continue;

        HistEntry e;
        e.score = std::atoi(line.substr(0, t1).c_str());
        const int lvl = std::atoi(line.substr(t1 + 1, t2 - t1 - 1).c_str());
        e.level = (lvl >= 0 && lvl <= 2) ? (Level)lvl : Level::Safe;
        e.mode_disasm = (t3 - t2 - 1 == 1) && line[t2 + 1] == '1';
        e.sha256 = line.substr(t3 + 1, t4 - t3 - 1);
        e.path = utf8_to_wide(line.substr(t4 + 1));
        e.name = base_name(e.path);
        if (!e.path.empty() || !e.sha256.empty()) g_history.push_back(std::move(e));
    }
    while (g_history.size() > HISTORY_LIMIT)
        g_history.erase(g_history.begin());
    if (!g_history.empty()) g_hist_idx = g_history.size() - 1;
}

// Полные результаты сохраняются в %LOCALAPPDATA%\Dissar\results\<sha256>.bin
// и <sha256>.d.bin (для дизассемблированного варианта). Загружаются по запросу.
static std::wstring results_dir() {
    const std::wstring dir = data_dir() + L"\\results";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

static std::wstring result_file(const std::string& sha256, bool disasm) {
    std::wstring name = utf8_to_wide(sha256) + (disasm ? L".d.bin" : L".bin");
    return results_dir() + L"\\" + name;
}

namespace report_io {

struct Writer {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { for (int i = 0; i < 2; ++i) u8((uint8_t)((v >> (8 * i)) & 0xff)); }
    void u32(uint32_t v) { for (int i = 0; i < 4; ++i) u8((uint8_t)((v >> (8 * i)) & 0xff)); }
    void u64(uint64_t v) { for (int i = 0; i < 8; ++i) u8((uint8_t)((v >> (8 * i)) & 0xff)); }
    void i32(int32_t v) { u32((uint32_t)v); }
    void str(const std::string& s) {
        u32((uint32_t)s.size());
        b.insert(b.end(), s.begin(), s.end());
    }
};

struct Reader {
    const uint8_t* p = nullptr;
    size_t n = 0, pos = 0;
    bool ok = true;
    uint8_t u8() { if (pos >= n) { ok = false; return 0; } return p[pos++]; }
    uint16_t u16() { uint16_t v = 0; for (int i = 0; i < 2; ++i) v |= (uint16_t)u8() << (8 * i); return v; }
    uint32_t u32() { uint32_t v = 0; for (int i = 0; i < 4; ++i) v |= (uint32_t)u8() << (8 * i); return v; }
    uint64_t u64() { uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= (uint64_t)u8() << (8 * i); return v; }
    int32_t i32() { return (int32_t)u32(); }
    std::string str() {
        uint32_t len = u32();
        if (!ok || pos + len > n) { ok = false; return {}; }
        std::string s((const char*)(p + pos), len);
        pos += len;
        return s;
    }
};

static void w_die(Writer& w, const DieDetect& d) {
    w.str(d.type); w.str(d.name); w.str(d.version); w.str(d.info);
}
static DieDetect r_die(Reader& rd) {
    DieDetect d;
    d.type = rd.str(); d.name = rd.str(); d.version = rd.str(); d.info = rd.str();
    return d;
}
static void w_dl(Writer& w, const DownloadCandidate& d) {
    w.str(d.url); w.str(d.host); w.u8(d.payload ? 1 : 0); w.u8(d.update_like ? 1 : 0);
}
static DownloadCandidate r_dl(Reader& rd) {
    DownloadCandidate d;
    d.url = rd.str(); d.host = rd.str(); d.payload = rd.u8() != 0; d.update_like = rd.u8() != 0;
    return d;
}
static void w_insn(Writer& w, const DisasmInsn& x) {
    w.u64(x.addr); w.u64(x.func); w.u8(x.len); w.str(x.bytes); w.str(x.text); w.str(x.note);
}
static DisasmInsn r_insn(Reader& rd) {
    DisasmInsn x;
    x.addr = rd.u64(); x.func = rd.u64(); x.len = rd.u8();
    x.bytes = rd.str(); x.text = rd.str(); x.note = rd.str();
    return x;
}
static void w_find(Writer& w, const DisasmFinding& x) {
    w.u64(x.addr); w.u64(x.func); w.str(x.function); w.i32((int32_t)x.kind);
    w.str(x.type); w.u8(x.exact ? 1 : 0); w.str(x.evidence); w.str(x.explanation);
    w.i32(x.points); w.u8(x.scored ? 1 : 0);
}
static DisasmFinding r_find(Reader& rd) {
    DisasmFinding x;
    x.addr = rd.u64(); x.func = rd.u64(); x.function = rd.str();
    x.kind = (DisasmKind)rd.i32(); x.type = rd.str(); x.exact = rd.u8() != 0;
    x.evidence = rd.str(); x.explanation = rd.str(); x.points = rd.i32(); x.scored = rd.u8() != 0;
    return x;
}

static void write_report(Writer& w, const Report& r) {
    w.str(r.path);
    w.u64(r.size);
    w.str(r.sha256);
    w.str(r.signature);
    w.str(r.signer);
    w.i32(r.score);
    w.str(r.verdict);

    w.u32((uint32_t)r.findings.size());
    for (const auto& f : r.findings) { w.i32(f.first); w.str(f.second); }
    w.u32((uint32_t)r.info.size());
    for (const auto& s : r.info) w.str(s);

    w.str(r.die_filetype);
    w.str(r.die_status);
    w.u8(r.unpack_ok ? 1 : 0);
    w.str(r.unpack_status);
    w.str(r.unpack_tool);
    w.str(r.unpack_sha256);
    w.u64(r.unpack_size);
    w.u32((uint32_t)r.die.size());
    for (const auto& d : r.die) w_die(w, d);
    w.u32((uint32_t)r.downloads.size());
    for (const auto& d : r.downloads) w_dl(w, d);

    const DisasmResult& d = r.disasm;
    w.u8(d.attempted ? 1 : 0);
    w.u8(d.ok ? 1 : 0);
    w.u8(d.partial ? 1 : 0);
    w.str(d.status);
    w.str(d.partial_reason);
    w.u8(d.is64 ? 1 : 0);
    w.u16(d.machine);
    w.str(d.arch);
    w.u64(d.function_count);
    w.u64(d.instruction_count);
    w.u32((uint32_t)d.insns.size());
    for (const auto& x : d.insns) w_insn(w, x);
    w.u32((uint32_t)d.findings.size());
    for (const auto& x : d.findings) w_find(w, x);
}

static bool read_report(Reader& rd, Report& r) {
    r.path = rd.str();
    r.size = rd.u64();
    r.sha256 = rd.str();
    r.signature = rd.str();
    r.signer = rd.str();
    r.score = rd.i32();
    r.verdict = rd.str();

    const uint32_t nf = rd.u32();
    if (rd.ok && nf <= 2000000) for (uint32_t i = 0; i < nf; ++i) {
        int p = rd.i32(); std::string t = rd.str();
        r.findings.emplace_back(p, std::move(t));
    }
    const uint32_t ni = rd.u32();
    if (rd.ok && ni <= 2000000) for (uint32_t i = 0; i < ni; ++i) r.info.push_back(rd.str());

    r.die_filetype = rd.str();
    r.die_status = rd.str();
    r.unpack_ok = rd.u8() != 0;
    r.unpack_status = rd.str();
    r.unpack_tool = rd.str();
    r.unpack_sha256 = rd.str();
    r.unpack_size = rd.u64();
    const uint32_t nd = rd.u32();
    if (rd.ok && nd <= 2000000) for (uint32_t i = 0; i < nd; ++i) r.die.push_back(r_die(rd));
    const uint32_t nq = rd.u32();
    if (rd.ok && nq <= 2000000) for (uint32_t i = 0; i < nq; ++i) r.downloads.push_back(r_dl(rd));

    DisasmResult& d = r.disasm;
    d.attempted = rd.u8() != 0;
    d.ok = rd.u8() != 0;
    d.partial = rd.u8() != 0;
    d.status = rd.str();
    d.partial_reason = rd.str();
    d.is64 = rd.u8() != 0;
    d.machine = rd.u16();
    d.arch = rd.str();
    d.function_count = rd.u64();
    d.instruction_count = rd.u64();
    const uint32_t nx = rd.u32();
    if (rd.ok && nx <= 4000000) for (uint32_t i = 0; i < nx; ++i) d.insns.push_back(r_insn(rd));
    const uint32_t ny = rd.u32();
    if (rd.ok && ny <= 4000000) for (uint32_t i = 0; i < ny; ++i) d.findings.push_back(r_find(rd));

    return rd.ok;
}

}  // namespace report_io

static void save_result(const Report& r, bool disasm) {
    if (r.sha256.empty()) return;
    report_io::Writer w;
    report_io::write_report(w, r);
    const std::wstring path = result_file(r.sha256, disasm);
    std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
    if (f) f.write((const char*)w.b.data(), (std::streamsize)w.b.size());
}

static bool load_result(const std::string& sha256, bool disasm, Report& out) {
    if (sha256.empty()) return false;
    const std::wstring path = result_file(sha256, disasm);
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return false;
    std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    report_io::Reader rd;
    rd.p = (const uint8_t*)data.data();
    rd.n = data.size();
    return report_io::read_report(rd, out);
}

// Суммарный размер папки данных Dissar (для подписи «Занято ... МБ»).
static uint64_t dir_size_recursive(const std::wstring& dir) {
    uint64_t total = 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        const std::wstring p = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            total += dir_size_recursive(p);
        else {
            ULARGE_INTEGER sz;
            sz.LowPart = fd.nFileSizeLow;
            sz.HighPart = fd.nFileSizeHigh;
            total += sz.QuadPart;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return total;
}

static double g_occupied_mb = 0.0;

static void refresh_occupied() {
    const std::wstring dir = data_dir();
    g_occupied_mb = dir.empty() ? 0.0
                                : (double)dir_size_recursive(dir) / (1024.0 * 1024.0);
}

// Синхронизация состояния галочки без повторного анализа (навигация по истории).
static void set_title_toggle(HWND hwnd, bool on) {
    (void)hwnd;
    g_toggle_on = on;
}

static void toggle_disasm(HWND hwnd) {
    g_toggle_on = !g_toggle_on;
    save_disasm_setting(g_toggle_on);
    if (g_mode == Mode::Done && cur_entry())
        set_disasm_mode(g_toggle_on);
}

static void enable_disasm(HWND hwnd) {
    g_toggle_on = true;
    save_disasm_setting(true);
    if (g_mode == Mode::Done && cur_entry())
        set_disasm_mode(true);
}

static LRect menu_item_rect(int i) {
    const int t = 58 + i * 34;
    return LRect{ MENU_PANEL.l + 8, t, MENU_PANEL.r - 8, t + 30 };
}

static void draw_checkbox(HDC dc, int l, int t, int s, bool checked, COLORREF fg) {
    frame_l(dc, l, t, l + s, t + s, 1, fg);
    if (checked) fill_l(dc, l + 3, t + 3, l + s - 3, t + s - 3, fg);
}

static std::wstring addr_wide(uint64_t a) {
    wchar_t b[32] = {};
    swprintf_s(b, 32, L"0x%llX", (unsigned long long)a);
    return b;
}

static void draw_scrollbar(HDC dc, size_t n, size_t max_rows, int top, int bottom) {
    if (n <= max_rows) return;
    fill_l(dc, 650, top, 654, bottom, C_WAIT_BG);
    const int height = bottom - top;
    const int thumb = std::max(24, (int)(height * max_rows / n));
    const int range = height - thumb;
    const size_t maxs = n - max_rows;
    const size_t start = std::min(g_reason_scroll, maxs);
    const int pos = (int)((long long)range * (long long)start / (long long)maxs);
    fill_l(dc, 650, top + pos, 654, top + pos + thumb, C_LIGHT);
}

static void draw_result_tab(HDC dc, const LRect& box, const wchar_t* label, bool active) {
    text_l(dc, box.l, box.t, box.r - box.l, 16, label, g_f10, active ? C_LIGHT : C_TOGGLE_OFF);
    if (active) fill_l(dc, box.l, box.b - 2, box.r, box.b, C_LIGHT);
}

static void draw_menu_button(HDC dc) {
    const bool hover = g_menu_btn_hover || g_menu_open;
    const COLORREF bg = hover ? C_LIGHT : C_WAIT_BG;
    const COLORREF fg = hover ? C_BLACK : C_LIGHT;
    fill_l(dc, MENU_BTN.l, MENU_BTN.t, MENU_BTN.r, MENU_BTN.b, bg);
    frame_l(dc, MENU_BTN.l, MENU_BTN.t, MENU_BTN.r, MENU_BTN.b, 1,
            hover ? C_BLACK : C_WINDOW_BORDER);
    const int iw = MENU_BTN.r - MENU_BTN.l;
    const int ih = MENU_BTN.b - MENU_BTN.t;
    draw_icon(dc, ICON_MENU, MENU_BTN.l + (iw - 16) / 2, MENU_BTN.t + (ih - 16) / 2, 16, 16, fg);
}

static void draw_menu_panel(HDC dc) {
    fill_l(dc, MENU_PANEL.l + 3, MENU_PANEL.t + 5, MENU_PANEL.r + 3, MENU_PANEL.b + 5, C_SHADOW);
    fill_l(dc, MENU_PANEL.l, MENU_PANEL.t, MENU_PANEL.r, MENU_PANEL.b, C_MENU_BG);
    frame_l(dc, MENU_PANEL.l, MENU_PANEL.t, MENU_PANEL.r, MENU_PANEL.b, 1, C_WINDOW_BORDER);

    static const wchar_t* labels[4] = {
        L"Дизассемблировать", L"Локальные файлы", L"История сканирования", L"Очистить файлы Dissar"
    };
    for (int i = 0; i < 4; ++i) {
        const LRect r = menu_item_rect(i);
        if (g_menu_hover == i) fill_l(dc, r.l, r.t, r.r, r.b, C_MENU_HOVER);
        if (i == 0) {
            draw_checkbox(dc, r.l + 2, r.t + 7, 16, g_toggle_on, C_LIGHT);
            text_l(dc, r.l + 26, r.t + 8, r.r - r.l - 30, 16, labels[i], g_f13, C_LIGHT);
        } else {
            text_l(dc, r.l + 24, r.t + 8, r.r - r.l - 28, 16, labels[i], g_f13, C_LIGHT);
        }
    }
}

static void draw_history_panel(HDC dc) {
    fill_l(dc, HIST_PANEL.l + 3, HIST_PANEL.t + 5, HIST_PANEL.r + 3, HIST_PANEL.b + 5, C_SHADOW);
    fill_l(dc, HIST_PANEL.l, HIST_PANEL.t, HIST_PANEL.r, HIST_PANEL.b, C_MENU_BG);
    frame_l(dc, HIST_PANEL.l, HIST_PANEL.t, HIST_PANEL.r, HIST_PANEL.b, 1, C_WINDOW_BORDER);
    text_l(dc, HIST_PANEL.l + 14, HIST_PANEL.t + 7, 320, 16, L"История сканирования", g_f13, C_LIGHT);

    if (g_history.empty()) {
        text_l(dc, HIST_PANEL.l + 14, HIST_PANEL.t + 34, 320, 16, L"История пуста.", g_f10, C_TOGGLE_OFF);
        return;
    }

    const int top = HIST_PANEL.t + 30;
    const int row_h = 30;
    const int visible = (HIST_PANEL.b - top - 8) / row_h;
    const size_t n = g_history.size();
    const size_t maxs = n > (size_t)visible ? n - (size_t)visible : 0;
    const size_t start = std::min(g_hist_scroll, maxs);

    for (int k = 0; k < visible && start + k < n; ++k) {
        const size_t i = start + k;
        const int y = top + k * row_h;
        const LRect rr{ HIST_PANEL.l + 8, y, HIST_PANEL.r - 8, y + row_h - 2 };
        const bool selected = (i == g_hist_idx);
        if (g_history_hover == (int)i)
            fill_l(dc, rr.l, rr.t, rr.r, rr.b, C_MENU_HOVER);
        else if (selected)
            fill_l(dc, rr.l, rr.t, rr.r, rr.b, C_WAIT_BG);

        const LevelStyle ls = style_of(g_history[i].level);
        fill_l(dc, rr.l + 4, rr.t + 9, rr.l + 16, rr.t + 21, ls.icon);
        text_l(dc, rr.l + 26, rr.t + 7, rr.r - rr.l - 110, 16,
               g_history[i].name, g_f13, C_LIGHT);
        std::wstring score = L"баллов: " + std::to_wstring(g_history[i].score);
        SelectObject(dc, g_f10);
        SetTextColor(dc, C_TOGGLE_OFF);
        SetBkMode(dc, TRANSPARENT);
        RECT sr = dev(rr.r - 104, rr.t + 8, rr.r - 8, rr.t + 22);
        DrawTextW(dc, score.c_str(), (int)score.size(), &sr,
                  DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    if (n > (size_t)visible) {
        const int x = HIST_PANEL.r - 6;
        const int h = HIST_PANEL.b - top - 8;
        const int thumb = std::max(20, (int)(h * visible / (int)n));
        const int pos = maxs ? (int)((long long)(h - thumb) * (long long)start / (long long)maxs) : 0;
        fill_l(dc, x, top, x + 3, HIST_PANEL.b - 8, C_WAIT_BG);
        fill_l(dc, x, top + pos, x + 3, top + pos + thumb, C_LIGHT);
    }
}

static void draw_code_view(HDC dc, const Report& rep, const LevelStyle& st) {
    const DisasmResult& d = rep.disasm;
    if (!d.attempted) {
        draw_checkbox(dc, ENABLE_DISASM_BOX.l, ENABLE_DISASM_BOX.t, 20, false, C_LIGHT);
        text_l(dc, ENABLE_DISASM_BOX.r + 8, ENABLE_DISASM_BOX.t + 2, 400, 16,
               L"Включить дизассемблирование", g_f13, C_LIGHT);
        return;
    }
    if (!d.ok) {
        text_l(dc, 102, 230, 540, 16, utf8_to_wide(d.status), g_f13, C_LIGHT);
        return;
    }
    const std::vector<DisasmFinding>& items = d.findings;
    if (items.empty()) {
        text_l(dc, 102, 230, 540, 16, L"Находок в коде не найдено.", g_f13, C_LIGHT);
        return;
    }
    const size_t max_rows = view_rows(ResultView::Code);
    const size_t n = items.size();
    const size_t start = std::min(g_reason_scroll, n > max_rows ? n - max_rows : 0);
    for (size_t k = 0; k < max_rows && start + k < n; ++k) {
        const DisasmFinding& f = items[start + k];
        const int y = 206 + 50 * (int)k;
        text_l(dc, 102, y, 520, 16, utf8_to_wide(f.type), g_f13, C_LIGHT);
        std::wstring sub = addr_wide(f.addr) + L"  " + utf8_to_wide(f.function) +
                           L"  [" + utf8_to_wide(disasm_kind_name(f.kind)) + L"]";
        text_l(dc, 102, y + 18, 520, 14, sub, g_f10, C_TOGGLE_OFF);
        if (f.points > 0)
            text_l(dc, 622, y, 30, 16, L"+" + std::to_wstring(f.points), g_f13, st.icon);
    }
    draw_scrollbar(dc, n, max_rows, 206, 406);
}

static void draw_die_view(HDC dc, const Report& rep) {
    if (!rep.die_status.empty()) {
        text_l(dc, 102, 206, 540, 16,
               L"Detect It Easy: " + utf8_to_wide(rep.die_status), g_f13, C_LIGHT);
        return;
    }
    if (rep.die.empty()) {
        text_l(dc, 102, 206, 540, 16,
               L"Detect It Easy ничего не распознал.", g_f13, C_LIGHT);
        return;
    }

    int y = 204;
    if (!rep.unpack_status.empty()) {
        text_l(dc, 102, y, 540, 14,
               L"Распаковка: " + utf8_to_wide(rep.unpack_status), g_f10,
               rep.unpack_ok ? C_LIGHT : style_of(Level::Suspicious).icon);
        y += 18;
    }
    if (!rep.die_filetype.empty()) {
        text_l(dc, 102, y, 540, 14,
               L"Формат по DIE: " + utf8_to_wide(rep.die_filetype), g_f10, C_TOGGLE_OFF);
        y += 18;
    }

    const size_t max_rows = view_rows(ResultView::Die);
    const size_t n = rep.die.size();
    const size_t start = std::min(g_reason_scroll, n > max_rows ? n - max_rows : 0);
    for (size_t k = 0; k < max_rows && start + k < n; ++k) {
        const DieDetect& d = rep.die[start + k];
        std::wstring line = utf8_to_wide(die_type_label(d.type)) + L": " + utf8_to_wide(d.name);
        if (!d.version.empty()) line += L" " + utf8_to_wide(d.version);
        if (!d.info.empty()) line += L" (" + utf8_to_wide(d.info) + L")";
        text_l(dc, 102, y + 16 + 26 * (int)k, 540, 16, line, g_f13, C_LIGHT);
    }
    draw_scrollbar(dc, n, max_rows, y + 16, 430);
}

static void draw_listing_view(HDC dc, const Report& rep) {
    const DisasmResult& d = rep.disasm;
    if (!d.attempted) {
        draw_checkbox(dc, ENABLE_DISASM_BOX.l, ENABLE_DISASM_BOX.t, 20, false, C_LIGHT);
        text_l(dc, ENABLE_DISASM_BOX.r + 8, ENABLE_DISASM_BOX.t + 2, 400, 16,
               L"Включить дизассемблирование", g_f13, C_LIGHT);
        return;
    }
    if (!d.ok) {
        text_l(dc, 102, 230, 540, 16, utf8_to_wide(d.status), g_f13, C_LIGHT);
        return;
    }
    if (d.insns.empty()) {
        text_l(dc, 102, 230, 540, 16, L"Листинг пуст.", g_f13, C_LIGHT);
        return;
    }
    const size_t max_rows = view_rows(ResultView::Listing);
    const size_t n = d.insns.size();
    const size_t start = std::min(g_reason_scroll, n > max_rows ? n - max_rows : 0);
    for (size_t k = 0; k < max_rows && start + k < n; ++k) {
        const DisasmInsn& in = d.insns[start + k];
        const int y = 206 + 22 * (int)k;
        if (g_listing_focus && in.addr == g_listing_focus)
            fill_l(dc, 92, y - 2, 646, y + 18, C_WAIT_BG);
        std::wstring line = addr_wide(in.addr) + L"  " + utf8_to_wide(in.bytes) +
                            L"  " + utf8_to_wide(in.text);
        if (!in.note.empty()) line += L"  ; " + utf8_to_wide(in.note);
        text_l(dc, 96, y, 556, 18, line, g_f10, C_LIGHT);
    }
    draw_scrollbar(dc, n, max_rows, 206, 426);
}

static void paint_main(HDC dc, int cw, int ch) {
    View v = view_for(cw, ch);
    g_s = v.g;
    ensure_fonts();
    fill_dev(dc, RECT{ 0, 0, cw, ch }, C_BG);
    SetViewportOrgEx(dc, v.ox, v.oy, nullptr);

    text_l(dc, 25, 14, 300, 30, L"Dissar", g_f24b, C_LIGHT);
    draw_menu_button(dc);
    draw_icon(dc, ICON_COLLAPSE_BUTTON, 635, 30, 20, 5, C_LIGHT);
    draw_icon(dc, ICON_EXPAND_BUTTON, 675, 15, 20, 20, C_LIGHT);
    draw_icon(dc, ICON_CLOSE_BUTTON, 715, 15, 20, 20, C_LIGHT);

    const HistEntry* e = (g_mode == Mode::Done) ? cur_entry() : nullptr;

    fill_l(dc, ZONE_RECT.l, ZONE_RECT.t, ZONE_RECT.r, ZONE_RECT.b, C_LIGHT);
    std::wstring zone_text;
    if (e) zone_text = e->name;
    else if (g_has_file) zone_text = g_file_name;
    else zone_text = L"Выберите файл или перетащите сюда";
    text_l(dc, 102, 95, 470, 20, zone_text, g_f16, C_BLACK);

    if (e) {
        const Report* rp = entry_report(e);
        if (!rp) return;
        const Report& rep = *rp;
        const Level lvl = e->level;
        const LevelStyle st = style_of(lvl);
        if (!rep.unpack_status.empty()) {
            const std::wstring us = rep.unpack_ok
                ? (utf8_to_wide(rep.unpack_tool.empty() ? "DIE" : rep.unpack_tool) +
                   L": распаковано, анализ по распакованному файлу")
                : std::wstring(L"Не удалось распаковать — подробности на вкладке DIE");
            text_l(dc, 102, 113, 530, 14, us, g_f10,
                   rep.unpack_ok ? C_BLACK : style_of(Level::Suspicious).text);
        }
        const Icon& face = lvl == Level::Dangerous ? ICON_DANGEROUS
                         : lvl == Level::Suspicious ? ICON_SUSPICIOUS : ICON_SAFE;
        draw_icon(dc, face, 616, 90, 30, 30, st.icon);

        text_l(dc, 102, 140, 480, 14, L"SHA-256: " + utf8_to_wide(rep.sha256), g_f10, C_LIGHT);
        std::wstring sig_line = L"Подпись: " + utf8_to_wide(rep.signature);
        if (!rep.signer.empty()) sig_line += L" — " + utf8_to_wide(rep.signer);
        text_l(dc, 102, 159, 480, 14, sig_line, g_f10, C_LIGHT);

        {
            COLORREF bg = C_WAIT_BG, fg = C_LIGHT;
            if (g_prompt_flash > 0) { bg = C_TOGGLE_OFF; fg = C_BLACK; }
            else if (g_prompt_hover) { bg = C_LIGHT; fg = C_BLACK; }
            fill_l(dc, PROMPT_BTN.l, PROMPT_BTN.t, PROMPT_BTN.r, PROMPT_BTN.b, bg);
            draw_icon(dc, ICON_ROBOT, PROMPT_BTN.l + 3, PROMPT_BTN.t + 3, 20, 20, fg);
            if (g_prompt_hover) {
                fill_l(dc, 495, 176, 627, 200, C_LIGHT);
                text_l(dc, 505, 181, 120, 16, L"Скопировать промпт", g_f13, C_BLACK);
            }
        }

        draw_result_tab(dc, TAB_REASONS, L"Причины", g_view == ResultView::Reasons);
        draw_result_tab(dc, TAB_DIE, L"DIE", g_view == ResultView::Die);
        draw_result_tab(dc, TAB_CODE, L"Код", g_view == ResultView::Code);
        draw_result_tab(dc, TAB_LISTING, L"Листинг", g_view == ResultView::Listing);

        if (g_view == ResultView::Reasons) {

            auto items = rep.findings;
            std::stable_sort(items.begin(), items.end(),
                [](const auto& a, const auto& b) { return a.first > b.first; });
            const size_t max_rows = view_rows(ResultView::Reasons);
            const size_t n = items.size();
            const size_t start = std::min(g_reason_scroll, n > max_rows ? n - max_rows : 0);
            for (size_t k = 0; k < max_rows && start + k < n; ++k) {
                const size_t i = start + k;
                int y = 208 + 50 * (int)k;
                if (lvl == Level::Suspicious)
                    draw_icon(dc, ICON_WARNING, 100, y - 8, 30, 30, st.icon);
                else if (lvl == Level::Dangerous)
                    draw_icon(dc, ICON_DANGEROUS_ALERT, 100, y - 8, 30, 30, st.icon);
                text_l(dc, 140, y, 500, 16, utf8_to_wide(items[i].second), g_f13, C_LIGHT);
            }
            draw_scrollbar(dc, n, max_rows, 208, 408);
            if (!rep.downloads.empty()) {
                const DownloadCandidate* u = downloadable_candidate(&rep);
                const bool http = u && url_is_insecure_http(u->url);
                text_l(dc, 102, 408, 350, 16,
                       !u ? L"Ссылка для загрузки не распознана"
                          : http ? L"Найдена возможная загрузка (HTTP)"
                                 : L"Найдена возможная загрузка (HTTPS)",
                       g_f10, u ? C_LIGHT : C_TOGGLE_OFF);
                if (u) draw_download_button(dc, DOWNLOAD_BTN);
            }
        } else if (g_view == ResultView::Code) {
            draw_code_view(dc, rep, st);
        } else if (g_view == ResultView::Die) {
            draw_die_view(dc, rep);
        } else {
            draw_listing_view(dc, rep);
        }
    }

    if (e) {
        const LevelStyle st = style_of(e->level);
        fill_l(dc, WAIT_RECT.l, WAIT_RECT.t, WAIT_RECT.r, WAIT_RECT.b, st.bar);
        std::wstring vt = verdict_text(e->level);
        const Report* rp = entry_report(e);
        if (rp && e->mode_disasm && rp->disasm.attempted) {
            if (!rp->disasm.ok)
                vt = L"Дизассемблирование: " + utf8_to_wide(rp->disasm.status);
            else if (rp->disasm.partial)
                vt += L" — разбор не полный";
        }
        text_l(dc, 102, 456, 420, 20, vt, g_f16, st.text);

        draw_chevron(dc, NAV_PREV, true, st.text);
        draw_chevron(dc, NAV_NEXT, false, st.text);
        const std::wstring counter = std::to_wstring(g_hist_idx + 1) + L"/" +
                                     std::to_wstring(g_history.size());
        text_l(dc, 558, 456, 40, 20, counter, g_f13, st.text);

        draw_copy_button(dc, COPY_BTN, st, g_copy_flash > 0);
        if (g_copy_hover) {
            fill_l(dc, 509, 414, 659, 442, C_LIGHT);
            text_l(dc, 519, 422, 130, 16, L"Скопировать логи", g_f13, C_BLACK);
        }
    } else if (g_mode == Mode::Busy) {
        fill_l(dc, WAIT_RECT.l, WAIT_RECT.t, WAIT_RECT.r, WAIT_RECT.b, C_WAIT_BG);
        std::wstring t = g_busy_title + L": " + std::to_wstring(g_busy_pct) + L"% — " + g_busy_stage;
        text_l(dc, 102, 456, 500, 20, t, g_f16, C_LIGHT);

        draw_pixel_spinner(dc, 673 - 14 - SPIN_SIZE, 440 + (50 - SPIN_SIZE) / 2,
                           C_WAIT_SPIN, C_WAIT_BG, g_spin_frame);
    } else {
        fill_l(dc, WAIT_RECT.l, WAIT_RECT.t, WAIT_RECT.r, WAIT_RECT.b, C_WAIT_BG);
        text_l(dc, 102, 456, 470, 20, L"Ожидание файла", g_f16, C_LIGHT);
    }

    if (g_db_state == DbState::Updating) {
        draw_pixel_spinner(dc, 33, 454, C_WAIT_SPIN, C_BG, g_spin_frame);
    } else if (g_db_state == DbState::Failed) {
        draw_icon(dc, ICON_SQUARE_ALERT, 32, 453, 24, 24, style_of(Level::Suspicious).icon);
        if (g_db_hover) {
            fill_l(dc, 24, 412, 288, 436, C_LIGHT);
            text_l(dc, 36, 419, 250, 16, L"Не удалось обновить базу адресов", g_f13, C_BLACK);
        }
    }

    {
        const std::wstring ver = L"v" + std::to_wstring(DISSAR_VERSION_MAJOR) + L"." +
                                 std::to_wstring(DISSAR_VERSION_MINOR) + L"." +
                                 std::to_wstring(DISSAR_VERSION_PATCH);
        SelectObject(dc, g_f10);
        SetTextColor(dc, C_TOGGLE_OFF);
        SetBkMode(dc, TRANSPARENT);
        RECT vr = dev(600, 496, 736, 512);
        DrawTextW(dc, ver.c_str(), (int)ver.size(), &vr,
                  DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    {
        draw_icon(dc, ICON_STORAGE, 24, 497, 14, 14, C_TOGGLE_OFF);
        wchar_t occ[64];
        swprintf_s(occ, 64, L"%.1f МБ", g_occupied_mb);
        text_l(dc, 42, 498, 200, 14, occ, g_f10, C_TOGGLE_OFF);
    }

    if (g_menu_open) draw_menu_panel(dc);
    if (g_history_open) draw_history_panel(dc);

    SetViewportOrgEx(dc, 0, 0, nullptr);

    fill_dev(dc, RECT{ 0, 0, cw, 1 }, C_WINDOW_BORDER);
    fill_dev(dc, RECT{ 0, ch - 1, cw, ch }, C_WINDOW_BORDER);
    fill_dev(dc, RECT{ 0, 0, 1, ch }, C_WINDOW_BORDER);
    fill_dev(dc, RECT{ cw - 1, 0, cw, ch }, C_WINDOW_BORDER);
}

template <class Painter>
static void paint_buffered(HWND hwnd, Painter painter) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    GetClientRect(hwnd, &rc);
    const int w = rc.right, h = rc.bottom;
    if (w > 0 && h > 0) {
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, w, h);
        HGDIOBJ old = SelectObject(mem, bmp);
        painter(mem, w, h);
        BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
    }
    EndPaint(hwnd, &ps);
}

static double ease_out_cubic(double t) { return 1.0 - std::pow(1.0 - t, 3.0); }

static RECT lerp_rect(const RECT& a, const RECT& b, double e) {
    auto L = [e](long x, long y) { return (int)std::lround(x + (y - x) * e); };
    return RECT{ L(a.left, b.left), L(a.top, b.top), L(a.right, b.right), L(a.bottom, b.bottom) };
}

static RECT scaled_about_center(const RECT& r, double k) {
    const int cx = (r.left + r.right) / 2, cy = (r.top + r.bottom) / 2;
    const int w = (int)std::lround((r.right - r.left) * k);
    const int h = (int)std::lround((r.bottom - r.top) * k);
    return RECT{ cx - w / 2, cy - h / 2, cx - w / 2 + w, cy - h / 2 + h };
}

static void set_alpha(HWND hwnd, int a) {
    SetLayeredWindowAttributes(hwnd, 0, (BYTE)std::clamp(a, 0, 255), LWA_ALPHA);
}

static void animate_window(HWND hwnd, RECT from, RECT to, int a_from, int a_to, int ms) {
    g_animating = true;
    set_alpha(hwnd, a_from);
    const ULONGLONG t0 = GetTickCount64();
    for (;;) {
        double t = ms > 0 ? std::min(1.0, (double)(GetTickCount64() - t0) / ms) : 1.0;
        double e = ease_out_cubic(t);
        RECT r = lerp_rect(from, to, e);
        set_alpha(hwnd, a_from + (int)std::lround((a_to - a_from) * e));
        SetWindowPos(hwnd, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        UpdateWindow(hwnd);
        if (t >= 1.0) break;
        Sleep(10);
    }
    g_animating = false;
}

static void store_normal_rect(HWND hwnd) {
    if (g_animating || g_is_max || IsIconic(hwnd)) return;
    GetWindowRect(hwnd, &g_normal_rect);
}

static void animate_main_open() {
    const RECT target = g_normal_rect;
    const RECT from = scaled_about_center(target, 0.88);
    SetWindowPos(g_hwnd, nullptr, from.left, from.top, from.right - from.left, from.bottom - from.top,
                 SWP_NOZORDER | SWP_NOACTIVATE);
    set_alpha(g_hwnd, 0);
    ShowWindow(g_hwnd, SW_SHOWNOACTIVATE);
    animate_window(g_hwnd, from, target, 0, 255, 260);
    SetForegroundWindow(g_hwnd);
}

static void animate_minimize() {
    if (g_animating) return;
    RECT saved;
    GetWindowRect(g_hwnd, &saved);

    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    GetMonitorInfoW(MonitorFromWindow(g_hwnd, MONITOR_DEFAULTTONEAREST), &mi);
    const RECT wa = mi.rcWork;
    const int w = (wa.right - wa.left) / 5;
    const int h = (wa.bottom - wa.top) / 8;
    const int cx = (wa.left + wa.right) / 2;
    const RECT to{ cx - w / 2, wa.bottom - h, cx - w / 2 + w, wa.bottom };

    animate_window(g_hwnd, saved, to, 255, 0, 200);

    SetWindowPos(g_hwnd, nullptr, saved.left, saved.top, saved.right - saved.left, saved.bottom - saved.top,
                 SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(g_hwnd, SW_MINIMIZE);
    set_alpha(g_hwnd, 255);
}

static void toggle_maximize() {
    if (g_animating) return;
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    GetMonitorInfoW(MonitorFromWindow(g_hwnd, MONITOR_DEFAULTTONEAREST), &mi);
    RECT cur;
    GetWindowRect(g_hwnd, &cur);
    if (!g_is_max) {
        g_normal_rect = cur;
        animate_window(g_hwnd, cur, mi.rcWork, 255, 255, 240);
        g_is_max = true;
    } else {
        animate_window(g_hwnd, cur, g_normal_rect, 255, 255, 240);
        g_is_max = false;
    }
}

static void animate_close(HWND hwnd) {
    RECT r;
    GetWindowRect(hwnd, &r);
    animate_window(hwnd, r, r, 255, 0, 160);
}

static bool post_progress(int percent, const std::wstring& stage) {
    auto* p = new ProgressMsg{ percent, stage };
    if (!PostMessageW(g_hwnd, WM_APP_PROGRESS, 0, (LPARAM)p)) {
        delete p;
        return false;
    }
    return true;
}

static void start_job(const std::wstring& title, std::function<void()> job) {
    if (g_busy.exchange(true)) return;
    if (g_worker.joinable()) g_worker.join();

    g_mode = Mode::Busy;
    g_busy_title = title;
    g_busy_stage = L"Подготовка";
    g_busy_pct = 0;
    InvalidateRect(g_hwnd, nullptr, FALSE);

    g_worker = std::thread([job = std::move(job)]() mutable {
        try {
            job();
        } catch (const std::exception& e) {
            auto* text = new std::wstring(utf8_to_wide(std::string("Ошибка: ") + e.what()));
            if (!PostMessageW(g_hwnd, WM_APP_FAILED, 0, (LPARAM)text)) delete text;
        } catch (...) {
            auto* text = new std::wstring(L"Неизвестная ошибка");
            if (!PostMessageW(g_hwnd, WM_APP_FAILED, 0, (LPARAM)text)) delete text;
        }
    });
}

static void run_analysis(const std::wstring& path, bool disassemble, bool replace_current) {
    start_job(L"Анализ", [path, disassemble, replace_current]() {
        Report r = analyze_file(path, [](int pct, const std::wstring& stage) {
            post_progress(pct, stage);
        }, disassemble);
        auto* heap = new AnalyzeDone{ std::move(r), disassemble, replace_current };
        if (!PostMessageW(g_hwnd, WM_APP_ANALYZE_DONE, 0, (LPARAM)heap)) delete heap;
    });
}

static void download_and_analyze(const std::string& url) {
    const bool disassemble = g_toggle_on;
    start_job(L"Загрузка и анализ", [url, disassemble]() {
        const std::wstring path = download_for_analysis(url, [](int pct, const std::wstring& stage) {
            post_progress(pct / 2, stage);
        });
        Report r = analyze_file(path, [](int pct, const std::wstring& stage) {
            post_progress(50 + pct / 2, stage);
        }, disassemble);
        auto* heap = new AnalyzeDone{ std::move(r), disassemble, false, base_name(path), path };
        if (!PostMessageW(g_hwnd, WM_APP_ANALYZE_DONE, 0, (LPARAM)heap)) delete heap;
    });
}

static void start_db_update(unsigned connect_timeout_ms) {
    if (g_db_state == DbState::Updating) return;
    if (g_db_worker.joinable()) g_db_worker.join();   
    g_db_state = DbState::Updating;
    g_db_hover = false;
    InvalidateRect(g_hwnd, nullptr, FALSE);
    g_db_worker = std::thread([connect_timeout_ms] {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        bool ok = false;
        try {
            ok = trustdb::update([](int, const std::wstring&) {}, connect_timeout_ms).complete;
        } catch (...) {
            ok = false;
        }
        PostMessageW(g_hwnd, WM_APP_DB_DONE, ok ? 1 : 0, 0);
    });
}

static bool is_lnk_path(const std::wstring& p) {
    return p.size() >= 4 && _wcsicmp(p.c_str() + p.size() - 4, L".lnk") == 0;
}

// Читает цель ярлыка, не вызывая IShellLink::Resolve: Resolve может запустить
// установку MSI-ярлыка или обращаться к сети, а анализатор ничего не должен
// делать с файлом, кроме чтения. Цепочки ярлыков на ярлыки проходятся до конца.
static bool shortcut_target(const std::wstring& lnk, std::wstring& out) {
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool usable = SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE;
    if (!usable) return false;

    bool ok = false;
    std::wstring cur = lnk;
    for (int depth = 0; depth < 8; ++depth) {
        IShellLinkW* link = nullptr;
        if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IShellLinkW, reinterpret_cast<void**>(&link))))
            break;

        bool got = false;
        IPersistFile* file = nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&file)))) {
            if (SUCCEEDED(file->Load(cur.c_str(), STGM_READ))) {
                wchar_t raw[MAX_PATH * 2] = {};
                if (SUCCEEDED(link->GetPath(raw, MAX_PATH * 2, nullptr, SLGP_RAWPATH)) && raw[0]) {
                    wchar_t expanded[MAX_PATH * 2] = {};
                    if (ExpandEnvironmentStringsW(raw, expanded, MAX_PATH * 2) > 0) {
                        cur = expanded;
                        got = true;
                    }
                }
            }
            file->Release();
        }
        link->Release();

        if (!got) break;
        if (!is_lnk_path(cur)) {
            ok = true;
            break;
        }
    }

    if (SUCCEEDED(hr)) CoUninitialize();
    if (ok) out = cur;
    return ok;
}

static void analyze_and_show(const std::wstring& input) {
    std::wstring path = input;
    if (is_lnk_path(path)) {
        std::wstring target;
        if (!shortcut_target(path, target)) {
            MessageBoxW(g_hwnd,
                L"Ярлык не указывает на обычный файл, который можно проверить.",
                APP_TITLE, MB_OK | MB_ICONWARNING);
            return;
        }
        const DWORD attr = GetFileAttributesW(target.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
            MessageBoxW(g_hwnd,
                (L"Файл, на который указывает ярлык, не найден:\n\n" + target).c_str(),
                APP_TITLE, MB_OK | MB_ICONWARNING);
            return;
        }
        path = target;
    }

    if (!is_dangerous_ext(path)) {
        MessageBoxW(g_hwnd,
            L"Этот тип файла не принимается.\n\n"
            L"Поддерживаются исполняемые и потенциально опасные файлы: "
            L"exe, dll, msi, bat, ps1, js, vbs, lnk и т. д.",
            APP_TITLE, MB_OK | MB_ICONWARNING);
        return;
    }
    if (g_busy) return;

    g_has_file = true;
    g_file_name = base_name(path);
    g_file_path = path;

    run_analysis(path, g_toggle_on, false);
}

static void set_disasm_mode(bool on) {
    HistEntry* e = cur_entry_mut();
    if (!e) return;
    auto& slot = on ? e->disasm : e->plain;
    if (slot) {
        e->mode_disasm = on;
        e->level = level_of(slot->score);
        g_view = on ? ResultView::Code : ResultView::Reasons;
        g_reason_scroll = 0;
        g_listing_focus = 0;
        InvalidateRect(g_hwnd, nullptr, FALSE);
        return;
    }
    if (g_busy) return;
    if (e->path.empty()) return;
    run_analysis(e->path, on, true);
}

static void open_file_dialog() {
    std::vector<wchar_t> filter;
    auto push = [&](const wchar_t* s) { filter.insert(filter.end(), s, s + wcslen(s) + 1); };
    push(L"Потенциально опасные файлы");
    std::wstring masks;
    for (auto* e : DANGEROUS_EXT) {
        if (!masks.empty()) masks += L";";
        masks += L"*";
        masks += e;
    }
    push(masks.c_str());
    filter.push_back(L'\0');

    wchar_t buf[MAX_PATH] = {};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = filter.data();
    ofn.lpstrFile = buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) analyze_and_show(buf);
}

static void clear_dissar_files(HWND hwnd) {
    const int r = MessageBoxW(hwnd,
        L"Удалить загруженные файлы, результаты и базы адресов Dissar?\n\n"
        L"Настройки будут сохранены.",
        APP_TITLE, MB_YESNO | MB_ICONQUESTION);
    if (r != IDYES) return;

    const std::wstring base = data_dir();
    if (base.empty()) return;

    auto delete_files_in = [](const std::wstring& dir) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            const std::wstring f = dir + L"\\" + fd.cFileName;
            SetFileAttributesW(f.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(f.c_str());
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    };

    delete_files_in(base + L"\\downloads");
    delete_files_in(base + L"\\results");
    RemoveDirectoryW((base + L"\\results").c_str());

    const wchar_t* lists[] = {
        L"domains.txt", L"nets.txt", L"custom_domains.txt", L"custom_nets.txt"
    };
    for (const wchar_t* name : lists)
        DeleteFileW((base + L"\\" + name).c_str());
    DeleteFileW(history_path().c_str());

    g_history.clear();
    g_hist_idx = 0;
    save_history();
    refresh_occupied();

    MessageBoxW(hwnd, L"Файлы Dissar удалены.", APP_TITLE, MB_OK | MB_ICONINFORMATION);
}

// Открывает папку, куда Dissar сохраняет загрузки, историю и базы адресов.
static void open_local_files(HWND hwnd) {
    const std::wstring dir = data_dir();
    if (dir.empty()) return;
    CreateDirectoryW(dir.c_str(), nullptr);
    ShellExecuteW(hwnd, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        g_hwnd = hwnd;
        DragAcceptFiles(hwnd, TRUE);
        SetTimer(hwnd, 2, 100, nullptr);     
        return 0;

    case WM_NCCALCSIZE:
        if (wp) return 0;
        break;

    case WM_NCLBUTTONDOWN:
        if (!g_is_max && (wp == HTLEFT || wp == HTRIGHT || wp == HTTOP || wp == HTBOTTOM ||
                          wp == HTTOPLEFT || wp == HTTOPRIGHT || wp == HTBOTTOMLEFT || wp == HTBOTTOMRIGHT)) {
            g_rs.active = true;
            g_rs.edge = (int)wp;
            GetCursorPos(&g_rs.cursor);
            GetWindowRect(hwnd, &g_rs.rect);
            SetCapture(hwnd);
            return 0;
        }
        break;

    case WM_CAPTURECHANGED:
        g_rs.active = false;
        break;

    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if (GetMonitorInfoW(mon, &mi)) {
            mmi->ptMaxPosition.x = mi.rcWork.left - mi.rcMonitor.left;
            mmi->ptMaxPosition.y = mi.rcWork.top - mi.rcMonitor.top;
            mmi->ptMaxSize.x = mi.rcWork.right - mi.rcWork.left;
            mmi->ptMaxSize.y = mi.rcWork.bottom - mi.rcWork.top;
        }
        mmi->ptMinTrackSize.x = (LONG)BASE_W;
        mmi->ptMinTrackSize.y = (LONG)BASE_H;
        return 0;
    }

    case WM_NCHITTEST: {
        POINT screen{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        RECT wr;
        GetWindowRect(hwnd, &wr);
        const bool maximized = g_is_max || IsZoomed(hwnd) != 0;
        const int B = 6;
        if (!maximized) {
            const bool l = screen.x < wr.left + B, r = screen.x >= wr.right - B;
            const bool t = screen.y < wr.top + B, b = screen.y >= wr.bottom - B;
            if (t && l) return HTTOPLEFT;
            if (t && r) return HTTOPRIGHT;
            if (b && l) return HTBOTTOMLEFT;
            if (b && r) return HTBOTTOMRIGHT;
            if (l) return HTLEFT;
            if (r) return HTRIGHT;
            if (t) return HTTOP;
            if (b) return HTBOTTOM;
        }
        POINT p = screen;
        ScreenToClient(hwnd, &p);
        POINT lpt = to_logical(hwnd, MAKELPARAM(p.x, p.y));

        if (!g_is_max && lpt.y < TITLE_ZONE_H && !in_lrect(lpt, MENU_BTN) &&
            !in_lrect(lpt, MIN_HIT) && !in_lrect(lpt, MAX_HIT) && !in_lrect(lpt, CLOSE_HIT))
            return HTCAPTION;
        return HTCLIENT;
    }

    case WM_MOUSEMOVE: {
        POINT cp{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        if (g_rs.active) {
            POINT c;
            GetCursorPos(&c);
            const int dx = c.x - g_rs.cursor.x, dy = c.y - g_rs.cursor.y;
            RECT r = g_rs.rect;
            const int e = g_rs.edge;
            if (e == HTLEFT || e == HTTOPLEFT || e == HTBOTTOMLEFT) r.left += dx;
            if (e == HTRIGHT || e == HTTOPRIGHT || e == HTBOTTOMRIGHT) r.right += dx;
            if (e == HTTOP || e == HTTOPLEFT || e == HTTOPRIGHT) r.top += dy;
            if (e == HTBOTTOM || e == HTBOTTOMLEFT || e == HTBOTTOMRIGHT) r.bottom += dy;
            const int minw = (int)BASE_W, minh = (int)BASE_H;
            if (r.right - r.left < minw) {
                if (e == HTLEFT || e == HTTOPLEFT || e == HTBOTTOMLEFT) r.left = r.right - minw;
                else r.right = r.left + minw;
            }
            if (r.bottom - r.top < minh) {
                if (e == HTTOP || e == HTTOPLEFT || e == HTTOPRIGHT) r.top = r.bottom - minh;
                else r.bottom = r.top + minh;
            }
            SetWindowPos(hwnd, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            return 0;
        }
        if (!g_mouse_tracking) {
            TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            g_mouse_tracking = true;
        }
        const POINT lp2 = to_logical(hwnd, lp);
        const bool hover = g_mode == Mode::Done && cur_entry() && in_lrect(lp2, COPY_BTN);
        if (hover != g_copy_hover) {
            g_copy_hover = hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        const bool db_hover = g_db_state == DbState::Failed && in_lrect(lp2, DB_ICON_HIT);
        if (db_hover != g_db_hover) {
            g_db_hover = db_hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        const bool prompt_hover = g_mode == Mode::Done && cur_entry() && in_lrect(lp2, PROMPT_BTN);
        if (prompt_hover != g_prompt_hover) {
            g_prompt_hover = prompt_hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }

        const bool menu_btn_hover = !g_history_open && in_lrect(lp2, MENU_BTN);
        if (menu_btn_hover != g_menu_btn_hover) {
            g_menu_btn_hover = menu_btn_hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }

        int menu_hover = -1;
        if (g_menu_open && !g_history_open && in_lrect(lp2, MENU_PANEL)) {
            for (int i = 0; i < 4; ++i)
                if (in_lrect(lp2, menu_item_rect(i))) { menu_hover = i; break; }
        }
        if (menu_hover != g_menu_hover) {
            g_menu_hover = menu_hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }

        int hist_hover = -1;
        if (g_history_open && in_lrect(lp2, HIST_PANEL) && !g_history.empty()) {
            const int top = HIST_PANEL.t + 30;
            const int row_h = 30;
            const int k = (lp2.y - top) / row_h;
            if (k >= 0) {
                const int visible = (HIST_PANEL.b - top - 8) / row_h;
                const size_t n = g_history.size();
                const size_t maxs = n > (size_t)visible ? n - (size_t)visible : 0;
                const size_t start = std::min(g_hist_scroll, maxs);
                const size_t idx = start + (size_t)k;
                if (idx < n) hist_hover = (int)idx;
            }
        }
        if (hist_hover != g_history_hover) {
            g_history_hover = hist_hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        (void)cp;
        return 0;
    }

    case WM_MOUSELEAVE:
        g_mouse_tracking = false;
        if (g_prompt_hover) {
            g_prompt_hover = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (g_db_hover) {
            g_db_hover = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (g_copy_hover) {
            g_copy_hover = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (g_menu_btn_hover) {
            g_menu_btn_hover = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (g_menu_hover != -1) {
            g_menu_hover = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (g_history_hover != -1) {
            g_history_hover = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;

    case WM_MOUSEWHEEL: {
        if (g_history_open) {
            const int top = HIST_PANEL.t + 30;
            const int visible = (HIST_PANEL.b - top - 8) / 30;
            const size_t n = g_history.size();
            const size_t maxs = n > (size_t)visible ? n - (size_t)visible : 0;
            const int steps = GET_WHEEL_DELTA_WPARAM(wp) / WHEEL_DELTA;
            long long pos = (long long)g_hist_scroll - steps;
            pos = std::clamp<long long>(pos, 0, (long long)maxs);
            if ((size_t)pos != g_hist_scroll) {
                g_hist_scroll = (size_t)pos;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        POINT sp{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        ScreenToClient(hwnd, &sp);
        const POINT lp2 = to_logical(hwnd, MAKELPARAM(sp.x, sp.y));
        const LRect results{ 88, 190, 673, 430 };
        const Report* r = cur_report();
        if (r && in_lrect(lp2, results)) {
            const size_t n = view_count(r, g_view);
            const size_t rows = view_rows(g_view);
            const size_t maxs = n > rows ? n - rows : 0;
            const int steps = GET_WHEEL_DELTA_WPARAM(wp) / WHEEL_DELTA;
            long long pos = (long long)g_reason_scroll - steps;
            pos = std::clamp<long long>(pos, 0, (long long)maxs);
            if ((size_t)pos != g_reason_scroll) {
                g_reason_scroll = (size_t)pos;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    case WM_LBUTTONUP: {
        if (g_rs.active) {
            g_rs.active = false;
            ReleaseCapture();
            return 0;
        }
        POINT p = to_logical(hwnd, lp);

        // Панель истории сканирования поверх всего.
        if (g_history_open) {
            if (in_lrect(p, HIST_PANEL)) {
                const int top = HIST_PANEL.t + 30;
                const int k = (p.y - top) / 30;
                if (k >= 0 && !g_history.empty()) {
                    const int visible = (HIST_PANEL.b - top - 8) / 30;
                    const size_t n = g_history.size();
                    const size_t maxs = n > (size_t)visible ? n - (size_t)visible : 0;
                    const size_t start = std::min(g_hist_scroll, maxs);
                    const size_t idx = start + (size_t)k;
                    if (idx < n) {
                        HistEntry& he = g_history[idx];
                        // Подгружаем сохранённый результат по запросу (без повторного скана).
                        if (!he.plain && !he.sha256.empty()) {
                            auto plain = std::make_shared<Report>();
                            if (load_result(he.sha256, false, *plain)) he.plain = plain;
                        }
                        if (!he.disasm && !he.sha256.empty()) {
                            auto dis = std::make_shared<Report>();
                            if (load_result(he.sha256, true, *dis)) he.disasm = dis;
                        }
                        g_history_open = false;
                        g_history_hover = -1;
                        const bool show_disasm = he.mode_disasm && he.disasm;
                        if (he.plain || he.disasm) {
                            g_hist_idx = idx;
                            g_reason_scroll = 0;
                            g_listing_focus = 0;
                            g_view = show_disasm ? ResultView::Code : ResultView::Reasons;
                            set_title_toggle(hwnd, show_disasm);
                            g_mode = Mode::Done;
                            InvalidateRect(hwnd, nullptr, FALSE);
                        } else {
                            InvalidateRect(hwnd, nullptr, FALSE);
                            MessageBoxW(hwnd, L"Результат сканирования не найден на диске.",
                                        APP_TITLE, MB_OK | MB_ICONWARNING);
                        }
                        return 0;
                    }
                }
                return 0;
            }
            g_history_open = false;
            g_history_hover = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        // Открытое меню: клик по пункту или мимо закрывает.
        if (g_menu_open) {
            if (in_lrect(p, MENU_PANEL)) {
                int clicked = -1;
                for (int i = 0; i < 4; ++i)
                    if (in_lrect(p, menu_item_rect(i))) { clicked = i; break; }
                g_menu_open = false;
                g_menu_hover = -1;
                InvalidateRect(hwnd, nullptr, FALSE);
                if (clicked == 0) toggle_disasm(hwnd);
                else if (clicked == 1) open_local_files(hwnd);
                else if (clicked == 2) { g_history_open = true; g_hist_scroll = 0; g_history_hover = -1; InvalidateRect(hwnd, nullptr, FALSE); }
                else if (clicked == 3) clear_dissar_files(hwnd);
                return 0;
            }
            g_menu_open = false;
            g_menu_hover = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        if (in_lrect(p, MENU_BTN)) {
            g_menu_open = true;
            g_menu_hover = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        if (g_db_state == DbState::Failed && in_lrect(p, DB_ICON_HIT)) {
            start_db_update(trustdb::kManualConnectTimeoutMs);
            return 0;
        }
        if (g_mode == Mode::Done && cur_entry()) {
            if ((g_view == ResultView::Code || g_view == ResultView::Listing)) {
                const Report* r = cur_report();
                if (r && !r->disasm.attempted && in_lrect(p, ENABLE_DISASM_BOX)) {
                    if (!g_busy) enable_disasm(hwnd);
                    return 0;
                }
            }
            if (g_view == ResultView::Reasons && in_lrect(p, DOWNLOAD_BTN)) {
                const Report* r = cur_report();
                const DownloadCandidate* u = downloadable_candidate(r);
                if (!g_busy && u) {
                    const std::wstring question =
                        L"Скачать найденный файл только для статического анализа?\n\n" +
                        utf8_to_wide(u->url) +
                        L"\n\nФайл не будет запущен, открыт или распакован автоматически.";
                    if (MessageBoxW(hwnd, question.c_str(), APP_TITLE, MB_YESNO | MB_ICONWARNING) == IDYES)
                        download_and_analyze(u->url);
                }
                return 0;
            }
            if (in_lrect(p, PROMPT_BTN)) {
                copy_prompt(hwnd);
                return 0;
            }
            if (in_lrect(p, NAV_PREV) && g_hist_idx > 0) {
                --g_hist_idx;
                g_reason_scroll = 0;
                g_listing_focus = 0;
                g_view = g_history[g_hist_idx].mode_disasm ? ResultView::Code
                                                           : ResultView::Reasons;
                set_title_toggle(hwnd, g_history[g_hist_idx].mode_disasm);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (in_lrect(p, NAV_NEXT) && g_hist_idx + 1 < g_history.size()) {
                ++g_hist_idx;
                g_reason_scroll = 0;
                g_listing_focus = 0;
                g_view = g_history[g_hist_idx].mode_disasm ? ResultView::Code
                                                           : ResultView::Reasons;
                set_title_toggle(hwnd, g_history[g_hist_idx].mode_disasm);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (in_lrect(p, COPY_BTN)) {
                copy_current(hwnd);
                return 0;
            }
            if (in_lrect(p, TAB_REASONS) || in_lrect(p, TAB_CODE) ||
                in_lrect(p, TAB_LISTING) || in_lrect(p, TAB_DIE)) {
                ResultView nv = in_lrect(p, TAB_DIE) ? ResultView::Die
                              : in_lrect(p, TAB_LISTING) ? ResultView::Listing
                              : in_lrect(p, TAB_CODE) ? ResultView::Code
                                                      : ResultView::Reasons;
                if (nv != g_view) {
                    g_view = nv;
                    g_reason_scroll = 0;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                return 0;
            }

            if (g_view == ResultView::Code) {
                const Report* r = cur_report();
                const LRect results{ 88, 190, 673, 430 };
                if (r && r->disasm.ok && in_lrect(p, results)) {
                    const size_t rows = view_rows(ResultView::Code);
                    const size_t n = r->disasm.findings.size();
                    const size_t start = std::min(g_reason_scroll,
                                                  n > rows ? n - rows : 0);
                    const int k = (p.y - 206) / 50;
                    if (k >= 0 && (size_t)k < rows && start + (size_t)k < n) {
                        jump_to_listing(r, r->disasm.findings[start + (size_t)k].addr);
                        InvalidateRect(hwnd, nullptr, FALSE);
                        return 0;
                    }
                }
            }
        }
        if (in_lrect(p, MIN_HIT)) {
            animate_minimize();
        } else if (in_lrect(p, MAX_HIT)) {
            toggle_maximize();
        } else if (in_lrect(p, CLOSE_HIT)) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        } else if (in_lrect(p, ZONE_RECT)) {
            if (g_busy) return 0;
            open_file_dialog();
        }
        return 0;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
        paint_buffered(hwnd, [](HDC dc, int w, int h) { paint_main(dc, w, h); });
        return 0;

    case WM_SIZE:
        if (wp == SIZE_MINIMIZED) {
            g_was_minimized = true;
        } else if (wp == SIZE_RESTORED && g_was_minimized) {

            g_was_minimized = false;
            set_alpha(hwnd, 0);
            PostMessageW(hwnd, WM_APP_RESTORE_ANIM, 0, 0);
        }
        store_normal_rect(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;

    case WM_MOVE:
        store_normal_rect(hwnd);
        return 0;

    case WM_APP_RESTORE_ANIM: {
        RECT target;
        GetWindowRect(hwnd, &target);
        animate_window(hwnd, scaled_about_center(target, 0.9), target, 0, 255, 220);
        return 0;
    }

    case WM_CLOSE:
        if (!g_animating) animate_close(hwnd);
        DestroyWindow(hwnd);
        return 0;

    case WM_TIMER:
        if (wp == 2) {
            g_spin_frame = (g_spin_frame + 1) % 8;
            if (g_busy || g_db_state == DbState::Updating) InvalidateRect(hwnd, nullptr, FALSE);
            if (g_copy_flash > 0 && --g_copy_flash == 0) InvalidateRect(hwnd, nullptr, FALSE);
            if (g_prompt_flash > 0 && --g_prompt_flash == 0) InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        break;

    case WM_DROPFILES: {
        HDROP drop = (HDROP)wp;
        UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        if (count > 0) {
            wchar_t buf[MAX_PATH] = {};
            DragQueryFileW(drop, 0, buf, MAX_PATH);
            DragFinish(drop);
            analyze_and_show(buf);
            return 0;
        }
        DragFinish(drop);
        return 0;
    }

    case WM_APP_PROGRESS: {
        std::unique_ptr<ProgressMsg> p(reinterpret_cast<ProgressMsg*>(lp));
        g_busy_pct = std::clamp(p->percent, 0, 100);
        g_busy_stage = p->stage;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }

    case WM_APP_ANALYZE_DONE: {
        std::unique_ptr<AnalyzeDone> done(reinterpret_cast<AnalyzeDone*>(lp));
        auto rep = std::make_shared<Report>(std::move(done->rep));
        HistEntry* cur = done->replace_current ? cur_entry_mut() : nullptr;
        if (cur) {

            if (done->disassemble) cur->disasm = rep;
            else cur->plain = rep;
            cur->mode_disasm = done->disassemble;
            const Report* shown = entry_report(cur);
            cur->level = level_of(shown ? shown->score : 0);
            cur->score = shown ? shown->score : 0;
            cur->sha256 = rep->sha256;
        } else {
            HistEntry e;
            e.name = done->source_name.empty() ? g_file_name : done->source_name;
            e.path = done->source_path.empty() ? g_file_path : done->source_path;
            if (done->disassemble) e.disasm = rep;
            else e.plain = rep;
            e.mode_disasm = done->disassemble;
            e.level = level_of(rep->score);
            e.score = rep->score;
            e.sha256 = rep->sha256;
            g_history.push_back(std::move(e));
            if (g_history.size() > HISTORY_LIMIT)
                g_history.erase(g_history.begin());
            g_hist_idx = g_history.size() - 1;
        }
        // Оба варианта сохраняются на диск: обычный и с дизассемблированием.
        if (done->disassemble) {
            save_result(*rep, true);
            Report plain_copy = *rep;
            plain_copy.disasm = DisasmResult{};
            save_result(plain_copy, false);
        } else {
            save_result(*rep, false);
        }
        if (!done->source_path.empty()) {
            g_file_name = done->source_name;
            g_file_path = done->source_path;
            g_has_file = true;
        }
        g_reason_scroll = 0;
        g_listing_focus = 0;
        g_view = done->disassemble ? ResultView::Code : ResultView::Reasons;
        g_mode = Mode::Done;
        g_busy.store(false);
        save_history();
        refresh_occupied();
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }

    case WM_APP_DB_DONE:
        g_db_state = wp ? DbState::Ok : DbState::Failed;
        g_db_hover = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;

    case WM_APP_FAILED: {
        std::unique_ptr<std::wstring> msg(reinterpret_cast<std::wstring*>(lp));
        g_mode = Mode::Idle;
        g_busy.store(false);
        InvalidateRect(hwnd, nullptr, FALSE);
        MessageBoxW(hwnd, msg->c_str(), APP_TITLE, MB_OK | MB_ICONERROR);
        return 0;
    }

    case WM_DESTROY:
        KillTimer(hwnd, 2);
        if (g_worker.joinable()) g_worker.join();
        if (g_db_worker.joinable()) {

            if (g_db_state == DbState::Updating) g_db_worker.detach();
            else g_db_worker.join();
        }
        if (g_f24b) DeleteObject(g_f24b);
        if (g_f16) DeleteObject(g_f16);
        if (g_f13) DeleteObject(g_f13);
        if (g_f10) DeleteObject(g_f10);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void load_embedded_font(int id) {
    HRSRC res = FindResourceW(g_inst, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) return;
    HGLOBAL data = LoadResource(g_inst, res);
    if (!data) return;
    void* ptr = LockResource(data);
    DWORD size = SizeofResource(g_inst, res);
    if (!ptr || !size) return;
    DWORD installed = 0;
    AddFontMemResourceEx(ptr, size, nullptr, &installed);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    g_inst = hInst;
    load_settings();
    load_history();
    refresh_occupied();

    Gdiplus::GdiplusStartupInput gdi_in;
    ULONG_PTR gdi_token = 0;
    Gdiplus::GdiplusStartup(&gdi_token, &gdi_in, nullptr);

    load_embedded_font(IDR_FONT_REGULAR);
    load_embedded_font(IDR_FONT_BOLD);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;

    wc.style = CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"DissarMain";
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP));
    wc.hIconSm = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR);
    RegisterClassExW(&wc);

    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int sh = GetSystemMetrics(SM_CYSCREEN);

    const double g0 = initial_scale();
    g_s = g0;

    const int main_w = (int)std::lround(BASE_W * g0);
    const int main_h = (int)std::lround(BASE_H * g0);

    HWND hwnd = CreateWindowExW(WS_EX_LAYERED, L"DissarMain", APP_TITLE,
        WS_POPUP | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU,
        (sw - main_w) / 2, (sh - main_h) / 2, main_w, main_h,
        nullptr, nullptr, hInst, nullptr);
    if (!hwnd) return 1;
    tune_frame(hwnd);
    set_alpha(hwnd, 0);
    GetWindowRect(hwnd, &g_normal_rect);

    g_hwnd = hwnd;
    animate_main_open();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    Gdiplus::GdiplusShutdown(gdi_token);
    return (int)msg.wParam;
}

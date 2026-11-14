#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <objidl.h>
#include <gdiplus.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <cwchar>
#include <cstdio>
#include <cwctype>
#include <exception>
#include <functional>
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
enum class ResultView { Reasons, Code, Listing };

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

static const DownloadCandidate* downloadable_candidate(const Report* r) {
    if (!r) return nullptr;
    for (const auto& u : r->downloads)
        if (u.url.rfind("https://", 0) == 0) return &u;
    return nullptr;
}

static size_t view_rows(ResultView v) {
    return v == ResultView::Listing ? 10 : 4;
}

static size_t view_count(const Report* r, ResultView v) {
    if (!r) return 0;
    if (v == ResultView::Reasons) return r->findings.size();
    if (v == ResultView::Code) return r->disasm.findings.size();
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
static const LRect TAB_CODE{ 166, 178, 220, 200 };
static const LRect TAB_LISTING{ 226, 178, 306, 200 };
static const LRect TOGGLE_HIT{ 126, 16, 310, 44 };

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
static double g_toggle_pos = 0.0;       
static const UINT TOGGLE_TIMER = 3;
static const COLORREF C_TOGGLE_TRACK_OFF = RGB(0x43, 0x41, 0x4f);
static const COLORREF C_TOGGLE_TRACK_ON = RGB(0xd9, 0xd9, 0xd9);
static const COLORREF C_TOGGLE_KNOB_OFF = RGB(0x8a, 0x88, 0x98);
static const COLORREF C_TOGGLE_KNOB_ON = RGB(0x18, 0x17, 0x1f);

static COLORREF lerp_color(COLORREF a, COLORREF b, double t) {
    auto ch = [t](int x, int y) { return (int)std::lround(x + (y - x) * t); };
    return RGB(ch(GetRValue(a), GetRValue(b)), ch(GetGValue(a), GetGValue(b)), ch(GetBValue(a), GetBValue(b)));
}

static void set_title_toggle(HWND hwnd, bool on) {
    g_toggle_on = on;
    SetTimer(hwnd, TOGGLE_TIMER, 16, nullptr);
}

static void step_title_toggle(HWND hwnd) {
    const double target = g_toggle_on ? 1.0 : 0.0;
    g_toggle_pos += (target - g_toggle_pos) * 0.25;
    if (std::fabs(target - g_toggle_pos) < 0.02) {
        g_toggle_pos = target;
        KillTimer(hwnd, TOGGLE_TIMER);
    }
    InvalidateRect(hwnd, nullptr, FALSE);
}

static void draw_title_toggle(HDC dc, int l, int t) {
    const int w = 40, h = 20;
    const double p = g_toggle_pos;
    const COLORREF track = lerp_color(C_TOGGLE_TRACK_OFF, C_TOGGLE_TRACK_ON, p);
    const COLORREF knob = lerp_color(C_TOGGLE_KNOB_OFF, C_TOGGLE_KNOB_ON, p);

    fill_l(dc, l + 2, t, l + w - 2, t + h, track);
    fill_l(dc, l, t + 2, l + w, t + h - 2, track);

    const int kx = (int)std::lround((l + 3) + (w - 18) * p);
    fill_l(dc, kx, t + 4, kx + 12, t + 16, knob);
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

static void draw_code_view(HDC dc, const Report& rep, const LevelStyle& st) {
    const DisasmResult& d = rep.disasm;
    if (!d.attempted) {
        text_l(dc, 102, 230, 540, 16,
               L"Включите «Дизассемблировать» и повторите анализ.", g_f13, C_LIGHT);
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

static void draw_listing_view(HDC dc, const Report& rep) {
    const DisasmResult& d = rep.disasm;
    if (!d.attempted) {
        text_l(dc, 102, 230, 540, 16,
               L"Включите «Дизассемблировать» и повторите анализ.", g_f13, C_LIGHT);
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
    draw_title_toggle(dc, 130, 20);
    text_l(dc, 178, 23, 200, 16, L"Дизассемблировать", g_f13, C_LIGHT);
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
                const bool https = u != nullptr;
                text_l(dc, 102, 408, 350, 16,
                       https ? L"Найдена возможная загрузка (HTTPS)"
                             : L"Найдена HTTP-ссылка: загрузка заблокирована",
                       g_f10, https ? C_LIGHT : C_TOGGLE_OFF);
                if (https) draw_download_button(dc, DOWNLOAD_BTN);
            }
        } else if (g_view == ResultView::Code) {
            draw_code_view(dc, rep, st);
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

static void analyze_and_show(const std::wstring& path) {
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

        if (!g_is_max && lpt.y < TITLE_ZONE_H && !in_lrect(lpt, TOGGLE_HIT) &&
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
        return 0;

    case WM_MOUSEWHEEL: {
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
        if (in_lrect(p, TOGGLE_HIT)) {
            if (!g_busy) {
                set_title_toggle(hwnd, !g_toggle_on);
                if (g_mode == Mode::Done && cur_entry())
                    set_disasm_mode(g_toggle_on);
            }
            return 0;
        }
        if (g_db_state == DbState::Failed && in_lrect(p, DB_ICON_HIT)) {
            start_db_update(trustdb::kManualConnectTimeoutMs);
            return 0;
        }
        if (g_mode == Mode::Done && cur_entry()) {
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
                in_lrect(p, TAB_LISTING)) {
                ResultView nv = in_lrect(p, TAB_LISTING) ? ResultView::Listing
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
        if (wp == TOGGLE_TIMER) {
            step_title_toggle(hwnd);
            return 0;
        }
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
        } else {
            HistEntry e;
            e.name = done->source_name.empty() ? g_file_name : done->source_name;
            e.path = done->source_path.empty() ? g_file_path : done->source_path;
            if (done->disassemble) e.disasm = rep;
            else e.plain = rep;
            e.mode_disasm = done->disassemble;
            e.level = level_of(rep->score);
            g_history.push_back(std::move(e));
            if (g_history.size() > HISTORY_LIMIT)
                g_history.erase(g_history.begin());
            g_hist_idx = g_history.size() - 1;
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

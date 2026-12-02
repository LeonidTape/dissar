#pragma once
// Вызов внешней программы с таймаутом и ограничением вывода (Windows).
// Используется для diec.exe, capa, FLOSS и других инструментов с JSON-выводом.
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <string>

struct ExternalResult {
    bool started = false;
    bool timed_out = false;
    DWORD exit_code = 0;
    std::string output;        // stdout, обрезанный по max_output
    std::string error_output;  // stderr, обрезанный отдельно
};

namespace ext_detail {

inline void drain_pipe(HANDLE pipe, std::string& out, size_t limit) {
    char buf[4096];
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &avail, nullptr) || avail == 0)
            return;
        DWORD want = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
        DWORD got = 0;
        if (!ReadFile(pipe, buf, want, &got, nullptr) || got == 0)
            return;
        if (out.size() < limit) {
            const size_t room = limit - out.size();
            out.append(buf, got < room ? got : room);
        }
    }
}

}  // namespace ext_detail

// Запуск процесса без окна. Чтение stdout/stderr идёт параллельно с ожиданием,
// поэтому таймаут срабатывает, даже если программа ничего не пишет.
// По истечении таймаута процесс завершается принудительно.
inline ExternalResult run_external(const std::wstring& cmdline,
                                   DWORD timeout_ms = 60000,
                                   size_t max_output = 8u << 20) {
    ExternalResult r;
    if (cmdline.empty()) return r;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_rd = nullptr, out_wr = nullptr;
    HANDLE err_rd = nullptr, err_wr = nullptr;
    if (!CreatePipe(&out_rd, &out_wr, &sa, 0)) return r;
    if (!CreatePipe(&err_rd, &err_wr, &sa, 0)) {
        CloseHandle(out_rd); CloseHandle(out_wr);
        return r;
    }
    SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_rd, HANDLE_FLAG_INHERIT, 0);

    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = out_wr;
    si.hStdError = err_wr;
    si.hStdInput = nul != INVALID_HANDLE_VALUE ? nul : GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    std::wstring cmd = cmdline;  // CreateProcessW требует изменяемый буфер
    const BOOL created = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    CloseHandle(out_wr);
    CloseHandle(err_wr);
    if (!created) {
        CloseHandle(out_rd);
        CloseHandle(err_rd);
        return r;
    }
    r.started = true;

    const ULONGLONG start = GetTickCount64();
    const ULONGLONG timeout = timeout_ms ? timeout_ms : 1;
    for (;;) {
        ext_detail::drain_pipe(out_rd, r.output, max_output);
        ext_detail::drain_pipe(err_rd, r.error_output, 64u << 10);

        const DWORD wait = WaitForSingleObject(pi.hProcess, 15);
        if (wait == WAIT_OBJECT_0) break;
        if (GetTickCount64() - start >= timeout) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1000);
            r.timed_out = true;
            break;
        }
    }

    // Забираем всё, что успело попасть в трубы до завершения процесса.
    ext_detail::drain_pipe(out_rd, r.output, max_output);
    ext_detail::drain_pipe(err_rd, r.error_output, 64u << 10);

    GetExitCodeProcess(pi.hProcess, &r.exit_code);
    CloseHandle(out_rd);
    CloseHandle(err_rd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return r;
}
#endif

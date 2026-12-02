# Сборка и установщик Dissar

## Что нужно

* Visual Studio 2022 с компонентом «Разработка классических приложений на C++»
* CMake 3.20+
* Inno Setup 6 (https://jrsoftware.org/isinfo.php), в нём должен быть русский язык

## 1. Указать репозиторий

В `updater/main.cpp` в константе `kRepo` укажите свой репозиторий в формате `владелец/имя`.

## 2. Выставить версию

Версия хранится в `version.h`:

    #define DISSAR_VERSION_MAJOR 1
    #define DISSAR_VERSION_MINOR 1
    #define DISSAR_VERSION_PATCH 2
    #define DISSAR_VERSION_BUILD 0
    #define DISSAR_VERSION_STRING "1.1.2.0"

Апдейтер читает версию из ресурсов `Dissar.exe` и сравнивает её с тегом релиза
на GitHub. Тег должен совпадать по числам: `v1.0.0` для версии `1.0.0.0`.
Версию `MyAppVersion` в `installer/Dissar.iss` тоже держите такой же.

## 3. Собрать exe

Из корня проекта (PowerShell):

    cmake -S . -B build -G "Visual Studio 17 2022" -A x64
    cmake --build build --config Release

Получатся два файла в `build\Release\`: `Dissar.exe` и `DissarUpdater.exe`.
Рядом появятся папки `die` с Detect It Easy (`diec.exe`, Qt-библиотеки и база сигнатур)
и `upx` с распаковщиком UPX — их автоматически копирует CMake. Установщик берёт DIE
из `tools\die` и кладёт в `{app}\die`, UPX — из `tools\upx` в `{app}\upx`.

## 4. Собрать установщик

Откройте `installer\Dissar.iss` в Inno Setup Compiler и нажмите Build,
либо из командной строки:

    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\Dissar.iss

Результат: `installer\output\DissarSetup-1.1.2.exe`.

Установщик ставит программу в `%LOCALAPPDATA%\Programs\Dissar` без прав администратора.
Это важно: апдейтер заменяет `Dissar.exe` на месте, и в `Program Files` для этого
понадобились бы права администратора.

Ярлык «Dissar» указывает на `DissarUpdater.exe`. Пользователь запускает
ярлык, апдейтер обновляет базу адресов, при необходимости скачивает новую
версию и открывает Dissar.

## 5. Выпуск обновления на GitHub

1. Поднимите версию в `version.h` и `installer/Dissar.iss`, соберите заново.
2. Создайте `Dissar.exe.sha256` в папке с `Dissar.exe`:

       (Get-FileHash build\Release\Dissar.exe -Algorithm SHA256).Hash.ToLower() + "  Dissar.exe" | Out-File -Encoding ascii build\Release\Dissar.exe.sha256

3. На GitHub создайте Release с тегом `v1.1.2` (соответствует версии `1.1.2.0`)
   и загрузите `build\Release\Dissar.exe`, `build\Release\Dissar.exe.sha256` и
   при желании `installer\output\DissarSetup-1.1.2.exe`.

Пользователи, у которых установлена более старая версия, получат предложение
обновиться при следующем запуске ярлыка.

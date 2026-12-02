#define MyAppName "Dissar"
#define MyAppVersion "1.1.2"
#define BuildDir "..\build\Release"

[Setup]
AppId={{B7E2C1D4-6F3A-4B8E-9A21-5D0C7E8F1A23}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppName}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=output
OutputBaseFilename=DissarSetup-{#MyAppVersion}
SetupIconFile=..\assets\Dissar.ico
WizardImageFile=..\assets\wizard_big.bmp
WizardSmallImageFile=..\assets\wizard_small.bmp
WizardImageStretch=no
UninstallDisplayIcon={app}\DissarUpdater.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать значок на рабочем столе"; GroupDescription: "Дополнительно:"

[Files]
Source: "{#BuildDir}\Dissar.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\DissarUpdater.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\tools\die\*"; DestDir: "{app}\die"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\tools\upx\*"; DestDir: "{app}\upx"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\DissarUpdater.exe"; IconFilename: "{app}\Dissar.exe"
Name: "{group}\Удалить {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\DissarUpdater.exe"; IconFilename: "{app}\Dissar.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\DissarUpdater.exe"; Description: "Запустить {#MyAppName}"; Flags: nowait postinstall skipifsilent

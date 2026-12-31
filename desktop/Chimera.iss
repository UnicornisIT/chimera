#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#define MyAppName "Chimera"
#define MyAppPublisher "UnicornisIT"
#define MyAppURL "https://github.com/UnicornisIT/chimera"
#define MyAppExeName "Chimera.exe"
#define MyAppIconName "Chimera-" + MyAppVersion + ".ico"

[Setup]
AppId={{D6E9C3B4-7A2F-4E81-9B5E-3C1A8F4D2E60}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline dialog
OutputDir=..\dist\installer
OutputBaseFilename=Chimera-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=yes
AppMutex=ChimeraDesktopClient
UninstallDisplayIcon={app}\{#MyAppIconName}
SetupIconFile=..\chimera\static\favicon.ico
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\dist\Chimera.exe"; DestDir: "{app}"; Flags: ignoreversion restartreplace uninsrestartdelete
Source: "..\chimera\static\favicon.ico"; DestDir: "{app}"; DestName: "{#MyAppIconName}"; Flags: ignoreversion

[InstallDelete]
; Удаляем только известные устаревшие файлы программы.
; Пользовательские данные (SQLite, ключи, вложения, резервные копии,
; настройки клиента и журналы) хранятся в %LOCALAPPDATA%\Chimera и не затрагиваются
; при обновлении или удалении приложения.
Type: files; Name: "{app}\Chimera-*.ico"
Type: filesandordirs; Name: "{app}\_internal"

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppIconName}"; IconIndex: 0
Name: "{autoprograms}\{#MyAppName} — выбор режима"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--choose-mode"; IconFilename: "{app}\{#MyAppIconName}"; IconIndex: 0
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppIconName}"; IconIndex: 0; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные ярлыки:"; Flags: unchecked

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName}"; Flags: nowait postinstall skipifsilent

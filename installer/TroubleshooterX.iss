; TroubleshooterX installer (Inno Setup 6).
;
; Build after `cargo build --release -p tx-app -p tx-helper`:
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\TroubleshooterX.iss
;
; The release workflow passes /DAppVersion=<version> so the installer version
; always matches Cargo.toml.

#ifndef AppVersion
#define AppVersion "0.1.0"
#endif

#define AppName "TroubleshooterX"
#define AppPublisher "TroubleshooterX contributors"
#define AppURL "https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust"
#define AppExeName "tx-app.exe"

[Setup]
AppId={{6E1B5C0A-6C1E-4C55-9C8E-2B8F3D7A1F42}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} installer
VersionInfoProductName={#AppName}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=TroubleshooterX-{#AppVersion}-setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Per-user install by default; an administrator can still choose a machine-wide
; install through the dialog or /ALLUSERS.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\tx-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\tx-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

; History and exports live in %LOCALAPPDATA%\TroubleshooterX and are kept on
; uninstall unless the user removes them.

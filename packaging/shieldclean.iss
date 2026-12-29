; ShieldClean Inno Setup script.
; Prereq: PyInstaller output in ..\dist\ShieldClean (see build.ps1).
; Compile: ISCC.exe packaging\shieldclean.iss
; Output:  dist\ShieldClean-Setup-0.9.0-x64.exe
#define AppName "ShieldClean"
#define AppVersion "0.9.0"
#define AppPublisher "ShieldClean"
#define AppExe "ShieldClean.exe"

[Setup]
AppId={{8F3A2C41-5B6D-4E7A-9C1F-2D4E6A8B0C12}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=ShieldClean-Setup-{#AppVersion}-x64
SetupIconFile=shieldclean.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#AppExe}
; NOTE: unsigned installer -> SmartScreen warning until code-signed.
; Sign with signtool + Artifact Signing cert before public release.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "logontask"; Description: "Start ShieldClean Monitor at logon (recommended)"; GroupDescription: "Protection:"

[Files]
Source: "..\dist\ShieldClean\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\install-engines.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD-PARTY-NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
; Writable data home (hash DB, quarantine, logs, ClamAV signatures/tools).
; users-modify so the logon monitor (runs as the user) can write here.
Name: "{commonappdata}\ShieldClean"; Permissions: users-modify
Name: "{commonappdata}\ShieldClean\tools"; Permissions: users-modify

[Icons]
Name: "{group}\ShieldClean"; Filename: "{app}\{#AppExe}"
Name: "{group}\ShieldClean CLI"; Filename: "{app}\ShieldCleanCLI.exe"
Name: "{group}\Uninstall ShieldClean"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ShieldClean"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\ShieldCleanCLI.exe"; Parameters: "service install-task --execute"; \
  Tasks: logontask; Flags: runhidden waituntilterminated; \
  StatusMsg: "Registering monitor logon task..."
Filename: "{app}\ShieldCleanCLI.exe"; Parameters: "update install-task --execute"; \
  Tasks: logontask; Flags: runhidden waituntilterminated; \
  StatusMsg: "Registering daily signature-update task..."
Filename: "{app}\{#AppExe}"; Description: "Launch ShieldClean"; \
  Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\ShieldCleanCLI.exe"; Parameters: "service uninstall-task --execute"; \
  Flags: runhidden waituntilterminated; RunOnceId: "RemoveLogonTask"
Filename: "{app}\ShieldCleanCLI.exe"; Parameters: "update uninstall-task --execute"; \
  Flags: runhidden waituntilterminated; RunOnceId: "RemoveUpdateTask"

[UninstallDelete]
; Program files only. %ProgramData%\ShieldClean (quarantine, hash DB,
; signatures) is deliberately kept; delete it manually for a full wipe.
Type: filesandordirs; Name: "{app}"

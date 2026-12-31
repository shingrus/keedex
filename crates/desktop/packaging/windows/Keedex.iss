; The Windows installer of the desktop app, for Inno Setup 6. scripts/package-windows.ps1 runs it
; (see docs/packaging-windows.md).
;
; For the current user only: no administrator rights, nothing outside the user's own folders and
; registry. Settings, the list of recent databases and kept drafts (%APPDATA%\Keedex) belong to the
; person: neither an update nor an uninstall touches them.

#define Root "..\..\..\.."
#define Exe "keedex-desktop.exe"
#define Built Root + "\target\dist\" + Exe
#define Version GetStringFileInfo(Built, "ProductVersion")

[Setup]
; Never change the AppId: it is how an update finds what is installed.
AppId={{CD7B1629-5E8E-46A0-BF73-F42E23DEA936}
AppName=Keedex
AppVersion={#Version}
AppVerName=Keedex {#Version}
AppPublisher=The Keedex authors
AppPublisherURL=https://keedex.app
AppCopyright=Copyright (C) 2026 The Keedex authors. GPL-3.0-only.
VersionInfoVersion={#Version}
PrivilegesRequired=lowest
DefaultDirName={autopf}\Keedex
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupIconFile=Keedex.ico
UninstallDisplayIcon={app}\{#Exe}
UninstallDisplayName=Keedex
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputDir={#Root}\dist
OutputBaseFilename=Keedex-{#Version}-x64-setup
; A running Keedex is asked to close, as by its close button, and never killed.
CloseApplications=yes
RestartApplications=no
ChangesAssociations=yes

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#Built}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Keedex"; Filename: "{app}\{#Exe}"
Name: "{autodesktop}\Keedex"; Filename: "{app}\{#Exe}"; Tasks: desktopicon

[Registry]
; Keedex is one of the programs "Open with" offers for a .kdbx file. The program that opens them now
; is left as it is.
Root: HKA; Subkey: "Software\Classes\Keedex.Database"; ValueType: string; ValueData: "KeePass database"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Keedex.Database\DefaultIcon"; ValueType: string; ValueData: "{app}\{#Exe},0"
Root: HKA; Subkey: "Software\Classes\Keedex.Database\shell\open\command"; ValueType: string; ValueData: """{app}\{#Exe}"" ""%1"""
Root: HKA; Subkey: "Software\Classes\.kdbx\OpenWithProgids"; ValueType: string; ValueName: "Keedex.Database"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty
Root: HKA; Subkey: "Software\Classes\.kdbx"; Flags: uninsdeletekeyifempty

[Run]
Filename: "{app}\{#Exe}"; Description: "{cm:LaunchProgram,Keedex}"; Flags: nowait postinstall skipifsilent

[Code]
{ Whether something holds the program's file, as Windows does while it runs. }
function IsHeld(): Boolean;
var
  Stream: TFileStream;
  Path: String;
begin
  Result := False;
  Path := ExpandConstant('{app}\{#Exe}');
  if not FileExists(Path) then
    Exit;
  try
    Stream := TFileStream.Create(Path, fmOpenReadWrite or fmShareDenyNone);
    Stream.Free;
  except
    Result := True;
  end;
end;

{ A virus scanner holds a new file for a moment too: only what lasts is a running program. }
function IsRunning(): Boolean;
var
  Tries: Integer;
begin
  Result := IsHeld();
  Tries := 0;
  while Result and (Tries < 15) do
  begin
    Sleep(200);
    Result := IsHeld();
    Tries := Tries + 1;
  end;
end;

{ A running program cannot be deleted, so the uninstaller asks for it to be closed first. }
function InitializeUninstall(): Boolean;
begin
  Result := True;
  while Result and IsRunning() do
    Result := SuppressibleMsgBox('Keedex is running. Close it, then choose Retry.',
      mbError, MB_RETRYCANCEL, IDCANCEL) = IDRETRY;
end;

; SAMP installer – Inno Setup 6.4 or newer (https://jrsoftware.org/isinfo.php).
; Build:  installer\build.ps1   (compiles with ISCC.exe)   ->  artifacts\SAMP-Setup-<version>.exe
; UNVERIFIED: this script has never been compiled or run in the development environment (Inno Setup is Windows-only).

#if VER < EncodeVer(6, 4, 0)
  #error This script needs Inno Setup 6.4 or newer.
#endif

#ifndef Version
  #define Version "1.4.0"
#endif
#ifndef PublishDir
  #define PublishDir "..\artifacts\publish"
#endif
; The repair package (payload.zip + repair tool) built by build.ps1; installed to the hidden folder C:\ProgramData\SAMP.Repair.
#ifndef RepairDir
  #define RepairDir ""
#endif
; The shared IT-unlock secret (Base32) and its code period. build.ps1 reads them from TOTP_QR\totp-secret.txt; when absent the installer
; simply does not provision the IT unlock code.
#ifndef TotpSecret
  #define TotpSecret ""
#endif
; Base64 of the first-run credentials JSON, from the git-ignored credentials file in the repository root (never packaged as a file). Empty = the setup screen asks.
#ifndef AdminProvision
  #define AdminProvision ""
#endif
; Path of the signed official Npcap installer (build.ps1 passes installer\npcap\npcap-*.exe). Empty = Npcap is not bundled.
#ifndef NpcapFile
  #define NpcapFile ""
#endif
#ifndef TotpPeriod
  #define TotpPeriod "300"
#endif

[Setup]
; AppId must never change: it identifies the installation for upgrades and uninstall.
AppId={{6B8E1F3A-52C4-4D8B-9E37-0A1D5C7F2B94}
AppName=SAMP - StandAlone Machine Protector
AppVersion={#Version}
AppPublisher=SAMP
DefaultDirName={autopf}\SAMP
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=admin
; Nothing may downgrade this: no /CURRENTUSER switch and no "install for me only" choice. Files always go to Program Files / ProgramData.
PrivilegesRequiredOverridesAllowed=
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\artifacts
OutputBaseFilename=SAMP-Setup-{#Version}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\src\SAMP.App\Assets\samp.ico
WizardImageFile=wizard-large.bmp
WizardSmallImageFile=wizard-small.bmp
SetupLogging=yes
UninstallDisplayName=SAMP - StandAlone Machine Protector
UninstallDisplayIcon={app}\SAMP.exe
; We stop and remove our own services and UI explicitly (see PrepareToInstall), so no Restart Manager prompts.
CloseApplications=no
RestartIfNeededByRun=no

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
#if RepairDir != ""
; The repair tool and a zipped copy of the program files, in a hidden, Administrators/SYSTEM-only folder (see LockRepairFolder).
Source: "{#RepairDir}\*"; DestDir: "{commonappdata}\SAMP.Repair"; Flags: ignoreversion
#endif
#if NpcapFile != ""
Source: "{#NpcapFile}"; DestDir: "{tmp}"; DestName: "npcap-setup.exe"; Flags: deleteafterinstall; Check: not NpcapInstalled
#endif

[Icons]
Name: "{autoprograms}\SAMP - StandAlone Machine Protector"; Filename: "{app}\SAMP.exe"; IconFilename: "{app}\SAMP.exe"
; A second way to start at sign-in, because security software on some PCs removes entries from the Run key. Only one copy ever runs.
Name: "{commonstartup}\SAMP"; Filename: "{app}\SAMP.exe"; Parameters: "--tray"; IconFilename: "{app}\SAMP.exe"; Comment: "SAMP - StandAlone Machine Protector"

[Registry]
; Start the (unprivileged) UI at every logon for the tray icon and countdown.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SAMP"; \
  ValueData: """{app}\SAMP.exe"" --tray"; Flags: uninsdeletevalue

[Run]
#if NpcapFile != ""
; Packet capture needs Npcap. The free Npcap installer has no silent mode (that is OEM-only), so its own wizard is shown. It is skipped
; when Npcap is already present and on silent installs (install it by hand later; the service picks it up within a minute).
Filename: "{tmp}\npcap-setup.exe"; StatusMsg: "Installing Npcap (network packet capture)..."; Flags: waituntilterminated skipifsilent; Check: not NpcapInstalled
#endif
Filename: "{app}\SAMP.exe"; Description: "Start SAMP now"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
function NpcapInstalled: Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\Npcap') or FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll'));
end;

const
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B8E1F3A-52C4-4D8B-9E37-0A1D5C7F2B94}_is1';
  MainService = 'SAMPService';
  MonitorService = 'SAMPMonitor';
  GuardExe = 'SAMP.UninstallGuard.exe';
  { Exit codes of SAMP.UninstallGuard.exe }
  GuardOk = 0;
  GuardWrong = 1;
  GuardLocked = 2;
  GuardUnreachable = 3;
  { The shared IT-unlock secret, compiled in by build.ps1 (empty = not provisioned by this installer). }
  TotpSecretValue = '{#TotpSecret}';
  TotpPeriodValue = '{#TotpPeriod}';
  AdminProvisionValue = '{#AdminProvision}';

var
  PasswordPage: TInputQueryWizardPage;
  MaintenanceOpen: Boolean;      { the service accepted the uninstall password }
  ProtectedInstall: Boolean;   { an installation exists whose service can still check the password }
  FreshInstall: Boolean;   { no earlier SAMP install on this PC: any data in ProgramData is a leftover }

{ ---------- helpers ---------------------------------------------------------------------------------------- }

function RunHidden(const FileName, Params: String): Integer;
var
  Code: Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Code := -1;
  Log(FileName + ' ' + Params + ' -> ' + IntToStr(Code));
  Result := Code;
end;

function Sc(const Params: String): Integer;
begin
  Result := RunHidden(ExpandConstant('{sys}\sc.exe'), Params);
end;

function ServiceInstalled(const Name: String): Boolean;
begin
  { sc query: 0 = exists, 1060 = ERROR_SERVICE_DOES_NOT_EXIST }
  Result := Sc('query ' + Name) <> 1060;
end;

function ExistingAppDir: String;
begin
  if not RegQueryStringValue(HKLM, UninstallKey, 'Inno Setup: App Path', Result) then
    Result := '';
end;

{ A removed service stays registered, "marked for deletion", until Windows has closed every handle to it (often a restart); its
  registry key then carries DeleteFlag. A new service of the same name cannot be created until then. }
function ServicePendingRemoval(const Name: String): Boolean;
var
  Flag: Cardinal;
begin
  Result := RegQueryDWordValue(HKLM, 'SYSTEM\CurrentControlSet\Services\' + Name, 'DeleteFlag', Flag) and (Flag <> 0);
end;

function ParamOrEmpty(const Name: String): String;
begin
  Result := ExpandConstant('{param:' + Name + '|}');
end;

{ Reads /UNINSTPASSWORDFILE=<file> (preferred) or /UNINSTPASSWORD=<pw> for silent runs. }
function SilentPassword: String;
var
  FileName: String;
  Lines: TArrayOfString;
begin
  Result := '';
  FileName := ParamOrEmpty('UNINSTPASSWORDFILE');
  if (FileName <> '') and LoadStringsFromFile(FileName, Lines) and (GetArrayLength(Lines) > 0) then
    Result := Lines[0]
  else
    Result := ParamOrEmpty('UNINSTPASSWORD');
end;

procedure ShowError(const Msg: String);
begin
  SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
end;

{ Asks the service to open a maintenance window. The password is handed over in a temporary file, never on a command line. }
function BeginMaintenance(const GuardPath, Password: String): Boolean;
var
  PwFile: String;
  Lines: TArrayOfString;
  Code: Integer;
begin
  Result := False;
  if not FileExists(GuardPath) then
  begin
    ShowError('The existing SAMP installation is damaged (the protection helper is missing), so the password cannot be checked.' + #13#10 +
              'Repair is not possible without it. Contact the administrator.');
    Exit;
  end;
  if Password = '' then
  begin
    ShowError('The uninstall password is required.');
    Exit;
  end;

  PwFile := ExpandConstant('{tmp}\samp-pw.tmp');
  SetArrayLength(Lines, 1);
  Lines[0] := Password;
  if not SaveStringsToUTF8File(PwFile, Lines, False) then
  begin
    ShowError('Could not prepare the password check.');
    Exit;
  end;

  Code := RunHidden(GuardPath, '--begin-maintenance --password-file "' + PwFile + '" --ui 2');
  DeleteFile(PwFile);   { the guard already wiped and deleted it; this is a safety net }

  if Code = GuardOk then
    Result := True
  else if Code = GuardWrong then
    ShowError('The uninstall password is incorrect.')
  else if Code = GuardLocked then
    ShowError('Too many wrong attempts. Try again in 15 minutes.')
  else if Code = GuardUnreachable then
    ShowError('The SAMP service is not running, so the password cannot be checked.' + #13#10 +
              'Start the "SAMP USB Access Service" service and try again.')
  else
    ShowError('The password check failed (code ' + IntToStr(Code) + ').');
end;

{ Ends every instance of a program and waits until none is left, so its files are no longer locked. }
procedure KillProcess(const ExeName: String);
var
  I: Integer;
begin
  for I := 1 to 20 do
  begin
    { taskkill exits 0 when it ended something and 128 when there is no such process (anything else: stop trying). }
    if RunHidden(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ' + ExeName) <> 0 then Break;
    Sleep(500);
  end;
end;

procedure StopAndRemoveServices;
begin
  { The services guard each other (mutual supervision plus restart-on-failure), and their security descriptor refuses
    "sc config", so they cannot be disabled. Deleting first works instead: a service that is marked for deletion
    cannot be started again, so nothing can bring it back while it is stopped. }
  Sc('delete ' + MonitorService);
  Sc('delete ' + MainService);
  RunHidden(ExpandConstant('{sys}\net.exe'), 'stop ' + MonitorService);   { net stop waits until the service has stopped }
  RunHidden(ExpandConstant('{sys}\net.exe'), 'stop ' + MainService);
  { Anything still running (a leftover from an earlier failed install, a hung stop) would keep coreclr.dll and friends locked. }
  KillProcess('SAMP.Monitor.exe');
  KillProcess('SAMP.Service.exe');
  KillProcess('SAMP.exe');
end;

{ Hands the shared IT-unlock secret to the service, which imports it when it starts and wipes the file. The folder is locked to
  SYSTEM and Administrators BEFORE the secret is written, so the secret is never readable with the default ProgramData permissions.
  If the folder cannot be locked the secret is not written at all. The secret is never logged. }
procedure ProvisionTotpSecret;
var
  Dir: String;
begin
  if TotpSecretValue = '' then Exit;
  Dir := ExpandConstant('{commonappdata}\SAMP.Provision');
  if not ForceDirectories(Dir) then
  begin
    Log('IT unlock code: could not create ' + Dir);
    Exit;
  end;
  if RunHidden(ExpandConstant('{sys}\icacls.exe'), '"' + Dir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F') <> 0 then
  begin
    Log('IT unlock code: could not restrict ' + Dir + ', so the secret was NOT written.');
    Exit;
  end;
  if not SaveStringToFile(Dir + '\totp-secret.txt', TotpSecretValue + #13#10 + TotpPeriodValue + #13#10, False) then
    Log('IT unlock code: could not write the secret file.');
end;

{ Removes one of SAMP's ProgramData folders. They are locked to SYSTEM, so ownership and access are taken first (the uninstaller is
  elevated and has already passed the uninstall-password check). }
procedure RemoveDataFolder(const Dir: String);
begin
  if not DirExists(Dir) then Exit;
  RunHidden(ExpandConstant('{sys}\takeown.exe'), '/F "' + Dir + '" /R /D Y');
  RunHidden(ExpandConstant('{sys}\icacls.exe'), '"' + Dir + '" /grant *S-1-5-32-544:(OI)(CI)F /T /C');
  if not DelTree(Dir, True, True, True) then
    Log('Could not remove ' + Dir + '; delete it by hand before reinstalling or the old accounts will come back.');
end;

{ Hands the default first-Admin and uninstall passwords to the service the same way (folder locked first; nothing written if it cannot be). }
procedure ProvisionAdminDefaults;
var
  Dir: String;
begin
  if AdminProvisionValue = '' then Exit;
  Dir := ExpandConstant('{commonappdata}\SAMP.Provision');
  if not ForceDirectories(Dir) then Exit;
  if RunHidden(ExpandConstant('{sys}\icacls.exe'), '"' + Dir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F') <> 0 then
  begin
    Log('Default credentials: could not restrict ' + Dir + ', so they were NOT written; the setup screen will ask.');
    Exit;
  end;
  if not SaveStringToFile(Dir + '\admin-provision.txt', AdminProvisionValue, False) then
    Log('Default credentials: could not write the provisioning file.');
end;

{ The repair folder is hidden (system + hidden, so Explorer does not list it) and, more to the point, readable and writable only by
  SYSTEM and Administrators. It holds the repair tool and the zipped program files. }
procedure LockRepairFolder;
var
  Dir: String;
begin
  Dir := ExpandConstant('{commonappdata}\SAMP.Repair');
  if not DirExists(Dir) then Exit;
  RunHidden(ExpandConstant('{sys}\icacls.exe'), '"' + Dir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F');
  RunHidden(ExpandConstant('{sys}\attrib.exe'), '+h +s "' + Dir + '"');
end;

{ Keeps a copy of the uninstaller next to the repair tool, so the repair can restore it (Control Panel > Uninstall needs it). }
procedure KeepUninstallerCopy;
var
  Dir, Src: String;
  Names: array of String;
  I: Integer;
begin
  Dir := ExpandConstant('{commonappdata}\SAMP.Repair\uninstaller');
  if not ForceDirectories(Dir) then Exit;
  SetArrayLength(Names, 2);
  Names[0] := 'unins000.exe';
  Names[1] := 'unins000.dat';
  for I := 0 to GetArrayLength(Names) - 1 do
  begin
    Src := ExpandConstant('{app}\') + Names[I];
    if FileExists(Src) then FileCopy(Src, Dir + '\' + Names[I], False);
  end;
end;

procedure CreateService(const Name, DisplayName, Description, ExeName: String);
begin
  { Escaped quotes keep the quotes in the stored image path (paths with spaces). }
  Sc('create ' + Name + ' binPath= "\"' + ExpandConstant('{app}') + '\' + ExeName + '\"" start= auto obj= LocalSystem DisplayName= "' + DisplayName + '"');
  Sc('description ' + Name + ' "' + Description + '"');
  { Restart on every failure after 5 s; reset the failure count after one day. }
  Sc('failure ' + Name + ' reset= 86400 actions= restart/5000/restart/5000/restart/5000');
end;

{ ---------- install / upgrade ------------------------------------------------------------------------------ }

procedure InitializeWizard;
begin
  PasswordPage := CreateInputQueryPage(wpWelcome, 'Protected installation',
    'SAMP is already installed and protected.',
    'Enter the uninstall password to update or reinstall SAMP.');
  PasswordPage.Add('Uninstall password:', True);
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = PasswordPage.ID) and not ProtectedInstall;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = PasswordPage.ID then
  begin
    MaintenanceOpen := BeginMaintenance(ExistingAppDir + '\' + GuardExe, PasswordPage.Values[0]);
    PasswordPage.Values[0] := '';
    Result := MaintenanceOpen;
  end;
end;

function InitializeSetup: Boolean;
var
  Dir: String;
begin
  Result := True;
  if not IsAdmin then
  begin
    MsgBox('SAMP must be installed by an administrator. Right-click the installer and choose "Run as administrator".', mbError, MB_OK);
    Result := False;
    Exit;
  end;
  { An earlier removal that Windows has not finished: nothing can be installed until the restart, and no password is involved. }
  if ServicePendingRemoval(MainService) or ServicePendingRemoval(MonitorService) then
  begin
    Log('The SAMP services are marked for deletion; a restart is needed before SAMP can be installed.');
    SuppressibleMsgBox('A previous removal of SAMP is not finished: Windows still has the SAMP services marked for deletion.' + #13#10#13#10 +
      'Restart this PC, then run setup again.', mbInformation, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  Dir := ExistingAppDir;
  { Protected only while the service that checks the password exists. After a failed upgrade the services are gone, and
    asking for a password nobody can verify would make it impossible to retry or repair the installation. }
  FreshInstall := Dir = '';
  ProtectedInstall := (Dir <> '') and ServiceInstalled(MainService);
  { Silent upgrades have no password page, so take the password from /UNINSTPASSWORDFILE= or /UNINSTPASSWORD=. }
  if ProtectedInstall and WizardSilent then
  begin
    MaintenanceOpen := BeginMaintenance(Dir + '\' + GuardExe, SilentPassword);
    Result := MaintenanceOpen;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if ServiceInstalled(MainService) and not MaintenanceOpen then
  begin
    if FreshInstall then
      { No uninstall entry, yet a SAMP service exists: a half-removed install, not a protected one. A password cannot help here. }
      Result := 'A SAMP service is still registered on this PC although SAMP is not installed (a removal was not completed).' + #13#10#13#10 +
        'Restart the PC and run setup again. If this message returns, IT must run SAMP.Cleanup.exe first.'
    else
      Result := 'SAMP is installed and protected. The uninstall password was not accepted, so it cannot be changed.';
    Exit;
  end;
  { Also clears leftovers of an earlier failed install (a stray SAMP.Monitor.exe, a half-deleted service). }
  StopAndRemoveServices;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    { A first install must not inherit an old database, whose key no longer matches (the service would crash at start) or whose
      accounts and passwords would replace the ones chosen now. An upgrade never touches the data. }
    if FreshInstall then
    begin
      RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP'));
      RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP.Anchor'));
    end;
    ProvisionAdminDefaults;
    ProvisionTotpSecret;   { before the services start: the service imports it on start }
    CreateService(MainService, 'SAMP USB Access Service',
      'Enforces USB storage policy and the automatic re-block timer.', 'SAMP.Service.exe');
    CreateService(MonitorService, 'SAMP Device Monitor',
      'Records USB device connections for the SAMP tamper-evident log.', 'SAMP.Monitor.exe');
    Sc('start ' + MainService);
    Sc('start ' + MonitorService);
    LockRepairFolder;
  end;
  { The uninstaller is written after the install steps, so its copy is taken last. }
  if CurStep = ssDone then
  begin
    KeepUninstallerCopy;
    LockRepairFolder;
  end;
end;

{ ---------- uninstall -------------------------------------------------------------------------------------- }

function AskPassword(var Password: String): Boolean;
var
  Form: TSetupForm;
  Prompt: TNewStaticText;
  Edit: TPasswordEdit;
  OkButton, CancelButton: TNewButton;
begin
  Form := CreateCustomForm(ScaleX(400), ScaleY(165), False, True);
  try
    Form.Caption := 'SAMP - StandAlone Machine Protector: protected uninstall';
    Form.Position := poScreenCenter;

    Prompt := TNewStaticText.Create(Form);
    Prompt.Parent := Form;
    Prompt.Left := ScaleX(16);
    Prompt.Top := ScaleY(16);
    Prompt.Width := ScaleX(368);
    Prompt.AutoSize := False;
    Prompt.WordWrap := True;
    Prompt.Height := ScaleY(36);
    Prompt.Caption := 'SAMP is protected. Enter the uninstall password to remove it.';

    Edit := TPasswordEdit.Create(Form);
    Edit.Parent := Form;
    Edit.Left := ScaleX(16);
    Edit.Top := ScaleY(66);
    Edit.Width := ScaleX(368);

    OkButton := TNewButton.Create(Form);
    OkButton.Parent := Form;
    OkButton.Caption := 'Uninstall';
    OkButton.Left := ScaleX(216);
    OkButton.Top := ScaleY(116);
    OkButton.Width := ScaleX(80);
    OkButton.Height := ScaleY(26);
    OkButton.ModalResult := mrOk;
    OkButton.Default := True;

    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Caption := 'Cancel';
    CancelButton.Left := ScaleX(304);
    CancelButton.Top := ScaleY(116);
    CancelButton.Width := ScaleX(80);
    CancelButton.Height := ScaleY(26);
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;

    Form.ActiveControl := Edit;
    Result := Form.ShowModal = mrOk;
    if Result then
      Password := Edit.Text;
  finally
    Form.Free;
  end;
end;

function InitializeUninstall: Boolean;
var
  Password: String;
  Guard: String;
begin
  Result := False;
  Guard := ExpandConstant('{app}\' + GuardExe);

  { No main service means nothing is left to check the password (e.g. after a failed upgrade): allow the removal. }
  if not ServiceInstalled(MainService) then
  begin
    Result := True;
    Exit;
  end;

  if UninstallSilent then
    Password := SilentPassword
  else if not AskPassword(Password) then
    Exit;                                 { user cancelled }

  { Returning False aborts the uninstall before anything has been touched. }
  MaintenanceOpen := BeginMaintenance(Guard, Password);
  Password := '';
  Result := MaintenanceOpen;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  { The services are gone and the app files are removed: now remove the data, so a reinstall starts clean (no old users, passwords or keys). }
  if CurUninstallStep = usPostUninstall then
  begin
    RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP'));
    RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP.Anchor'));
    RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP.Provision'));
    RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP.Repair'));   { a password-checked uninstall removes the repair tool too }
  end;
  if CurUninstallStep = usUninstall then
  begin
    StopAndRemoveServices;
    { Take the PC out of lock-down: delete our device policy and re-enable devices we disabled. }
    RunHidden(ExpandConstant('{app}\' + GuardExe), '--restore-policy');
  end;
end;

const
  Manifest = '{#ManifestKey}';
  PhaseBackup = 0;
  PhaseVerify = 1;
  PhasePublish = 2;
  ProductService = 'VirusWiseActiveDefense';
  ManualPendingPayload = '{"kind":"manual-overwrite"}';
  AttrDirectory = $10;
  AttrReparse = $400;
  AttrInvalid = $FFFFFFFF;

var
  AppUpdate, AppRestartAttempted: Boolean;
  UpgradeApproved: Boolean;
  ServiceUpgrade, ServiceRestoreSelected, ServiceChangeStarted, ServiceRestoreFailed: Boolean;
  UpgradeLock: THandle;
  UpgradePendingPath: String;
  UpgradeCommitted, UpgradeVerified, UpgradeBackupReady: Boolean;
  UpgradeFailure: String;
  UpgradeAdditions, RetiredFiles, RetiredDirs, RetiredPins: TStringList;
  PortableMode: Boolean;
  UpgradePage: TOutputProgressWizardPage;
  UpgradeFileCount, UpgradeChecked: Integer;
  PortableDirectory: String;
  UserModePage: TInputOptionWizardPage;

function WinAttributes(Path: String): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';
function WinDriveType(Path: String): Cardinal;
  external 'GetDriveTypeW@kernel32.dll stdcall';
function WinOpenProcessToken(Process: THandle; Access: Cardinal; var Token: THandle): BOOL;
  external 'OpenProcessToken@advapi32.dll stdcall';
function WinTokenInformation(Token: THandle; InfoClass: Integer; var Value: Cardinal;
  ValueSize: Cardinal; var SizeRead: Cardinal): BOOL;
  external 'GetTokenInformation@advapi32.dll stdcall';
function WinOpenSCM(Machine, Database, Access: Cardinal): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function WinOpenService(SCM: THandle; Name: String; Access: Cardinal): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function WinCloseService(Handle: THandle): BOOL;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function WinOpenFile(Path: String; Access, Share, Security, Mode, Flags, Template: Cardinal): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function WinCloseFile(Handle: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

type
  TWinFindData = record
    Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh: Cardinal;
    WriteLow, WriteHigh, SizeHigh, SizeLow, Reserved0, Reserved1: Cardinal;
    Name: array[0..259] of Word;
    AlternateName: array[0..13] of Word;
  end;
  TFileInformation = record
    Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh: Cardinal;
    WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow: Cardinal;
  end;

function WinFileInformation(Handle: THandle; var Info: TFileInformation): BOOL;
  external 'GetFileInformationByHandle@kernel32.dll stdcall';

function WinFindFirst(Path: String; var Item: TWinFindData): THandle;
  external 'FindFirstFileW@kernel32.dll stdcall';
function WinFindNext(Handle: THandle; var Item: TWinFindData): BOOL;
  external 'FindNextFileW@kernel32.dll stdcall';
function WinFindClose(Handle: THandle): BOOL;
  external 'FindClose@kernel32.dll stdcall';

function IsInstalledMode: Boolean;
begin
  Result := not PortableMode;
end;

function IsFreshInstalledMode: Boolean;
begin
  Result := IsInstalledMode and not UpgradeApproved;
end;

function IsManualOverwrite: Boolean;
begin
  Result := UpgradeApproved and IsInstalledMode;
end;

{ Inno may continue evaluating file entries after an ssInstall exception. }
function CanCopyUpgradePayload: Boolean;
begin
  Result := IsManualOverwrite and UpgradeBackupReady and (UpgradeFailure = '') and
    (UpgradeLock <> 0) and (UpgradePendingPath <> '');
end;

function RegistersUninstallFiles: Boolean;
begin
  Result := IsFreshInstalledMode;
  if IsManualOverwrite and (UpgradeAdditions <> nil) then
    Result := UpgradeAdditions.Count > 0;
end;

function MayLaunchInstalledApp: Boolean;
begin
  Result := IsInstalledMode and
    (not UpgradeApproved or (UpgradeCommitted and (UpgradePendingPath = '') and (UpgradeLock = 0)));
end;

function OfferManualLaunch: Boolean;
begin
  Result := not AppUpdate and MayLaunchInstalledApp;
end;

function IsMachineMode: Boolean;
begin
  Result := IsAdminInstallMode;
end;

function IsUserMode: Boolean;
begin
  Result := IsInstalledMode and not IsMachineMode;
end;

function IsFreshUserMode: Boolean;
begin
  Result := IsUserMode and not UpgradeApproved;
end;

function IsFreshMachineMode: Boolean;
begin
  Result := IsMachineMode and not UpgradeApproved;
end;

function IsPortableMode: Boolean;
begin
  Result := PortableMode;
end;

function HasOrdinaryToken: Boolean;
var
  Token: THandle;
  Elevated, SizeRead: Cardinal;
begin
  { Scope and process privileges are independent. Fail closed if Windows
    cannot confirm a non-elevated token (TokenElevation = 20). }
  Result := False;
  if IsAdmin then Exit;
  if not WinOpenProcessToken(THandle(-1), 8, Token) then Exit;
  try
    if WinTokenInformation(Token, 20, Elevated, 4, SizeRead) then
      Result := (SizeRead = 4) and (Elevated = 0);
  finally
    WinCloseFile(Token);
  end;
end;

function FixedDirectory(Param: String): String;
begin
  if IsAdminInstallMode then
    Result := ExpandConstant('{commonpf64}\VirusWise')
  else
    Result := ExpandConstant('{localappdata}\Programs\VirusWise');
end;

function InitializeSetup: Boolean;
var
  I: Integer;
  Arg: String;
begin
  Result := False;
  if WizardSilent then begin
    Log(CustomMessage('VWInteractiveRequired'));
    Exit;
  end;
  for I := 1 to ParamCount do begin
    Arg := Uppercase(ParamStr(I));
    if Pos('/VWUPDATE', Arg) = 1 then begin
      if AppUpdate or not (((Arg = '/VWUPDATE=MACHINE') and IsMachineMode) or
          ((Arg = '/VWUPDATE=USER') and not IsMachineMode)) then begin
        MsgBox(CustomMessage('VWUnsupportedArgs'), mbError, MB_OK);
        Exit;
      end;
      AppUpdate := True;
    end;
    if (Arg = '/DIR') or (Pos('/DIR=', Arg) = 1) or
       (Arg = '/LOADINF') or (Pos('/LOADINF=', Arg) = 1) then begin
      MsgBox(CustomMessage('VWUnsupportedArgs'), mbError, MB_OK);
      Exit;
    end;
  end;
  if not IsMachineMode and not HasOrdinaryToken then begin
    MsgBox(CustomMessage('VWRequireOrdinaryToken'), mbError, MB_OK);
    Exit;
  end;
  Result := True;
end;

function UpgradeText(EnglishText, ChineseText: String): String;
begin
  if ActiveLanguage = 'zhcn' then Result := ChineseText else Result := EnglishText;
end;

procedure TraceUpgrade(Stage: String);
begin
  Log('[VW-UPGRADE] ' + Stage +
    ' approved=' + IntToStr(Ord(UpgradeApproved)) + ' portable=' + IntToStr(Ord(PortableMode)) +
    ' lock=' + IntToStr(Ord(UpgradeLock <> 0)) + ' pending=' + IntToStr(Ord(UpgradePendingPath <> '')) +
    ' backup=' + IntToStr(Ord(UpgradeBackupReady)) + ' verified=' + IntToStr(Ord(UpgradeVerified)) +
    ' committed=' + IntToStr(Ord(UpgradeCommitted)) + ' service=' + IntToStr(Ord(ServiceUpgrade)));
end;

procedure UpgradeProgress(EnglishText, ChineseText: String; Done, Total: Integer);
var Detail: String;
begin
  if UpgradePage = nil then Exit;
  if (Done <> Total) and ((Done mod 16) <> 0) then Exit;
  Detail := '';
  if Total > 0 then Detail := IntToStr(Done) + ' / ' + IntToStr(Total);
  UpgradePage.SetText(UpgradeText(EnglishText, ChineseText), Detail);
  UpgradePage.SetProgress(Done, Total);
end;

procedure InitializeWizard;
begin
  if not WizardSilent then
    UpgradePage := CreateOutputProgressPage(UpgradeText('Preparing the upgrade', '正在准备覆盖安装'),
      UpgradeText('Checking the existing installation and preparing backups.', '检查现有版本并准备备份。'));
  if not IsMachineMode then begin
    UserModePage := CreateInputOptionPage(wpLicense, CustomMessage('VWUserModeTitle'),
      CustomMessage('VWUserModeDescription'), CustomMessage('VWUserModePrompt'), True, False);
    UserModePage.Add(CustomMessage('VWUserModeInstall'));
    UserModePage.Add(CustomMessage('VWUserModePortable'));
    UserModePage.SelectedValueIndex := 0;
  end;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := PortableMode and (PageID = wpSelectTasks);
  if AppUpdate and not IsMachineMode then
    Result := Result or (PageID = UserModePage.ID);
end;

procedure CurPageChanged(PageID: Integer);
begin
  if PageID = wpSelectDir then begin
    WizardForm.DirEdit.ReadOnly := not PortableMode;
    WizardForm.DirBrowseButton.Enabled := PortableMode;
    if PortableMode then
      WizardForm.SelectDirBrowseLabel.Caption := CustomMessage('VWPortableDirectoryHint')
    else
      WizardForm.SelectDirBrowseLabel.Caption := CustomMessage('VWFixedDirectoryHint');
  end;
  if (PageID = wpFinished) and UpgradeApproved and not MayLaunchInstalledApp then begin
    WizardForm.FinishedHeadingLabel.Caption := CustomMessage('VWUpgradeNotCompleted');
    WizardForm.FinishedLabel.Caption := CustomMessage('VWUpgradeNotCompletedDetail');
  end;
  if PortableMode and (PageID = wpFinished) then begin
    WizardForm.FinishedHeadingLabel.Caption := CustomMessage('VWPortableFinishedHeading');
    WizardForm.FinishedLabel.Caption := CustomMessage('VWPortableFinishedLabel');
  end;
end;

{ Return false only on an ordinary absent path. Files, reparse points and
  access errors are not interchangeable with nonexistent directories. }
function CheckedPath(Path: String; Directory: Boolean): Boolean;
var
  A, E, DriveType: Cardinal;
  Parent: String;
begin
  if (Length(Path) = 3) and (Copy(Path, 2, 2) = ':\') then begin
    DriveType := WinDriveType(Path);
    if (DriveType <> 3) and not (PortableMode and (DriveType = 2)) then
      RaiseException(FmtMessage(CustomMessage('VWNotFixedDrive'), [Path]));
  end else begin
    Parent := ExtractFileDir(Path);
    if (Parent = '') or (CompareText(Parent, Path) = 0) then
      RaiseException(FmtMessage(CustomMessage('VWNotFixedDrive'), [Path]));
    CheckedPath(Parent, True);
  end;
  A := WinAttributes(Path);
  Result := A <> AttrInvalid;
  if not Result then begin
    E := DLLGetLastError;
    if (E <> 2) and (E <> 3) then
      RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Path]));
    Exit;
  end;
  if ((A and AttrReparse) <> 0) or (Directory <> ((A and AttrDirectory) <> 0)) then
    RaiseException(FmtMessage(CustomMessage('VWReparseOrTypeConflict'), [Path]));
end;

function UnderDirectory(Path, Directory: String): Boolean;
begin
  Result := Pos(Lowercase(Directory + '\'), Lowercase(Path + '\')) = 1;
end;

procedure ValidatePortableDirectory(Base: String);
var
  H: THandle;
  Item: TWinFindData;
  E: Cardinal;
begin
  if IsMachineMode or not HasOrdinaryToken then
    RaiseException(CustomMessage('VWRequireOrdinaryToken'));
  { The native directory page also normalizes and validates the input. }
  if (Length(Base) < 4) or (Copy(Base, 2, 2) <> ':\') or
     UnderDirectory(Base, FixedDirectory('')) or
     UnderDirectory(Base, ExpandConstant('{commonpf64}\VirusWise')) then
    RaiseException(FmtMessage(CustomMessage('VWPortableDirectoryInvalid'), [Base]));
  if not CheckedPath(Base, True) then Exit; { a new folder starts empty }
  H := WinFindFirst(Base + '\*', Item);
  if H = THandle(-1) then begin
    E := DLLGetLastError;
    if (E = 2) and CheckedPath(Base, True) then Exit; { no matches }
    RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Base]));
  end;
  try
    repeat
      { Ignore only the '.' and '..' enumeration entries, not hidden items. }
      if not ((Item.Name[0] = 46) and ((Item.Name[1] = 0) or
        ((Item.Name[1] = 46) and (Item.Name[2] = 0)))) then
        RaiseException(FmtMessage(CustomMessage('VWPortableDirectoryNotEmpty'), [Base]));
    until not WinFindNext(H, Item);
    if DLLGetLastError <> 18 then { ERROR_NO_MORE_FILES }
      RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Base]));
  finally
    WinFindClose(H);
  end;
end;

function NextButtonClick(PageID: Integer): Boolean;
begin
  Result := True;
  if not IsMachineMode then begin
    if PageID = UserModePage.ID then begin
      PortableMode := UserModePage.SelectedValueIndex = 1;
      if PortableMode then
        WizardForm.DirEdit.Text := PortableDirectory
      else
        WizardForm.DirEdit.Text := FixedDirectory('');
    end;
  end;
  if PortableMode and (PageID = wpSelectDir) then begin
    try
      ValidatePortableDirectory(WizardDirValue);
      PortableDirectory := WizardDirValue;
    except
      Result := False;
      MsgBox(GetExceptionMessage, mbError, MB_OK);
    end;
  end;
end;

procedure RequirePlainFileAccess(Path: String; Access: Cardinal);
var
  H: THandle;
  Info: TFileInformation;
begin
  { OPEN_EXISTING, no sharing and no traversal of a leaf reparse point. }
  H := WinOpenFile(Path, Access, 0, 0, 3, $00200000, 0);
  if H = THandle(-1) then
    RaiseException(FmtMessage(CustomMessage('VWFileInUse'), [Path]));
  try
    if not WinFileInformation(H, Info) then
      RaiseException(FmtMessage(CustomMessage('VWFileInfoUnavailable'), [Path]));
    if (Info.Links <> 1) or ((Info.Attributes and (AttrReparse or AttrDirectory)) <> 0) then
      RaiseException(FmtMessage(CustomMessage('VWLinkOrTypeConflict'), [Path]));
  finally
    WinCloseFile(H);
  end;
end;

procedure RequirePlainUnlockedFile(Path: String);
begin
  RequirePlainFileAccess(Path, $80); { FILE_READ_ATTRIBUTES }
end;

procedure RequireWritableManagedFile(Path: String);
begin
  { FILE_WRITE_DATA also probes image sections that survive closed reader handles.
    The handle is only a probe; no bytes are written and it does not reserve the file. }
  RequirePlainFileAccess(Path, $82); { FILE_READ_ATTRIBUTES | FILE_WRITE_DATA }
end;

#include GeneratedDir + "\manual_acl.iss"
#include GeneratedDir + "\manual_rollback.iss"
#include GeneratedDir + "\manual_manifest.iss"

procedure ReleaseUpgradeLock;
begin
  if UpgradeLock <> 0 then begin
    WinCloseFile(UpgradeLock);
    UpgradeLock := 0;
  end;
end;

procedure AcquireUpgradeLock(Base: String);
var
  Path: String;
  H: THandle;
  Info: TFileInformation;
  I, ErrorCode: Integer;
begin
  if UpgradeLock <> 0 then Exit;
  Path := Base + '\.viruswise-update.lock';
  if not CheckedPath(Path, False) then
    RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Path]));
  for I := 0 to 50 do begin
    H := WinOpenFile(Path, $40000000, 0, 0, 3, $00200000, 0);
    if H <> THandle(-1) then Break;
    ErrorCode := DLLGetLastError;
    if ((ErrorCode <> 32) and (ErrorCode <> 33)) or (I = 50) then Break;
    Sleep(100);
  end;
  if H = THandle(-1) then
    RaiseException(FmtMessage(CustomMessage('VWFileInUse'), [Path]));
  try
    if not WinFileInformation(H, Info) then
      RaiseException(FmtMessage(CustomMessage('VWFileInfoUnavailable'), [Path]));
    if (Info.Links <> 1) or ((Info.Attributes and (AttrReparse or AttrDirectory)) <> 0) then
      RaiseException(FmtMessage(CustomMessage('VWLinkOrTypeConflict'), [Path]));
    UpgradeLock := H;
  except
    WinCloseFile(H);
    RaiseException(GetExceptionMessage);
  end;
end;

procedure ValidateFile(RelativeName: String);
var
  Path, Expected: String;
begin
  if UpgradeApproved and not MRManifestPrepared then begin
    UpgradeProgress('Verifying existing files', '正在校验原有文件', UpgradeChecked, UpgradeFileCount);
    UpgradeChecked := UpgradeChecked + 1;
  end;
  if PortableMode then
    Path := ExpandConstant('{app}') + '\' + RelativeName
  else
    Path := FixedDirectory('') + '\' + RelativeName;
  if not CheckedPath(Path, False) then Exit;
  if not UpgradeApproved then
    RaiseException(FmtMessage(CustomMessage('VWUnknownExistingFile'), [Path]));
  if (UpgradeLock <> 0) and (RelativeName = '.viruswise-update.lock') then Exit;
  { A running service maps its executable. Keep hash checks now, then
    require exclusive access after removal and before any overwrite. }
  if not ServiceUpgrade or ServiceChangeStarted then RequireWritableManagedFile(Path);
  if MRManifestPrepared then Expected := MRManifestRequireCurrent(RelativeName)
  else if not RegQueryStringValue(HKA, Manifest + '\Files', RelativeName, Expected) then
    RaiseException(FmtMessage(CustomMessage('VWUnownedFile'), [Path]));
  if CompareText(GetSHA256OfFile(Path), Expected) <> 0 then
    RaiseException(FmtMessage(CustomMessage('VWModifiedFile'), [Path]));
end;

procedure BeforePayloadFile(RelativeName, ExpectedDigest: String);
var Path: String;
begin
  ValidateFile(RelativeName);
  if UpgradeApproved and (CompareText(RelativeName, '.viruswise-update.lock') <> 0) then begin
    if (UpgradeLock = 0) or (UpgradePendingPath = '') or (MRState <> mrRecording) then
      RaiseException(CustomMessage('VWInPlaceOverwriteBlocked'));
    Path := FixedDirectory('') + '\' + RelativeName;
    if UpgradeAdditions = nil then
      RaiseException(CustomMessage('VWInPlaceOverwriteBlocked'));
    if CheckedPath(Path, False) = (UpgradeAdditions.IndexOf(Lowercase(RelativeName)) >= 0) then
      RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [RelativeName]));
    if UpgradeAdditions.IndexOf(Lowercase(RelativeName)) >= 0 then
      if MRManifestRequireCurrent(RelativeName) <> '' then
        RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [RelativeName]));
    MRAuthorizePayloadWrite(Path, ExpectedDigest, UpgradeAdditions.IndexOf(Lowercase(RelativeName)) >= 0);
  end;
end;

procedure UpgradeEntry(Base, RelativeName, Expected: String; Phase: Integer);
var Path: String;
begin
  if Phase = PhaseBackup then begin
    BeforePayloadFile(RelativeName, Expected);
    Exit;
  end;
  Path := Base + '\' + RelativeName;
  if not CheckedPath(Path, False) then
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [RelativeName]));
  MRRequireProtected(Path);
  if CompareText(GetSHA256OfFile(Path), Expected) <> 0 then
    RaiseException(FmtMessage(CustomMessage('VWModifiedFile'), [Path]));
  if Phase = PhaseVerify then Exit;
  { Recheck the snapshot even when no registry update is needed. }
  if CompareText(MRManifestRequireCurrent(RelativeName), Expected) = 0 then Exit;
  if not MRManifestSet(RelativeName, Expected) then
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [RelativeName]));
end;

#include GeneratedDir + "\payload-verify.iss"

procedure ValidateFolder(RelativeName: String);
begin
  if CheckedPath(FixedDirectory('') + '\' + RelativeName, True) then
    if not RegValueExists(HKA, Manifest + '\Dirs', RelativeName) then
      RaiseException(FmtMessage(CustomMessage('VWUnknownProgramSubdirectory'), [RelativeName]));
end;

#include GeneratedDir + "\payload-checks.iss"
#include GeneratedDir + "\payload-inventory.iss"

{ Retired files stay in place with their original registry values for the entire
  reversible phase. Only a committed transaction may delete them. The pinned
  journal contains authorization hashes, never paths supplied by the journal. }
procedure ResetRetirement;
begin
  if RetiredFiles = nil then begin
    RetiredFiles := TStringList.Create;
    RetiredFiles.Sorted := True;
    RetiredDirs := TStringList.Create;
    RetiredDirs.Sorted := True;
    RetiredPins := TStringList.Create;
    RetiredPins.Sorted := True;
  end;
  RetiredFiles.Clear;
  RetiredDirs.Clear;
  RetiredPins.Clear;
end;

function RetirementPin(Base, Key, Name: String; Directory, AllowAbsent: Boolean): String;
var
  Path, Value: String;
begin
  MRManifestRequireLock;
  Path := Base + '\' + Name;
  MRCheckPathSyntax(Path);
  if not MRSamePath(Copy(Name, 1, 10), '_internal\') or (Length(Path) >= 260) then
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Name]));
  if Directory then begin
    if not RegQueryStringValue(HKA, Key, Name, Value) or (Value <> '1') then
      RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Name]));
  end else Value := MRManifestRead(Name);
  Result := 'R|' + GetSHA256OfUnicodeString(Key + '|' + Name + '|' + Value);
  if not CheckedPath(Path, Directory) then begin
    if AllowAbsent then Exit;
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Name]));
  end;
  MRRequireProtected(ExtractFileDir(Path));
  MRRequireProtected(Path);
  if not Directory then begin
    RequireWritableManagedFile(Path);
    if CompareText(GetSHA256OfFile(Path), Value) <> 0 then
      RaiseException(FmtMessage(CustomMessage('VWModifiedFile'), [Path]));
  end;
end;

procedure ResetNewDirs;
begin
  if MRNewDirs = nil then begin
    MRNewDirs := TStringList.Create;
    MRDirIDs := TStringList.Create;
  end;
  MRNewDirs.Clear;
  MRDirIDs.Clear;
end;

procedure CompareRecordedInventory(Key: String; Expected: TStringList; Base: String;
  Directory: Boolean; Additions: TStringList);
var
  Names: TArrayOfString;
  I: Integer;
  Path: String;
  Remaining: TStringList;
begin
  if not RegGetValueNames(HKA, Key, Names) then
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Key]));
  Remaining := TStringList.Create;
  try
    Remaining.Sorted := True;
    for I := 0 to Expected.Count - 1 do Remaining.Add(Expected[I]);
    for I := 0 to GetArrayLength(Names) - 1 do begin
      if not Directory then
        UpgradeProgress('Checking the file inventory', '正在核对文件清单', I, GetArrayLength(Names));
      Path := Lowercase(Names[I]);
      if Remaining.IndexOf(Path) < 0 then begin
        if Expected.IndexOf(Path) >= 0 then
          RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Names[I]]));
        RetiredPins.Add(RetirementPin(Base, Key, Names[I], Directory, False));
        if Directory then RetiredDirs.Add(Names[I]) else RetiredFiles.Add(Names[I]);
        { Include only verified old entries in the filesystem allowlist. }
        Expected.Add(Path);
        Continue;
      end;
      Remaining.Delete(Remaining.IndexOf(Path));
      if not CheckedPath(Base + '\' + Names[I], Directory) then
        RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Names[I]]));
    end;
    for I := 0 to Remaining.Count - 1 do begin
      Path := Base + '\' + Remaining[I];
      MRCheckPathSyntax(Path);
      if (Pos('_internal\', Remaining[I]) <> 1) or (Length(Path) >= 260) or
         CheckedPath(Path, Directory) or RegValueExists(HKA, Key, Remaining[I]) then
        RaiseException(FmtMessage(CustomMessage('VWIncomingInventoryAddition'), [Remaining[I]]));
      MRRequireParent(Base, Path, True);
      if Directory then MRNewDirs.Add(Remaining[I])
      else Additions.Add(Remaining[I]);
    end;
  finally
    Remaining.Free;
  end;
end;

procedure CheckManagedTree(Base, Relative: String; Files, Dirs, Observed: TStringList);
var
  Item: TWinFindData;
  H: THandle;
  Leaf, Name: String;
  I: Integer;
begin
  if not CheckedPath(Base + '\' + Relative, True) then
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Relative]));
  H := WinFindFirst(Base + '\' + Relative + '\*', Item);
  if H = THandle(-1) then
    RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Relative]));
  try
    repeat
      Leaf := '';
      for I := 0 to 259 do begin
        if Item.Name[I] = 0 then Break;
        Leaf := Leaf + Chr(Item.Name[I]);
      end;
      if (Leaf <> '.') and (Leaf <> '..') then begin
        Name := Relative + '\' + Leaf;
        if Observed.IndexOf(Lowercase(Name)) >= 0 then
          RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Name]));
        Observed.Add(Lowercase(Name));
        if (Item.Attributes and AttrDirectory) <> 0 then begin
          if Dirs.IndexOf(Lowercase(Name)) < 0 then
            RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Name]));
          CheckManagedTree(Base, Name, Files, Dirs, Observed);
        end else begin
          if (Files.IndexOf(Lowercase(Name)) < 0) or not CheckedPath(Base + '\' + Name, False) then
            RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Name]));
        end;
      end;
    until not WinFindNext(H, Item);
    if DLLGetLastError <> 18 then
      RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Relative]));
  finally
    WinFindClose(H);
  end;
end;


procedure CheckUpgradeInventory(Base: String; Additions: TStringList);
var
  Files, Dirs, Observed: TStringList;
begin
  Files := TStringList.Create;
  Dirs := TStringList.Create;
  Observed := TStringList.Create;
  try
    ResetRetirement;
    ResetNewDirs;
    Observed.Sorted := True;
    FillIncomingInventory(Files, Dirs);
    Files.Sorted := True;
    UpgradeFileCount := Files.Count;
    UpgradeChecked := 0;
    Dirs.Sorted := True;
    if Additions <> nil then Additions.Clear;
    CompareRecordedInventory(Manifest + '\Dirs', Dirs, Base, True, nil);
    CompareRecordedInventory(Manifest + '\Files', Files, Base, False, Additions);
    UpgradeProgress('Checking installed folders', '正在检查安装目录', 0, 0);
    CheckManagedTree(Base, '_internal', Files, Dirs, Observed);
    TraceUpgrade('add.planned files=' + IntToStr(Additions.Count) + ' dirs=' + IntToStr(MRNewDirs.Count));
    TraceUpgrade('retire.planned files=' + IntToStr(RetiredFiles.Count) + ' dirs=' + IntToStr(RetiredDirs.Count));
  finally
    Observed.Free;
    Dirs.Free;
    Files.Free;
  end;
end;

procedure CheckNamedService;
var
  SCM, Service: THandle;
  E: Cardinal;
begin
  SCM := WinOpenSCM(0, 0, 1); { SC_MANAGER_CONNECT, no write rights }
  if SCM = 0 then
    RaiseException(CustomMessage('VWServiceManagerUnavailable'));
  try
    Service := WinOpenService(SCM, ProductService, 1); { SERVICE_QUERY_CONFIG }
    if Service <> 0 then begin
      WinCloseService(Service);
      RaiseException(CustomMessage('VWProductServiceRegistered'));
    end;
    E := DLLGetLastError;
    if E <> 1060 then { ERROR_SERVICE_DOES_NOT_EXIST; deny access/deletion ambiguity }
      RaiseException(FmtMessage(CustomMessage('VWProductServiceStatusUnknown'), [IntToStr(E)]));
  finally
    WinCloseService(SCM);
  end;
end;

#include GeneratedDir + "\service_migration.iss"

procedure ConfirmServiceUpgrade;
var
  Dialog: TSetupForm;
  Notice: TNewStaticText;
  RestoreBox: TNewCheckBox;
  ProceedButton, CancelButton: TNewButton;
begin
  Dialog := CreateCustomForm(470, 212, False, True);
  try
    Dialog.Caption := UpgradeText('VirusWise Active Defense', 'VirusWise 主动防御服务');
    Dialog.ClientWidth := ScaleX(470);
    Dialog.ClientHeight := ScaleY(212);
    Notice := TNewStaticText.Create(Dialog);
    Notice.Parent := Dialog;
    Notice.AutoSize := False;
    Notice.WordWrap := True;
    Notice.SetBounds(ScaleX(16), ScaleY(14), ScaleX(438), ScaleY(105));
    Notice.Caption := UpgradeText(
      'Setup will stop and remove this installation''s service. Active Defense will pause. Settings and allowlists are preserved. If you clear the box, the service will stay uninstalled after the upgrade. Restart uses the boot policy, not the previous desktop allowlist snapshot.',
      '更新需要停止并移除当前安装的服务，期间主动防御将暂停。设置和白名单会保留。取消下方勾选后，更新成功时将不再安装服务。自动重启服务使用开机策略，不恢复上次手动启动的桌面名单快照。');
    RestoreBox := TNewCheckBox.Create(Dialog);
    RestoreBox.Parent := Dialog;
    RestoreBox.SetBounds(ScaleX(16), ScaleY(125), ScaleX(438), ScaleY(24));
    RestoreBox.Caption := UpgradeText('Reinstall the service and restore its previous state after updating',
      '更新完成后重新安装服务并恢复原运行状态');
    RestoreBox.Checked := True;
    ProceedButton := TNewButton.Create(Dialog);
    ProceedButton.Parent := Dialog;
    ProceedButton.SetBounds(ScaleX(212), ScaleY(170), ScaleX(130), ScaleY(26));
    ProceedButton.Caption := UpgradeText('Continue update', '继续更新');
    ProceedButton.ModalResult := mrOk;
    CancelButton := TNewButton.Create(Dialog);
    CancelButton.Parent := Dialog;
    CancelButton.SetBounds(ScaleX(354), ScaleY(170), ScaleX(100), ScaleY(26));
    CancelButton.Caption := UpgradeText('Cancel', '取消');
    CancelButton.Cancel := True;
    CancelButton.ModalResult := mrCancel;
    Dialog.ActiveControl := CancelButton;
    if Dialog.ShowModal <> mrOk then RaiseException(CustomMessage('VWOverwriteNotConfirmed'));
    ServiceRestoreSelected := RestoreBox.Checked;
  finally
    Dialog.Free;
  end;
end;

procedure PrepareServiceLock(Base: String);
var H: THandle; Info: TFileInformation; Path, Expected: String;
begin
  if not IsMachineMode or WizardSilent then Exit;
  Path := Base + '\.viruswise-update.lock';
  { Pin a shared reader while prompting. An existing exclusive updater wins. }
  H := WinOpenFile(Path, $80000000, 1, 0, 3, $00200000, 0);
  if H = THandle(-1) then RaiseException(FmtMessage(CustomMessage('VWFileInUse'), [Path]));
  try
    if not WinFileInformation(H, Info) then
      RaiseException(FmtMessage(CustomMessage('VWFileInfoUnavailable'), [Path]));
    if (Info.Links <> 1) or ((Info.Attributes and (AttrReparse or AttrDirectory)) <> 0) then
      RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Path]));
    if CheckedPath(Base + '\.viruswise-update.pending', False) or
       CheckedPath(Base + '\' + MRWorkLeaf, True) or RegValueExists(HKA, Manifest, MRAnchor) then Exit;
    if not InspectUpgradeService then Exit;
    if VWSOld.State <> 4 then Exit;
    Path := Base + '\VirusWise.exe';
    if not RegQueryStringValue(HKA, Manifest + '\Files', 'VirusWise.exe', Expected) then
      RaiseException(FmtMessage(CustomMessage('VWUnownedFile'), [Path]));
    if CompareText(GetSHA256OfFile(Path), Expected) <> 0 then
      RaiseException(FmtMessage(CustomMessage('VWModifiedFile'), [Path]));
    ConfirmServiceUpgrade;
    ServiceUpgrade := True;
    ServiceChangeStarted := True;
    StopForUpgradeLock;
  finally
    WinCloseFile(H);
  end;
end;

procedure RecoverService;
begin
  if not ServiceChangeStarted then Exit;
  try
    RestoreUpgradeService;
    ServiceChangeStarted := False;
  except
    ServiceRestoreFailed := True;
    Log(GetExceptionMessage);
    MsgBox(UpgradeText('Service recovery failed. Check Active Defense before relying on protection.',
      '服务恢复失败，请在主动防御页检查并手动恢复服务。') + #13#10 + GetExceptionMessage, mbError, MB_OK);
  end;
end;

procedure ValidateSetupFiles(Base: String; Existing: Boolean);
var
  Item: TFindRec;
  Name: String;
begin
  if not CheckedPath(Base + '\_setup', True) then Exit;
  if not Existing then RaiseException(CustomMessage('VWUnownedUninstallDirectory'));
  if not FindFirst(Base + '\_setup\*', Item) then
    RaiseException(CustomMessage('VWUninstallDirectoryUnknown'));
  try
    repeat
      Name := Lowercase(Item.Name);
      if (Name <> '.') and (Name <> '..') then begin
        if (Name <> 'unins000.exe') and (Name <> 'unins000.dat') and (Name <> 'unins000.msg') then
          RaiseException(FmtMessage(CustomMessage('VWUnknownUninstallEntry'), [Name]));
        if not CheckedPath(Base + '\_setup\' + Name, False) then
          RaiseException(FmtMessage(CustomMessage('VWUninstallFileChanged'), [Name]));
        RequireWritableManagedFile(Base + '\_setup\' + Name);
      end;
    until not FindNext(Item);
  finally
    FindClose(Item);
  end;
end;

{ Reconstruct only entries still registered after an interrupted C cleanup.
  Every leftover must match the original pin, including its old digest and kind. }
procedure LoadRetiredNames(Base, Key: String; Directory: Boolean; Incoming, Pending: TStringList);
var
  Values: TArrayOfString;
  I: Integer;
  Name, Pin: String;
begin
  if not RegGetValueNames(HKA, Key, Values) then RaiseException('Cannot read old inventory');
  for I := 0 to GetArrayLength(Values) - 1 do begin
    Name := Values[I];
    if (Incoming.IndexOf(Lowercase(Name)) < 0) and not MRSamePath(Name, '.viruswise-update.lock') then begin
      Pin := RetirementPin(Base, Key, Name, Directory, True);
      if RetiredPins.IndexOf(Pin) < 0 then RaiseException('Unrecognized retirement: ' + Name);
      Pending.Add(Name);
    end;
  end;
end;

procedure CheckRetirementList(Base, Key: String; Directory, Apply: Boolean; Pending: TStringList);
var
  I: Integer;
  Name, Path, Pin: String;
begin
  { Reverse name order puts children before their parent. Never recurse to delete. }
  for I := Pending.Count - 1 downto 0 do begin
    Name := Pending[I];
    Path := Base + '\' + Name;
    Pin := RetirementPin(Base, Key, Name, Directory, Apply);
    if RetiredPins.IndexOf(Pin) < 0 then RaiseException('Retirement changed: ' + Name);
    if Apply then begin
      if CheckedPath(Path, Directory) then begin
        if Directory then begin
          if not RemoveDir(Path) then RaiseException('Cannot remove empty managed directory: ' + Name);
        end else if not DeleteFile(Path) then RaiseException('Cannot remove managed file: ' + Name);
      end;
      { A crash between file and value removal is replayed from the same C pin. }
      if (RetirementPin(Base, Key, Name, Directory, True) <> Pin) or CheckedPath(Path, Directory) or
         not RegDeleteValue(HKA, Key, Name) or RegValueExists(HKA, Key, Name) then
        RaiseException('Cannot finish retirement: ' + Name);
    end;
  end;
end;

procedure CheckRetirement(Base: String; Apply: Boolean);
var Pin: String;
begin
  if RetiredPins.Count = 0 then Exit;
  if Apply then begin
    MRManifestRequireLock;
    if not RegQueryStringValue(HKA, Manifest, MRAnchor, Pin) or (Pin <> 'C' + MRJournalHash) or
       (GetSHA256OfFile(MRWork + MRIndexLeaf) <> MRJournalHash) then
      RaiseException(CustomMessage('VWManualRecoveryRequired'));
    TraceUpgrade('retire.begin');
  end;
  CheckRetirementList(Base, MRManifestFilesKey, False, Apply, RetiredFiles);
  CheckRetirementList(Base, Manifest + '\Dirs', True, Apply, RetiredDirs);
  if Apply then TraceUpgrade('retire.done');
end;

procedure ClearManualPending; forward;

procedure MRPin(Phase: String);
var Value: String;
begin
  MRManifestRequireLock;
  if Phase = 'C' then begin
    if not RegQueryStringValue(HKA, Manifest, MRAnchor, Value) or (Value <> 'P' + MRJournalHash) or
       (GetSHA256OfFile(MRWork + MRIndexLeaf) <> MRJournalHash) then
      RaiseException(CustomMessage('VWManualRecoveryRequired'));
  end;
  if not MRManifestValidHash(MRJournalHash) or
     not RegWriteStringValue(HKA, Manifest, MRAnchor, Phase + MRJournalHash) or
     not RegQueryStringValue(HKA, Manifest, MRAnchor, Value) or
     (Value <> Phase + MRJournalHash) then RaiseException(CustomMessage('VWManualRecoveryRequired'));
end;

{ Stage each new directory on the same volume before pinning P. Its Windows
  identity survives rename, so restart never adopts an unrelated empty folder. }
function DirectoryID(Path: String): String;
var H: THandle; Info: TFileInformation;
begin
  if not CheckedPath(Path, True) then RaiseException('Missing directory: ' + Path);
  MRRequireProtected(Path);
  H := WinOpenFile(Path, $80, 7, 0, 3, $02200000, 0);
  if H = THandle(-1) then RaiseException('Cannot open directory: ' + Path);
  try
    if not WinFileInformation(H, Info) then RaiseException('Cannot query directory: ' + Path);
    if ((Info.Attributes and AttrDirectory) = 0) or ((Info.Attributes and AttrReparse) <> 0) or
       ((Info.IndexHigh = 0) and (Info.IndexLow = 0)) then
      RaiseException('Invalid directory identity: ' + Path);
    Result := GetSHA256OfUnicodeString(IntToStr(Info.Volume) + ':' + IntToStr(Info.IndexHigh) + ':' +
      IntToStr(Info.IndexLow) + ':' + IntToStr(Info.CreationHigh) + ':' + IntToStr(Info.CreationLow));
  finally
    WinCloseFile(H);
  end;
end;

function StagedDirectory(I: Integer): String;
begin
  Result := MRWork + '\' + IntToStr(I) + '.dir';
end;

procedure StageDirectories(Rows: TStringList);
var I: Integer; Path, Name: String;
begin
  for I := 0 to MRNewDirs.Count - 1 do begin
    Name := MRNewDirs[I];
    Path := StagedDirectory(I);
    MRRequireProtected(MRWork);
    if CheckedPath(MRBase + '\' + Name, True) or RegValueExists(HKA, Manifest + '\Dirs', Name) or
       not CreateDir(Path) then RaiseException('Cannot stage directory: ' + Name);
    MRDirIDs.Add(DirectoryID(Path));
    Rows.Add('D|' + GetSHA256OfUnicodeString(Name) + '|' + MRDirIDs[I]);
  end;
end;

procedure InstallDirectories;
var I: Integer; Path, Temp: String;
begin
  MRManifestRequireLock;
  for I := 0 to MRNewDirs.Count - 1 do begin
    Path := MRBase + '\' + MRNewDirs[I];
    Temp := StagedDirectory(I);
    MRCheckTarget(Path);
    MRRequireParent(MRBase, Path, False);
    if CheckedPath(Path, True) or (DirectoryID(Temp) <> MRDirIDs[I]) then
      RaiseException('Directory changed before install: ' + Path);
    if not MRMove(Temp, Path, 8) then MRRaiseWinError('Cannot install directory', Path, DLLGetLastError);
    if DirectoryID(Path) <> MRDirIDs[I] then
      RaiseException('Cannot install directory: ' + Path);
  end;
end;

function IsDirEmpty(Path: String): Boolean;
var Data: TWinFindData; H: THandle;
begin
  Result := False;
  H := WinFindFirst(Path + '\*', Data);
  if H = THandle(-1) then begin
    Result := (DLLGetLastError = 2) and CheckedPath(Path, True);
    Exit;
  end;
  try
    repeat
      if not ((Data.Name[0] = 46) and ((Data.Name[1] = 0) or
        ((Data.Name[1] = 46) and (Data.Name[2] = 0)))) then Exit;
    until not WinFindNext(H, Data);
    Result := DLLGetLastError = 18;
  finally
    WinFindClose(H);
  end;
end;

procedure CheckDirectories(Committed, Undo: Boolean);
var I: Integer; Name, Path, Stage, Value, Key: String; Present, Staged, Registered: Boolean;
begin
  MRManifestRequireLock;
  Key := Manifest + '\Dirs';
  for I := MRDirIDs.Count - 1 downto 0 do begin
    Name := MRNewDirs[I];
    Path := MRBase + '\' + Name;
    Stage := StagedDirectory(I);
    MRCheckTarget(Path);
    MRRequireParent(MRBase, Path, not Committed);
    Present := CheckedPath(Path, True);
    Staged := CheckedPath(Stage, True);
    Registered := RegValueExists(HKA, Key, Name);
    if (Registered and not Present) or (Present and Staged) or
       (Present and (DirectoryID(Path) <> MRDirIDs[I])) or
       (Staged and (DirectoryID(Stage) <> MRDirIDs[I])) or
       (Registered and (not RegQueryStringValue(HKA, Key, Name, Value) or (Value <> '1'))) or
       (Committed and (not Present or not Registered)) then
      RaiseException('Directory transaction conflict: ' + Name);
    if Undo then begin
      { Do not change registration or remove any directory if a foreign item
        was placed there after extraction. Children have already been undone. }
      if Present and not IsDirEmpty(Path) then RaiseException('Directory is not empty: ' + Name);
      if Registered and (not RegDeleteValue(HKA, Key, Name) or RegValueExists(HKA, Key, Name)) then
        RaiseException('Cannot undo directory registration: ' + Name);
      if (Present and not RemoveDir(Path)) or (Staged and not RemoveDir(Stage)) then
        RaiseException('Cannot remove nonempty or occupied directory: ' + Name);
    end;
  end;
end;

procedure RegisterDirectories;
var I: Integer; Key, Name: String;
begin
  Key := Manifest + '\Dirs';
  for I := 0 to MRNewDirs.Count - 1 do begin
    Name := MRNewDirs[I];
    if (DirectoryID(MRBase + '\' + Name) <> MRDirIDs[I]) or RegValueExists(HKA, Key, Name) or
       not RegWriteStringValue(HKA, Key, Name, '1') then
      RaiseException('Cannot register directory: ' + Name);
  end;
  CheckDirectories(True, False);
end;

procedure MRSaveJournal;
var
  I: Integer;
  Hashes, Rows: TStringList;
  Path, OldHash: String;
begin
  MRManifestRequireLock;
  Path := MRWork + MRIndexLeaf;
  if CheckedPath(Path, False) or RegValueExists(HKA, Manifest, MRAnchor) then
    RaiseException(CustomMessage('VWManualRecoveryRequired'));
  Rows := TStringList.Create;
  Hashes := TStringList.Create;
  try
    FillRollbackDigests(Hashes);
    if GetArrayLength(MREntries) < Hashes.Count then RaiseException('Incomplete rollback inventory');
    for I := 0 to GetArrayLength(MREntries) - 1 do begin
      if I < Hashes.Count then MREntries[I].IncomingDigest := Hashes[I];
      OldHash := MREntries[I].Digest;
      if OldHash = '' then OldHash := '-';
      Rows.Add(OldHash + '|' + MREntries[I].IncomingDigest + '|' +
        GetSHA256OfUnicodeString(Lowercase(MREntries[I].Target)));
    end;
    StageDirectories(Rows);
    for I := 0 to RetiredPins.Count - 1 do Rows.Add(RetiredPins[I]);
    Rows.SaveToFile(Path);
    MRRequireProtected(Path);
    RequirePlainUnlockedFile(Path);
    MRJournalHash := GetSHA256OfFile(Path);
    MRPin('P');
  finally
    Rows.Free;
    Hashes.Free;
  end;
end;

{ The registry pins the journal, but paths and incoming hashes always come
  from this Setup executable. Validate every row before mutating any file. }
procedure MRRecoverInterrupted(Base: String);
var
  Names, Dirs, Hashes, Rows: TStringList;
  I, N: Integer;
  Pin, Path, OldHash, NewHash, Current, IndexPath, Backup, Name: String;
  Committed, HasBackup: Boolean;
  Marker: AnsiString;
begin
  MRManifestRequireLock;
  CheckNamedService;
  MRBase := Base;
  MRWork := Base + '\' + MRWorkLeaf;
  IndexPath := MRWork + MRIndexLeaf;
  if WizardSilent or not CheckedPath(MRWork, True) or not CheckedPath(IndexPath, False) or
     not RegQueryStringValue(HKA, Manifest, MRAnchor, Pin) then
    RaiseException(CustomMessage('VWManualRecoveryRequired'));
  MRRequireProtected(MRWork);
  MRRequireProtected(IndexPath);
  RequirePlainUnlockedFile(IndexPath);
  MRJournalHash := GetSHA256OfFile(IndexPath);
  Committed := Pin = 'C' + MRJournalHash;
  if not Committed and (Pin <> 'P' + MRJournalHash) then
    RaiseException(CustomMessage('VWManualRecoveryRequired'));
  Path := Base + '\.viruswise-update.pending';
  if CheckedPath(Path, False) then begin
    MRRequireProtected(Path);
    RequirePlainUnlockedFile(Path);
    if not LoadStringFromFile(Path, Marker) or (Marker <> ManualPendingPayload) then
      RaiseException(CustomMessage('VWManualRecoveryRequired'));
    UpgradePendingPath := Path;
  end;
  Names := TStringList.Create;
  Dirs := TStringList.Create;
  Hashes := TStringList.Create;
  Rows := TStringList.Create;
  try
    FillIncomingInventory(Names, Dirs);
    Names.Delete(Names.IndexOf('.viruswise-update.lock'));
    FillRollbackDigests(Hashes);
    N := Names.Count;
    if N <> Hashes.Count then RaiseException('Inventory mismatch');
    Rows.LoadFromFile(IndexPath);
    if GetSHA256OfFile(IndexPath) <> MRJournalHash then RaiseException('Journal changed while reading');
    ResetRetirement;
    while Rows.Count > N do begin
      Name := Rows[Rows.Count - 1];
      if Copy(Name, 1, 2) <> 'R|' then Break;
      if not MRManifestValidHash(Copy(Name, 3, Length(Name))) or (RetiredPins.IndexOf(Name) >= 0) then
        RaiseException('Invalid retirement journal');
      RetiredPins.Add(Name);
      Rows.Delete(Rows.Count - 1);
    end;
    ResetNewDirs;
    while Rows.Count > N do begin
      Name := Rows[Rows.Count - 1];
      if Copy(Name, 1, 2) <> 'D|' then Break;
      if (Length(Name) <> 131) or (Copy(Name, 67, 1) <> '|') or
         not MRManifestValidHash(Copy(Name, 68, 64)) then RaiseException('Invalid directory journal');
      for I := 0 to Dirs.Count - 1 do
        if GetSHA256OfUnicodeString(Dirs[I]) = Copy(Name, 3, 64) then Break;
      if (I >= Dirs.Count) or (Pos('_internal\', Dirs[I]) <> 1) or
         (GetSHA256OfUnicodeString(Dirs[I]) <> Copy(Name, 3, 64)) or (MRNewDirs.IndexOf(Dirs[I]) >= 0) then
        RaiseException('Unexpected directory in journal');
      MRNewDirs.Insert(0, Dirs[I]);
      MRDirIDs.Insert(0, Copy(Name, 68, 64));
      Rows.Delete(Rows.Count - 1);
    end;
    CheckDirectories(Committed, False);
    if Committed and (RetiredPins.Count > 0) then begin
      LoadRetiredNames(Base, MRManifestFilesKey, False, Names, RetiredFiles);
      LoadRetiredNames(Base, Manifest + '\Dirs', True, Dirs, RetiredDirs);
    end;
    { UpgradeAdditions is not in memory after a restart. Native metadata
      rows are present only when the original transaction had additions. }
    if Rows.Count > N then begin
      Names.Add('_setup\unins000.exe');
      Names.Add('_setup\unins000.dat');
      if Rows.Count = N + 3 then Names.Add('_setup\unins000.msg');
    end;
    if Rows.Count <> Names.Count then RaiseException('Incompatible rollback inventory');
    SetArrayLength(MREntries, 0);
    SetArrayLength(MREntries, Names.Count);
    for I := 0 to Names.Count - 1 do begin
      Name := Names[I];
      Path := Base + '\' + Name;
      MRCheckTarget(Path);
      MRRequireParent(Base, Path, not Committed and (Copy(Rows[I], 1, 2) = '-|'));
      OldHash := Copy(Rows[I], 1, 64);
      if Copy(Rows[I], 1, 2) = '-|' then OldHash := '-'
      else if not MRManifestValidHash(OldHash) then RaiseException('Bad snapshot hash');
      NewHash := '';
      if I < N then NewHash := Hashes[I];
      if Rows[I] <> OldHash + '|' + NewHash + '|' + GetSHA256OfUnicodeString(Lowercase(Path)) then
        RaiseException('Rollback inventory mismatch: ' + Path);
      if OldHash = '-' then begin
        if (I >= N) or (Pos('_internal\', Name) <> 1) then RaiseException('Illegal addition');
        OldHash := '';
      end;
      Backup := MRWork + '\' + IntToStr(I) + '.old';
      HasBackup := CheckedPath(Backup, False);
      if HasBackup then begin
        MRRequireProtected(Backup);
        RequirePlainUnlockedFile(Backup);
        if (OldHash = '') or (CompareText(GetSHA256OfFile(Backup), OldHash) <> 0) then
          RaiseException('Unknown rollback file: ' + Backup);
      end;
      Current := '';
      if CheckedPath(Path, False) then begin
        MRRequireProtected(Path);
        RequireWritableManagedFile(Path);
        Current := GetSHA256OfFile(Path);
      end;
      if Committed then begin
        if (Current = '') or ((I < N) and (CompareText(Current, NewHash) <> 0)) then
          RaiseException('Committed file changed: ' + Path);
      end else begin
        if (Current <> '') and (CompareText(Current, OldHash) <> 0) and
           (CompareText(Current, NewHash) <> 0) then RaiseException('Unrecognized contents: ' + Path);
        if (OldHash <> '') and not HasBackup and (CompareText(Current, OldHash) <> 0) then
          RaiseException('Required backup missing: ' + Path);
      end;
      MREntries[I].Target := Path;
      MREntries[I].Digest := OldHash;
      MREntries[I].IncomingDigest := NewHash;
      if OldHash <> '' then MREntries[I].Backup := Backup;
      MREntries[I].Armed := True;
      MREntries[I].RestoreAllowed := True;
      if I < N then begin
        Current := '';
        if (OldHash <> '') or MRManifestValuePresent(Name) then Current := MRManifestRead(Name);
        if (CompareText(Current, NewHash) <> 0) and (Committed or (CompareText(Current, OldHash) <> 0)) then
          RaiseException('Unexpected registry digest: ' + Name);
      end;
    end;
    if MsgBox(UpgradeText('Interrupted upgrade detected. Recover verified files or finish committed cleanup? Check the service manually afterwards.',
      '检测到中断的覆盖安装。恢复已验证的文件或清理已提交的备份？完成后请手动检查服务。'),
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then RaiseException(CustomMessage('VWManualRecoveryRequired'));
    CheckNamedService;
    if not Committed then begin
      for I := Names.Count - 1 downto 0 do MRRestoreEntry(I);
      for I := 0 to N - 1 do begin
        Name := Names[I];
        OldHash := MREntries[I].Digest;
        if (OldHash <> '') or MRManifestValuePresent(Name) then begin
          Current := MRManifestRead(Name);
          if Current <> OldHash then begin
            if CompareText(Current, Hashes[I]) <> 0 then RaiseException('Manifest conflict: ' + Name);
            if OldHash = '' then begin
              if not RegDeleteValue(HKA, MRManifestFilesKey, Name) then RaiseException('Cannot undo addition');
              MRManifestRequireAbsent(Name);
            end else if not RegWriteStringValue(HKA, MRManifestFilesKey, Name, OldHash) or
               (MRManifestRead(Name) <> OldHash) then RaiseException('Cannot restore manifest: ' + Name);
          end;
        end;
      end;
    end;
    if Committed then CheckRetirement(Base, True)
    else CheckDirectories(False, True);
    ClearManualPending;
    if not MRCleanWorkspace then RaiseException(CustomMessage('VWManualRecoveryRequired'));
  finally
    Rows.Free;
    Hashes.Free;
    Dirs.Free;
    Names.Free;
  end;
  RaiseException(UpgradeText('Recovery finished. Check Active Defense and restart Setup to update.',
    '已完成恢复。请检查主动防御服务，再重新打开安装程序更新。'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Base, RecordedPath: String;
  Existing, CurrentExists: Boolean;
begin
  Result := '';
  TraceUpgrade('prepare.enter');
  if ServiceChangeStarted or ServiceRestoreFailed then begin
    Result := UpgradeText('Service recovery is incomplete. Exit Setup and check the service.',
      '服务恢复未完成，请退出安装向导并检查服务。');
    Exit;
  end;
  UpgradeApproved := False;
  ServiceUpgrade := False;
  ServiceRestoreSelected := False;
  try
    if PortableMode then begin
      ValidatePortableDirectory(ExpandConstant('{app}'));
      Exit;
    end;
    if not IsMachineMode and not HasOrdinaryToken then
      RaiseException(CustomMessage('VWRequireOrdinaryToken'));
    Base := FixedDirectory('');
    if CompareText(WizardDirValue, Base) <> 0 then
      RaiseException(CustomMessage('VWFixedDirectoryRequired'));
    Existing := CheckedPath(Base, True);
    if AppUpdate and (not Existing or PortableMode) then
      RaiseException(CustomMessage('VWDestinationChanged'));
    if Existing then begin
      if not RegQueryStringValue(HKA, Manifest, 'InstallPath', RecordedPath) or
         (CompareText(RecordedPath, Base) <> 0) then
        RaiseException(FmtMessage(CustomMessage('VWUnknownInstallation'), [Base]));
      if MsgBox(FmtMessage(CustomMessage('VWConfirmOverwrite'), [Base]),
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
        RaiseException(CustomMessage('VWOverwriteNotConfirmed'));
      if IsMachineMode then begin
        if not VerifyMachineUpgradePath(Base, True) then
          RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Base]));
        if not VerifyMachineUpgradePath(Base + '\.viruswise-update.lock', True) then
          RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [Base + '\.viruswise-update.lock']));
      end;
      PrepareServiceLock(Base);
      AcquireUpgradeLock(Base);
      UpgradeApproved := True;
      TraceUpgrade('prepare.locked');
      if CheckedPath(Base + '\.viruswise-update.pending', False) or
         CheckedPath(Base + '\' + MRWorkLeaf, True) or RegValueExists(HKA, Manifest, MRAnchor) then begin
        if ServiceChangeStarted then RaiseException(CustomMessage('VWManualRecoveryRequired'));
        MRRecoverInterrupted(Base);
      end;
      if not ServiceChangeStarted then begin
        if IsMachineMode and not WizardSilent then
          ServiceUpgrade := InspectUpgradeService
        else
          CheckNamedService;
      end;
      if UpgradeAdditions = nil then UpgradeAdditions := TStringList.Create;
      if UpgradePage <> nil then UpgradePage.Show;
    end else
      CheckNamedService;
    try
      if Existing then CheckUpgradeInventory(Base, UpgradeAdditions);
      CurrentExists := CheckedPath(Base, True);
      if CurrentExists <> Existing then
        RaiseException(CustomMessage('VWDestinationChanged'));
      ValidateSetupFiles(Base, Existing);
      ValidatePayload;
    finally
      if Existing and (UpgradePage <> nil) then UpgradePage.Hide;
    end;
    if ServiceUpgrade and not ServiceChangeStarted then ConfirmServiceUpgrade;
    TraceUpgrade('prepare.ready');
  except
    Result := GetExceptionMessage;
    TraceUpgrade('prepare.failed: ' + Result);
    UpgradeApproved := False;
    ReleaseUpgradeLock;
    if ServiceChangeStarted then RecoverService;
  end;
end;

procedure StartManualOverwrite;
var
  Base, TemporaryMarker: String;
  Files, Dirs: TStringList;
  I: Integer;
begin
  if not IsManualOverwrite or (UpgradeLock = 0) then
    RaiseException(CustomMessage('VWInPlaceOverwriteBlocked'));
  Base := FixedDirectory('');
  if ServiceUpgrade then begin
    UpgradeProgress('Removing the previous service', '正在移除旧服务', 0, 0);
    ServiceChangeStarted := True;
    RemoveUpgradeService;
  end;
  CheckNamedService;
  if UpgradeAdditions = nil then
    RaiseException(CustomMessage('VWInPlaceOverwriteBlocked'));
  CheckUpgradeInventory(Base, UpgradeAdditions);
  ValidatePayload;
  Files := TStringList.Create;
  Dirs := TStringList.Create;
  try
    FillIncomingInventory(Files, Dirs);
    UpgradeProgress('Reading the installed manifest', '正在读取旧版清单', 0, 0);
    if not MRManifestPrepareWithAdditions(Files, UpgradeAdditions) then
      RaiseException(FmtMessage(CustomMessage('VWInventoryChanged'), [Base]));
    PrepareManualRollback(Base);
    UpgradeProgress('Preparing rollback backups', '正在准备回滚备份', 0, Files.Count);
    for I := 0 to Files.Count - 1 do begin
      if CompareText(Files[I], '.viruswise-update.lock') <> 0 then
        { MRManifestPrepareWithAdditions preserves the same order; a blank
          old hash is reserved for an explicitly approved absent addition. }
        MRTrackOverwrite(Base + '\' + Files[I], MRManifestEntries[I].OldHash, True);
      UpgradeProgress('Preparing rollback backups', '正在准备回滚备份', I + 1, Files.Count);
    end;
    if RegistersUninstallFiles then begin
      if not CheckedPath(Base + '\_setup\unins000.exe', False) or
         not CheckedPath(Base + '\_setup\unins000.dat', False) then
        RaiseException(CustomMessage('VWUninstallDirectoryUnknown'));
      TrackOverwrite(Base + '\_setup\unins000.exe');
      TrackOverwrite(Base + '\_setup\unins000.dat');
      if CheckedPath(Base + '\_setup\unins000.msg', False) then
        TrackOverwrite(Base + '\_setup\unins000.msg');
    end;
  finally
    Files.Free;
    Dirs.Free;
  end;
  MRSaveJournal;
  TraceUpgrade('journal.pinned entries=' + IntToStr(GetArrayLength(MREntries)));
  { Backups take time. Recheck our own service before the first write. }
  CheckNamedService;
  TemporaryMarker := MRWork + '\pending.tmp';
  if not SaveStringToFile(TemporaryMarker, ManualPendingPayload, False) then
    RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [TemporaryMarker]));
  MRRequireProtected(TemporaryMarker);
  if not MRMove(TemporaryMarker, Base + '\.viruswise-update.pending', 0) then
    RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [TemporaryMarker]));
  UpgradePendingPath := Base + '\.viruswise-update.pending';
end;

procedure ClearManualPending;
var Contents: AnsiString;
begin
  if UpgradePendingPath = '' then Exit;
  if not CheckedPath(UpgradePendingPath, False) or
     not LoadStringFromFile(UpgradePendingPath, Contents) or (Contents <> ManualPendingPayload) then
    RaiseException(FmtMessage(CustomMessage('VWPathNotVerified'), [UpgradePendingPath]));
  if not DeleteFile(UpgradePendingPath) then
    RaiseException(FmtMessage(CustomMessage('VWFileInUse'), [UpgradePendingPath]));
  UpgradePendingPath := '';
end;

procedure VerifyManualOverwrite;
begin
  { Do not throw through the [Files] expression evaluator. Latch failures so
    ssPostInstall cannot commit or present a second, misleading rollback error. }
  TraceUpgrade('finalizer.enter');
  if UpgradeFailure <> '' then Exit;
  try
    if not IsManualOverwrite or not UpgradeBackupReady or UpgradeVerified or
       (UpgradePendingPath = '') or (UpgradeLock = 0) or (MRState <> mrRecording) then
      RaiseException(CustomMessage('VWInPlaceOverwriteBlocked'));
    TraceUpgrade('verify.begin');
    ProcessUpgradePayload(FixedDirectory(''), PhaseVerify);
    TraceUpgrade('publish.begin');
    ProcessUpgradePayload(FixedDirectory(''), PhasePublish);
    RegisterDirectories;
    UpgradeVerified := True;
    TraceUpgrade('publish.verified');
  except
    UpgradeFailure := GetExceptionMessage;
    TraceUpgrade('finalizer.failed: ' + UpgradeFailure);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var LaunchCode: Integer;
begin
  TraceUpgrade('step=' + IntToStr(Ord(CurStep)));
  if not UpgradeApproved then Exit;
  if CurStep = ssInstall then begin
    TraceUpgrade('backup.begin');
    if UpgradePage <> nil then UpgradePage.Show;
    try
      try
        StartManualOverwrite;
        TraceUpgrade('backup.journal-ready');
        InstallDirectories;
        MRReuseCount := 0;
        MRReplaceCount := 0;
        MRAddCount := 0;
        ProcessUpgradePayload(FixedDirectory(''), PhaseBackup);
        UpgradeBackupReady := True;
        TraceUpgrade('backup.ready reused=' + IntToStr(MRReuseCount) +
          ' replaced=' + IntToStr(MRReplaceCount) + ' added=' + IntToStr(MRAddCount));
      except
        UpgradeFailure := GetExceptionMessage;
        TraceUpgrade('backup.failed: ' + UpgradeFailure);
        RaiseException(UpgradeFailure);
      end;
    finally
      if UpgradePage <> nil then UpgradePage.Hide;
    end;
  end;
  if CurStep = ssPostInstall then begin
    TraceUpgrade('commit.check');
    if (UpgradeFailure <> '') or not UpgradeBackupReady or not UpgradeVerified then begin
      if UpgradeFailure = '' then UpgradeFailure := CustomMessage('VWInPlaceOverwriteBlocked');
      TraceUpgrade('commit.blocked: ' + UpgradeFailure);
      RaiseException(UpgradeFailure + #13#10 + UpgradeText(
        'Upgrade not committed. See the setup log:', '升级未提交。安装日志：') + #13#10 + ExpandConstant('{log}'));
    end;
    CheckDirectories(True, False);
    CheckRetirement(FixedDirectory(''), False);
    MRPin('C');
    UpgradeCommitted := True;
    TraceUpgrade('commit.pinned');
    try
      CheckRetirement(FixedDirectory(''), True);
    except
      TraceUpgrade('retire.failed: ' + GetExceptionMessage);
      RaiseException(UpgradeText('Upgrade committed; cleanup paused. Keep the recovery files and retry with this installer.',
        '升级已提交，旧文件清理暂停。请保留恢复文件，使用本安装包重试。') + #13#10 + GetExceptionMessage);
    end;
    ClearManualPending;
    CommitManualRollback;
    if CheckedPath(FixedDirectory('') + '\' + MRWorkLeaf, True) then
      RaiseException(CustomMessage('VWManualRecoveryRequired'));
    if ServiceRestoreSelected then RecoverService;
    ReleaseUpgradeLock;
  end;
  if (CurStep = ssDone) and AppUpdate and not AppRestartAttempted and UpgradeVerified and
     MayLaunchInstalledApp and not ServiceRestoreFailed then begin
    AppRestartAttempted := True;
    if not ExecAsOriginalUser(ExpandConstant('{app}\VirusWiseLauncher.exe'), '',
        ExpandConstant('{app}'), SW_SHOWNORMAL, ewNoWait, LaunchCode) then
      MsgBox(UpgradeText('Update installed. Please reopen VirusWise manually.',
        '更新已安装，请手动重新打开 VirusWise。'), mbError, MB_OK);
  end;
end;

procedure DeinitializeSetup;
var ManifestOK, FilesOK: Boolean;
begin
  try
    if UpgradeApproved and not UpgradeCommitted then begin
      TraceUpgrade('rollback.begin');
      ManifestOK := MRManifestRestore;
      FilesOK := RestoreManualRollback;
      TraceUpgrade('rollback.result manifest=' + IntToStr(Ord(ManifestOK)) + ' files=' + IntToStr(Ord(FilesOK)));
      if ManifestOK and FilesOK then begin
        if MRState = mrRollingBack then CheckDirectories(False, True);
        ClearManualPending;
        if MRState = mrRollingBack then
          if not MRCleanWorkspace then MsgBox(CustomMessage('VWManualRecoveryRequired'), mbError, MB_OK);
        RecoverService;
      end
      else MsgBox(CustomMessage('VWManualRecoveryRequired'), mbError, MB_OK);
    end;
  except
    TraceUpgrade('rollback.failed: ' + GetExceptionMessage);
    MsgBox(CustomMessage('VWManualRecoveryRequired'), mbError, MB_OK);
  end;
  ReleaseUpgradeLock;
  TraceUpgrade('exit');
  if MRNewDirs <> nil then MRNewDirs.Free;
  if MRDirIDs <> nil then MRDirIDs.Free;
  if RetiredFiles <> nil then RetiredFiles.Free;
  if RetiredDirs <> nil then RetiredDirs.Free;
  if RetiredPins <> nil then RetiredPins.Free;
  if UpgradeAdditions <> nil then begin
    UpgradeAdditions.Free;
    UpgradeAdditions := nil;
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if UpgradeApproved and not MayLaunchInstalledApp then Result := 20
  else if ServiceRestoreFailed then Result := 21;
end;

const
  Manifest = '{#ManifestKey}';
  Services = 'SYSTEM\CurrentControlSet\Services';
  ProductService = 'VirusWiseActiveDefense';
  AttrDirectory = $10;
  AttrReparse = $400;
  AttrInvalid = $FFFFFFFF;

var
  UpgradeApproved: Boolean;
  PortableMode: Boolean;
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

function IsMachineMode: Boolean;
begin
  Result := IsAdminInstallMode;
end;

function IsUserMode: Boolean;
begin
  Result := IsInstalledMode and not IsMachineMode;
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

procedure InitializeWizard;
begin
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

procedure RequirePlainUnlockedFile(Path: String);
var
  H: THandle;
  Info: TFileInformation;
begin
  { No sharing; examine the object itself without traversing a leaf link. }
  H := WinOpenFile(Path, $80, 0, 0, 3, $00200000, 0);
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

procedure ValidateFile(RelativeName: String);
var
  Path, Expected: String;
begin
  if PortableMode then
    Path := ExpandConstant('{app}') + '\' + RelativeName
  else
    Path := FixedDirectory('') + '\' + RelativeName;
  if not CheckedPath(Path, False) then Exit;
  if not UpgradeApproved then
    RaiseException(FmtMessage(CustomMessage('VWUnknownExistingFile'), [Path]));
  RequirePlainUnlockedFile(Path);
  if not RegQueryStringValue(HKA, Manifest + '\Files', RelativeName, Expected) then
    RaiseException(FmtMessage(CustomMessage('VWUnownedFile'), [Path]));
  if CompareText(GetSHA256OfFile(Path), Expected) <> 0 then
    RaiseException(FmtMessage(CustomMessage('VWModifiedFile'), [Path]));
end;

procedure ValidateFolder(RelativeName: String);
begin
  if CheckedPath(FixedDirectory('') + '\' + RelativeName, True) then
    if not RegValueExists(HKA, Manifest + '\Dirs', RelativeName) then
      RaiseException(FmtMessage(CustomMessage('VWUnknownProgramSubdirectory'), [RelativeName]));
end;

#include GeneratedDir + "\payload-checks.iss"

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

{ No generic service command line or wrapper can be proven unrelated here.
  Only simple Windows-owned paths from the Windows system tree are admitted;
  unresolved/third-party paths and indirect system launchers are blockers. }
function SystemServicePath(Value: String; IsImage: Boolean): Boolean;
var
  Win, Prefix, Path, Rest, Leaf: String;
  P: Integer;
begin
  Result := False;
  Win := Lowercase(ExpandConstant('{win}'));
  Value := Lowercase(Trim(Value));
  if Value = '' then Exit;
  if Value[1] = '"' then begin
    Delete(Value, 1, 1);
    P := Pos('"', Value);
    if P < 2 then Exit;
    Path := Copy(Value, 1, P - 1);
    Rest := Trim(Copy(Value, P + 1, Length(Value)));
  end else begin
    P := Pos(' ', Value);
    if P = 0 then P := Length(Value) + 1;
    Path := Copy(Value, 1, P - 1);
    Rest := Trim(Copy(Value, P + 1, Length(Value)));
  end;
  if Pos('%systemroot%\', Path) = 1 then
    Path := Win + Copy(Path, 13, Length(Path))
  else if Pos('\systemroot\', Path) = 1 then
    Path := Win + Copy(Path, 12, Length(Path))
  else if Pos('system32\', Path) = 1 then
    Path := Win + '\' + Path;
  Prefix := Win + '\system32\';
  if Pos(Prefix, Path) <> 1 then Exit;
  Leaf := Copy(Path, Length(Prefix) + 1, Length(Path));
  if (Leaf = '') or (Pos('..', Leaf) > 0) or (Pos('/', Leaf) > 0) or
     (Pos(':', Leaf) > 0) or (Pos('%', Leaf) > 0) or (Pos('~', Leaf) > 0) then Exit;
  if Pos('\', Leaf) <> 0 then
    if (Pos('drivers\', Leaf) <> 1) or (ExtractFileExt(Leaf) <> '.sys') or
       (ExtractFileName(Leaf) <> Copy(Leaf, 9, Length(Leaf))) then Exit;
  if IsImage then begin
    if (Leaf = 'rundll32.exe') or (Leaf = 'cmd.exe') or (Leaf = 'powershell.exe') or
       (Leaf = 'regsvr32.exe') or (Leaf = 'wscript.exe') or (Leaf = 'cscript.exe') or
       (Leaf = 'mshta.exe') or (Leaf = 'dllhost.exe') then Exit;
    if Rest <> '' then begin
      if (Leaf <> 'svchost.exe') or (Pos('-k ', Rest) <> 1) then Exit;
      for P := 1 to Length(Rest) do
        if Pos(Rest[P], 'abcdefghijklmnopqrstuvwxyz0123456789 -_') = 0 then Exit;
    end;
  end else if (Rest <> '') or (ExtractFileExt(Leaf) <> '.dll') then Exit;
  Result := CheckedPath(Path, False);
end;

procedure CheckServiceReferences;
var
  Names, Values: TArrayOfString;
  Key, SubKey, Value: String;
  I, J: Integer;
  Kind: Cardinal;
begin
  CheckNamedService;
  if not RegGetSubkeyNames(HKLM, Services, Names) then
    RaiseException(CustomMessage('VWServiceListUnavailable'));
  for I := 0 to GetArrayLength(Names) - 1 do begin
    Key := Services + '\' + Names[I];
    if not RegQueryDWordValue(HKLM, Key, 'Type', Kind) then
      RaiseException(FmtMessage(CustomMessage('VWServiceTypeUnknown'), [Names[I]]));
    if not RegQueryStringValue(HKLM, Key, 'ImagePath', Value) then begin
      { Default image for kernel/file-system drivers; no inferred Win32 paths. }
      if ((Kind and 3) = 0) or RegValueExists(HKLM, Key, 'ImagePath') then
        RaiseException(FmtMessage(CustomMessage('VWServiceImageUnknown'), [Names[I]]));
      Value := 'system32\drivers\' + Names[I] + '.sys';
    end;
    if not SystemServicePath(Value, True) then
      RaiseException(FmtMessage(CustomMessage('VWServiceDependencyUnknown'), [Names[I]]));
    SubKey := Key + '\Parameters';
    if not RegGetValueNames(HKLM, Key, Values) then
      RaiseException(FmtMessage(CustomMessage('VWServiceConfigUnknown'), [Names[I]]));
    for J := 0 to GetArrayLength(Values) - 1 do
      if CompareText(Values[J], 'ServiceDll') = 0 then
        if not RegQueryStringValue(HKLM, Key, Values[J], Value) or not SystemServicePath(Value, False) then
          RaiseException(FmtMessage(CustomMessage('VWServiceDllUnknown'), [Names[I]]));
    if not RegGetSubkeyNames(HKLM, Key, Values) then
      RaiseException(FmtMessage(CustomMessage('VWServiceSubkeysUnknown'), [Names[I]]));
    for J := 0 to GetArrayLength(Values) - 1 do
      if CompareText(Values[J], 'Parameters') = 0 then begin
        if not RegGetValueNames(HKLM, SubKey, Values) then
          RaiseException(FmtMessage(CustomMessage('VWServiceParametersUnknown'), [Names[I]]));
        if RegValueExists(HKLM, SubKey, 'ServiceDll') then
          if not RegQueryStringValue(HKLM, SubKey, 'ServiceDll', Value) or not SystemServicePath(Value, False) then
            RaiseException(FmtMessage(CustomMessage('VWServiceDllUnknown'), [Names[I]]));
        Break;
      end;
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
        RequirePlainUnlockedFile(Base + '\_setup\' + Name);
      end;
    until not FindNext(Item);
  finally
    FindClose(Item);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Base, RecordedPath: String;
  Existing, CurrentExists: Boolean;
begin
  Result := '';
  UpgradeApproved := False;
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
    if Existing then begin
      if not RegQueryStringValue(HKA, Manifest, 'InstallPath', RecordedPath) or
         (CompareText(RecordedPath, Base) <> 0) then
        RaiseException(FmtMessage(CustomMessage('VWUnknownInstallation'), [Base]));
      if MsgBox(FmtMessage(CustomMessage('VWConfirmOverwrite'), [Base]),
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
        RaiseException(CustomMessage('VWOverwriteNotConfirmed'));
      UpgradeApproved := True;
      CheckServiceReferences;
    end else
      CheckNamedService;
    CurrentExists := CheckedPath(Base, True);
    if CurrentExists <> Existing then
      RaiseException(CustomMessage('VWDestinationChanged'));
    ValidateSetupFiles(Base, Existing);
    ValidatePayload;
    { Release blocker: the registry screen above is necessary, not proof that
      no SCM service can resolve or indirectly load the existing installation.
      Do not write into an existing deployment until service/ACL safety and
      in-place replacement have been validated. No command-line override. }
    if Existing then
      RaiseException(CustomMessage('VWInPlaceOverwriteBlocked'));
  except
    Result := GetExceptionMessage;
    UpgradeApproved := False;
  end;
end;

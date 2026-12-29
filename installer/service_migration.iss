{ Included in safety.iss, Inno 6 x86 Unicode (also for x64 install mode).
  Snapshot only the registration shape created by defense_control.install. }
const
  VWSBufferSize = 8192;
  VWSRead = $0005;
  VWSNoChange = $FFFFFFFF;
  VWSResetSeconds = 86400;
type
  TVWSFailureActions = record
    ResetPeriod, RebootPtr, CommandPtr, Count, ActionsPtr: Cardinal;
  end;
  TVWSStatus = record
    Kind, State, Accepted, WinExit, SpecificExit, Checkpoint, Hint: Cardinal;
  end;
  TVWSSnapshot = record
    Command, Policy: String;
    Mode, Delayed, State: Cardinal;
    Recovery: Boolean;
  end;
var
  VWSOld: TVWSSnapshot;
  VWSInspected, VWSChanged, VWSDeleted: Boolean;

function VWSQuery(H: THandle; Buffer, Capacity: Cardinal; var Needed: Cardinal): BOOL;
  external 'QueryServiceConfigW@advapi32.dll stdcall';
function VWSQuery2(H: THandle; Level, Buffer, Capacity: Cardinal; var Needed: Cardinal): BOOL;
  external 'QueryServiceConfig2W@advapi32.dll stdcall';
function VWSStatus(H: THandle; var Info: TVWSStatus): BOOL;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function VWSControl(H: THandle; Action: Cardinal; var Info: TVWSStatus): BOOL;
  external 'ControlService@advapi32.dll stdcall';
function VWSDelete(H: THandle): BOOL;
  external 'DeleteService@advapi32.dll stdcall';
function VWSCreate(M: THandle; Name, Display: String; Access, Kind, Mode, ErrorMode: Cardinal;
  Image: String; GroupPtr, TagPtr, Dependencies, Account, Password: Cardinal): THandle;
  external 'CreateServiceW@advapi32.dll stdcall';
function VWSChange(H: THandle; Kind, Mode, ErrorMode, Image, GroupPtr, TagPtr,
  Dependencies, Account, Password, Display: Cardinal): BOOL;
  external 'ChangeServiceConfigW@advapi32.dll stdcall';
function VWSChange2(H: THandle; Level: Cardinal; var Value: Cardinal): BOOL;
  external 'ChangeServiceConfig2W@advapi32.dll stdcall';
function VWSChangeRecovery(H: THandle; Level: Cardinal; var Value: TVWSFailureActions): BOOL;
  external 'ChangeServiceConfig2W@advapi32.dll stdcall';
procedure VWSStore(Address: Cardinal; var Value: Cardinal; Bytes: Cardinal);
  external 'RtlMoveMemory@kernel32.dll stdcall';
function VWSStart(H: THandle; Count, Arguments: Cardinal): BOOL;
  external 'StartServiceW@advapi32.dll stdcall';
function VWSAlloc(Flags, Bytes: Cardinal): Cardinal;
  external 'LocalAlloc@kernel32.dll stdcall';
function VWSFree(Address: Cardinal): Cardinal;
  external 'LocalFree@kernel32.dll stdcall';
procedure VWSCopy(var Value: Cardinal; Address, Bytes: Cardinal);
  external 'RtlMoveMemory@kernel32.dll stdcall';
function VWSWrite(Destination: Cardinal; Source: String; Capacity: Integer): Cardinal;
  external 'lstrcpynW@kernel32.dll stdcall';

procedure VWSError(Site: String; Code: Integer);
begin
  Log('[VW-UPGRADE] service.error site=' + Site + ' win32=' + IntToStr(Code));
  RaiseException(UpgradeText('VirusWise service migration failed. Windows error: ',
    'VirusWise 服务迁移失败，Windows 错误：') + IntToStr(Code));
end;

procedure VWSReject(Site: String);
begin
  Log('[VW-UPGRADE] service.reject site=' + Site);
  RaiseException(UpgradeText('Service identity, policy or state is unsupported or has changed.',
    '服务归属、策略或状态不受支持，或已发生变化。'));
end;

function VWSCommand: String;
var Exe: String;
begin
  Exe := AddBackslash(ExpandConstant('{app}')) + 'VirusWise.exe';
  if not IsMachineMode or not IsAdminInstallMode or (Pos('%', Exe) <> 0) or
     (Pos('"', Exe) <> 0) or not FileExists(Exe) or not VerifyMachineUpgradePath(Exe, True) then VWSReject('command.path');
  Result := '"' + Exe + '" --service';
end;

function VWSField(Buffer, Offset: Cardinal): Cardinal;
var Value: Cardinal;
begin
  VWSCopy(Value, Buffer + Offset, 4);
  Result := Value;
end;

function VWSText(Buffer, Offset: Cardinal): String;
var P, Ch: Cardinal;
begin
  Result := '';
  P := VWSField(Buffer, Offset);
  if P = 0 then Exit;
  if (P < Buffer) or ((P mod 2) <> 0) then VWSReject('text.pointer');
  while P <= Buffer + VWSBufferSize - 2 do begin
    Ch := 0;
    VWSCopy(Ch, P, 2);
    if Ch = 0 then Exit;
    Result := Result + Chr(Ch);
    P := P + 2;
  end;
  VWSReject('text.unterminated');
end;

procedure VWSCheckPolicy(Policy: String; Mode, Delayed: Cardinal);
var Prefix, S: String; I: Integer;
begin
  if (Mode < 2) or (Mode > 4) or (Delayed > 1) or ((Delayed <> 0) and (Mode <> 2)) then VWSReject('policy.mode');
  if Policy = '' then Exit;
  Prefix := 'VirusWise service policy v1; CLI=on';
  if Pos(Prefix, Policy) <> 1 then Prefix := 'VirusWise service policy v1; CLI=off';
  if Policy = Prefix then Exit;
  Prefix := Prefix + '; ProtectionDelaySeconds=';
  if (Pos(Prefix, Policy) <> 1) or (Mode <> 2) or (Delayed <> 0) then VWSReject('policy.format');
  S := Copy(Policy, Length(Prefix) + 1, Length(Policy));
  if (Length(S) < 1) or (Length(S) > 4) then VWSReject('policy.length');
  for I := 1 to Length(S) do if Pos(S[I], '0123456789') = 0 then VWSReject('policy.digit');
  if (S[1] = '0') or (StrToInt(S) > 3600) then VWSReject('policy.range');
end;

function VWSState(H: THandle): Cardinal;
var Info: TVWSStatus;
begin
  if not VWSStatus(H, Info) then VWSError('status.query', DLLGetLastError);
  if Info.Kind <> $10 then VWSReject('status.type');
  Result := Info.State;
end;

{ Match only the stock no-actions policy and defense_control._RECOVERY_ACTIONS.
  Never discard or replay a custom command, reboot action or third-party policy. }
function VWSReadRecovery(H: THandle; B: Cardinal): Boolean;
var Needed, A: Cardinal;
begin
  Result := False;
  if not VWSQuery2(H, 4, B, VWSBufferSize, Needed) then VWSError('recovery.flag', DLLGetLastError);
  if VWSField(B, 0) <> 0 then VWSReject('recovery.noncrash');
  if not VWSQuery2(H, 2, B, VWSBufferSize, Needed) then VWSError('recovery.query', DLLGetLastError);
  if (VWSText(B, 4) <> '') or (VWSText(B, 8) <> '') then VWSReject('recovery.custom');
  if (VWSField(B, 12) = 0) and (VWSField(B, 0) = 0) then Exit;
  A := VWSField(B, 16);
  if (VWSField(B, 0) <> VWSResetSeconds) or (VWSField(B, 12) <> 3) or
     (A < B + 20) or (A > B + VWSBufferSize - 24) then VWSReject('recovery.layout');
  if (VWSField(A, 0) <> 1) or (VWSField(A, 4) <> 10000) or
     (VWSField(A, 8) <> 1) or (VWSField(A, 12) <> 60000) or
     (VWSField(A, 16) <> 0) or (VWSField(A, 20) <> 0) then VWSReject('recovery.custom-actions');
  Result := True;
end;

procedure VWSReadSnapshot(H: THandle; var Snap: TVWSSnapshot);
var B, Needed: Cardinal;
begin
  B := VWSAlloc($40, VWSBufferSize);
  if B = 0 then VWSError('snapshot.alloc', 8);
  try
    if not VWSQuery(H, B, VWSBufferSize, Needed) then VWSError('snapshot.config', DLLGetLastError);
    Snap.Command := VWSCommand;
    { QUERY_SERVICE_CONFIGW, 32-bit pointers. Reject extra args and custom dependencies. }
    if (VWSField(B, 0) <> $10) or (VWSField(B, 8) <> 1) or (VWSText(B, 12) <> Snap.Command) or
       (VWSText(B, 16) <> '') or (VWSField(B, 20) <> 0) or (VWSText(B, 24) <> '') or
       (CompareText(VWSText(B, 28), 'LocalSystem') <> 0) or (VWSText(B, 32) <> ProductService) then VWSReject('snapshot.identity');
    Snap.Mode := VWSField(B, 4);
    if not VWSQuery2(H, 1, B, VWSBufferSize, Needed) then VWSError('snapshot.description', DLLGetLastError);
    Snap.Policy := VWSText(B, 0);
    if not VWSQuery2(H, 3, B, VWSBufferSize, Needed) then VWSError('snapshot.delay', DLLGetLastError);
    Snap.Delayed := VWSField(B, 0);
    VWSCheckPolicy(Snap.Policy, Snap.Mode, Snap.Delayed);
    Snap.Recovery := VWSReadRecovery(H, B);
    Snap.State := VWSState(H);
    if (Snap.State <> 1) and ((Snap.State <> 4) or (Snap.Mode = 4)) then VWSReject('snapshot.state actual=' + IntToStr(Snap.State));
  finally
    VWSFree(B);
  end;
end;

function VWSRecheck(H: THandle): Cardinal;
var Current: TVWSSnapshot;
begin
  VWSReadSnapshot(H, Current);
  if (Current.Command <> VWSOld.Command) or (Current.Policy <> VWSOld.Policy) or
     (Current.Recovery <> VWSOld.Recovery) or
     (Current.Mode <> VWSOld.Mode) or (Current.Delayed <> VWSOld.Delayed) then VWSReject('recheck.config');
  Result := Current.State;
end;

function InspectUpgradeService: Boolean;
var M, H: THandle; E: Integer;
begin
  Result := False;
  if VWSChanged or not IsMachineMode or WizardSilent then VWSReject('inspect.guard');
  VWSInspected := False;
  M := WinOpenSCM(0, 0, 1);
  if M = 0 then VWSError('inspect.manager', DLLGetLastError);
  try
    H := WinOpenService(M, ProductService, VWSRead);
    if H = 0 then begin
      E := DLLGetLastError;
      if E <> 1060 then VWSError('inspect.open', E);
      Exit;
    end;
    try
      VWSReadSnapshot(H, VWSOld);
      VWSInspected := True;
      Result := True;
    finally
      WinCloseService(H);
    end;
  finally
    WinCloseService(M);
  end;
end;

procedure VWSWait(H: THandle; Wanted, Pending: Cardinal);
var I: Integer; State: Cardinal;
begin
  for I := 1 to 300 do begin
    State := VWSState(H);
    if State = Wanted then Exit;
    if State <> Pending then VWSReject('wait.state wanted=' + IntToStr(Wanted) + ' actual=' + IntToStr(State));
    Sleep(100);
  end;
  VWSError('wait.timeout', 1460);
end;

procedure VWSWaitGone(M: THandle; Phase: String);
var I, E: Integer; H: THandle; SeenOpen, SeenPending: Boolean;
begin
  { DeleteService can return before the name disappears. Never control a
    reopened handle: the name could already belong to a different service. }
  SeenOpen := False;
  SeenPending := False;
  for I := 0 to 150 do begin
    H := WinOpenService(M, ProductService, VWSRead);
    if H <> 0 then begin
      WinCloseService(H);
      if not SeenOpen then Log('[VW-UPGRADE] service.wait phase=' + Phase + ' name=open');
      SeenOpen := True;
    end else begin
      E := DLLGetLastError;
      if E = 1060 then begin
        Log('[VW-UPGRADE] service.gone phase=' + Phase + ' retries=' + IntToStr(I));
        Exit;
      end;
      if E <> 1072 then VWSError(Phase + '.gone.open', E);
      if not SeenPending then Log('[VW-UPGRADE] service.wait phase=' + Phase + ' name=pending');
      SeenPending := True;
    end;
    if I < 150 then Sleep(100);
  end;
  VWSError(Phase + '.gone.timeout', 1460);
end;

{ Keep the service registration intact until exclusive inventory checks pass. }
procedure StopForUpgradeLock;
var M, H: THandle; Info: TVWSStatus;
begin
  if not VWSInspected or VWSChanged or (VWSOld.State <> 4) or UpgradeApproved or
     not IsMachineMode or WizardSilent then VWSReject('prestop.guard');
  M := WinOpenSCM(0, 0, 1);
  if M = 0 then VWSError('prestop.manager', DLLGetLastError);
  try
    H := WinOpenService(M, ProductService, $35);
    if H = 0 then VWSError('prestop.open', DLLGetLastError);
    try
      if VWSRecheck(H) <> 4 then VWSReject('prestop.state');
      if not VWSControl(H, 1, Info) then VWSError('prestop.stop', DLLGetLastError);
      VWSChanged := True;
      VWSWait(H, 1, 3);
      if VWSRecheck(H) <> 1 then VWSReject('prestop.stopped');
      Log('[VW-UPGRADE] service.stopped before exclusive lock');
    finally
      WinCloseService(H);
    end;
  finally
    WinCloseService(M);
  end;
end;

procedure RemoveUpgradeService;
var M, H: THandle; Info: TVWSStatus;
begin
  if not VWSInspected or VWSDeleted or not UpgradeApproved or (UpgradeLock = 0) then
    VWSReject('remove.guard');
  M := WinOpenSCM(0, 0, 3);
  if M = 0 then VWSError('remove.manager', DLLGetLastError);
  try
    H := WinOpenService(M, ProductService, $10035);
    if H = 0 then VWSError('remove.open', DLLGetLastError);
    try
      if not VWSChanged and (VWSRecheck(H) <> VWSOld.State) then VWSReject('remove.initial-state');
      if not VWSChanged and (VWSOld.State = 4) then begin
        if not VWSControl(H, 1, Info) then VWSError('remove.stop', DLLGetLastError);
        VWSChanged := True;
        VWSWait(H, 1, 3);
      end;
      if VWSRecheck(H) <> 1 then VWSReject('remove.stopped-state');
      if not VWSDelete(H) then VWSError('remove.delete', DLLGetLastError);
      VWSChanged := True;
      VWSDeleted := True;
    finally
      WinCloseService(H);
    end;
    VWSWaitGone(M, 'remove');
  finally
    WinCloseService(M);
  end;
end;

procedure VWSRestoreRecovery(H: THandle);
var Policy: TVWSFailureActions; A, Restart, FirstDelay, SecondDelay: Cardinal;
begin
  { Three SC_ACTIONs, zero-filled so the final repeated action is NONE. }
  A := VWSAlloc($40, 24);
  if A = 0 then VWSError('recovery.alloc', 8);
  try
    Restart := 1;
    FirstDelay := 10000;
    SecondDelay := 60000;
    VWSStore(A, Restart, 4);
    VWSStore(A + 4, FirstDelay, 4);
    VWSStore(A + 8, Restart, 4);
    VWSStore(A + 12, SecondDelay, 4);
    Policy.ResetPeriod := VWSResetSeconds;
    Policy.RebootPtr := 0;
    Policy.CommandPtr := 0;
    Policy.Count := 3;
    Policy.ActionsPtr := A;
    if not VWSChangeRecovery(H, 2, Policy) then VWSError('recovery.restore', DLLGetLastError);
  finally
    VWSFree(A);
  end;
end;

procedure VWSSetPolicy(H: THandle);
var P, Flag: Cardinal;
begin
  if VWSOld.Policy <> '' then begin
    P := VWSAlloc($40, 2 * (Length(VWSOld.Policy) + 1));
    if P = 0 then VWSError('restore.alloc', 8);
    try
      if VWSWrite(P, VWSOld.Policy, Length(VWSOld.Policy) + 1) = 0 then VWSReject('restore.copy-policy');
      if not VWSChange2(H, 1, P) then VWSError('restore.description', DLLGetLastError);
    finally
      VWSFree(P);
    end;
  end;
  if VWSOld.Recovery then VWSRestoreRecovery(H);
  if VWSOld.Mode <> 4 then
    if not VWSChange(H, VWSNoChange, VWSOld.Mode, VWSNoChange, 0, 0, 0, 0, 0, 0, 0) then
      VWSError('restore.mode', DLLGetLastError);
  if VWSOld.Delayed <> 0 then begin
    Flag := 1;
    if not VWSChange2(H, 3, Flag) then VWSError('restore.delay', DLLGetLastError);
  end;
end;

procedure VWSResumeAfterUpdate(H: THandle);
var Code: Integer; State: Cardinal;
begin
  { Rollback may run an older executable. Never pass it the new switch. }
  Code := 10;
  if UpgradeCommitted then begin
    if not Exec(ExpandConstant('{app}\VirusWise.exe'), '--resume-upgrade-defense',
        ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code) then Code := 12;
    Log('[VW-UPGRADE] service.handoff result=' + IntToStr(Code));
  end;
  if VWSState(H) = 2 then VWSWait(H, 4, 2);
  State := VWSRecheck(H);
  if (State = 1) and (Code <> 0) and (Code <> 11) then begin
    if not VWSStart(H, 0, 0) then VWSError('restore.start', DLLGetLastError);
  end;
  VWSWait(H, 4, 2);
  if (Code <> 0) and (Code <> 10) then
    MsgBox(UpgradeText('Service running. File protection is unconfirmed. Check Active Defense and the authorized allowlist.',
      '服务已运行，但未确认文件防御可暂停。请在主动防御页核对授权账户、白名单和自检结果。'), mbInformation, MB_OK);
end;

procedure RestoreUpgradeService;
var M, H: THandle; State: Cardinal;
begin
  if not VWSChanged then Exit;
  if not VWSInspected or (VWSCommand <> VWSOld.Command) then VWSReject('restore.guard');
  M := WinOpenSCM(0, 0, 3);
  if M = 0 then VWSError('restore.manager', DLLGetLastError);
  try
    if VWSDeleted then begin
      VWSWaitGone(M, 'restore');
      { Register disabled under LocalSystem; publish policy before enabling. }
      H := VWSCreate(M, ProductService, ProductService, $10017, $10, 4, 1,
        VWSOld.Command, 0, 0, 0, 0, 0);
      if H = 0 then VWSError('restore.create', DLLGetLastError);
    end else begin
      H := WinOpenService(M, ProductService, $15);
      if H = 0 then VWSError('restore.open', DLLGetLastError);
    end;
    try
      if VWSDeleted then begin
        try
          { A rollback still restores the exact previous policy. }
          if UpgradeCommitted then VWSOld.Recovery := True;
          VWSSetPolicy(H);
          if VWSRecheck(H) <> 1 then VWSReject('restore.created-state');
        except
          if not VWSDelete(H) then VWSError('restore.cleanup', DLLGetLastError);
          RaiseException(GetExceptionMessage);
        end;
        VWSDeleted := False;
      end;
      if VWSState(H) = 3 then VWSWait(H, 1, 3);
      if VWSState(H) = 2 then VWSWait(H, 4, 2);
      State := VWSRecheck(H);
      if (VWSOld.State = 4) and (State = 1) then begin
        { The packaged service takes a shared application lease at startup. }
        ReleaseUpgradeLock;
        Log('[VW-UPGRADE] service.restart after unlock');
        VWSResumeAfterUpdate(H);
      end;
      if VWSRecheck(H) <> VWSOld.State then VWSReject('restore.final-state');
      VWSChanged := False;
      VWSInspected := False;
    finally
      WinCloseService(H);
    end;
  finally
    WinCloseService(M);
  end;
end;

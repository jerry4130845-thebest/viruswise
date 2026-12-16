{ Only changed payloads move to numbered .old files before extraction.
  Identical files stay in place. Inno's own uninstall metadata must remain
  in place for the engine, so that small subset still uses copy snapshots.
  Recovery uses only names from the compiled inventory, never journal paths. }

const
  MRWorkLeaf = '.viruswise-manual-rollback';
  MRAnchor = 'RollbackJournalV2';
  MRIndexLeaf = '\inventory.v2';
  MRReadOnly = $00000001;
  MRMoveReplaceExisting = $00000001;

type
  TMRState = (mrIdle, mrRecording, mrRollingBack, mrCommitted);
  TMREntry = record
    Target, Backup, Digest, IncomingDigest: String;
    Armed, RestoreAllowed, Reused: Boolean;
  end;

var
  MRState: TMRState;
  MRReuseCount, MRReplaceCount, MRAddCount: Integer;
  MRBase, MRWork: String;
  MREntries: array of TMREntry;
  MRTargetOrder: TStringList;
  MRJournalHash: String;
  MRNewDirs, MRDirIDs: TStringList;

function MRCopyNew(Source, Dest: String; FailIfExists: BOOL): BOOL;
  external 'CopyFileW@kernel32.dll stdcall';
function MRMove(Source, Dest: String; Flags: Cardinal): BOOL;
  external 'MoveFileExW@kernel32.dll stdcall';
function MRCompareOrdinal(Left: String; LeftLength: Integer; Right: String;
  RightLength: Integer; IgnoreCase: BOOL): Integer;
  external 'CompareStringOrdinal@kernel32.dll stdcall';

function MRSamePath(Left, Right: String): Boolean;
begin
  Result := MRCompareOrdinal(Left, Length(Left), Right, Length(Right), True) = 2;
end;

procedure MRRaiseWinError(Action, Path: String; Error: Cardinal);
begin
  RaiseException('Manual rollback: ' + Action + ': ' + Path +
    ' (Windows error ' + IntToStr(Error) + ')');
end;

{ Reject DOS/Win32 aliases (including NTFS streams and short names). The
  caller still supplies the exact paths from its verified payload allowlist. }
procedure MRCheckPathSyntax(Path: String);
var
  I, Start, Dot, J: Integer;
  Part, Stem: String;
begin
  if (Length(Path) < 4) or (Pos(Uppercase(Copy(Path, 1, 1)), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') = 0) or
     (Copy(Path, 2, 2) <> ':\') then
    RaiseException('Manual rollback: not a drive-qualified path: ' + Path);
  Start := 4;
  for I := 4 to Length(Path) + 1 do begin
    if (I = Length(Path) + 1) or (Copy(Path, I, 1) = '\') then begin
      Part := Copy(Path, Start, I - Start);
      if (Part = '') or (Trim(Part) <> Part) or
         (Copy(Part, Length(Part), 1) = '.') then
        RaiseException('Manual rollback: noncanonical path: ' + Path);
      for J := 1 to Length(Part) do
        if (Ord(Part[J]) < 32) or (Pos(Part[J], '/:*?"<>|~') > 0) then
          RaiseException('Manual rollback: invalid path character: ' + Path);
      Dot := Pos('.', Part);
      Stem := Uppercase(Part);
      if Dot > 0 then Stem := Uppercase(Trim(Copy(Part, 1, Dot - 1)));
      if (Stem = 'CON') or (Stem = 'PRN') or (Stem = 'AUX') or (Stem = 'NUL') or
         (Stem = 'CONIN$') or (Stem = 'CONOUT$') or
         ((Length(Stem) = 4) and ((Copy(Stem, 1, 3) = 'COM') or
           (Copy(Stem, 1, 3) = 'LPT'))) then
        RaiseException('Manual rollback: reserved device name: ' + Path);
      Start := I + 1;
    end;
  end;
end;

procedure MRCheckTarget(Path: String);
var
  Rel, First: String;
  Sep: Integer;
begin
  MRCheckPathSyntax(Path);
  if not MRSamePath(Copy(Path, 1, Length(MRBase) + 1), MRBase + '\') then
    RaiseException('Manual rollback: target outside installation: ' + Path);
  Rel := Copy(Path, Length(MRBase) + 2, Length(Path));
  Sep := Pos('\', Rel);
  if Sep = 0 then First := Rel
  else First := Copy(Rel, 1, Sep - 1);
  if MRSamePath(First, MRWorkLeaf) or MRSamePath(First, '.viruswise-update.lock') then
    RaiseException('Manual rollback: reserved target: ' + Path);
end;

procedure MRRequireProtected(Path: String);
begin
  if IsMachineMode then
    if not VerifyMachineUpgradePath(Path, True) then
      RaiseException('Manual rollback: cannot verify protected path: ' + Path);
end;

{ A missing parent is legal only for a file addition under an explicitly
  planned directory. Climb to a real, protected ancestor; never create here. }
procedure MRRequireParent(Base, Path: String; AllowPlanned: Boolean);
var Parent, Name: String;
begin
  Parent := ExtractFileDir(Path);
  while not CheckedPath(Parent, True) do begin
    Name := Copy(Parent, Length(Base) + 2, Length(Parent));
    if not AllowPlanned or (MRNewDirs = nil) or
       not MRSamePath(Parent, Base + '\' + Name) or (MRNewDirs.IndexOf(Name) < 0) then
      RaiseException('Missing unplanned parent: ' + Parent);
    Parent := ExtractFileDir(Parent);
  end;
  MRRequireProtected(Parent);
end;

procedure PrepareManualRollback(Base: String);
var
  Work: String;
begin
  if MRState <> mrIdle then
    RaiseException('Manual rollback: previous journal not closed');
  MRCheckPathSyntax(Base);
  if not CheckedPath(Base, True) then
    RaiseException('Manual rollback: installation directory missing: ' + Base);
  MRRequireProtected(Base);
  Work := Base + '\' + MRWorkLeaf;
  { CreateDir must create a new directory. Never adopt or purge a stale one. }
  if not CreateDir(Work) then
    RaiseException('Manual rollback: could not create a fresh workspace: ' + Work);
  MRBase := Base;
  MRWork := Work;
  MRState := mrRecording;
  MRTargetOrder := TStringList.Create;
  if not CheckedPath(MRWork, True) then
    RaiseException('Manual rollback: workspace missing: ' + MRWork);
  MRRequireProtected(MRWork);
end;

{ Keep journal numbers in Windows ordinal order, not TStringList's locale
  order. Never reorder the journal itself: backup names and undo depend on it. }
function MRFindTarget(Path: String; var Slot: Integer): Integer;
var
  Hi, Mid, I, C: Integer;
  Target: String;
begin
  Slot := 0;
  Hi := MRTargetOrder.Count;
  if Hi <> GetArrayLength(MREntries) then
    RaiseException('Manual rollback: incomplete journal index');
  while Slot < Hi do begin
    Mid := Slot + (Hi - Slot) div 2;
    I := StrToInt(MRTargetOrder[Mid]);
    Target := MREntries[I].Target;
    C := MRCompareOrdinal(Target, Length(Target), Path, Length(Path), True);
    if C = 0 then MRRaiseWinError('cannot compare target', Path, DLLGetLastError);
    if C = 2 then begin
      Result := I;
      Exit;
    end;
    if C = 1 then Slot := Mid + 1 else Hi := Mid;
  end;
  Result := -1;
end;

procedure MRTrackOverwrite(Path, OldDigest: String; CheckSnapshot: Boolean);
var
  I, N, Slot: Integer;
  A: Cardinal;
  Backup, Digest: String;
begin
  if MRState <> mrRecording then
    RaiseException('Manual rollback: no open journal');
  MRCheckTarget(Path);
  I := MRFindTarget(Path, Slot);
  if I >= 0 then begin
    if not MREntries[I].Armed then
      RaiseException('Manual rollback: earlier backup did not complete: ' + Path);
    Exit; { do not replace the original snapshot on a repeated callback }
  end;
  if not CheckedPath(MRWork, True) then
    RaiseException('Manual rollback: workspace missing: ' + MRWork);
  MRRequireProtected(MRWork);
  MRRequireParent(MRBase, Path, CheckSnapshot and (OldDigest = ''));
  N := GetArrayLength(MREntries);
  if CheckedPath(Path, False) then begin
    MRRequireProtected(Path);
    RequirePlainUnlockedFile(Path);
    A := WinAttributes(Path);
    if (A = AttrInvalid) or ((A and (MRReadOnly or AttrDirectory or AttrReparse)) <> 0) then
      RaiseException('Manual rollback: expected a writable payload file: ' + Path);
    Digest := GetSHA256OfFile(Path);
    if Length(Digest) <> 64 then
      RaiseException('Manual rollback: cannot hash old file: ' + Path);
    if CheckSnapshot and (CompareText(Digest, OldDigest) <> 0) then
      RaiseException('Manual rollback: file no longer matches the snapshot: ' + Path);
    Backup := MRWork + '\' + IntToStr(N) + '.old';
    if CheckedPath(Backup, False) then
      RaiseException('Manual rollback: unexpected backup path: ' + Backup);
  end else begin
    if CheckSnapshot and (OldDigest <> '') then
      RaiseException('Manual rollback: old snapshot file disappeared: ' + Path);
    Backup := '';
    Digest := '';
  end;

  SetArrayLength(MREntries, N + 1);
  MREntries[N].Target := Path;
  MREntries[N].Backup := Backup;
  MREntries[N].Digest := Digest;
  MREntries[N].Armed := False;
  MRTargetOrder.Insert(Slot, IntToStr(N));
  if (Backup <> '') and not CheckSnapshot then begin
    if not MRCopyNew(Path, Backup, True) then
      MRRaiseWinError('cannot copy old file', Path, DLLGetLastError);
    if not CheckedPath(Backup, False) then
      RaiseException('Manual rollback: backup missing: ' + Backup);
    MRRequireProtected(Backup);
    RequirePlainUnlockedFile(Backup);
    if CompareText(GetSHA256OfFile(Backup), Digest) <> 0 then
      RaiseException('Manual rollback: backup digest mismatch: ' + Backup);
  end;
  MREntries[N].Armed := True;
  { Native uninstall metadata has no per-file Setup callback. Payload does. }
  MREntries[N].RestoreAllowed := not CheckSnapshot;
end;

procedure TrackOverwrite(Path: String);
begin
  MRTrackOverwrite(Path, '', False);
end;

procedure MRAuthorizePayloadWrite(Path, ExpectedDigest: String; IsAddition: Boolean);
var I, J, Slot: Integer;
begin
  MRCheckTarget(Path);
  MRRequireParent(MRBase, Path, False);
  if (MRState <> mrRecording) or (Length(ExpectedDigest) <> 64) then
    RaiseException('Manual rollback: invalid new file declaration: ' + Path);
  for J := 1 to Length(ExpectedDigest) do
    if Pos(ExpectedDigest[J], '0123456789abcdefABCDEF') = 0 then
      RaiseException('Manual rollback: invalid expected digest: ' + Path);
  I := MRFindTarget(Path, Slot);
  if I >= 0 then begin
    if not MREntries[I].Armed or (IsAddition <> (MREntries[I].Backup = '')) then
      RaiseException('Manual rollback: original state was not verified: ' + Path);
    if CheckedPath(Path, False) = IsAddition then
      RaiseException('Manual rollback: payload existence changed: ' + Path);
    if (MREntries[I].IncomingDigest <> '') and
       (CompareText(MREntries[I].IncomingDigest, ExpectedDigest) <> 0) then
      RaiseException('Manual rollback: conflicting expected digest: ' + Path);
    if (MRJournalHash = '') or (MREntries[I].IncomingDigest = '') or
       MREntries[I].RestoreAllowed or MREntries[I].Reused then
      RaiseException('Missing journal or duplicate payload write: ' + Path);
    if not IsAddition then begin
      MRRequireProtected(MRWork);
      MRRequireProtected(Path);
      RequireWritableManagedFile(Path);
      { ValidateFile just checked this file against the registered old hash.
        onlyifdoesntexist skips it; final verification still hashes it again. }
      if CompareText(MREntries[I].Digest, ExpectedDigest) = 0 then begin
        MREntries[I].Reused := True;
        MRReuseCount := MRReuseCount + 1;
        Exit;
      end;
      if not MRMove(Path, MREntries[I].Backup, 8) then
        MRRaiseWinError('cannot rename old file', Path, DLLGetLastError);
      MREntries[I].RestoreAllowed := True;
      RequirePlainUnlockedFile(MREntries[I].Backup);
      if CompareText(GetSHA256OfFile(MREntries[I].Backup), MREntries[I].Digest) <> 0 then
        RaiseException('Moved file digest changed: ' + Path);
      MRReplaceCount := MRReplaceCount + 1;
    end else begin
      MREntries[I].RestoreAllowed := True;
      MRAddCount := MRAddCount + 1;
    end;
    Exit;
  end;
  RaiseException('Manual rollback: missing new file journal entry: ' + Path);
end;

procedure MRRestoreEntry(I: Integer);
var
  Path, Backup: String;
  Exists: Boolean;
  Flags: Cardinal;
begin
  Path := MREntries[I].Target;
  Backup := MREntries[I].Backup;
  MRCheckTarget(Path);
  MRRequireProtected(MRWork);
  MRRequireParent(MRBase, Path, Backup = '');
  Exists := CheckedPath(Path, False);
  if Exists then begin
    MRRequireProtected(Path);
    RequirePlainUnlockedFile(Path);
  end;
  if Backup = '' then begin
    if Exists then begin
      if (MREntries[I].IncomingDigest = '') or
         (CompareText(GetSHA256OfFile(Path), MREntries[I].IncomingDigest) <> 0) then
        RaiseException('Manual rollback: new file does not match the incoming payload: ' + Path);
      if not DeleteFile(Path) then
        RaiseException('Manual rollback: cannot delete new file: ' + Path);
    end;
    Exit;
  end;

  { If Setup never reached this file, keep its original object and metadata. }
  if Exists then
    if CompareText(GetSHA256OfFile(Path), MREntries[I].Digest) = 0 then Exit;

  if Exists and (MREntries[I].IncomingDigest <> '') then
    if CompareText(GetSHA256OfFile(Path), MREntries[I].IncomingDigest) <> 0 then
      RaiseException('Unexpected file at rollback target: ' + Path);
  if not CheckedPath(Backup, False) then
    RaiseException('Manual rollback: backup missing: ' + Backup);
  MRRequireProtected(Backup);
  RequirePlainUnlockedFile(Backup);
  if CompareText(GetSHA256OfFile(Backup), MREntries[I].Digest) <> 0 then
    RaiseException('Manual rollback: backup digest mismatch: ' + Backup);
  if not CheckedPath(ExtractFileDir(Path), True) then
    RaiseException('Manual rollback: old file directory missing: ' + Path);
  Flags := 0;
  if Exists then Flags := MRMoveReplaceExisting;
  { Same-volume rename only: no copy fallback, delayed rename or reboot. }
  if not MRMove(Backup, Path, Flags or 8) then
    MRRaiseWinError('cannot restore ' + Path + ' from', Backup, DLLGetLastError);
  if CompareText(GetSHA256OfFile(Path), MREntries[I].Digest) <> 0 then
    RaiseException('Restored digest mismatch: ' + Path);
end;

{ Only recording uses the index. Recovery and cleanup retries walk the journal. }
procedure MRCloseIndex;
begin
  if MRTargetOrder <> nil then begin
    MRTargetOrder.Free;
    MRTargetOrder := nil;
  end;
end;

function MRCleanWorkspace: Boolean;
var
  I: Integer;
  Backup: String;
begin
  Result := False;
  try
    if not CheckedPath(MRWork, True) then
      RaiseException('Manual rollback: workspace missing: ' + MRWork);
    for I := 0 to GetArrayLength(MREntries) - 1 do begin
      Backup := MREntries[I].Backup;
      if Backup <> '' then
        if CheckedPath(Backup, False) then begin
          RequirePlainUnlockedFile(Backup);
          MRRequireProtected(Backup);
          if CompareText(GetSHA256OfFile(Backup), MREntries[I].Digest) <> 0 then
            RaiseException('Refusing to delete unexpected backup: ' + Backup);
          if not DeleteFile(Backup) then
            RaiseException('Manual rollback: cannot delete backup: ' + Backup);
        end;
    end;
    if MRJournalHash <> '' then begin
      Backup := MRWork + MRIndexLeaf;
      RequirePlainUnlockedFile(Backup);
      if CompareText(GetSHA256OfFile(Backup), MRJournalHash) <> 0 then
        RaiseException('Changed rollback journal');
      if not DeleteFile(Backup) then RaiseException('Cannot clear journal');
      if not RegDeleteValue(HKA, Manifest, MRAnchor) then
        RaiseException('Cannot clear rollback registration');
      MRJournalHash := '';
    end;
    { Remove only the empty directory we created. Never delete recursively. }
    if not RemoveDir(MRWork) then
      RaiseException('Manual rollback: cannot remove workspace: ' + MRWork);
    MRBase := '';
    MRWork := '';
    SetArrayLength(MREntries, 0);
    MRState := mrIdle;
    Result := True;
  except
    Log(GetExceptionMessage);
  end;
end;

function RestoreManualRollback: Boolean;
var
  I: Integer;
begin
  Result := True;
  if (MRState = mrIdle) or (MRState = mrCommitted) then Exit;
  MRState := mrRollingBack;
  MRCloseIndex;
  for I := GetArrayLength(MREntries) - 1 downto 0 do
    if MREntries[I].Armed and MREntries[I].RestoreAllowed then begin
      try
        MRRestoreEntry(I);
        MREntries[I].Armed := False;
      except
        Result := False;
        Log('Manual rollback failed for ' + MREntries[I].Target +
          ' (backup: ' + MREntries[I].Backup + '): ' + GetExceptionMessage);
      end;
    end;
  if not Result then Log('Manual rollback incomplete; leaving workspace for inspection: ' + MRWork);
end;

procedure CommitManualRollback;
begin
  if MRState = mrIdle then Exit;
  if MRState = mrRollingBack then
    RaiseException('Manual rollback: cannot commit after a restore attempt');
  { Commit is irreversible before cleanup. Cleanup errors cannot turn a
    successful install into a rollback with only part of its journal left. }
  MRState := mrCommitted;
  MRCloseIndex;
  if not MRCleanWorkspace then
    Log('Manual rollback committed; could not clean workspace: ' + MRWork);
end;

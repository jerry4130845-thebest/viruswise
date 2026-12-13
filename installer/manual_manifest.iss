// Only for the existing managed deployment, after the caller checks the full
// inventory under the upgrade lock. Keep the lock through any rollback.
const
  MRManifestFilesKey = Manifest + '\Files';

type
  TMRManifestEntry = record
    Name: String;
    OldHash: String;
    NewHash: String;
    IsAddition: Boolean;
    Attempted: Boolean;
  end;

var
  MRManifestEntries: array of TMRManifestEntry;
  MRManifestPrepared, MRManifestWriteBlocked: Boolean;

procedure MRManifestRequireLock;
begin
  if not UpgradeApproved or (UpgradeLock = 0) then
    RaiseException('Managed manifest access requires approval and the upgrade lock');
end;

function MRManifestValidHash(Hash: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  if Length(Hash) <> 64 then Exit;
  for I := 1 to 64 do
    if Pos(Hash[I], '0123456789abcdefABCDEF') = 0 then Exit;
  Result := True;
end;

function MRManifestRead(Name: String): String;
begin
  if not RegQueryStringValue(HKA, MRManifestFilesKey, Name, Result) then
    RaiseException('Manifest value is missing or not a readable string: ' + Name);
  if not MRManifestValidHash(Result) then
    RaiseException('Manifest value is not a 64-digit hex digest: ' + Name);
end;

function MRManifestFind(Name: String; Count: Integer): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to Count - 1 do
    if CompareText(MRManifestEntries[I].Name, Name) = 0 then begin
      Result := I;
      Exit;
    end;
end;

function MRManifestValuePresent(Name: String): Boolean;
var
  Values: TArrayOfString;
  I: Integer;
begin
  // A failed enumeration (including a missing key) is unknown, not absent.
  if not RegGetValueNames(HKA, MRManifestFilesKey, Values) then
    RaiseException('Cannot enumerate manifest values');
  Result := True;
  for I := 0 to GetArrayLength(Values) - 1 do
    if CompareText(Values[I], Name) = 0 then Exit;
  Result := False;
end;

procedure MRManifestRequireAbsent(Name: String);
begin
  if MRManifestValuePresent(Name) then
    RaiseException('Manifest addition already exists: ' + Name);
end;

// Names is the full target list. Additions is its caller-verified subset
// of new relative file names; nil means there are no additions.
function MRManifestPrepareWithAdditions(Names, Additions: TStringList): Boolean;
var
  I, EntryIndex: Integer;
  Name: String;
begin
  Result := False;
  if MRManifestPrepared then begin
    Log('MRManifestPrepare: previous snapshot is still active');
    Exit;
  end;
  try
    MRManifestRequireLock;
    if Names = nil then RaiseException('Manifest name list is missing');
    SetArrayLength(MRManifestEntries, Names.Count);
    for I := 0 to Names.Count - 1 do begin
      Name := Names[I];
      if (Name = '') or (Pos(#0, Name) <> 0) then
        RaiseException('Invalid manifest value name');
      if MRManifestFind(Name, I) >= 0 then
        RaiseException('Duplicate manifest value name: ' + Name);
      MRManifestEntries[I].Name := Name;
    end;
    if Additions <> nil then
      for I := 0 to Additions.Count - 1 do begin
        Name := Additions[I];
        EntryIndex := MRManifestFind(Name, Names.Count);
        if EntryIndex < 0 then
          RaiseException('Addition is not in the manifest name list: ' + Name);
        if MRManifestEntries[EntryIndex].IsAddition then
          RaiseException('Duplicate manifest addition: ' + Name);
        MRManifestEntries[EntryIndex].IsAddition := True;
      end;
    for I := 0 to Names.Count - 1 do begin
      Name := MRManifestEntries[I].Name;
      if MRManifestEntries[I].IsAddition then
        MRManifestRequireAbsent(Name)
      else
        MRManifestEntries[I].OldHash := MRManifestRead(Name);
    end;
    MRManifestWriteBlocked := False;
    MRManifestPrepared := True;
    Result := True;
  except
    SetArrayLength(MRManifestEntries, 0);
    Log('MRManifestPrepare: ' + GetExceptionMessage);
  end;
end;

function MRManifestPrepare(Names: TStringList): Boolean;
begin
  Result := MRManifestPrepareWithAdditions(Names, nil);
end;

function MRManifestRequireCurrent(Name: String): String;
var I: Integer;
begin
  MRManifestRequireLock;
  if not MRManifestPrepared or MRManifestWriteBlocked then
    RaiseException('No writable manifest snapshot');
  I := MRManifestFind(Name, GetArrayLength(MRManifestEntries));
  if I < 0 then RaiseException('Value is not in the prepared manifest snapshot');
  Name := MRManifestEntries[I].Name;
  Result := MRManifestEntries[I].OldHash;
  if MRManifestEntries[I].IsAddition then MRManifestRequireAbsent(Name)
  else if MRManifestRead(Name) <> Result then
    RaiseException('Current digest differs from the prepared digest: ' + Name);
end;

function MRManifestSet(Name, NewHash: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  try
    MRManifestRequireLock;
    if not MRManifestPrepared or MRManifestWriteBlocked then
      RaiseException('No writable manifest snapshot');
    if (Name = '') or (Pos(#0, Name) <> 0) then
      RaiseException('Invalid manifest value name');
    I := MRManifestFind(Name, GetArrayLength(MRManifestEntries));
    if I < 0 then RaiseException('Value is not in the prepared manifest snapshot');
    if MRManifestEntries[I].Attempted then
      RaiseException('Manifest value already has a write attempt');
    if not MRManifestValidHash(NewHash) then
      RaiseException('New digest is not 64-digit hex');

    Name := MRManifestEntries[I].Name;
    if MRManifestEntries[I].IsAddition then
      MRManifestRequireAbsent(Name)
    else if MRManifestRead(Name) <> MRManifestEntries[I].OldHash then
      RaiseException('Current digest differs from the prepared digest');

    // The write can fail or raise after being attempted. Record it before I/O.
    MRManifestEntries[I].NewHash := NewHash;
    MRManifestEntries[I].Attempted := True;
    if not RegWriteStringValue(HKA, MRManifestFilesKey, Name, NewHash) then
      RaiseException('Registry write failed');
    if MRManifestRead(Name) <> NewHash then
      RaiseException('Written digest did not verify');
    Result := True;
  except
    MRManifestWriteBlocked := True;
    Log('MRManifestSet [' + Name + ']: ' + GetExceptionMessage);
  end;
end;

function MRManifestRestore: Boolean;
var
  I: Integer;
  Name, Current: String;
begin
  Result := True;
  if not MRManifestPrepared then Exit;
  MRManifestWriteBlocked := True;
  try
    MRManifestRequireLock;
  except
    Log('MRManifestRestore: ' + GetExceptionMessage);
    Result := False;
    Exit;
  end;

  for I := GetArrayLength(MRManifestEntries) - 1 downto 0 do
    if MRManifestEntries[I].Attempted then begin
      Name := MRManifestEntries[I].Name;
      try
        if MRManifestEntries[I].IsAddition then begin
          if MRManifestValuePresent(Name) then begin
            if MRManifestRead(Name) <> MRManifestEntries[I].NewHash then
              RaiseException('Current digest does not match the attempted addition');
            if not RegDeleteValue(HKA, MRManifestFilesKey, Name) then
              RaiseException('Registry addition removal failed');
            if MRManifestValuePresent(Name) then
              RaiseException('Removal of manifest addition did not verify');
          end;
        end else begin
          Current := MRManifestRead(Name);
          if Current <> MRManifestEntries[I].OldHash then begin
            // Do not recreate missing values or overwrite a third-party change.
            if Current <> MRManifestEntries[I].NewHash then
              RaiseException('Current digest is neither the saved nor attempted digest');
            if not RegWriteStringValue(HKA, MRManifestFilesKey, Name,
              MRManifestEntries[I].OldHash) then
              RaiseException('Registry restore write failed');
            if MRManifestRead(Name) <> MRManifestEntries[I].OldHash then
              RaiseException('Restored digest did not verify');
          end;
        end;
        MRManifestEntries[I].Attempted := False;
      except
        Log('MRManifestRestore [' + Name + ']: ' + GetExceptionMessage);
        Result := False;
      end;
    end;

  // Preserve failed entries for retry; do not replay verified restorations.
  if Result then begin
    SetArrayLength(MRManifestEntries, 0);
    MRManifestPrepared := False;
    MRManifestWriteBlocked := False;
  end;
end;

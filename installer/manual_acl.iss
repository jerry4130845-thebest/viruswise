{ task-36: include once inside [Code], before callers. Inno Setup 6 (32-bit
  Setup process, including 64-bit install mode), Unicode, Windows 10+.
  Native pointers, handles and SIZE_T in these DLL declarations are 32-bit.

  VerifyMachineUpgradePath is a read-only test of an EXISTING object. Call
  with True for the application root, all existing managed directories, and
  every actual file/directory to be written, renamed or deleted. Each call
  checks its path from the volume root; non-terminal ancestors (or a terminal
  with ManagedNode=False) can allow creation of unrelated siblings, but not
  deletion of children or mutation of their own metadata. Never use False for
  an app-managed object. Supply canonical absolute drive-letter paths in the
  same filesystem view as the writer. The caller supplies coverage, expected
  types and any other upgrade gates, and aborts on False before any writes.

  Does not predict inheritance for absent objects, authenticate payloads,
  prove quiescence, check other namespaces (e.g. registry), or hold locks after
  the check. Recheck close to the write; exclude concurrent trusted writers
  and deployments where old, already-granted untrusted handles may exist. }

const
  VWAclPathCapacity = 264; { MAX_PATH plus extended path prefix }
  VWAclTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
  VWAclAncestorMutation = $500D0150;
  VWAclManagedMutation = $500D0156;
  { Complement of FILE_ALL_ACCESS | GENERIC_READ/WRITE/EXECUTE/ALL. }
  VWAclUnsupportedAccess = $0FE0FE00;

type
  TVWAclFileInfo = record
    Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh: Cardinal;
    WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow: Cardinal;
  end;
  TVWAclPathBuffer = record
    Chars: array[0..263] of Word;
  end;
  TVWAclSizeInfo = record
    AceCount, BytesInUse, BytesFree: Cardinal;
  end;
  TVWAclAcePrefix = record
    AceType, AceFlags: Byte;
    AceSize: Word;
    Mask: Cardinal;
    SidRevision, SidSubAuthorityCount: Byte;
    SidAuthority: array[0..5] of Byte;
  end;

function VWAclCreateFile(Name: String; Access, Share, Security, Disposition,
  Flags, TemplateFile: Cardinal): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function VWAclCloseHandle(Handle: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';
function VWAclFileType(Handle: THandle): Cardinal;
  external 'GetFileType@kernel32.dll stdcall';
function VWAclDriveType(Root: String): Cardinal;
  external 'GetDriveTypeW@kernel32.dll stdcall';
function VWAclFileInfo(Handle: THandle; var Info: TVWAclFileInfo): BOOL;
  external 'GetFileInformationByHandle@kernel32.dll stdcall';
function VWAclVolumeInfo(Handle: THandle; VolumeName, NameLength: Cardinal;
  var Serial, MaxComponent, Flags: Cardinal; FsName, FsNameLength: Cardinal): BOOL;
  external 'GetVolumeInformationByHandleW@kernel32.dll stdcall';
function VWAclFinalPath(Handle: THandle; var Name: TVWAclPathBuffer;
  Capacity, Flags: Cardinal): Cardinal;
  external 'GetFinalPathNameByHandleW@kernel32.dll stdcall';
function VWAclCompareOrdinal(Left: String; LeftCount: Integer;
  Right: String; RightCount: Integer; IgnoreCase: BOOL): Integer;
  external 'CompareStringOrdinal@kernel32.dll stdcall';
function VWAclSecurityInfo(Handle: THandle; ObjectType, Requested: Cardinal;
  var Owner: Cardinal; Group: Cardinal; var Dacl: Cardinal; Sacl: Cardinal;
  var Descriptor: Cardinal): Cardinal;
  external 'GetSecurityInfo@advapi32.dll stdcall';
function VWAclValidAcl(Dacl: Cardinal): BOOL;
  external 'IsValidAcl@advapi32.dll stdcall';
function VWAclAclInfo(Dacl: Cardinal; var Info: TVWAclSizeInfo;
  Size, InfoClass: Cardinal): BOOL;
  external 'GetAclInformation@advapi32.dll stdcall';
function VWAclGetAce(Dacl, Index: Cardinal; var Ace: Cardinal): BOOL;
  external 'GetAce@advapi32.dll stdcall';
function VWAclReadAce(Process: THandle; Address: Cardinal; var Prefix: TVWAclAcePrefix;
  Bytes: Cardinal; var BytesRead: Cardinal): BOOL;
  external 'ReadProcessMemory@kernel32.dll stdcall';
function VWAclValidSid(Sid: Cardinal): BOOL;
  external 'IsValidSid@advapi32.dll stdcall';
function VWAclWellKnownSid(Sid, WellKnownType: Cardinal): BOOL;
  external 'IsWellKnownSid@advapi32.dll stdcall';
function VWAclEqualSid(First, Second: Cardinal): BOOL;
  external 'EqualSid@advapi32.dll stdcall';
function VWAclParseSid(Text: String; var Sid: Cardinal): BOOL;
  external 'ConvertStringSidToSidW@advapi32.dll stdcall';
function VWAclLocalFree(Address: Cardinal): Cardinal;
  external 'LocalFree@kernel32.dll stdcall';

function VWAclTrusted(Sid, InstallerSid: Cardinal): Boolean;
begin
  { Well-known SID types: LocalSystem = 22; BUILTIN Administrators = 26. }
  Result := VWAclWellKnownSid(Sid, 22) or VWAclWellKnownSid(Sid, 26) or
    VWAclEqualSid(Sid, InstallerSid);
end;

function VWAclVerifyDacl(Dacl, InstallerSid, Mutation: Cardinal): Boolean;
var
  Info: TVWAclSizeInfo;
  Prefix: TVWAclAcePrefix;
  I, Ace, Offset, BytesRead, AceSid: Cardinal;
begin
  Result := False;
  if not VWAclValidAcl(Dacl) then Exit;
  { AclSizeInformation = 2. Validate accounting and ACE/SID lengths before
    reading them. A simple ACE starts with 8 bytes, followed by its SID. }
  if not VWAclAclInfo(Dacl, Info, 12, 2) then Exit;
  if (Info.BytesInUse < 8) or (Info.BytesInUse > 65535) then Exit;
  Offset := 8;
  I := 0;
  while I < Info.AceCount do begin
    if Info.BytesInUse - Offset < 16 then Exit;
    if not VWAclGetAce(Dacl, I, Ace) then Exit;
    if Ace <> Dacl + Offset then Exit;
    if not VWAclReadAce(THandle(-1), Ace, Prefix, 16, BytesRead) then Exit;
    if BytesRead <> 16 then Exit;
    if (Prefix.AceSize < 16) or (Prefix.AceSize > Info.BytesInUse - Offset) then Exit;
    { Only basic allow/deny ACEs, including for inherit-only entries. }
    if (Prefix.AceType > 1) or ((Prefix.AceFlags and $E0) <> 0) then Exit;
    if ((Prefix.AceFlags and $0C) <> 0) and ((Prefix.AceFlags and $03) = 0) then Exit;
    if (Prefix.Mask and VWAclUnsupportedAccess) <> 0 then Exit;
    if (Prefix.SidRevision <> 1) or (Prefix.SidSubAuthorityCount > 15) then Exit;
    if Prefix.AceSize <> 16 + 4 * Prefix.SidSubAuthorityCount then Exit;
    AceSid := Ace + 8;
    if not VWAclValidSid(AceSid) then Exit;
    { Ignore deny ACEs for the safety proof; never subtract a denial from
      a write grant. INHERIT_ONLY does not grant access to this object. }
    if (Prefix.AceType = 0) and ((Prefix.AceFlags and $08) = 0) and
      ((Prefix.Mask and Mutation) <> 0) then
      if not VWAclTrusted(AceSid, InstallerSid) then Exit;
    Offset := Offset + Prefix.AceSize;
    I := I + 1;
  end;
  Result := Offset = Info.BytesInUse;
end;

function VWAclMatchesOpenedPath(Handle: THandle; Expected: String): Boolean;
var
  Buffer: TVWAclPathBuffer;
  Actual: String;
  Count: Cardinal;
  I: Integer;
begin
  Result := False;
  { FILE_NAME_NORMALIZED | VOLUME_NAME_DOS. Reject aliases and redirectors,
    including SUBST to another drive or a non-root object. }
  Count := VWAclFinalPath(Handle, Buffer, VWAclPathCapacity, 0);
  if (Count = 0) or (Count >= VWAclPathCapacity) then Exit;
  if Count <> Cardinal(Length(Expected)) then Exit;
  Actual := '';
  for I := 0 to Integer(Count) - 1 do
    Actual := Actual + Chr(Buffer.Chars[I]);
  Result := VWAclCompareOrdinal(Actual, Integer(Count), Expected,
    Length(Expected), True) = 2;
end;

function VWAclVerifyNode(Path: String; NeedDirectory, IsVolumeRoot, Managed: Boolean;
  InstallerSid: Cardinal): Boolean;
var
  Handle: THandle;
  Info: TVWAclFileInfo;
  Owner, Dacl, Descriptor, Mutation, Serial, MaxComponent, VolumeFlags: Cardinal;
  NativePath: String;
begin
  Result := False;
  NativePath := '\\?\' + Path;
  { READ_CONTROL | FILE_READ_ATTRIBUTES, all sharing, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT. }
  Handle := VWAclCreateFile(NativePath, $00020080, 7, 0, 3, $02200000, 0);
  if Handle = THandle(-1) then Exit;
  try
    if VWAclFileType(Handle) <> 1 then Exit; { FILE_TYPE_DISK }
    if not VWAclFileInfo(Handle, Info) then Exit;
    if (Info.Attributes and $440) <> 0 then Exit; { REPARSE_POINT | DEVICE }
    if (Info.Attributes and $10) = 0 then begin
      if NeedDirectory or (Info.Links <> 1) then Exit;
    end;
    if not VWAclMatchesOpenedPath(Handle, NativePath) then Exit;
    if IsVolumeRoot then begin
      if not VWAclVolumeInfo(Handle, 0, 0, Serial, MaxComponent, VolumeFlags, 0, 0) then Exit;
      if (VolumeFlags and $08) = 0 then Exit; { FILE_PERSISTENT_ACLS }
    end;
    Mutation := VWAclAncestorMutation;
    if Managed then Mutation := VWAclManagedMutation;
    Descriptor := 0;
    try
      { SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION. }
      if VWAclSecurityInfo(Handle, 1, 5, Owner, 0, Dacl, 0, Descriptor) <> 0 then Exit;
      if (Descriptor = 0) or (Owner = 0) or (Dacl = 0) then Exit;
      if not VWAclValidSid(Owner) then Exit;
      if not VWAclTrusted(Owner, InstallerSid) then Exit;
      Result := VWAclVerifyDacl(Dacl, InstallerSid, Mutation);
    finally
      if Descriptor <> 0 then VWAclLocalFree(Descriptor);
    end;
  finally
    VWAclCloseHandle(Handle);
  end;
end;

function VWAclReservedComponent(Name: String): Boolean;
var
  Dot: Integer;
  S: String;
begin
  { The enhanced-path open must not treat a Win32 DOS device name as an
    ordinary file that the caller might then open through a device alias. }
  Dot := Pos('.', Name);
  if Dot <> 0 then Name := Copy(Name, 1, Dot - 1);
  S := Uppercase(Trim(Name));
  Result := (S = 'CON') or (S = 'PRN') or (S = 'AUX') or (S = 'NUL') or
    (S = 'CONIN$') or (S = 'CONOUT$');
  if Length(S) <> 4 then Exit;
  if (Copy(S, 1, 3) <> 'COM') and (Copy(S, 1, 3) <> 'LPT') then Exit;
  Result := (Pos(S[4], '0123456789') <> 0) or (Ord(S[4]) = $00B9) or
    (Ord(S[4]) = $00B2) or (Ord(S[4]) = $00B3);
end;

function VWAclValidPath(Path: String): Boolean;
var
  I, Start: Integer;
  C: Char;
begin
  Result := False;
  if (Length(Path) < 3) or (Length(Path) >= 260) then Exit;
  C := Path[1];
  if not (((C >= 'A') and (C <= 'Z')) or ((C >= 'a') and (C <= 'z'))) then Exit;
  if Copy(Path, 2, 2) <> ':\' then Exit;
  if Length(Path) = 3 then begin
    Result := True;
    Exit;
  end;
  Start := 4;
  for I := 4 to Length(Path) do begin
    C := Path[I];
    if (Ord(C) < 32) or (Pos(C, '/:"<>|?*') <> 0) then Exit;
    if C = '\' then begin
      if I = Start then Exit;
      if (Path[I - 1] = '.') or (Path[I - 1] = ' ') then Exit;
      if VWAclReservedComponent(Copy(Path, Start, I - Start)) then Exit;
      Start := I + 1;
    end;
  end;
  C := Path[Length(Path)];
  if (C = '\') or (C = '.') or (C = ' ') then Exit;
  Result := not VWAclReservedComponent(Copy(Path, Start, Length(Path) - Start + 1));
end;

function VerifyMachineUpgradePath(Path: String; ManagedNode: Boolean): Boolean;
var
  Root: String;
  InstallerSid: Cardinal;
  I: Integer;
begin
  Result := False;
  try
    if not VWAclValidPath(Path) then Exit;
    Root := Copy(Path, 1, 3);
    if VWAclDriveType(Root) <> 3 then Exit; { DRIVE_FIXED }
    InstallerSid := 0;
    try
      if not VWAclParseSid(VWAclTrustedInstaller, InstallerSid) then Exit;
      if InstallerSid = 0 then Exit;
      if not VWAclVerifyNode(Root, True, True, ManagedNode and (Path = Root),
        InstallerSid) then Exit;
      if Path <> Root then begin
        { Top-down: reject each reparse point before opening any descendant. }
        for I := 4 to Length(Path) do
          if Path[I] = '\' then
            if not VWAclVerifyNode(Copy(Path, 1, I - 1), True, False, False,
              InstallerSid) then Exit;
        if not VWAclVerifyNode(Path, not ManagedNode, False, ManagedNode,
          InstallerSid) then Exit;
      end;
      Result := True;
    finally
      if InstallerSid <> 0 then VWAclLocalFree(InstallerSid);
    end;
  except
    Result := False;
  end;
end;

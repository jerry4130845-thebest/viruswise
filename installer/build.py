"""Compile a local offline setup from a trusted, already built x64 onedir."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
MANIFEST = r"Software\VirusWise\OfflineSetup\80F161EE-6735-43D7-B559-316A090B8477"

VERSION_PATTERN = r"[0-9]{1,10}(?:\.[0-9]{1,10}){2}"
CHANNELS = ("stable", "preview")
# RT_RCDATA and a project-specific identifier; keep in sync with viruswise.spec.
RELEASE_RESOURCE_TYPE = 10
RELEASE_RESOURCE_ID = 29871
RELEASE_PATTERN = re.compile(rf"VirusWiseRelease/1 ({VERSION_PATTERN}) ({'|'.join(CHANNELS)})\n".encode("ascii"))


def checked(path, *, directory):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not expected(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or (not directory and info.st_nlink != 1)
    ):
        raise ValueError(f"Not a plain {'directory' if directory else 'file'}: {path}")
    return path


def checked_chain(path, *, directory):
    path = path.absolute()
    for parent in reversed(path.parents):
        checked(parent, directory=True)
    return checked(path, directory=directory)


def internal_files(directory):
    checked(directory, directory=True)
    for entry in sorted(directory.iterdir()):
        if not re.fullmatch(r"[A-Za-z0-9_.@+ -]+", entry.name) or entry.name.endswith((".", " ")):
            raise ValueError(f"Unsupported payload name: {entry}")
        if PureWindowsPath(entry.name).is_reserved():
            raise ValueError(f"Reserved Windows payload name: {entry}")
        if stat.S_ISDIR(entry.lstat().st_mode):
            yield from internal_files(entry)
        else:
            yield checked(entry, directory=False)


def sha256(path):
    with path.open("rb") as source:
        digest = hashlib.sha256()
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_source(path):
    value = str(path)
    if any(char in value for char in '{}"\r\n'):
        raise ValueError(f"Unsupported compiler path: {value}")
    return value


def put(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")


def checked_x64_exe(path, *, subsystem):
    path = checked(path, directory=False)
    with path.open("rb") as source:
        header = source.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            raise ValueError(f"{path.name} is not a Windows PE image")
        offset = int.from_bytes(header[60:64], "little")
        if offset < 64:
            raise ValueError(f"{path.name} has an invalid PE header offset")
        source.seek(offset)
        coff = source.read(24)
        optional = source.read(70)
        if (len(coff) != 24 or coff[:6] != b"PE\x00\x00\x64\x86"
                or int.from_bytes(coff[20:22], "little") < 70
                or len(optional) != 70 or optional[:2] != b"\x0b\x02"):
            raise ValueError(f"{path.name} is not an x64 Windows PE image")
        if int.from_bytes(optional[68:70], "little") != subsystem:
            expected = "GUI" if subsystem == 2 else "console"
            raise ValueError(f"{path.name} must use the Windows {expected} subsystem")
    return path


def release_identity(path):
    """Read the release resource from a Windows PE without executing it."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, restype, argtypes in (
        ("LoadLibraryExW", wintypes.HMODULE, (wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD)),
        ("FindResourceExW", wintypes.HRSRC, (wintypes.HMODULE, ctypes.c_void_p, ctypes.c_void_p, wintypes.WORD)),
        ("SizeofResource", wintypes.DWORD, (wintypes.HMODULE, wintypes.HRSRC)),
        ("LoadResource", wintypes.HGLOBAL, (wintypes.HMODULE, wintypes.HRSRC)),
        ("LockResource", ctypes.c_void_p, (wintypes.HGLOBAL,)),
        ("FreeLibrary", wintypes.BOOL, (wintypes.HMODULE,)),
    ):
        func = getattr(kernel, name)
        func.restype, func.argtypes = restype, argtypes

    # LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE
    module = kernel.LoadLibraryExW(str(path.absolute()), None, 0x40 | 0x20)
    if not module:
        raise OSError(f"Cannot read PE resources from {path.name}: {ctypes.WinError(ctypes.get_last_error())}")
    try:
        resource = kernel.FindResourceExW(module, RELEASE_RESOURCE_TYPE, RELEASE_RESOURCE_ID, 0)
        if not resource:
            raise ValueError(f"{path.name} has no built-in release identity; rebuild the onedir with viruswise.spec")
        size = kernel.SizeofResource(module, resource)
        loaded = kernel.LoadResource(module, resource) if 0 < size <= 64 else None
        address = kernel.LockResource(loaded) if loaded else None
        identity = RELEASE_PATTERN.fullmatch(ctypes.string_at(address, size)) if address else None
        if not identity:
            raise ValueError(f"{path.name} has a malformed built-in release identity")
        return identity[1].decode("ascii"), identity[2].decode("ascii")
    finally:
        kernel.FreeLibrary(module)


def generate(generated, onedir, expected_identity):
    license_file = checked(HERE.parent / "LICENSE", directory=False)
    # Compile the same copies whose PE headers, identities, and hashes we verify.
    executables = []
    for name, subsystem in (("VirusWise.exe", 3), ("VirusWiseLauncher.exe", 2)):
        source = checked(onedir / name, directory=False)
        staged = generated / name
        shutil.copyfile(source, staged)
        actual = release_identity(checked_x64_exe(staged, subsystem=subsystem))
        if actual != expected_identity:
            raise ValueError(f"{name} was built as {actual[0]} ({actual[1]}), "
                             f"expected {expected_identity[0]} ({expected_identity[1]})")
        executables.append((staged, (name,)))
    internal = list(internal_files(onedir / "_internal"))
    if not internal:
        raise ValueError("The onedir _internal tree is empty")
    payload = executables + [(p, p.relative_to(onedir).parts) for p in internal]
    lock = generated / ".viruswise-update.lock"
    lock.write_bytes(b"")
    payload += [(license_file, ("LICENSE",)), (lock, (lock.name,))]

    files, registry = [], []
    manual = ["procedure ProcessUpgradePayload(Base: String; Phase: Integer);", "begin"]
    checks = ["procedure ValidatePayload;", "begin"]
    incoming = {}
    dirs, seen = set(), set()
    for source, parts in payload:
        item = "\\".join(parts)
        if item.lower() in seen:
            raise ValueError(f"Case-insensitive destination collision: {item}")
        seen.add(item.lower())
        incoming[item.lower()] = sha256(source)
        parent = "\\".join(parts[:-1])
        dest = "{app}" + ("\\" + parent if parent else "")
        for stop in range(1, len(parts)):
            dirs.add("\\".join(parts[:stop]))
        # The upgrade journal vacates destinations before Inno starts copying.
        # Fresh and portable installations keep their original path checks.
        entry = (f'Source: "{safe_source(source)}"; DestDir: "{dest}"; '
                 f'DestName: "{parts[-1]}"; Flags: ignoreversion')
        if parts == (lock.name,):
            files.append(entry + ' onlyifdoesntexist')
        else:
            files.append(entry + f"; Check: not IsManualOverwrite; BeforeInstall: ValidateFile('{item}')")
            files.append(entry + ' onlyifdoesntexist; Check: CanCopyUpgradePayload')
            manual.append(f"  UpgradeEntry(Base, '{item}', '{incoming[item.lower()]}', Phase);")
        registry.append(
            f'Root: HKA; Subkey: "{MANIFEST}\\Files"; ValueType: string; '
            f'ValueName: "{item}"; ValueData: "{sha256(source)}"; '
            'Flags: uninsdeletevalue uninsdeletekeyifempty; Check: IsFreshInstalledMode'
        )
    for directory in sorted(dirs):
        checks.append(f"  ValidateFolder('{directory}');")
        registry.append(
            f'Root: HKA; Subkey: "{MANIFEST}\\Dirs"; ValueType: string; '
            f'ValueName: "{directory}"; ValueData: "1"; Flags: uninsdeletevalue uninsdeletekeyifempty; Check: IsFreshInstalledMode'
        )
    checks.extend(f"  ValidateFile('{chr(92).join(parts)}');" for _, parts in payload)
    marker_name = "viruswise-installed.marker"
    for mode, marker_bytes in (
        ("User", b"VirusWise Setup"),
        ("Machine", b"VirusWise Machine Setup"),
        ("Portable", b"VirusWise Portable"),
    ):
        marker = generated / f"marker-{mode.lower()}.bin"
        marker.write_bytes(marker_bytes)
        entry = (f'Source: "{safe_source(marker)}"; DestDir: "{{app}}"; '
                 f'DestName: "{marker_name}"; Flags: ignoreversion')
        files.append(entry + f"; Check: Is{mode}Mode and not IsManualOverwrite; BeforeInstall: ValidateFile('{marker_name}')")
        if mode != "Portable":
            files.append(entry + f' onlyifdoesntexist; Check: Is{mode}Mode and CanCopyUpgradePayload')
            manual.append(f"  if Is{mode}Mode then UpgradeEntry(Base, '{marker_name}', '{sha256(marker)}', Phase);")
            registry.append(
                f'Root: HKA; Subkey: "{MANIFEST}\\Files"; ValueType: string; '
                f'ValueName: "{marker_name}"; ValueData: "{sha256(marker)}"; '
                f'Flags: uninsdeletevalue uninsdeletekeyifempty; Check: IsFresh{mode}Mode'
            )
    checks.extend([f"  ValidateFile('{marker_name}');", "end;"])
    # Last file entry: verify while Inno can still fail the install, not in ssPostInstall.
    finalizer = generated / "viruswise-manual-finalize.bin"
    finalizer.write_bytes(b"VirusWise upgrade finalizer\n")
    files.append(f'Source: "{safe_source(finalizer)}"; DestDir: "{{tmp}}"; '
                 'Flags: deleteafterinstall; Check: IsManualOverwrite; AfterInstall: VerifyManualOverwrite')
    put(generated / "payload-files.iss", files)
    put(generated / "payload-registry.iss", registry)
    put(generated / "payload-checks.iss", checks)
    put(generated / "payload-verify.iss", [*manual, "end;"])
    inventory = ["procedure FillIncomingInventory(Files, Dirs: TStringList);", "begin"]
    inventory.extend(f"  Files.Add('{path}');" for path in sorted(seen | {marker_name.lower()}))
    inventory.extend(f"  Dirs.Add('{path.lower()}');" for path in sorted(dirs))
    inventory.extend(["end;", "procedure FillRollbackDigests(Hashes: TStringList);", "begin"])
    for name in sorted(seen | {marker_name.lower()}):
        if name == lock.name:
            continue
        if name == marker_name:
            for mode in ("Machine", "User"):
                digest = sha256(generated / f"marker-{mode.lower()}.bin")
                inventory.append(f"  if Is{mode}Mode then Hashes.Add('{digest}');")
        else:
            inventory.append(f"  Hashes.Add('{incoming[name]}');")
    put(generated / "payload-inventory.iss", [*inventory, "end;"])
    license_text = license_file.read_text(encoding="utf-8")
    for language in ("en", "zh-CN"):
        notes = (HERE / f"notes.{language}.txt").read_text(encoding="utf-8-sig")
        put(generated / f"terms.{language}.txt", [notes.rstrip("\n"), "", license_text])
    return actual


def publish_candidate(staged, destination):
    staged = checked(staged, directory=False)
    with staged.open("rb") as stream:
        header = stream.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            raise ValueError("ISCC output is not a Windows executable")
        offset = int.from_bytes(header[60:64], "little")
        if offset < 64:
            raise ValueError("ISCC output has an invalid PE header offset")
        stream.seek(offset)
        if stream.read(6) not in (b"PE\x00\x00\x4c\x01", b"PE\x00\x00\x64\x86"):
            raise ValueError("ISCC output is not an x86 or x64 Windows executable")
    digest = sha256(staged)
    try:
        checked(destination, directory=False)
    except FileNotFoundError:
        pass
    staged.replace(destination)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--onedir", type=Path, required=True)
    parser.add_argument("--version", required=True, help="Expected numeric version of the built payload")
    parser.add_argument("--channel", choices=CHANNELS, required=True, help="Expected channel of the built payload")
    parser.add_argument("--iscc", type=Path, required=True, help="Installed Inno Setup 6 ISCC.exe")
    parser.add_argument("--chinese-messages", type=Path, required=True, help="Trusted Inno ChineseSimplified.isl")
    parser.add_argument("--syntax-only", action="store_true", help="Use ISCC /O- without publishing any EXE")
    args = parser.parse_args()
    if not re.fullmatch(VERSION_PATTERN, args.version):
        parser.error("--version must be a three-component numeric version (e.g. 1.2.3)")
    try:
        compiler = checked_chain(args.iscc, directory=False)
        chinese = checked_chain(args.chinese_messages, directory=False)
        onedir = checked_chain(args.onedir, directory=True)
        with tempfile.TemporaryDirectory(prefix=".build-", dir=HERE) as temp:
            generated = Path(temp)
            version, channel = generate(generated, onedir, (args.version, args.channel))
            suffix = "_preview" if channel == "preview" else ""
            output_name = f"viruswise_installer_v{version}{suffix}"
            # Give Inno an explicit encoding for Chinese text in both includes.
            for source_name in ("VirusWise.iss", "safety.iss", "manual_acl.iss", "manual_rollback.iss", "manual_manifest.iss",
                                "service_migration.iss"):
                text = (HERE / source_name).read_text(encoding="utf-8-sig")
                put(generated / source_name, [text.rstrip("\n")])
            wrapper = generated / "compile.iss"
            put(wrapper, [
                f'#define AppVersion "{version}"',
                f'#define AppChannel "{channel}"',
                f'#define InstallerOutputName "{output_name}"',
                f'#define GeneratedDir "{safe_source(generated)}"',
                f'#define ChineseMessages "{safe_source(chinese)}"',
                f'#define ManifestKey "{MANIFEST}"',
                f'#define SafetyInclude "{safe_source(generated / "safety.iss")}"',
                f'#include "{safe_source(generated / "VirusWise.iss")}"',
            ])
            if args.syntax_only:
                subprocess.run([str(compiler), "/O-", str(wrapper)], check=True, cwd=HERE)
                print("Installer source check passed; no installer was written or published.")
                return
            subprocess.run([str(compiler), str(wrapper)], check=True, cwd=HERE)
            filename = f"{output_name}.exe"
            destination = HERE / filename
            digest = publish_candidate(generated / "out" / filename, destination)
        print(f"Installer: {destination}\nSHA-256: {digest}")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Build failed: {exc}\n")


if __name__ == "__main__":
    main()

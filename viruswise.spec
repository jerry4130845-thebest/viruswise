# 文件作用：打包配置：告诉 PyInstaller 如何生成 VirusWise Windows 程序。

"""Windows onedir build; never collect the user's runtime data directories."""
import ast
import json
import re
from pathlib import Path

from PyInstaller.config import CONF
from PyInstaller.utils.hooks import collect_data_files, copy_metadata

ROOT = Path(SPECPATH).resolve()
ENTRYPOINT = ROOT / "main.py"

UPDATER_SIZE = 12925800
UPDATER_SHA256 = "157b7aa148b124020b5c23be27484fb2aecca5cc4af077b9cc1515d4447f97d8"


tree = ast.parse((ROOT / "ui" / "theme.py").read_text(encoding="utf-8"))
theme = next(
    ast.literal_eval(node.value)
    for node in tree.body
    if isinstance(node, ast.Assign)
    and any(isinstance(target, ast.Name) and target.id == "WARM_YELLOW_THEME_JSON"
            for target in node.targets)
)
json.loads(theme)
static_dir = Path(CONF["workpath"]) / "viruswise-static"
static_dir.mkdir(parents=True, exist_ok=True)
theme_file = static_dir / "warm_yellow.json"
theme_file.write_text(theme, encoding="utf-8")


version_tree = ast.parse((ROOT / "versions.py").read_text(encoding="utf-8"))
version = next(
    ast.literal_eval(node.value)
    for node in version_tree.body
    if isinstance(node, ast.Assign)
    and any(isinstance(target, ast.Name) and target.id == "CURRENT_VERSION"
            for target in node.targets)
)
if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12}){2}", version):
    raise SystemExit("CURRENT_VERSION must be a three-component version.")
manifest = static_dir / "viruswise-release.json"
manifest.write_text(json.dumps({"version": version, "protocol": 2}), encoding="utf-8")
updater_pin = static_dir / "viruswise-updater-pin.json"
if not 0 < UPDATER_SIZE <= 512 * 1024**2 or not re.fullmatch(r"[0-9a-f]{64}", UPDATER_SHA256):
    raise SystemExit("The independently published updater.zip needs an exact size and SHA-256 pin.")
updater_pin.write_text(json.dumps({"size": UPDATER_SIZE, "sha256": UPDATER_SHA256}), encoding="utf-8")



datas = [(str(theme_file), "resources"), (str(manifest), "."), (str(updater_pin), ".")]
datas += collect_data_files("win10toast", includes=["data/python.ico"])
datas += copy_metadata("win10toast")
hiddenimports = [
    "cli", "core.active_defense", "core.defense_control", "core.diagnostics",
    "core.scanning", "core.whitelist_recording", "core.notifier",
    "ui.app", "ui.theme", "servicemanager", "win32serviceutil", "win32service",
    "win32event", "win32api", "win32security", "win32process", "win32gui",
    "win32evtlog", "win32evtlogutil", "win32timezone", "ntsecuritycon",
    "pythoncom", "pywintypes", "win32com.client", "psutil", "psutil._psutil_windows",
    "tkinter", "customtkinter", "PIL.Image", "PIL.ImageTk", "requests",
    "win10toast", "pkg_resources",
]

a = Analysis(
    [str(ENTRYPOINT)],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="VirusWise",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    uac_admin=False,

    contents_directory="_internal",
)
# Independent native-messaging console bootloader, with its own script and PYZ.
# Both executables use the same onedir runtime layout and distribution root.
browser_host = Analysis(
    [str(ROOT / "browser_host_bootstrap.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
browser_pyz = PYZ(browser_host.pure)
browser_exe = EXE(
    browser_pyz,
    browser_host.scripts,
    [],
    exclude_binaries=True,
    name="VirusWiseBrowserHost",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    uac_admin=False,
    contents_directory="_internal",
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    browser_exe,
    browser_host.binaries,
    browser_host.datas,
    strip=False,
    upx=False,
    name="VirusWise",
)

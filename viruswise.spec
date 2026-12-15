"""Local Windows x64 onedir candidate; never collect application user data."""
import ast
import re
import sysconfig
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, copy_metadata

ROOT = Path(SPECPATH).resolve()
if sysconfig.get_platform() != 'win-amd64':
    raise SystemExit('Build the Windows candidate with installed x64 Windows Python.')
version_tree = ast.parse((ROOT / 'versions.py').read_text(encoding='utf-8'))


def release_constant(name):
    values = [node.value for node in version_tree.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    if len(values) != 1 or not isinstance(values[0], ast.Constant) or not isinstance(values[0].value, str):
        raise SystemExit(f'{name} must be declared once as a string literal in versions.py.')
    return values[0].value


version = release_constant('CURRENT_VERSION')
channel = release_constant('CURRENT_CHANNEL')
if not re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,10}){2}', version):
    raise SystemExit('CURRENT_VERSION must be a three-component version (up to 10 digits per component).')
if channel not in ('stable', 'preview'):
    raise SystemExit('CURRENT_CHANNEL must be stable or preview.')

# The resource lives inside both EXEs, not in a relabelable onedir sidecar.
# Keep format/type/name in sync with installer/build.py. Include the identity
# in the work filename so a channel/version change also invalidates EXE caching.
identity = Path(workpath) / f'viruswise-release-v1-{version}-{channel}.bin'
identity.write_bytes(f'VirusWiseRelease/1 {version} {channel}\n'.encode('ascii'))
release_resources = [f'{identity},10,29871,0']

# Collect only dependency resources. No update pin, protocol-2 release manifest,
# browser host EXE, or local configuration/data goes in this manual candidate.
datas = collect_data_files('nicegui') + copy_metadata('nicegui')
datas += collect_data_files('webview', subdir='lib') + collect_data_files('webview', subdir='js')
datas += collect_data_files('pythonnet', subdir='runtime')
datas += collect_data_files('win10toast', includes=['data/python.ico']) + copy_metadata('win10toast')
hiddenimports = [
    'servicemanager', 'win32serviceutil', 'win32service', 'win32event', 'win32api',
    'win32security', 'win32process', 'win32gui', 'win32evtlog', 'win32evtlogutil',
    'win32timezone', 'ntsecuritycon', 'pythoncom', 'pywintypes', 'win32com.client',
    'psutil._psutil_windows', 'pkg_resources', 'webview.platforms.winforms',
    'webview.platforms.edgechromium', 'clr', 'clr_loader',
    'uvicorn.loops.asyncio', 'uvicorn.protocols.http.h11_impl',
    'uvicorn.protocols.websockets.websockets_impl', 'uvicorn.lifespan.on',
]

# Windows uses pywebview's WinForms/WebView2 backend. Don't let optional
# bindings installed on a build machine change the shipped runtime.
qt_excludes = ['PyQt5', 'PyQt6', 'PySide2', 'PySide6']
launcher_source = str(ROOT / 'viruswise_launcher.py')

analysis = Analysis(
    [str(ROOT / 'main.py')],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[launcher_source],
    excludes=['browser_host_bootstrap', *qt_excludes],
    noarchive=False,
)
pyz = PYZ(analysis.pure)
exe = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name='VirusWise',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    # Keep stdout/stderr and waiting semantics for shells and redirected CLI.
    # Hide only a console owned by the app (e.g. Explorer double-click).
    console=True,
    hide_console='hide-early',
    uac_admin=False,
    resources=release_resources,
    contents_directory='_internal',
)
launcher_analysis = Analysis([launcher_source], pathex=[str(ROOT)], excludes=qt_excludes)
launcher_exe = EXE(
    PYZ(launcher_analysis.pure),
    launcher_analysis.scripts,
    [],
    exclude_binaries=True,
    name='VirusWiseLauncher',
    debug=False,
    strip=False,
    upx=False,
    console=False,
    uac_admin=False,
    resources=release_resources,
    contents_directory='_internal',
)
coll = COLLECT(
    exe,
    analysis.binaries,
    analysis.datas,
    launcher_exe,
    launcher_analysis.binaries,
    launcher_analysis.datas,
    strip=False,
    upx=False,
    name=f'VirusWise-{version}-{channel}-windows-x64-local-candidate',
)

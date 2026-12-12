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
version = next(ast.literal_eval(node.value) for node in version_tree.body
               if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == 'CURRENT_VERSION'
                       for target in node.targets))
if not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,12}){2}', version):
    raise SystemExit('CURRENT_VERSION must be a three-component version.')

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
    excludes=['browser_host_bootstrap',
              'core.browser_loopback', 'core.browser_relay', 'core.download_inbox_session'],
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
    contents_directory='_internal',
)
launcher_analysis = Analysis([launcher_source], pathex=[str(ROOT)])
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
    name=f'VirusWise-{version}-windows-x64-local-candidate',
)

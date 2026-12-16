"""One incident only. Default: inspect. --apply moves known extras to %TEMP%."""
import ctypes
import hashlib
import os
import runpy
import sys
import uuid
import winreg
from contextlib import ExitStack
from pathlib import Path

import win32file

helpers = runpy.run_path(str(Path(__file__).with_name('repair_303.py')))
ROOT, require, plain, digest = (helpers[k] for k in ('ROOT', 'require', 'plain', 'digest'))
META = Path('_internal/markupsafe-3.0.4.dist-info')
SINGLE = [Path('is-9k2gaynj2g.tmp')] + [Path('_internal') / name for name in (
    'api-ms-win-core-fibers-l1-1-1.dll', 'api-ms-win-core-kernel32-legacy-l1-1-1.dll',
    'api-ms-win-core-sysinfo-l1-2-0.dll', 'libcrypto-3.dll', 'libssl-3.dll', 'win32/win32job.pyd')]
FILES = SINGLE + [META / n for n in ('INSTALLER', 'licenses/LICENSE.txt', 'METADATA', 'RECORD', 'top_level.txt', 'WHEEL')]
PIN = '0af02d9d4ad2cbc66c60451af893358479ef072590655c13dce853a1f345b1b9'


def fingerprint(base):
    for folder in (base, base / '_internal', base / '_internal/win32', base / META, base / META / 'licenses'):
        plain(folder, True)
    actual = {x.relative_to(base) for d in (META, META / 'licenses') for x in (base / d).iterdir()}
    require(actual == set(FILES[7:]) | {META / 'licenses'}, 'MarkupSafe 目录内容有变')
    result = hashlib.sha256(''.join(digest(base / n) for n in FILES).encode()).hexdigest()
    require(result == PIN, '残留文件内容已改变')


def check():
    values = helpers['manifest']()
    require(not helpers['audit'](values), '旧版清单校验失败')
    require(set(map(Path, values)).isdisjoint(FILES), '候选文件已登记')
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, helpers['KEY'] + r'\Dirs', 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        for i in range(winreg.QueryInfoKey(key)[1]):
            name = Path(winreg.EnumValue(key, i)[0])
            require(not name.is_relative_to(META), '候选目录已登记')
    fingerprint(ROOT)


def pin_folder(stack, folder):
    plain(folder, True)
    h = win32file.CreateFile(str(folder), 0, 3, None, 3, 0x02200000, None)
    stack.callback(h.Close)
    require(win32file.GetFileInformationByHandle(h)[0] & 0x410 == 0x10, '临时目录异常')


def move(stack, temp):
    require(temp.is_absolute() and temp.drive.lower() == ROOT.drive.lower()
            and not temp.is_relative_to(ROOT) and '..' not in temp.parts, '需要同盘独立 TEMP')
    for folder in (*reversed(temp.parents), temp):
        pin_folder(stack, folder)
    require(temp.resolve(strict=True) == temp, 'TEMP 路径异常')
    dest = temp / ('VirusWise-extras-' + uuid.uuid4().hex)
    for folder in (dest, dest / '_internal', dest / '_internal/win32'):
        folder.mkdir()
        pin_folder(stack, folder)
    print('备份位置：', dest, flush=True)
    # Same-volume Windows rename, no replacement. Never import from writable TEMP.
    for name in [*SINGLE, META]:
        src, dst = ROOT / name, dest / name
        require(src.resolve(strict=True) == src and dst.parent.resolve(strict=True) == dst.parent,
                '路径发生变化')
        plain(src, name == META)
        src.rename(dst)
        print('已移出：', name, flush=True)
    fingerprint(dest)
    require(all(helpers['absent'](ROOT / name) for name in [*SINGLE, META]), '原路径仍有残留')


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.argv[1:] in ([], ['--apply']), __doc__)
    with ExitStack() as stack:
        helpers['guard'](stack)
        check()
        print('已登记文件 1814/1814 一致；未登记候选 13/13 匹配。')
        if not sys.argv[1:]:
            print('只读预检结束。')
            return
        require(ctypes.windll.shell32.IsUserAnAdmin() and sys.stdin.isatty(), '请用管理员交互终端')
        require(input('退出 VirusWise 和安装器后，输入 MOVE-13 确认移到 TEMP：') == 'MOVE-13', '已取消')
        helpers['stopped']()
        check()
        move(stack, Path(os.environ['TEMP']))
        require(not helpers['audit'](helpers['manifest']()), '移出后清单不一致')
        print('13 项已移出并核验，旧版 1814 项校验通过。')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        raise SystemExit(f'停止：{exc}。若已开始移动，请保留备份并检查输出。') from exc

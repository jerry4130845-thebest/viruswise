"""One incident only: python -I -B installer/repair_303.py [--apply]."""
import ctypes
import hashlib
import os
import re
import shutil
import stat
import sys
import uuid
import winreg
from contextlib import ExitStack
from pathlib import Path

import win32file
import win32service as scm

ROOT = Path(r'C:\Program Files\VirusWise')
SOURCE = Path(__file__).absolute().parents[1] / 'dist/VirusWise-3.0.3-preview-windows-x64-local-candidate'
KEY = r'Software\VirusWise\OfflineSetup\80F161EE-6735-43D7-B559-316A090B8477'
LOCK = '.viruswise-update.lock'
EXE, LAUNCHER = 'VirusWise.exe', 'VirusWiseLauncher.exe'
MODULES = 'asyncio bz2 ctypes decimal elementtree hashlib lzma multiprocessing overlapped queue socket sqlite3 ssl'
FILES = (EXE, *(rf'_internal\_{m}.pyd' for m in MODULES.split()), LAUNCHER)
OLD = 'aa6e5f3002bfc16548f9626c6ba6c16eef75e486e18706d14e5c1fbdeeaa9cf6'
BROKEN = 'f2f3f09ffb87950a347d6ed090139cafe1a4fad3286e018e1f86c271066d7abe'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def plain(path, directory=False):
    s = path.lstat()
    valid = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    require(valid and not s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, f'拒绝链接或异常类型：{path}')


def digest(path):
    plain(path)
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def manifest():
    for item in ('.viruswise-update.pending', '.viruswise-manual-rollback'):
        require(absent(ROOT / item), f'发现未完成的安装事务：{item}')
    values = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        require(winreg.QueryValueEx(key, 'InstallPath') == (str(ROOT), winreg.REG_SZ), '安装位置不符')
        try:
            winreg.QueryValueEx(key, 'RollbackJournalV2')
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError('存在安装器回滚记录')
        with winreg.OpenKey(key, 'Files') as files:
            info = winreg.QueryInfoKey(files)
            require(info[1] == 1814, '不是预期的 1814 项旧版清单')
            for i in range(info[1]):
                name, value, kind = winreg.EnumValue(files, i)
                require(kind == winreg.REG_SZ and re.fullmatch('[a-fA-F0-9]{64}', value)
                        and not re.search(r'[/:*?"<>|\x00-\x1f]', name)
                        and all(p and p.rstrip('. ') == p and not Path(p).is_reserved()
                                for p in name.split('\\')), '清单项无效')
                values[name] = value.lower()
            require(info == winreg.QueryInfoKey(files), '读取过程中清单发生变化')
    require(values.get(EXE) == OLD and set(FILES).issubset(values) and LOCK in values, '旧版清单不符')
    return values


def audit(values):
    bad = {}
    for name, expected in values.items():
        path = ROOT / name
        for folder in path.relative_to(ROOT).parents:
            plain(ROOT / folder, True)
        if name == LOCK:  # Empty file, already held exclusively and size checked by guard().
            actual = hashlib.sha256(b'').hexdigest()
        else:
            actual = None if absent(path) else digest(path)
        if actual != expected:
            bad[name] = actual
    require(manifest() == values, '清单发生变化')
    return bad


def guard(stack):
    # Pin destination directories against renames. No write access, even for the lock.
    for folder in (ROOT.parent, ROOT, ROOT / '_internal'):
        plain(folder, True)
        h = win32file.CreateFile(str(folder), 0, 3, None, 3, 0x02200000, None)
        stack.callback(h.Close)
        require(win32file.GetFileInformationByHandle(h)[0] & 0x410 == 0x10, '安装目录异常')
    plain(ROOT / LOCK)
    lock = win32file.CreateFile(str(ROOT / LOCK), 0x80000000, 0, None, 3, 0x00200000, None)
    stack.callback(lock.Close)
    info = win32file.GetFileInformationByHandle(lock)
    require(not info[0] & 0x410 and info[7] == 1 and win32file.GetFileSize(lock) == 0, '升级锁异常')


def stopped():
    with ExitStack() as stack:
        manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
        stack.callback(scm.CloseServiceHandle, manager)
        try:
            service = scm.OpenService(manager, 'VirusWiseActiveDefense', scm.SERVICE_QUERY_STATUS)
        except scm.error as exc:
            if exc.winerror == 1060:  # Not installed
                return
            raise
        stack.callback(scm.CloseServiceHandle, service)
        require(scm.QueryServiceStatus(service)[1] == scm.SERVICE_STOPPED, '请先停止 VirusWise 主动防御服务')


def repair(values, bad):
    stopped()
    work = ROOT.parent / ('VirusWise-repair-' + uuid.uuid4().hex)
    work.mkdir()
    print('保留备份目录（启动器原本缺失）：', work, flush=True)
    staging = {n: work / (Path(n).name + '.new') for n in FILES}
    backups = {n: work / (Path(n).name + '.old') for n in FILES if n != LAUNCHER}
    for name, new in staging.items():
        with (SOURCE / name).open('rb') as src, new.open('xb') as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        require(digest(new) == values[name], f'暂存校验失败：{name}')
    require(audit(values) == bad, '安装状态已改变')
    stopped()
    try:
        # Move the executable out first and put it back last; Windows rename never overwrites.
        for name, backup in backups.items():
            path = ROOT / name
            require(digest(path) == bad[name], f'目标发生变化：{name}')
            path.rename(backup)
            require(digest(backup) == bad[name], f'备份校验失败：{name}')
        stopped()
        for name in reversed(FILES):
            staging[name].rename(ROOT / name)
        require(not audit(values), '恢复后完整性检查失败')
    except BaseException:
        stopped()
        for name in FILES:
            if absent(staging[name]):
                require(digest(ROOT / name) == values[name], f'回退时目标已改变：{name}')
                (ROOT / name).rename(staging[name])
        for name, backup in reversed(backups.items()):
            if not absent(backup):
                require(digest(backup) == bad[name], f'备份异常：{name}')
                backup.rename(ROOT / name)
        require(audit(values) == bad, '自动回退失败，请保留备份并停止操作')
        print('已回退到修复前状态。')
        raise
    print('修复完成：1814/1814。')


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.argv[1:] in ([], ['--apply']), __doc__)
    with ExitStack() as stack:
        guard(stack)
        values = manifest()
        bad = audit(values)
        print(f'清单匹配 {1814 - len(bad)}/1814，异常 {len(bad)} 项。')
        if not bad:
            return
        require(set(bad) == set(FILES) and bad[EXE] == BROKEN
                and {n for n, h in bad.items() if h is None} == {LAUNCHER}, '与本次事故不符，拒绝修复')
        for folder in (*reversed(SOURCE.parents), SOURCE, SOURCE / '_internal'):
            plain(folder, True)
        for name in FILES:
            require(digest(SOURCE / name) == values[name], f'恢复源不匹配：{name}')
        print('旧版恢复源已验证：15/15。')
        if not sys.argv[1:]:
            print('只读检查结束，未修改文件。')
            return
        require(ctypes.windll.shell32.IsUserAnAdmin() and sys.stdin.isatty(), '需要管理员交互式终端')
        stopped()
        require(input('请退出 VirusWise。输入 RESTORE-303 确认修复 15 项：') == 'RESTORE-303', '已取消')
        repair(values, bad)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit(f'停止：{error}') from error

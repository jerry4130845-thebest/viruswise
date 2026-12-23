"""VirusTotal Security 控制台复原版。加 --fix-space 可连续扫描。"""
import argparse
import ctypes
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
import uuid
import zipfile


DATA = Path(os.getenv('LOCALAPPDATA') or Path.home()) / 'OldVirusTotalSecurity'
CONFIG = DATA / 'config.txt'
QUARANTINE = DATA / 'quarantine'


def get_api_key():
    if CONFIG.is_file():
        for line in CONFIG.read_text(encoding='utf-8').splitlines():
            if line.startswith('apikey=') and line[7:].strip():
                print('已复用上次保存的 API Key。')
                return line[7:].strip()
    key = getpass.getpass('请粘贴 VirusTotal API Key（不显示）：').strip()
    if key and input('下次复用？将明文保存在 %s [y/N]：' % CONFIG).lower() == 'y':
        try:
            CONFIG.parent.mkdir(parents=True, exist_ok=True)
            with CONFIG.open('x', encoding='utf-8') as f:
                f.write('apikey=' + key + '\n')
        except OSError as exc:
            print('未保存，仅本次使用：', exc)
    return key


def sha256(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(block)
    return h.hexdigest()


def vt(key, endpoint, body=None, content_type=None):
    headers = {'x-apikey': key}
    if body is not None:
        headers['Content-Type'] = content_type
    conn = http.client.HTTPSConnection('www.virustotal.com', timeout=60 if body else 15)
    try:
        conn.request('POST' if body else 'GET', '/api/v3/' + endpoint, body, headers)
        response = conn.getresponse()
        if response.status == 404 and endpoint.startswith('files/'):
            return None
        if response.status in (401, 403):
            raise PermissionError('Key 无效或权限不足。若已保存，请检查 ' + str(CONFIG))
        if response.status == 429:
            raise RuntimeError('VirusTotal 查询额度已用完，请稍后再试。')
        if response.status not in (200, 202):
            raise RuntimeError('VirusTotal 返回 HTTP %d' % response.status)
        return json.load(response)['data']
    finally:
        conn.close()


def upload(key, path, digest):
    limit = 32 * 1024 * 1024
    if path.stat().st_size > limit:
        print('超过 32 MiB，只支持查哈希。')
        return None
    if input('上传完整文件到 VirusTotal？样本可能被共享，请勿上传隐私文件 [y/N]：').lower() != 'y':
        return None
    with path.open('rb') as f:
        sample = f.read(limit + 1)
    if len(sample) > limit or hashlib.sha256(sample).hexdigest() != digest:
        raise RuntimeError('文件已变化，取消上传。')
    boundary = uuid.uuid4().hex
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="sample.bin"\r\n'
            'Content-Type: application/octet-stream\r\n\r\n').encode() + sample + f'\r\n--{boundary}--\r\n'.encode()
    job = vt(key, 'files', body, 'multipart/form-data; boundary=' + boundary)
    print('已上传，等待分析……')
    for _ in range(8):
        time.sleep(16)
        result = vt(key, 'analyses/' + job['id'])['attributes']
        if result['status'] == 'completed':
            return result['stats']
    print('分析尚未完成，稍后可用上面的 SHA-256 再查。')
    return None


def verdict(count):
    if count >= 10:
        return '实锤'
    if count >= 5:
        return '危险'
    if count >= 3:
        return '可疑'
    return '未达到可疑阈值'


def is_admin():
    return os.name == 'nt' and bool(ctypes.windll.shell32.IsUserAnAdmin())


def quarantine(path, digest):
    if not is_admin():
        raise PermissionError('请用管理员身份运行本脚本后重新扫描，原文件未动。')
    import msvcrt
    from ctypes import wintypes as w

    # 独占打开并按同一个句柄删除，避免压缩后路径被换成另一个文件。
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    handle = create(str(path), 0x80010000, 0, None, 3, 0x00200000, None)  # READ | DELETE, OPEN_REPARSE_POINT
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except Exception:
        kernel.CloseHandle(w.HANDLE(handle))
        raise
    with os.fdopen(fd, 'rb') as src:
        info = os.fstat(fd)
        if info.st_nlink != 1 or info.st_file_attributes & 0x400 or sha256(src) != digest:
            raise RuntimeError('文件已变化或存在链接，取消隔离。')
        src.seek(0)
        QUARANTINE.mkdir(parents=True, exist_ok=True)
        archive = QUARANTINE / (uuid.uuid4().hex + '.zip')
        with archive.open('x+b') as out:
            with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
                z.writestr('original.txt', str(path) + '\n' + digest)
                with z.open('sample.quarantine', 'w', force_zip64=True) as dest:
                    shutil.copyfileobj(src, dest)
            out.flush()
            os.fsync(out.fileno())
            with zipfile.ZipFile(out) as z, z.open('sample.quarantine') as saved:
                if sha256(saved) != digest:
                    raise RuntimeError('隔离包校验失败，已保留原文件。')
            delete = w.BOOLEAN(1)
            if not kernel.SetFileInformationByHandle(w.HANDLE(handle), 4, ctypes.byref(delete), 1):
                raise ctypes.WinError(ctypes.get_last_error())
    print('已隔离到：', archive)


def query(key, digest, path=None):
    print('正在查询 VirusTotal（只发送哈希）……')
    report = vt(key, 'files/' + digest)
    if report is None:
        print('未收录，无法判定。')
        stats = upload(key, path, digest) if path else None
        if stats is None:
            return
    else:
        stats = report['attributes']['last_analysis_stats']
    if not isinstance(stats, dict) or any(type(n) is not int or n < 0 for n in stats.values()):
        raise ValueError('无效的分析统计')
    count = stats['malicious']
    if not sum(stats.get(k, 0) for k in ('malicious', 'suspicious', 'harmless', 'undetected')):
        print('没有有效检测结果。')
        return
    print(f"报毒：{count}/{sum(stats.values())} 家，可疑：{stats.get('suspicious', 0)} 家")
    print('结果：' + verdict(count))
    return count


def file_hash(path):
    with path.open('rb') as f:
        digest = sha256(f)
    print('SHA-256：', digest)
    return digest


def ask_quarantine(path, digest):
    if input('是否隔离该文件？将压缩存档并移除原件 [y/N]：').lower() == 'y':
        quarantine(path, digest)


def scannable(path):
    try:
        info = path.lstat()
        return not (path.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400
                    or path.is_relative_to(DATA))
    except OSError as exc:
        print('跳过：', exc)
        return False


def scan_folder(key, folder):
    files = []
    for root, dirs, names in os.walk(folder, onerror=lambda exc: print('目录无法读取：', exc)):
        base = Path(root)
        dirs[:] = [name for name in dirs if scannable(base / name)]
        files.extend(base / name for name in names if scannable(base / name) and (base / name).is_file())
    total = len(files)
    print(f'共 {total} 个文件。文件夹扫描只查哈希，不上传文件。')
    if not total:
        return
    hits = []
    checked = 0
    next_request = 0
    for index, path in enumerate(files, 1):
        print(f'[{index}/{total}] 正在扫描：{path}')
        try:
            digest = file_hash(path)
        except OSError as exc:
            print('无法读取：', exc)
            continue
        # 为免费 Key 留出请求间隔，每分钟最多四次。
        delay = next_request - time.monotonic()
        if delay > 0:
            print(f'等待查询额度（约 {delay:.0f} 秒）……')
            time.sleep(delay)
        next_request = time.monotonic() + 16
        try:
            count = query(key, digest)
        except (PermissionError, RuntimeError) as exc:
            print('停止扫描：', exc)
            break
        except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError) as exc:
            print('查询失败：', exc)
            continue
        if count is not None:
            checked += 1
            if count >= 3:
                hits.append((path, digest, count))
    print(f'有效结果：{checked}/{total}，未判定：{total - checked}，可疑及以上：{len(hits)}')
    for path, digest, count in hits:
        print(f'【{verdict(count)}】{count} 家报毒：{path}')
        try:
            ask_quarantine(path, digest)
        except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
            print('隔离失败：', exc)


def scan(key):
    target = input('请输入文件或文件夹路径（可拖入），或 MD5 / SHA-1 / SHA-256：').strip().strip('"')
    if not target:
        return
    if re.fullmatch(r'[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', target):
        query(key, target.lower())
        return
    path = Path(os.path.abspath(target))
    if not scannable(path):
        print('跳过不可访问的路径、链接或程序数据目录。')
    elif path.is_dir():
        scan_folder(key, path)
    elif path.is_file():
        digest = file_hash(path)
        count = query(key, digest, path)
        if count is not None and count >= 3:
            ask_quarantine(path, digest)


def next_key():
    print('按空格继续，按 Enter 退出', flush=True)
    if os.name == 'nt' and sys.stdin.isatty():
        import msvcrt
        while True:
            ch = msvcrt.getwch()
            if ch in ('\x00', '\xe0'):
                msvcrt.getwch()
            elif ch in (' ', '\r', '\n', '\x03'):
                return ch
    return input()[:1]


def main():
    parser = argparse.ArgumentParser(description='VirusTotal Security 控制台复原版')
    parser.add_argument('--fix-space', action='store_true', help='修复原版按空格不能再次扫描的问题')
    args = parser.parse_args()
    key = get_api_key()
    if not key:
        return
    while True:
        try:
            scan(key)
        except (OSError, RuntimeError, http.client.HTTPException, zipfile.BadZipFile) as exc:
            print('操作失败：', exc)
        except (KeyError, TypeError, ValueError):
            print('请检查输入和 VirusTotal 返回的数据。')
        # 复刻早期版本：空格被读到了，但没有重新进入扫描流程。
        if next_key() != ' ' or not args.fix_space:
            break


if __name__ == '__main__':
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print('\n已退出。')
    except OSError as exc:
        print('读取配置或控制台失败：', exc)

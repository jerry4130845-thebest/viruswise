"""Ordinary-user desktop inbox for browser download scans."""

import json
import ntpath
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

from core import clamav
from download_scan_host import _Host, _has_scan_privilege


_LABELS = {
    'threat': '发现威胁', 'not_flagged': '未发现已知威胁',
    'confirm': '压缩包尚未扫描，需要确认', 'unavailable': '未完成扫描',
}


def _scan_job(host, path, cancel, token=None):
    req = dict(op='scan', path=path)
    if token is not None:
        req['token'] = token
    return host.handle(json.dumps(req, ensure_ascii=False).encode('utf-8'),
                       time.monotonic() + 85, cancel)


def _scan_worker(host, jobs, results, cancel):
    while not cancel.is_set():
        try:
            job = jobs.get(timeout=.2)
        except queue.Empty:
            continue
        path, token = job if isinstance(job, tuple) else (job, None)
        try:
            result = _scan_job(host, path, cancel, token)
        except Exception:
            result = {'status': 'unavailable'}
        while not cancel.is_set():
            try:
                results.put((path, result), timeout=.2)
                break
            except queue.Full:
                continue


def run():
    from core.browser_download_ipc import Server

    root = tk.Tk()
    root.withdraw()
    root.title('VirusWise · 浏览器下载扫描')
    cancel = threading.Event()
    jobs, results = queue.Queue(maxsize=6), queue.Queue(maxsize=12)
    try:
        if os.name != 'nt' or _has_scan_privilege(clamav._Windows()):
            messagebox.showerror('VirusWise', '请从普通权限终端打开下载扫描窗口。', parent=root)
            root.destroy()
            return 1
        host = _Host()
        receiver = Server(jobs)
        receiver.start()
    except Exception:
        messagebox.showerror('VirusWise', '无法启动下载收件窗口，请确认没有另一窗口正在接收。', parent=root)
        root.destroy()
        return 1
    if cancel.is_set():
        receiver.close()
        root.destroy()
        return 1

    root.geometry('660x340')
    ttk.Label(root, text='此窗口打开时接收浏览器的下载任务。结果只在本机显示。').pack(anchor='w', padx=12, pady=10)
    tree = ttk.Treeview(root, columns=('status',), show='tree headings', selectmode='browse')
    tree.heading('#0', text='文件'); tree.heading('status', text='扫描状态')
    tree.column('#0', width=380); tree.column('status', width=225)
    tree.pack(fill='both', expand=True, padx=12)
    note = tk.StringVar(root, '未确认完成扫描前，请勿打开或解压。')
    ttk.Label(root, textvariable=note).pack(anchor='w', padx=12, pady=5)
    pending = {}

    def confirm_archive():
        selected = tree.selection()
        if not selected or selected[0] not in pending:
            return
        path, token = pending[selected[0]]
        if not messagebox.askyesno('VirusWise', '确认扫描此压缩包？扫描可能需要更长时间。', parent=root):
            return
        if cancel.is_set():
            return
        try:
            jobs.put_nowait((path, token))
        except queue.Full:
            note.set('队列已满，请稍后重试。')
            return
        pending.pop(selected[0], None)
        if tree.exists(selected[0]):
            tree.item(selected[0], values=('已排队',))

    ttk.Button(root, text='扫描选中的压缩包…', command=confirm_archive).pack(anchor='w', padx=12, pady=(0, 10))
    alerts = queue.Queue(maxsize=20)
    popup_active = False

    def poll():
        nonlocal popup_active
        if cancel.is_set():
            return
        for _ in range(12):
            try:
                path, result = results.get_nowait()
            except queue.Empty:
                break
            name = ''.join(c if c.isprintable() else '�' for c in ntpath.basename(path))[:255]
            status = result.get('status')
            item = tree.insert('', 0, text=name, values=(_LABELS.get(status, '未完成扫描'),))
            if status == 'confirm' and result.get('token'):
                pending[item] = (path, result['token'])
            elif status == 'threat':
                if not alerts.full():
                    alerts.put_nowait(name)
                else:
                    note.set('还有威胁记录，请查看列表。')
            children = tree.get_children()
            for stale in children[50:]:
                pending.pop(stale, None)
                tree.delete(stale)
        if not popup_active and not alerts.empty():
            popup_active = True
            try:
                messagebox.showwarning('VirusWise 发现威胁', '请勿打开或解压：' + alerts.get_nowait(), parent=root)
            finally:
                popup_active = False
        if not cancel.is_set():
            root.after(200, poll)

    def close():
        cancel.set()
        try:
            receiver.close()
        finally:
            root.destroy()

    try:
        threading.Thread(target=_scan_worker, args=(host, jobs, results, cancel), daemon=True).start()
        root.protocol('WM_DELETE_WINDOW', close)
        root.deiconify()
        root.after(200, poll)
        root.mainloop()
    finally:
        if not cancel.is_set():
            cancel.set()
            receiver.close()
    return 0

"""One bounded, revocable deletion trial. The caller retains the pinned handle."""
import ctypes
from ctypes import wintypes as w
import math
import ntpath
import threading
import time

from .process_pause import ProcessPause


def _prompt(session, label, deadline, kind='批量删除'):
    # Never fall back to the service desktop or another logged-in session.
    import win32ts
    server = win32ts.WTS_CURRENT_SERVER_HANDLE
    if win32ts.WTSQuerySessionInformation(server, session, win32ts.WTSConnectState) != win32ts.WTSActive:
        return '目标会话未连接'
    send = ctypes.WinDLL('wtsapi32', use_last_error=True).WTSSendMessageW
    send.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, w.DWORD, w.LPWSTR, w.DWORD,
                     w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD), w.BOOL]
    send.restype = w.BOOL
    title = 'VirusWise · 主动防御'
    text = (f'{label} 因{kind}被暂停，最多 30 秒。是否提前放行？\n'
            '恢复后程序可能继续该操作。选择“否”将等待自动恢复。')
    response = w.DWORD()
    timeout = math.ceil(deadline - time.monotonic())
    if timeout <= 0:
        return '提醒已过期'
    if not send(None, session, title, len(title.encode('utf-16-le')), text, len(text.encode('utf-16-le')),
                0x124, timeout, ctypes.byref(response), True):  # YESNO, question, default No
        return f'提醒失败（Windows {ctypes.get_last_error()}）'
    return {6: '用户提前放行', 7: '用户选择等待', 32000: '提醒超时'}.get(response.value, '未确认用户选择')


def _wait(pause, session, label, cancel, validate, kind):
    # The blocking WTS call owns no process handles. Late replies cannot
    # release a later lease, even if the PID or session number is reused.
    answer = []

    def notify():
        try:
            from core.delete_trial_channel import ask_desktop
            def alive():
                return pause.active and not cancel.is_set() and time.monotonic() < pause.deadline

            reply = ask_desktop(session, f'{label} · {kind}', pause.deadline, alive)
            if reply:
                answer.append(reply)
            elif alive():
                answer.append(_prompt(session, label, pause.deadline, kind))
        except Exception as exc:
            answer.append(f'提醒失败（{type(exc).__name__}）')

    threading.Thread(target=notify, daemon=True, name='VirusWise trial question').start()
    while True:
        note = answer[0] if answer else '未收到提醒答复'
        if cancel.is_set():
            return f'撤回或停止；{note}'
        if pause.target_exited():
            return f'目标已退出；{note}'
        remaining = pause.deadline - time.monotonic()
        if remaining <= 0 or not pause.active:
            return f'到期自动恢复；{note}'
        if validate() is not True:
            return f'依据失效；{note}'
        if note == '用户提前放行':
            return note
        cancel.wait(min(remaining, 0.1))


def _release(pause):
    for attempt in range(3):
        try:
            pause.close()
            break
        except OSError:
            if attempt == 2:
                return '恢复失败，独立看护继续重试'
    retry = '重试后' if attempt else ''
    try:
        state = '目标已退出' if pause.target_exited() else '目标仍存活'
    except Exception:
        state = '无法确认目标状态'
    return f'{retry}已释放本次暂停；{state}'


def run_lease(handle: int, pid: int, session: int, name: str, cancel: threading.Event, validate, report, *, kind='批量删除'):
    """Called on a dedicated worker. validate() rechecks the caller's evidence."""
    if type(session) is not int or not 0 < session < 0xffffffff or cancel.is_set():
        report('final', '未暂停：无效目标会话或已撤回')
        return
    label = ''.join(c for c in ntpath.basename(name) if c.isprintable())[:96] + f' (PID {pid})'
    try:
        pause = ProcessPause(handle, expected_pid=pid, before_pause=validate, cancel=cancel)
    except Exception as exc:
        report('final', f'未暂停：{type(exc).__name__}（验证、看护或内核操作未通过）')
        return
    reason = '处置中断'
    try:
        report('paused', '已暂停，最迟 30 秒释放本次暂停')
        reason = _wait(pause, session, label, cancel, validate, kind)
    except Exception as exc:
        reason = f'处置中断（{type(exc).__name__}）'
    finally:
        result = _release(pause)
        report('final', f'{reason}；{result}')

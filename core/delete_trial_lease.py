"""One bounded, revocable deletion trial. The caller retains the pinned handle."""
import ctypes
from contextlib import closing
from ctypes import wintypes as w
import math
import ntpath
import threading
import time

from .process_pause import ProcessPause, _token_identity


_CRITICAL = ('核心文件删除', '核心文件修改')
_BATCH = ('批量删除', '批量修改') + _CRITICAL


def _prompt(session, label, deadline, kind='批量删除', *, extended=False, alive=lambda: True):
    # Never fall back to the service desktop or another logged-in session.
    import win32ts
    server = win32ts.WTS_CURRENT_SERVER_HANDLE
    send = ctypes.WinDLL('wtsapi32', use_last_error=True).WTSSendMessageW
    send.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, w.DWORD, w.LPWSTR, w.DWORD,
                     w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD), w.BOOL]
    send.restype = w.BOOL
    title = 'VirusWise · 主动防御'

    def ask(text, style):
        if win32ts.WTSQuerySessionInformation(server, session, win32ts.WTSConnectState) != win32ts.WTSActive:
            return '目标会话未连接'
        timeout = math.ceil(deadline - time.monotonic())
        if timeout <= 0 or not alive():
            return '提醒已过期'
        response = w.DWORD()
        if not send(None, session, title, len(title.encode('utf-16-le')), text, len(text.encode('utf-16-le')),
                    style, timeout, ctypes.byref(response), True):
            return f'提醒失败（Windows {ctypes.get_last_error()}）'
        if not alive() or time.monotonic() >= deadline:
            return '提醒已过期'
        if win32ts.WTSQuerySessionInformation(server, session, win32ts.WTSConnectState) != win32ts.WTSActive:
            return '目标会话未连接'
        return {6: '是', 7: '否', 2: '取消', 32000: '提醒超时'}.get(response.value, '未确认用户选择')

    if kind not in _BATCH:
        reply = ask(f'{label} 因{kind}被暂停，最多 30 秒。是否提前放行？\n'
                    '恢复后程序可能继续该操作。选择“否”将等待自动恢复。', 0x124)
        return {'是': '用户提前放行', '否': '用户选择等待'}.get(reply, reply)

    header = f'{label} 因{kind}被暂停。'
    if kind in _CRITICAL:
        header += '最高风险：首次操作可能已经生效。'
    while True:
        more = '结束进程…' if extended else '更多处置（继续挂起或结束进程）'
        left = max(0, math.ceil(deadline - time.monotonic()))
        reply = ask(f'{header}剩余约 {left} 秒。\n是：仅本次放行，程序可能继续操作。\n'
                    f'否：{more}。\n取消：等待自动恢复。', 0x223)  # YESNOCANCEL, default Cancel
        if reply != '否':
            return {'是': '用户提前放行', '取消': '用户选择等待'}.get(reply, reply)
        if not extended:
            reply = ask(f'{header}\n是：将剩余挂起时间设为 5 分钟（仅一次）。\n'
                        '否：结束进程…\n取消：返回处置。', 0x223)
            if reply == '是':
                return '继续挂起'
            if reply == '取消':
                continue
            if reply != '否':
                return reply
        reply = ask(f'{header}确认结束该进程？未保存的数据可能丢失。\n否或取消：返回处置。', 0x133)
        if reply == '是':
            return '确认结束进程'
        if reply not in ('否', '取消'):
            return reply


def _active_logon(session, logon):
    import win32security as security
    import win32ts as wts
    if wts.WTSQuerySessionInformation(wts.WTS_CURRENT_SERVER_HANDLE, session, wts.WTSConnectState) != wts.WTSActive:
        return False
    with closing(wts.WTSQueryUserToken(session)) as token:
        return _token_identity(token, security) == logon


def _question(pause, session, label, cancel, kind, extended, logon, details):
    # A worker owns no process handles. Its reply belongs to this deadline only.
    deadline = pause.deadline
    answer = []

    def alive():
        return (pause.active and not cancel.is_set() and pause.deadline == deadline
                and time.monotonic() < deadline)

    def notify():
        try:
            from core.delete_trial_channel import ask_desktop
            message = f'{label} · {kind}'
            if kind in _BATCH:
                if not _active_logon(session, logon):
                    answer.append('目标登录会话已变化')
                    return
                reply = ask_desktop(session, message, deadline, alive, controls=True, extended=extended,
                                    logon=logon, details=details)
            else:
                reply = ask_desktop(session, message, deadline, alive)
            if reply:
                answer.append(reply)
            elif alive():
                def wts_alive():
                    return alive() and (kind not in _BATCH or _active_logon(session, logon))

                answer.append(_prompt(session, label, deadline, kind, extended=extended, alive=wts_alive))
        except Exception as exc:
            answer.append(f'提醒失败（{type(exc).__name__}）')

    threading.Thread(target=notify, daemon=True, name='VirusWise trial question').start()
    return deadline, answer


def _wait(pause, session, label, cancel, validate, kind, handle, pid, report, logon, details):
    extended = False
    retries = 1
    deadline, answer = _question(pause, session, label, cancel, kind, extended, logon, details)
    while True:
        note = answer[0] if answer else '未收到提醒答复'
        if cancel.is_set():
            return ('invalid', None) if kind in _BATCH else f'撤回或停止；{note}'
        if pause.target_exited():
            return ('gone', None) if kind in _BATCH else f'目标已退出；{note}'
        remaining = pause.deadline - time.monotonic()
        if remaining <= 0 or not pause.active:
            if kind in _BATCH:
                return ('deadline' if remaining <= 0 else 'inactive'), None
            return f'到期自动恢复；{note}'
        if kind in _BATCH and note in ('用户提前放行', '继续挂起', '确认结束进程'):
            from core.service_command_guard import _checked_logon
            try:
                authorized = _checked_logon(handle, logon[0]) == logon
            except Exception:
                authorized = False
            if not authorized:
                answer = ['登录会话变更或无法核验，拒绝处置']
                report('paused', 'session')
                continue
        if validate() is not True:
            return ('invalid', None) if kind in _BATCH else f'依据失效；{note}'
        if cancel.is_set() or not pause.active or time.monotonic() >= deadline:
            continue
        if note == '用户提前放行':
            return ('resumed', 'allow') if kind in _BATCH else note
        if kind in _BATCH and note == '继续挂起' and not extended:
            try:
                pause.extend_once(deadline=deadline)
            except Exception:
                answer = ['续挂失败']
                report('paused', 'extend_failed', decision='extend')
                continue
            extended = True
            report('paused', 'extended', decision='extend')
            deadline, answer = _question(pause, session, label, cancel, kind, extended, logon, details)
            continue
        if kind in _BATCH and note == '确认结束进程':
            try:
                exited = pause.terminate_confirmed(handle, pid=pid, deadline=deadline)
            except Exception as exc:
                message = f'结束进程失败（{type(exc).__name__}）'
                code = 'terminate_failed'
            else:
                if exited:
                    return 'terminated', 'terminate'
                message = '已请求结束进程，未确认退出'
                code = 'unconfirmed'
            report('paused', code, decision='terminate')
            # Never replay the decision or release early on a failed termination.
            answer = [message]
            if (retries and not cancel.is_set() and pause.active and time.monotonic() < deadline
                    and not pause.target_exited() and validate() is True):
                retries -= 1
                deadline, answer = _question(pause, session, label, cancel, kind, extended, logon, details)
            continue
        cancel.wait(min(remaining, 0.1))


def _release(pause, *, structured=False):
    for attempt in range(3):
        try:
            pause.close()
            break
        except OSError:
            if attempt == 2:
                return 'retry' if structured else '恢复失败，独立看护继续重试'
    retry = '重试后' if attempt else ''
    try:
        exited = pause.target_exited()
        if structured:
            return 'exit' if exited else 'released'
        state = '目标已退出' if exited else '目标仍存活'
    except Exception:
        if structured:
            return 'unknown'
        state = '无法确认目标状态'
    return f'{retry}已释放本次暂停；{state}'


def run_lease(handle: int, pid: int, session: int, name: str, cancel: threading.Event, validate, report,
              *, kind='批量删除', logon=None, describe=None):
    """Called on a dedicated worker. validate() rechecks the caller's evidence."""
    if (type(session) is not int or not 0 < session < 0xffffffff or cancel.is_set()
            or (kind in _BATCH and (not logon or logon[1] != session))):
        if kind in _BATCH:
            report('skip', 'invalid')
        else:
            report('final', '未暂停：无效目标会话或已撤回')
        return
    label = ''.join(c for c in ntpath.basename(name) if c.isprintable())[:96] + f' (PID {pid})'
    try:
        pause = ProcessPause(handle, expected_pid=pid, before_pause=validate, cancel=cancel)
    except Exception as exc:
        if kind in _BATCH:
            denied = isinstance(exc, PermissionError) or getattr(exc, 'winerror', None) == 5
            report('skip', 'denied' if denied else 'pause_failed')
        else:
            report('final', f'未暂停：{type(exc).__name__}（验证、看护或内核操作未通过）')
        return
    reason = ('interrupt', None) if kind in _BATCH else '处置中断'
    try:
        report('paused', 'paused' if kind in _BATCH else '已暂停，最迟 30 秒释放本次暂停')
        try:
            details = describe() if describe else None
        except Exception:
            details = None  # Optional presentation must never interrupt the lease.
        reason = _wait(pause, session, label, cancel, validate, kind, handle, pid, report, logon, details)
    except Exception as exc:
        if kind not in _BATCH:
            reason = f'处置中断（{type(exc).__name__}）'
    finally:
        if kind in _BATCH:
            result = _release(pause, structured=True)
            report('final', result, cause=reason[0], decision=reason[1])
        else:
            result = _release(pause)
            report('final', f'{reason}；{result}')

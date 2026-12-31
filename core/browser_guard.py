"""Current desktop user only. No service hooks, automatic acceptance or automatic repair."""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime
import json
import unicodedata
from time import monotonic
from uuid import uuid4

from core import browser_sources

_PATH = r"Software\VirusWise\BrowserGuard"
_ENTROPY = b"VirusWise.BrowserGuard.v1"
_LIMIT = 512 * 1024
_had_state = False
_unreadable = {}  # guarded by _transaction; never a source of trust


class GuardError(Exception):
    """Only fixed, privacy-safe messages may be shown to the desktop client."""


@dataclass(frozen=True)
class Item:
    key: str
    title: str
    value: str
    fingerprint: str
    available: bool
    original: str | None
    original_id: str
    event: str
    recoverable: bool


@dataclass(frozen=True)
class View:
    revision: str
    enabled: bool
    count: int
    items: tuple[Item, ...]
    history: tuple[str, ...]
    scanned: bool


def _text(value):
    # Strip formatting controls (including bidi overrides); never render source HTML.
    return "".join(c if unicodedata.category(c)[0] != "C" else " " for c in value[:512])


@contextmanager
def _transaction():
    """Serialize scan/decision/write across GUI threads and sessions of this SID."""
    import win32api, win32event, win32security
    with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)) as token:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        name = "Global\\VirusWise.BrowserGuard." + win32security.ConvertSidToStringSid(sid)
    with closing(win32event.CreateMutex(None, False, name)) as mutex:
        waited = win32event.WaitForSingleObject(mutex, 5000)
        if waited not in (win32event.WAIT_OBJECT_0, win32event.WAIT_ABANDONED):
            raise GuardError("浏览器保护忙，请稍后重试。")
        try:
            yield
        finally:
            win32event.ReleaseMutex(mutex)


def _empty():
    return dict(version=1, revision="", enabled=False, base={}, alerts={}, history=[])


def _load():
    global _had_state
    import winreg, win32crypt
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _PATH) as key:
            blob, kind = winreg.QueryValueEx(key, "State")
    except FileNotFoundError:
        if _had_state:
            raise GuardError("原保护记录已丢失，不能自动重建基线。")
        return _empty()
    if kind != winreg.REG_BINARY or len(blob) > _LIMIT:
        raise GuardError("浏览器保护记录格式异常，已停止处理。")
    _, raw = win32crypt.CryptUnprotectData(blob, _ENTROPY, None, None, 1)
    state = json.loads(raw)
    if (state["version"] != 1 or not isinstance(state["revision"], str)
            or type(state["enabled"]) is not bool or not isinstance(state["base"], dict)
            or not isinstance(state["alerts"], dict) or not isinstance(state["history"], list)
            or not all(isinstance(x, str) for x in state["history"])
            or (state["enabled"] and not state["base"])):
        raise GuardError("浏览器保护记录不兼容，已停止处理。")
    for record in state["base"].values():
        _validate(record)
        if not record["available"]:
            raise GuardError("浏览器基线无效，已停止处理。")
    _had_state = True
    return state


def _save(state):
    global _had_state
    import winreg, win32crypt
    state["revision"] = uuid4().hex
    raw = json.dumps(state, ensure_ascii=False, allow_nan=False).encode()
    blob = win32crypt.CryptProtectData(raw, "", _ENTROPY, None, None, 1)
    if len(blob) > _LIMIT:
        raise GuardError("保护记录过大，请减少所选项目。")
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "State", 0, winreg.REG_BINARY, blob)
    _had_state = True


def _validate(record):
    if (not all(isinstance(record[k], str) for k in ("title", "value", "fingerprint", "route"))
            or type(record["available"]) is not bool or not isinstance(record["backup"], dict)
            or (record["available"] and not record["fingerprint"])):
        raise GuardError("检测结果异常，请重新检测。")


def _scan():
    readings = {k: asdict(v) for k, v in browser_sources.scan().items()}
    for record in readings.values():
        _validate(record)
    return readings


def _log(state, text):
    history = state["history"]
    history.insert(0, datetime.now().strftime("%m-%d %H:%M:%S  ") + _text(text))
    del history[100:]


def _observe(state, readings):
    """A transient failure is never interpreted as a deletion or resolution."""
    dirty = False
    alerts = state["alerts"]
    for key in set(_unreadable).difference(state["base"]):
        _unreadable.pop(key)
    for key, old in state["base"].items():
        now = readings.get(key)
        if not now or not now["available"]:
            since = _unreadable.setdefault(key, monotonic())
            if key not in alerts and monotonic() - since >= 60:
                alerts[key] = {"id": uuid4().hex, "fp": ""}
                _log(state, "持续无法核实 · " + old["title"])
                dirty = True
            continue
        _unreadable.pop(key, None)
        fp = now["fingerprint"]
        if fp == old["fingerprint"]:
            if alerts.pop(key, None):
                _log(state, "已与基线一致 · " + old["title"])
                dirty = True
        elif alerts.get(key, {}).get("fp") != fp:
            alerts[key] = {"fp": fp, "id": uuid4().hex}
            _log(state, "检测到变化 · " + old["title"] + " · " + old["value"] + " → " + now["value"])
            dirty = True
    return dirty


def refresh(manual=False):
    with _transaction():
        state = _load()
        scanned = manual or state["enabled"]
        readings = _scan() if scanned else {}
        if state["enabled"] and _observe(state, readings):
            _save(state)
        items = []
        base = state["base"]
        if scanned:
            for key in dict.fromkeys((*base, *readings)):
                old, now = base.get(key), readings.get(key)
                available = bool(now and now["available"])
                event = state["alerts"].get(key, {}).get("id", "") if state["enabled"] else ""
                items.append(Item(key, _text((old or now)["title"]),
                                  _text(now["value"]) if now else "本次未检测到此项",
                                  now["fingerprint"] if available else "", available,
                                  _text(old["value"]) if old else None,
                                  old["fingerprint"] if old else "", event,
                                  bool(key == "ie:default" and old and old["backup"])))
        return View(state["revision"], state["enabled"], len(base), tuple(items),
                    tuple(state["history"]), scanned)


def decide(view, action, items=()):
    """Only use keys from the server-held view. Re-read everything before committing."""
    stale = "记录或浏览器设置已变化，请重新核对。"
    with _transaction():
        state = _load()
        base = state["base"]
        if state["revision"] != view.revision or any(item not in view.items for item in items):
            raise GuardError(stale)
        if action in ("pause", "resume") and base and state["enabled"] == (action == "pause"):
            state["enabled"] = action == "resume"
            _unreadable.clear()
            result = "已恢复原基线监测" if state["enabled"] else "已暂停监测，保留基线"
        elif action == "remove" and len(items) == 1 and items[0].key in base:
            key = items[0].key
            result = "已取消保护 · " + _text(base.pop(key)["title"])
            state["alerts"].pop(key, None)
            _unreadable.pop(key, None)
            if not base:
                state["enabled"] = False
        elif (action == "add" and items) or (action in ("allow", "repair") and len(items) == 1):
            readings = _scan()
            for item in items:
                key = item.key
                now = readings.get(key)
                if (not item.available or not now or not now["available"]
                        or now["fingerprint"] != item.fingerprint or _text(now["value"]) != item.value):
                    raise GuardError(stale)
                if action == "add":
                    if key in base:
                        raise GuardError(stale)
                elif (not state["enabled"] or not item.event or key not in base
                      or state["alerts"].get(key) != {"id": item.event, "fp": item.fingerprint}):
                    raise GuardError(stale)
            if action == "repair":
                result = _text(browser_sources.repair(key, base[key], now))
                _log(state, "请求恢复或引导 · " + item.title)
                _save(state)
                return result
            for item in items:
                base[item.key] = readings[item.key]
                state["alerts"].pop(item.key, None)
            state["enabled"] = True
            result = f"已确认 {len(items)} 项基线并开启监测" if action == "add" else "已允许此次变化 · " + item.title
        else:
            raise GuardError(stale)
        _log(state, result)
        _save(state)
        return result

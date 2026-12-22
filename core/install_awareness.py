"""Read-only installation hints. Never make process-control decisions here."""
from contextlib import closing
from dataclasses import dataclass
import ntpath
import queue
import re
import threading
import time

import psutil
import win32api
import win32security

from .process_pause import _token_identity
from .software_changes import _GUID, _product, _text


@dataclass(frozen=True)
class Hint:
    label: str
    product: str
    silent: bool
    action: bool
    upgrade: bool


def _metadata(path):
    # Read version resources only from candidate local images. Never open a package
    # supplied by command line, resolve a URL, or treat CompanyName as a signature.
    if not re.match(r"^[a-zA-Z]:[\\/]", path):
        return "", ""
    try:
        lang, page = win32api.GetFileVersionInfo(path, r"\VarFileInfo\Translation")[0]
        prefix = f"\\StringFileInfo\\{lang:04x}{page:04x}\\"
        def field(key):
            try:
                return _text(win32api.GetFileVersionInfo(path, prefix + key) or "")
            except win32api.error:
                return ""
        return field("ProductName"), field("FileDescription")
    except (OSError, win32api.error, IndexError, TypeError):
        return "", ""


def classify(image, args, metadata=_metadata):
    name = ntpath.basename(image).casefold()
    flags = {a.casefold() for a in args}
    if flags & {"/uninstall", "--uninstall", "/remove", "/repair", "--repair", "--uninstall-app", "/extract", "--extract", "/layout", "/?", "--help"}:
        return None
    upgrade = bool(flags & {"/update", "--update", "/upgrade", "--upgrade"})
    if name == "msiexec.exe":
        if any(re.match(r"^[-/](?:x|f[pecmsodauv]*|a|p|update|uninstall)(?:$|[{])", f)
               or f.startswith(("remove=", "reinstall=", "reinstallmode=")) for f in flags):
            return None
        for i, arg in enumerate(args):
            match = re.fullmatch(r"[-/](package|i)(.*)", arg, re.I)
            if not match:
                continue
            target = match[2] or (args[i + 1] if i + 1 < len(args) else "")
            if not (_GUID.fullmatch(target) or target.lower().endswith(".msi")):
                continue
            label = _text(ntpath.basename(target))
            silent = any(re.fullmatch(r"[-/](?:quiet|passive|q[nbr]?[+!~-]*)", f) for f in flags)
            return Hint(label, _product(ntpath.splitext(label)[0]), silent, True, False)
        return None

    install = bool(flags & {"/install", "--install", "-install"})
    quiet = bool(flags & {"/silent", "/verysilent", "/quiet", "--silent", "--quiet", "-silent"} or "/S" in args)
    if not name.endswith(".exe") or re.search(r"unins|uninst|setuphost|setupplatform", name):
        return None
    marker = r"setup|installer|安装程序|安装包"
    named = bool(re.search(marker, name))
    if not (named or install or quiet or upgrade):
        return None
    product, description = metadata(image)
    marked = bool(re.search(marker, description + " " + product, re.I))
    if not ((named and (marked or product or install or quiet))
            or (marked and (install or quiet or upgrade)) or (install and quiet)):
        return None
    label = re.sub(r"(?i)\s*(?:setup|installer|安装程序|安装包)$", "", product).strip()
    if not label or label.casefold() in {"microsoft windows", "windows", "inno", "nsis", "nullsoft"}:
        label = re.sub(r"(?i)[-_. ]*(?:setup|installer)$", "", ntpath.basename(image)[:-4])
    return Hint(label or _text(ntpath.basename(image)), _product(label), quiet,
                install or quiet or upgrade, upgrade and bool(product))


def inspect_start(pid, ppid, name, stamp):
    if not stamp or pid <= 4 or not name.casefold().endswith(".exe"):
        return None
    event_time = (stamp - 116444736000000000) / 10000000
    proc = psutil.Process(pid)
    created = proc.create_time()
    if not -0.001 <= event_time - created <= 5 or time.time() - event_time > 15:
        return None
    image = proc.exe()
    if ntpath.basename(image).casefold() != name.casefold():
        return None
    hint = classify(image, proc.cmdline()[1:])
    if not hint:
        return None
    with closing(win32api.OpenProcess(0x1000, False, pid)) as handle:
        with closing(win32security.OpenProcessToken(handle, win32security.TOKEN_QUERY)) as token:
            owner = _token_identity(token, win32security)
        if not proc.is_running() or proc.ppid() != ppid:
            return None
    parent = None
    try:
        p = psutil.Process(ppid)
        if p.create_time() <= created:
            pname = _text(p.name())
            if p.is_running():
                parent = (ppid, p.create_time(), pname)
    except (psutil.Error, OSError):
        pass
    return owner, (pid, created), _text(name), parent, hint


class Awareness:
    def __init__(self, stop, publish):
        self.stop, self.publish = stop, publish
        self.events = queue.Queue(maxsize=256)
        self.lock = threading.Lock()
        self.inventory = (None, 0, frozenset())
        self.starts = {}
        self.completed = {}

    def submit(self, pid, ppid, name, stamp):
        if not self.stop.is_set():
            try:
                self.events.put_nowait((pid, ppid, name, stamp))
            except queue.Full:
                pass  # The registration monitor is independent.

    def run(self):
        while not self.stop.is_set():
            try:
                event = self.events.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                info = inspect_start(*event)
                if info and not self.stop.is_set():
                    self.report(*info)
            except Exception:
                # Short-lived and protected processes are expected.
                continue

    def snapshot(self, identity, products):
        self.inventory = (identity, time.time(), frozenset(products))

    def _expire(self, now):
        for cache in (self.starts, self.completed):
            for key, record in list(cache.items()):
                if now >= record[0]:
                    del cache[key]
            while len(cache) >= 256:
                cache.pop(next(iter(cache)))

    def report(self, owner, instance, name, parent, hint):
        with self.lock:
            now = time.monotonic()
            self._expire(now)
            identity, sampled, products = self.inventory
            completed = self.completed.get((owner, hint.product))
            if completed and instance[1] <= completed[1]:
                return
            ancestor = self.starts.get((owner, parent[:2])) if parent else None
            if ancestor and hint.product and ancestor[1] == hint.product and ancestor[2]:
                self.starts[owner, instance] = ancestor
                return
            bundled = bool(ancestor and ancestor[1] and hint.product and ancestor[1] != hint.product)
            update = (hint.upgrade and identity == owner and sampled < instance[1]
                      and hint.product in products and not bundled)
            action = "正在更新" if update else "正在安装" if hint.action else "疑似启动安装程序"
            details = [f"{action}：{hint.label}", f"安装程序：{name}"]
            if parent:
                details.append(f"发起程序：{parent[2]}")
            if hint.silent:
                details.insert(0, "疑似静默安装（无人值守参数）")
            if bundled:
                details.insert(0, "疑似捆绑安装")
            sent = self.publish(owner, details, update, hint.silent or bundled)
            outcome = "update" if update else "sent" if sent else None
            self.starts[owner, instance] = (now + 600, hint.product, outcome)

    def registrations(self, identity, lines, records, publish):
        # Serialize the decision with start delivery, not with WMI intake.
        with self.lock:
            now = time.monotonic()
            self._expire(now)
            pending = []
            for line in dict.fromkeys(lines):
                if identity and line in records:
                    aliases = records[line]
                    outcomes = {outcome for (user, _), (_, product, outcome) in self.starts.items()
                                if user == identity and outcome and product in aliases}
                    if outcomes:
                        publish([line], "已合并通知：安装开始时已提醒" if "sent" in outcomes
                                else "已确认常规更新，仅记录")
                        continue
                pending.append(line)
            if pending and publish(pending, None):
                for line in pending[:3]:
                    for product in records.get(line, ()):
                        self.completed[identity, product] = (now + 15, time.time())

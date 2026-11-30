# 文件作用：logging：属于工具模块，提供本文件相关的功能。
import sys
from datetime import datetime

# 说明：下面名为 main log 的函数负责实现本模块中的一项具体功能。
def main_log(msg):
    if hasattr(sys, 'app') and sys.app:
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted = f"[{timestamp}] {msg}"
        try:
            sys.app.after(0, lambda: sys.app.main_log_box.insert("end", formatted + "\n"))
        except RuntimeError:
            pass

# 说明：下面名为 scan log 的函数负责实现本模块中的一项具体功能。
def scan_log(msg):
    if hasattr(sys, 'app') and sys.app:
        if msg.startswith("=") or msg.startswith("-"):
            try:
                sys.app.after(0, lambda: sys.app.scan_log_box.insert("end", msg + "\n"))
            except RuntimeError:
                pass
        else:
            timestamp = datetime.now().strftime("%H:%M:%S")
            formatted = f"[{timestamp}] {msg}"
            try:
                sys.app.after(0, lambda: sys.app.scan_log_box.insert("end", formatted + "\n"))
            except RuntimeError:
                pass

# 说明：下面名为 update progress 的函数负责实现本模块中的一项具体功能。
def update_progress(value, text):
    if hasattr(sys, 'app') and sys.app:
        try:
            sys.app.after(0, lambda: sys.app._set_progress(value, text))
        except RuntimeError:
            pass

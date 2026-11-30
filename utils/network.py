# 文件作用：network：属于工具模块，提供本文件相关的功能。
import requests

# 说明：下面名为 is offline 的函数负责实现本模块中的一项具体功能。
def is_offline():
    try:
        requests.get("https://www.virustotal.com", timeout=2)
        return False
    except: return True

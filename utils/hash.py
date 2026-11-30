# 文件作用：hash：属于工具模块，提供本文件相关的功能。
import hashlib, mmap
# 说明：下面名为 get file hash 的函数负责实现本模块中的一项具体功能。
def get_file_hash(path):
    try:
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            sha256.update(mm)
            mm.close()
        return sha256.hexdigest()
    except: return None

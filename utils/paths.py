# 文件作用：paths：属于工具模块，提供本文件相关的功能。
import os
import sys

from utils.user_storage import is_installer_managed, user_base_dir


def safe_get_base_dir():
    return user_base_dir()


BASE_DIR = safe_get_base_dir()
CRASH_LOG = os.path.join(BASE_DIR if is_installer_managed() else
                         os.path.dirname(os.path.abspath(sys.argv[0])), "crash.log")
DATA_DIR = os.path.join(BASE_DIR, "data")
QUARANTINE_DIR = os.path.join(BASE_DIR, "quarantine")
WHITELIST_FILE = os.path.join(DATA_DIR, "whitelist.json")
PROFILES_DIR = os.path.join(DATA_DIR, "profiles")
CONFIG_FILE = os.path.join(DATA_DIR, "config.txt")
THEME_WARM_YELLOW = os.path.join(DATA_DIR, "warm_yellow.json")

for dir_path in [DATA_DIR, QUARANTINE_DIR, PROFILES_DIR]:
    os.makedirs(dir_path, exist_ok=True)

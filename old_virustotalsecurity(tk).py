import os
import sys
import ctypes
import requests
import hashlib
import time
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import zipfile
import mmap

# ================= 管理员权限 =================
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

if not is_admin():
    params = " ".join([f'"{arg}"' for arg in sys.argv])
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    sys.exit()

# ================= 路径 =================
BASE_DIR = os.path.dirname(sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
QUARANTINE_DIR = os.path.join(BASE_DIR, "quarantine")
CONFIG_FILE = os.path.join(DATA_DIR, "config.txt")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(QUARANTINE_DIR, exist_ok=True)

# ================= GUI =================
root = tk.Tk()
root.title("病毒扫描器")
root.geometry("750x520")
root.resizable(False, False)

log_box = scrolledtext.ScrolledText(root, width=95, height=28, state='disabled')
log_box.pack(padx=10, pady=10)

def log(msg):
    log_box.configure(state='normal')
    log_box.insert(tk.END, msg + "\n")
    log_box.see(tk.END)
    log_box.update()
    log_box.configure(state='disabled')

# ================= 同意协议 =================
def check_agree():
    if not os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "w") as f:
            f.write("agree:yes\n")
    else:
        with open(CONFIG_FILE, "r") as f:
            if "agree:yes" not in f.read():
                with open(CONFIG_FILE, "a") as fw:
                    fw.write("agree:yes\n")

check_agree()

# ================= API KEY =================
def get_api_key():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r") as f:
            for line in f:
                if line.startswith("apikey="):
                    return line.strip().split("=", 1)[1]
    from tkinter.simpledialog import askstring
    key = askstring("API Key", "请输入你的 VirusTotal API Key")
    if not key:
        sys.exit()
    with open(CONFIG_FILE, "a") as f:
        f.write(f"apikey={key}\n")
    return key

API_KEY = get_api_key()
BASE_URL_FILE = "https://www.virustotal.com/api/v3/files"
BASE_URL_ANALYSIS = "https://www.virustotal.com/api/v3/analyses/"

# ================= 全局变量 =================
scan_results = []
danger_files = []
high_sensitive_mode = True

# ================= 哈希 =================
def get_file_hash(path):
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        sha256.update(mm)
        mm.close()
    return sha256.hexdigest()

# ================= 查询 =================
def query_hash(file_hash):
    headers = {"x-apikey": API_KEY}
    try:
        r = requests.get(f"{BASE_URL_FILE}/{file_hash}", headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            total = sum(stats.values())
            harmless = total - stats.get("malicious", 0) - stats.get("suspicious", 0)
            stats["harmless"] = harmless
            return stats
    except:
        pass
    return None

def upload_file(path):
    headers = {"x-apikey": API_KEY}
    try:
        with open(path, "rb") as f:
            files = {"file": (os.path.basename(path), f)}
            r = requests.post(BASE_URL_FILE, headers=headers, files=files, timeout=60)
        if r.status_code in (200, 202):
            return r.json()["data"]["id"]
    except:
        pass
    return None

def query_analysis(fid):
    headers = {"x-apikey": API_KEY}
    for _ in range(24):
        try:
            r = requests.get(BASE_URL_ANALYSIS + fid, headers=headers, timeout=15)
            if r.status_code == 200:
                data = r.json()
                if data["data"]["attributes"]["status"] == "completed":
                    stats = data["data"]["attributes"]["stats"]
                    total = sum(stats.values())
                    harmless = total - stats.get("malicious", 0) - stats.get("suspicious", 0)
                    stats["harmless"] = harmless
                    return stats
        except:
            pass
        time.sleep(5)
    return None

# ================= 隔离 =================
def quarantine(path):
    try:
        name = os.path.basename(path)
        zip_path = os.path.join(QUARANTINE_DIR, name + ".zip")
        with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.setpassword(b'1')
            zf.write(path, arcname=name)
        os.remove(path)
        return True
    except:
        return False

# ================= 文件收集 =================
def collect_files(path):
    if os.path.isfile(path):
        return [path]
    result = []
    for r, _, fs in os.walk(path):
        for f in fs:
            result.append(os.path.join(r, f))
    return result

# ================= 扫描线程 =================
def scan_files():
    global scan_results, danger_files
    scan_results = []
    danger_files = []

    mode = messagebox.askyesno("选择模式", "是否扫描文件夹？")
    target = filedialog.askdirectory() if mode else filedialog.askopenfilename()
    if not target:
        return

    files = collect_files(target)
    total = len(files)

    log("====================================")
    log(f"开始扫描，共 {total} 个文件")
    log("====================================")

    for idx, path in enumerate(files, 1):
        try:
            log(f"[{idx}/{total}] 正在扫描: {path}")

            if os.path.getsize(path) > 650*1024*1024:
                log("文件过大，跳过")
                continue

            h = get_file_hash(path)
            stats = query_hash(h) or query_analysis(upload_file(path))

            if not stats:
                log("扫描失败")
                continue

            m = stats.get("malicious", 0)
            s = stats.get("suspicious", 0)
            hmless = stats.get("harmless", 0)

            log(f"扫描完成！恶意:{m}  可疑:{s}  无害:{hmless}")

            result = {"path": path, "malicious": m, "suspicious": s, "harmless": hmless}
            scan_results.append(result)

            if high_sensitive_mode:
                if m >= 1:
                    danger_files.append(result)
            else:
                if m >= 7:
                    danger_files.append(result)

        except Exception as e:
            log(f"错误: {e}")

    log("====================================")
    log(f"扫描完成！发现 {len(danger_files)} 个危险项")
    log("====================================")

    if danger_files:
        for d in danger_files:
            log(f"危险文件: {d['path']}")
            log(f"恶意:{d['malicious']} 可疑:{d['suspicious']} 无害:{d['harmless']}")
            log("------------------------------------")
        process_btn.config(state="normal")
    else:
        log("未发现危险文件")

# ================= 处理按钮 =================
def process_danger_files():
    global danger_files
    if not danger_files:
        return

    confirm = messagebox.askyesno("确认处理", f"确认处理 {len(danger_files)} 个危险文件？")
    if not confirm:
        return

    count = 0
    for d in danger_files:
        if quarantine(d["path"]):
            count += 1

    log("====================================")
    log(f"已隔离 {count} 个文件")
    log("====================================")

    process_btn.config(state="disabled")

# ================= 启动线程 =================
def start_scan_thread():
    t = threading.Thread(target=scan_files)
    t.daemon = True
    t.start()

# ================= 按钮 =================
scan_btn = tk.Button(root, text="开始扫描", command=start_scan_thread)
scan_btn.pack(pady=5)

process_btn = tk.Button(root, text="一键处理危险项", command=process_danger_files, state="disabled")
process_btn.pack(pady=5)

exit_btn = tk.Button(root, text="退出程序", command=root.quit)
exit_btn.pack(pady=5)

root.mainloop()
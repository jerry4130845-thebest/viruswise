# VirusWise

[English](./README.md) | **简体中文** | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | [Español](./README.es.md)

VirusWise 是一款 Windows 安全工具。刚下载的安装包，可以先用 ClamAV 在本机扫一遍，或者用 VirusTotal 查查各家杀毒引擎的检测结果。开启主动防御后，VirusWise 还会留意正在运行的程序，发现可疑行为时提醒你或暂停相关进程。

## 第一次扫描

1. 从 [Releases](https://github.com/jerry4130845-thebest/viruswise/releases) 下载 Windows x64 安装包，安装后打开 VirusWise。安装包自带 Python。
2. 打开 **病毒扫描**，选择 **ClamAV**。首次使用时点 **一键部署 ClamAV**，联网下载引擎和病毒库。准备好后就能离线扫描了。
3. 选择 **单个文件**，找到刚下载的安装包，开始扫描。发现威胁后，可以从扫描结果里把文件移到隔离区。

想把整个下载目录扫一遍？选 **文件夹** 就行。要一次检查几个位置，选 **自定义**。**全盘扫描** 会检查有盘符的本地固定磁盘。

## 什么时候用 VirusTotal？

想看看其他引擎怎么判断同一个文件时，在设置里填入 VirusTotal API 密钥，再回到 **病毒扫描** 切换引擎。可以查单个文件，也可以选整个文件夹。

VirusWise 会先发送文件的 SHA-256 哈希值来查询已有报告。查不到时，由你决定是否上传原文件。涉及私人资料或公司文件，建议直接用 ClamAV 在本机扫。

## 开启主动防御

先打开平时常用、信得过的软件，在设置里启动 **30 秒白名单记录**。这段时间里运行的程序会被加入白名单，所以先别打开来路不明的文件。

记录完成后，开启 **主动防御**。遇到告警，可以在主页日志里查看发生了什么，再到 **已暂停进程** 查看和处理相关程序。白名单可以随时调整。

---

## 技术参考与自动化

[CMD](#cmd) · [VirusTotal](#virustotal) · [Windows](#windows) · [JSON](#json) · [Python](#python)

### 工作原理

- [core/scanning.py](./core/scanning.py) — 桌面端和 CLI 共用扫描模块。每次任务生成一个 `scan_id`，目录扫描会递归处理文件。每个文件都有独立的状态和判定，便于追查哪些文件没扫完。
- [core/active_defense.py](./core/active_defense.py) — 主动防御从 WMI 事件和定期轮询中发现进程，核对可执行文件身份和白名单，再对需要检查的程序进行行为评分。

### CMD

在安装目录打开 CMD。先用 `capabilities` 查看当前版本支持的命令和引擎，`doctor` 检查本机依赖，`defense status` 查询已安装的 Windows 服务。

~~~bat
VirusWise.exe --cli --help
VirusWise.exe --cli capabilities --json
VirusWise.exe --cli doctor --json
VirusWise.exe --cli defense status --json
~~~

从源码运行时，用 `python main.py` 打开桌面端。命令行示例中的 `VirusWise.exe --cli` 换成 `python -B cli.py` 即可。

[main.py](./main.py) → [cli.py](./cli.py)

~~~bat
python -B main.py --cli capabilities --json
python -B cli.py doctor --json
~~~

### VirusTotal

CLI 目前支持 VirusTotal。密钥从当前进程环境读取，和桌面端分开。把示例里的密钥和目标路径换成自己的。下面两条扫描命令只查哈希。

~~~bat
set "VIRUSWISE_VT_API_KEY=YOUR_API_KEY"
VirusWise.exe --cli scan "C:\Samples\sample.exe" --engine virustotal --allow-network --json
echo %ERRORLEVEL%
VirusWise.exe --cli scan "C:\Samples" --engine virustotal --allow-network --timeout 300 --json
echo %ERRORLEVEL%
set "VIRUSWISE_VT_API_KEY="
~~~

只有明确同意把原文件发给 VirusTotal 时，才在对应命令上追加 `--allow-upload`（单文件上限 30 MiB）。用于脚本时，从密钥管理器注入环境变量。

### Windows

**管理主动防御服务** · [core/defense_control.py](./core/defense_control.py)

以下命令按需单独执行。服务名为 VirusWiseActiveDefense。注册和移除服务需要管理员权限，安装策略可能限制 CLI 启停。

| Windows | CMD |
| --- | --- |
| 注册服务 | `VirusWise.exe --install` |
| 启动 | `VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json` |
| 查询 | `VirusWise.exe --cli defense status --json` |
| 停止 | `VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json` |
| 停止后移除服务 | `VirusWise.exe --uninstall` |

非 GUI 启动时，控制器核对白名单快照和记录时间。超过 1 小时、快照缺失或不匹配时，需重新记录至少 30 秒，保存成功后才会请求启动。手动操作桌面端不受这条时限约束。

Windows 返回 `running` 时，防御模块可能还在等待延迟启动。若收到 `readiness_unconfirmed` 或 `ready=false`，保留“未确认”状态，先查日志和服务状态，别让脚本自动重启服务。

### JSON

**脚本和 AI 如何读结果**

默认输出一个 JSON 对象。`--jsonl` 也只输出一条最终事件。scan 和防御启停的 `--timeout` 默认 120 秒，正在执行的 I/O 可能延长实际耗时。

~~~text
--cli --json
├── schema_version, request_id, command, status
├── result
│   ├── scan: scan_id, verdict, counts, results[] → path, status, verdict
│   └── defense: code, ready, service_state
└── errors[] → code, message, next_action
~~~

退出码 0 说明命令跑完了。判断威胁要逐项看 `result.results`：`malicious` 表示命中，`not_flagged` 表示本次未检出，`unknown` 留待复查。

| 退出码 | CLI |
| --- | --- |
| 0 | 命令完成 |
| 2 | 参数错误 |
| 3 | 功能、依赖或服务不可用 |
| 4 | 缺少授权或权限 |
| 5 | 执行失败 |
| 6 | 部分完成或状态未确认 |
| 124 | 超时 |
| 130 | 已取消 |

### Python

**CLI · subprocess**

~~~python
import json
import subprocess
import sys

p = subprocess.run(
    [sys.executable, '-B', 'cli.py', 'doctor', '--json'],
    capture_output=True, encoding='utf-8', timeout=30, check=False,
)
reply = json.loads(p.stdout)
print(p.returncode, reply['status'], reply['errors'])
print(reply['result'])
~~~

**ClamAV · Python API**

从项目根目录运行。替换引擎和病毒库目录。直接调用 `scan_path` 得到扫描报告，省去 CLI 外层 JSON。

~~~python
from core.scanning import ScanError, scan_path

try:
    report = scan_path(
        r'C:\Samples', engine='clamav',
        clamav_engine_dir=r'C:\Tools\ClamAV',
        clamav_database_dir=r'C:\Tools\ClamAV\database',
        timeout=300,
    )
except ScanError as exc:
    print(exc.code, exc.exit_code)
else:
    print(report['status'], report['verdict'])
    for item in report['results']:
        print(item['path'], item['status'], item['verdict'])
~~~

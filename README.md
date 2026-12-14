# VirusWise

**English** | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | [Español](./README.es.md)

VirusWise is a Windows security tool. Scan a download locally with ClamAV or look up reports from multiple antivirus engines on VirusTotal. Turn on Active Defense to monitor running programs and get alerts when they behave suspiciously. VirusWise can also pause a suspicious process for review.

## Scan your first download

1. Get the Windows x64 installer from [Releases](https://github.com/jerry4130845-thebest/viruswise/releases). Install and open VirusWise. Python comes bundled.
2. Open **Scan**, choose **ClamAV**, and click **Set Up ClamAV**. Setup downloads the engine and signatures. After that, you can scan offline.
3. Choose **Single File**, select your download, and start the scan. If ClamAV flags a file, you can quarantine it from the results.

Choose **Folder** for your entire Downloads folder, **Custom** for several locations, or **Full Disk** for local fixed drives with drive letters.

## Get a second opinion with VirusTotal

Enter your VirusTotal API key in Settings, then switch to **VirusTotal** on the Scan page. Select a file or folder.

VirusWise sends each file’s SHA-256 hash to look up an existing report. If there’s no report, you decide whether to upload the file. For private documents, stick with a local ClamAV scan.

## Set up Active Defense

Open the apps you trust and use regularly. In Settings, start the 30-second whitelist recording. VirusWise adds running programs to the whitelist, so leave unfamiliar downloads closed during recording.

Once recording finishes, enable **Active Defense**. When an alert appears, check the log on the home page and review any paused programs under **Suspended Processes**. You can edit the whitelist at any time.

---

## Technical reference and automation

[CMD](#cmd) · [VirusTotal](#virustotal) · [Windows](#windows) · [JSON](#json) · [Python](#python)

### How it works

- [core/scanning.py](./core/scanning.py) — The desktop and CLI share a scanner. Each job gets a `scan_id`. Directory scans recurse into subfolders and report status and verdict separately for each file.
- [core/active_defense.py](./core/active_defense.py) — Active Defense observes processes via WMI events and polling, checks executable identity against the whitelist, then scores behavior for processes that need review.

### CMD

Open CMD in the installation directory. Use `capabilities` to discover commands and engines, `doctor` to check local dependencies, and `defense status` to query the installed Windows service.

~~~bat
VirusWise.exe --cli --help
VirusWise.exe --cli capabilities --json
VirusWise.exe --cli doctor --json
VirusWise.exe --cli defense status --json
~~~

From a source checkout, run `python main.py` for the desktop app. For CLI commands, replace `VirusWise.exe --cli` with `python -B cli.py`.

[main.py](./main.py) → [cli.py](./cli.py)

~~~bat
python -B main.py --cli capabilities --json
python -B cli.py doctor --json
~~~

### VirusTotal

The CLI supports VirusTotal. It reads the key from the process environment, separately from the desktop settings. Replace the example key and paths. Both scans below only query hashes.

~~~bat
set "VIRUSWISE_VT_API_KEY=YOUR_API_KEY"
VirusWise.exe --cli scan "C:\Samples\sample.exe" --engine virustotal --allow-network --json
echo %ERRORLEVEL%
VirusWise.exe --cli scan "C:\Samples" --engine virustotal --allow-network --timeout 300 --json
echo %ERRORLEVEL%
set "VIRUSWISE_VT_API_KEY="
~~~

Add `--allow-upload` only to a command authorized to send original files to VirusTotal (30 MiB per file). For automation, inject the environment variable from a secret store.

### Windows

**Manage Active Defense** · [core/defense_control.py](./core/defense_control.py)

Run each command separately as needed. Registering or removing VirusWiseActiveDefense requires admin rights. Installation policy may restrict CLI start and stop.

| Windows | CMD |
| --- | --- |
| Register service | `VirusWise.exe --install` |
| Start | `VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json` |
| Query | `VirusWise.exe --cli defense status --json` |
| Stop | `VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json` |
| Remove stopped service | `VirusWise.exe --uninstall` |

Outside the GUI, the controller checks the whitelist snapshot and timestamp. A missing, mismatched or older-than-one-hour snapshot requires at least 30 seconds of recording and a successful save before startup. Manual GUI use has no hourly rule.

Windows may report `running` during the startup delay. Treat `readiness_unconfirmed` or `ready=false` as unconfirmed. Check logs and service status before any retry.

### JSON

**Reading results in scripts and AI agents**

Default output is one JSON object. `--jsonl` emits one final event. For scans and service start/stop, `--timeout` defaults to 120 seconds. Pending I/O may take longer.

~~~text
--cli --json
├── schema_version, request_id, command, status
├── result
│   ├── scan: scan_id, verdict, counts, results[] → path, status, verdict
│   └── defense: code, ready, service_state
└── errors[] → code, message, next_action
~~~

Exit 0 means the command finished. Inspect `result.results` per file: `malicious` is a detection, `not_flagged` means no detection in this scan, and `unknown` requires review.

| Exit code | CLI |
| --- | --- |
| 0 | Completed |
| 2 | Invalid arguments |
| 3 | Capability, dependency or service unavailable |
| 4 | Permission required |
| 5 | Failed |
| 6 | Partial or unconfirmed |
| 124 | Timeout |
| 130 | Cancelled |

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

Run from the project root and adjust both ClamAV paths. `scan_path` returns the report directly, without the CLI envelope.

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

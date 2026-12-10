# VirusWise - Active Defense Security Platform

**English** | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | [Español](./README.es.md)

## Overview
VirusWise is a Python-based Active Defense security platform designed to detect, analyze, and respond to potentially malicious process behavior in real-time. It combines multiple protection layers including process monitoring, behavioral scoring, local ClamAV scanning, and cloud-based VirusTotal scanning.

VirusWise no longer integrates Microsoft Defender as a scan engine. This does not remove, disable, or reconfigure Microsoft Defender in Windows.

## Features
- Active Defense Engine (P0-P5):
  - P0: Service integration, self-protection, and directory ACL protection
  - P1: WMI process creation monitoring with polling fallback
  - P2: Restart Manager attribution and handle snapshot caching
  - P3: Behavioral scoring with sliding window and action ladder
  - P4: Two-tier priority queue with backpressure
  - P5: Configuration integrity with HMAC verification
- Windows Service: Runs as LocalSystem service (VirusWiseActiveDefense)
- ClamAV Local Scanning: Offline scans of files, folders, custom targets, or eligible local fixed drives
- VirusTotal Cloud Scanning: Optional API-integrated malware analysis
- Process Whitelist: Name and hash-based allowlisting
- Quarantine: Isolate detected threats
- Digital Signature Verification: Check file legitimacy
- Behavioral Scoring: Score-based threat assessment (0-80+)
- Auto-Startup Management: Autoruns tool integration
- Browser reporting (Chrome/Edge) is disabled in 2.7.3 pending receiver authentication. Do not install the old extension ZIP for this version.
- Customizable Themes: Interface personalization

## Building

### Prerequisites
- Python 3.11 x64 for source and building; the Windows bundle includes Python
- Windows operating system (service features require Windows)
- Administrator privileges for service installation

### Installation
1. Clone or download the project
2. Prepare an environment with `pywin32`, `psutil`, `requests`, `customtkinter`, `Pillow` and `win10toast`. There is currently no dependency manifest. `win10toast` needs setuptools with `pkg_resources` (development environment: setuptools 65.5.0). EXE builds additionally need PyInstaller.

3. Configure the application:
   - Use the GUI settings page; do not edit Python source to configure preferences
   - Set your VirusTotal API key if you want to use cloud scanning
   - Configure monitored directories in settings

4. Run the application: `python main.py`

### Manually migrating from 2.7.2 to 2.7.3

No in-app update is provided for this transition. Use a complete 2.7.3 Windows onedir package, once it has been cleared for release. Do not merge its files into a running 2.7.2 directory.

1. Close VirusWise from its tray menu. If a Windows defense service is registered, record its executable path, start mode, delay, and options. Only an administrator should stop it for maintenance. Do not move or delete a bundle while the service still points to it.
2. With the app and service stopped, back up the entire old deployment. Preserve its `data` and `quarantine` directories, including ACLs, and keep the backup private; the configuration may contain API keys. For a source checkout these directories are under `utils` instead. Keep the whole new runtime directory intact and never make service code writable to standard users.
3. Validate the new app and copied data without starting protection against live workloads. Check configuration, quarantine records, and service status. For an existing service use the same protected deployment path, or have an administrator migrate the registration and re-verify readiness. A different path or version may require administrator re-confirmation of the boot baseline.
4. If validation fails, exit the new app and stop any service running from it before restoring the old bundle at its original path and re-verifying registration and readiness. Keep data created after migration separate so it is not overwritten during rollback. Do not use the old automatic updater for this recovery.

Browser reporting stays off. Where a historical quarantine record has no trusted restore metadata, it is displayed but cannot be restored by the new desktop UI.

### Source and EXE deployment

[main.py](<main.py>) now separates GUI, service management, CLI and SCM hosting. No arguments open the GUI; other modes are dispatched before GUI imports, data-directory initialization or GUI elevation.

**Build the Windows onedir distribution** using [viruswise.spec](<viruswise.spec>) in an environment with PyInstaller and the runtime dependencies:

~~~powershell
python -B -m PyInstaller viruswise.spec
# Read-only checks, no service installation or startup:
.\dist\VirusWise-2.7.3-windows-x64-local-candidate\VirusWise.exe --help
.\dist\VirusWise-2.7.3-windows-x64-local-candidate\VirusWise.exe --cli doctor --json
~~~

Keep the **whole generated directory**, including `_internal`. The desktop uses NiceGUI with Microsoft Edge WebView2; GUI launch requests UAC and can open in restricted mode if declined. The console-subsystem EXE keeps standard output for CLI use and hides its own console for desktop launch. The bundle includes Python, not WebView2. This is a local candidate, not an automatic-update asset.

The spec bundles NiceGUI, pywebview and the native Windows bridges, but never includes user configuration, keys, whitelists, logs, or quarantine data. The local build environment uses Python 3.11 x64 and PyInstaller 6.20.0. The spec does not install dependencies.

**Install** from an administrator PowerShell. Choose source OR EXE deployment, not both:

~~~powershell
# Source, from the project root:
python -B main.py --install
# OR EXE, from its final deployment directory:
.\VirusWise.exe --install
~~~

Installation only registers `VirusWiseActiveDefense` as LocalSystem / manual start / own process. It does **not** start protection, record a whitelist, modify directory ACLs or enable boot-time startup. Source ImagePath uses the absolute Python interpreter plus [main.py](<main.py>) and `--service`; EXE ImagePath uses the absolute deployed executable plus `--service`, never a temporary extraction path. Keep that deployment and its dependencies in place and accessible to LocalSystem. Use an administrator-protected production directory: user-writable service code is unsafe.

An identical registration returns `already_installed`; a same-name service with a different command/account/startup/type returns `deployment_mismatch` without modification. Before moving or switching source/EXE deployment, stop and uninstall using the original deployment, then install at the new location. Legacy registrations may require administrator review; they are never silently adopted or overwritten.

**Query/start** via the controller. Choose the commands matching your deployment; start only when intended:

~~~powershell
# Source; python -B cli.py ... remains supported:
python -B main.py --cli defense status --json
python -B main.py --cli defense start --allow-system-effects --timeout 120 --json
# EXE equivalents:
.\VirusWise.exe --cli defense status --json
.\VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json
~~~

Non-GUI startup retains the one-hour baseline freshness and snapshot-identity checks and may record/persist a fresh 30-second baseline. The controller passes the snapshot through SCM start arguments. Do not use no-argument `net start` or the Services app: missing-snapshot startup is refused. `--service` is the internal SCM dispatcher, not a manual defense-start command; interactive dispatch fails. Installation success and SCM RUNNING are not protection readiness. Startup still returns `ready=false` / exit `6` until readiness acknowledgement is implemented.

**Stop, then uninstall** only when removal is intended. Choose one deployment and verify stop succeeded before uninstalling:

~~~powershell
# Source:
python -B main.py --cli defense stop --allow-system-effects --timeout 120 --json
python -B main.py --uninstall
# OR EXE:
.\VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json
.\VirusWise.exe --uninstall
~~~

Uninstall verifies the deployment and requires a stopped service; it never implicitly stops it. Only registration is removed; program files, configuration, whitelist and logs are preserved. Open service handles can defer Windows deletion: `pending_delete` / exit `6` means unconfirmed. Only a follow-up SCM query confirming absence yields `uninstalled` / exit `0`. Uninstalling an absent service returns `not_installed` / exit `3`.

**Management output:** `--install` / `--uninstall` are mutually exclusive and accept no extra parameters (do not append `--json`). They output a controller-result JSON object with `ok`, `ready`, `code`, `exit_code`, and the corresponding `install_requested` / `uninstall_requested` flag, **not** the CLI envelope. Invalid-argument/platform errors can occur before the controller runs. Codes: `2` invalid arguments, `3` unavailable/not installed, `4` denied, `5` failure, `6` deletion unconfirmed, `130` interrupted. Requested flags preserve possible effects after failure/interruption; query before retrying. No automatic elevation occurs. `--cli ...` retains the CLI JSON/JSONL schema and consent flags; its capabilities describe the CLI, not the separate installer.

Python subprocess callers can use `[r"C:\Apps\VirusWise\VirusWise.exe", "--cli", "doctor", "--json"]` in place of the source argument list shown below, preserving JSON parsing, timeouts and exit-code checks. Build/read-only smoke tests do not validate the SCM lifecycle or protection effectiveness; perform real lifecycle tests only on an explicitly authorized Windows test system.

## Usage

### Graphical User Interface (GUI)
Run python main.py to launch the graphical interface:

1. Main Page: Overview of system status and recent logs
2. Scan Page:
   - **ClamAV:** Single file (`Single File`), folder (`Folder`), custom targets (`Custom`), or full scan (`Full Disk`). Full scan covers eligible files on local fixed drives with drive letters, not every file or device.
   - **VirusTotal:** Single file (`Single File`) or folder (`Folder`) only.
   - If ClamAV is not ready, use the Scan page to deploy it (setup can download the engine and signature databases) or select existing engine and database directories. Scans themselves run offline.
   - Start scanning and view results
   - Isolate detected threats to quarantine
3. Settings Page:
   - Set the VirusTotal API key
   - Set up monitored directories for active defense
   - Adjust behavioral scoring thresholds
   - Manage whitelist rules (name/hash based)
   - Select UI themes
   - Choose from six desktop interface languages under **Language / 语言**. The selection is saved immediately and takes effect the next time you start VirusWise. It does not affect the CLI or browser extension.
   - Enable/disable active defense
4. Tools Page:
   - Manage auto-startup entries
   - Create desktop shortcuts
   - Open quarantine folder
   - Rickroll easter egg (Ctrl+Shift+R or click **Do Not Click**)
5. Suspended Processes: View and manage processes currently on hold
6. Whitelist: View and manage allowed processes

### Command-Line Usage

The GUI still starts with `python main.py`. Automation uses the independent [CLI entry point](<cli.py>), [shared scanner](<core/scanning.py>), and [installed-service controller](<core/defense_control.py>). Help, `capabilities`, and `doctor` remain standard-library-only, without GUI startup, elevation, configuration reads, network access, or application-directory creation.

Run from the project root:

~~~text
python -B cli.py --help
python -B cli.py capabilities --json
python -B cli.py doctor --json
python -B cli.py defense status --json

# Examples below explicitly authorize side effects; do not run against sensitive/test data casually.
python -B cli.py scan "C:\Samples" --engine virustotal --allow-network --timeout 120 --json
python -B cli.py scan "C:\Samples\sample.exe" --engine virustotal --allow-network --allow-upload --timeout 120 --json
python -B cli.py defense start --allow-system-effects --timeout 120 --json
python -B cli.py defense stop --allow-system-effects --timeout 120 --json
~~~

**Scanning and consent**

- `scan` accepts only `--engine virustotal` for file or folder targets. ClamAV is available in the GUI and Python API; CLI support for ClamAV is not planned.
- `--allow-network` permits VT SHA256 lookup. Upload of an unlisted file additionally needs `--allow-upload` and is limited to 30 MB. Directory targets include their files and subdirectories. Uploaded content may be shared with third parties; hash lookup also discloses a file identifier.
- Supply the VT key through the process environment variable `VIRUSWISE_VT_API_KEY`. CLI scans do not read the GUI key/configuration or fall back to another engine. Do not place secrets in command arguments or shared logs.
- GUI VirusTotal scanning uses the same scanner, preserving per-task upload consent, sensitivity and scan IDs. The GUI supplies its existing whitelist for VirusTotal; the CLI does not load it. Whitelist-skipped files remain unscanned, not certified safe. GUI VT task budget defaults to 7200 seconds; CLI defaults to 120.

**Active defense and the one-hour whitelist rule**

- Only the already-installed `VirusWiseActiveDefense` Windows service can be queried/started/stopped. There is no implicit installation, elevation, restart, or communication with an existing GUI. `defense status` is read-only, but unlike `doctor` it reads local baseline metadata. Stop does not record a new whitelist. `--allow-system-effects` is for active defense service changes (`defense start` and `defense stop`) only, not scanning.
- Before **non-GUI `defense start`**, reuse a readable valid whitelist only when `0 <= now - last_whitelist_recorded_at <= 3600` seconds. A missing/corrupt baseline, absent/malformed/future/expired timestamp, or mismatched saved snapshot requires a new recording lasting **at least 30 seconds**. Exactly one hour is still valid.
- The recorder enumerates and hashes real running executables. Keep the machine in a known-clean state and do not launch test programs during recording. Individual inaccessible processes are reported, not silently declared safe; failure to enumerate or hash any executable blocks completion. Successful whitelist persistence and readback precede recording the success timestamp and snapshot identity in config.
- Failed/cancelled/timed-out recording or save does not advance the success timestamp and does not permit service startup/tests. A whitelist write can already have occurred before a later config save fails; it is not treated as a successful recording. Ordinary GUI settings saves preserve recording metadata. GUI manual recording updates it but **does not enforce hourly freshness**.
- If the service is already active with a stale baseline, startup refuses to learn under active enforcement; explicitly stop it first. There is no automatic stop/restart. A bounded snapshot is handed through SCM startup arguments, not the LocalSystem profile; an oversized snapshot is refused.
- **SCM RUNNING is not a whitelist-loaded acknowledgement.** Start currently returns `ready=false` / `readiness_unconfirmed` (exit 6) even when Windows accepted startup. Status likewise never certifies protection. Do not use these results to authorize destructive tests. The updated service requires a valid startup snapshot; legacy/no-argument service startup is refused rather than silently using another account's whitelist. Older installed service code may ignore startup arguments and must not be assumed compatible.
- Current active defense has no enabled directory watcher (`WATCHDOG_AVAILABLE=False`); `monitor_dirs` does not implement file monitoring. Process enforcement consults the loaded whitelist before block-rule termination or scoring/suspension. This is not a promise of comprehensive file protection.

**Output, deadlines, and limitations**

- Default output / `--json`: one final JSON object. `--jsonl`: currently only one final event with `"event":"result"`, not streaming progress. The flags are mutually exclusive. Plain help is text; machine-format help uses the response envelope.
- Envelope: `schema_version` (`"1.0"`), `request_id`, `command`, `status`, `result`, `errors`. Errors include `code`, `message`, `next_action`. Inspect per-file verdicts, service state and `ready`, not just the outer status or exit code. Unknown/pending/partial/unscanned is never equivalent to clean.
- `--timeout` is a positive finite **cooperative operation budget**, not a hard wall-clock deadline. VT requests have connect/read inactivity bounds; hashing, filesystem/SCM calls and in-flight requests may exceed the budget before the next check. Expired baseline recording needs more than 30 seconds of available budget. Cancellation/timeout does not roll back saved data, uploads, or a requested service transition.
- `doctor` performs local-only dependency discovery, not dependency imports or runtime health tests. Network/reparse/archive/unverifiable search locations are skipped. `discoverable` and executable `present` are not readiness findings. Unsupported/unverified checks remain explicit.
- No test execution, cleanup command or GUI IPC is implemented; `test` returns unavailable. Initialization/output interruption can leave no complete response. The [plan](<plan.md>) includes future work, not guaranteed implemented capabilities.

| Exit code | Meaning |
| --- | --- |
| 0 | Command completed; not a clean-file or protection certificate |
| 2 | Missing, invalid or conflicting arguments |
| 3 | Capability, platform, installed service or dependency unavailable |
| 4 | Explicit authorization or operating-system permission missing |
| 5 | Execution, persistence or output failure |
| 6 | Partial or unconfirmed result, including unacknowledged service readiness |
| 124 | Cooperative operation budget expired, not a hard I/O timeout guarantee |
| 130 | Cancelled/interrupted |

### Calling VirusWise from a terminal or another program

**Choose the entry point:** use [main.py](<main.py>) for the GUI (it may request UAC and initialize application data); use [cli.py](<cli.py>) for automation without GUI startup. Run commands from the project root after installing the dependencies above. The directory-built EXE accepts the same CLI arguments after `--cli`: replace `python -B cli.py` with `VirusWise.exe --cli`. Separate install/uninstall modes are documented above.

**1. Windows PowerShell: launch, configure a session key, and capture the exit code**

The VT command below performs a real network hash lookup, but does not authorize upload. Upload additionally requires `--allow-upload`. Keep the key out of shared terminal history/logs; remove it from the session when finished.

~~~powershell
# Replace this with your checkout path, then use its Python environment.
Set-Location 'C:\path\to\viruswise'
python -B main.py
# The GUI command above blocks until the GUI exits; run CLI calls in another terminal.
python -B cli.py doctor --json

# Set only in this PowerShell session. Substitute your own key; do not commit it.
$env:VIRUSWISE_VT_API_KEY = '<your-api-key>'
python -B cli.py scan 'C:\Samples\sample.exe' --engine virustotal --allow-network --timeout 120 --json
$scanExitCode = $LASTEXITCODE
Write-Host "Scan exit code: $scanExitCode"
Remove-Item Env:VIRUSWISE_VT_API_KEY
~~~

**2. Recommended integration: invoke the CLI as a subprocess**

The following complete example runs the read-only `doctor` command. The commented replacement shows how to invoke a scan. Keep each argument separate and do not use `shell=True`; use an absolute checkout path so the caller can run from another working directory. If using a different Python environment, replace `sys.executable` with that interpreter’s absolute path.

~~~python
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"C:\path\to\viruswise")  # Change to your checkout.
# Use the interpreter/environment in which VirusWise dependencies are installed.
args = [sys.executable, "-B", str(ROOT / "cli.py"), "doctor", "--json"]
# To scan with explicit consent, replace the command tail after cli.py with:
# ["scan", r"C:\Samples\sample.exe", "--engine", "virustotal",
#  "--allow-network", "--timeout", "120", "--json"]
# VIRUSWISE_VT_API_KEY is inherited from this process environment, not argv.
try:
    completed = subprocess.run(
        args, cwd=str(ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False, timeout=180,
    )
except subprocess.TimeoutExpired:
    raise RuntimeError("Caller wait expired; external effects may still be active")

try:
    response = json.loads(completed.stdout)
except json.JSONDecodeError:
    raise RuntimeError("No complete JSON response; inspect stderr locally")

print("exit_code:", completed.returncode)
print("status:", response["status"])
print("result:", response["result"])
print("errors:", response["errors"])
# Nonzero responses can contain useful evidence; do not discard them via check=True.
# Exit 0 is not a clean-file certificate; exit 6 / ready=False must not unlock tests.
~~~

The subprocess timeout above only bounds the caller’s wait and may terminate the CLI. It is separate from the CLI’s cooperative `--timeout` budget and cannot undo an upload, saved whitelist, or SCM request. On a missing/truncated response, do not infer success.

**3. Direct Python API: scan a file or directory**

Run these snippets from the project root, or explicitly include that directory in your host process’s Python import path. The VirusTotal example performs a real hash lookup but does not upload. Set `VIRUSWISE_VT_API_KEY` first; unlike the CLI wrapper, the scanner requires `api_key` to be passed explicitly.

~~~python
import os
import threading
from core.scanning import ScanError, scan_path

cancel = threading.Event()
try:
    result = scan_path(
        r"C:\Samples\sample.exe", engine="virustotal",
        api_key=os.environ["VIRUSWISE_VT_API_KEY"],
        allow_network=True, allow_upload=False, timeout=120,
        cancel_event=cancel,
    )
except ScanError as exc:
    print({"code": exc.code, "exit_code": exc.exit_code})
else:
    print(result["status"], result["verdict"])
    for item in result["results"]:
        print(item)
# Another thread can call cancel.set(); cancellation is cooperative.
~~~

For ClamAV, use the absolute paths to a validated engine directory and its official signature database directory. This scan runs offline, needs no API key, does not use the VirusTotal whitelist, and does not automatically remediate files.

~~~python
from core.scanning import scan_path

result = scan_path(
    r"C:\Samples", engine="clamav",
    clamav_engine_dir=r"C:\Tools\ClamAV",
    clamav_database_dir=r"C:\Tools\ClamAV\database",
    timeout=120,
)
print(result["status"], result["verdict"])
~~~

For a custom ClamAV scan, pass a nonempty tuple of absolute Windows drive paths and `clamav_scope="custom"`; for a full scan, pass `path=None` and `clamav_scope="full"`. Archive extraction is opt-in: without an `authorize_archives` callback that explicitly returns `True`, recognized archives are skipped.

`scan_path()` returns a scan dictionary, **not** the CLI JSON envelope. Preflight failures raise `ScanError`; operational failures/partial results are normally returned through `status` and per-file results. A directory path scans recursively. Optional `on_event` receives scan dictionaries with `type` and `scan_id`; callbacks run synchronously and should not block or raise.

**4. Direct Python API: query/start/stop installed active defense**

The `start()` below is a real authorized operation: it can record/save the whitelist and request service startup. It enforces the hourly policy internally; callers do not need to record first. Keep the machine known-clean while recording. No service installation or automatic elevation is performed.

~~~python
from core.defense_control import start, status, stop

print(status())  # Read-only query of the installed service and baseline metadata.
result = start(allow_system_effects=True, timeout=120)
print(result)
if not result["ready"]:
    print("Protection readiness is not confirmed; do not run dependent tests.")

# Separate, deliberate stop operation; never implicit cleanup after an uncertain start:
# result = stop(allow_system_effects=True, timeout=120)
~~~

These APIs return `{ok, ready, code, exit_code, ...}` dictionaries, not the CLI envelope. `status()` succeeding only confirms the query. All current results have `ready=False`; even SCM `RUNNING` after `start()` returns `readiness_unconfirmed` / exit code `6`. `start()` and `stop()` also accept `cancel_event` and `on_event`; service/recording events use `event` rather than the scanner’s `type` field. Do not confuse these callback formats.

**5. Optional explicit whitelist recording**

Only use this when you deliberately want to learn and persist a new baseline. It enumerates/hashes running executables for at least 30 seconds and writes whitelist/configuration data; it is not a read-only probe and does not start defense. Normally `start()` handles this automatically. GUI manual recording also handles pausing its own defense; a direct recorder call does not pause GUI/service enforcement for you.

~~~python
from core.whitelist_recording import record_whitelist

result = record_whitelist(duration=30, timeout=120)
print(result["ok"], result["code"])
# ok=True means recording was committed, not that defense is ready.
~~~

### Configuration
Prefer the GUI for preferences. The [configuration loader](<utils/config.py>) resolves the data directory lazily. Boolean values in the text format are `1`/`0`; monitored paths are separated by `|`. CLI scans do not read this GUI API key. The GUI saves the `clamav_*` values after preparing or validating the engine and signature databases; set them through the Scan page, not by editing the sample. The final two fields below are maintained together by successful recording; leave them empty before the first recording, and do not fabricate or manually advance them. A missing or mismatched snapshot identity also requires re-recording.

~~~ini
apikey=
sensitive=0
auto_process=0
virustotal=1
clamav_engine_dir=
clamav_database_dir=
clamav_custom_paths=0
ad_enabled=0
delete_protection=1
batch_delete_threshold=5
modify_protection=1
monitor_dirs=C:/example/one|D:/example/two
wl_by_name=0
wl_by_hash=1
ad_warned_on_enable=0
theme=default
last_whitelist_recorded_at=
last_whitelist_snapshot_id=
~~~

## Protection Levels
The system uses a multi-tiered scoring approach:

| Score Range | Action |
|------------|--------|
| 0-20 | Logging only |
| 20-50 | Alert notification |
| 50-80 | High-priority alert + process marking |
| 80+ | Top-tier blocking: suspend/terminate process, persist block rules |

## Logging
All operations are logged with timestamps. View logs in the GUI or check:
- crash.log - Exception crash logs
- Console output for real-time monitoring

## Notes
- First run may require white-list recording (30-second process capture)
- Active defense works best with a populated whitelist
- Some features require administrator privileges
- Windows service requires LocalSystem account for optimal protection

---

## Quick Start

1. First run: `python main.py`
2. Record whitelist: Click **Record Processes for 30 Seconds** on the Settings page (30 seconds, captures all process hashes)
3. Enable active defense: Check **Enable Active Defense** in Settings
4. Start monitoring: The system will begin monitoring processes
5. Scan a file or folder: Select ClamAV for an offline scan, or VirusTotal for cloud analysis.
6. Full scan: Select ClamAV → `Full Disk` to scan eligible files on local fixed drives.

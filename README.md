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

## Command line and source code

Open PowerShell in the installation folder to list commands, check dependencies, or query the defense service:

~~~powershell
.\VirusWise.exe --cli --help
.\VirusWise.exe --cli doctor --json
.\VirusWise.exe --cli defense status --json
~~~

From a source checkout, run `python main.py` for the desktop app. For CLI commands, replace `.\VirusWise.exe --cli` with `python -B cli.py`.

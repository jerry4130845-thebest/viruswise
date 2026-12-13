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

## 命令行和源码

在安装目录打开 PowerShell，查看可用命令、检查依赖或查询防御服务状态：

~~~powershell
.\VirusWise.exe --cli --help
.\VirusWise.exe --cli doctor --json
.\VirusWise.exe --cli defense status --json
~~~

从源码运行时，用 `python main.py` 打开桌面端。命令行示例中的 `.\VirusWise.exe --cli` 换成 `python -B cli.py` 即可。

# VirusWise 双语离线安装器

## 快速打包：PowerShell 逐条执行

在 **VirusWise 项目根目录**打开 PowerShell（这里能看到 `viruswise.spec`）。先在 [versions.py](../versions.py) 设置版本和渠道：正式版用 `stable`，预览版用 `preview`。

下面四条命令在**同一个 PowerShell 窗口**里逐条粘贴，每次按一次回车。终端提示「多行粘贴可能导致意外执行」时，点取消，改为只复制一条。不用关闭提醒。

$version = python -c "from versions import CURRENT_VERSION; print(CURRENT_VERSION)"
$channel = python -c "from versions import CURRENT_CHANNEL; print(CURRENT_CHANNEL)"

python -m PyInstaller --noconfirm --distpath dist --workpath build viruswise.spec

if ($LASTEXITCODE -eq 0) {
    python -B installer/build.py `
        --onedir "dist\VirusWise-$version-$channel-windows-x64-local-candidate" `
        --version $version --channel $channel `
        --iscc "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" `
        --chinese-messages "$env:TEMP\viruswise-ChineseSimplified.isl"
}

~~~powershell
$version = python -c "from versions import CURRENT_VERSION; print(CURRENT_VERSION)"
~~~

~~~powershell
$channel = python -c "from versions import CURRENT_CHANNEL; print(CURRENT_CHANNEL)"
~~~

~~~powershell
python -m PyInstaller --noconfirm --distpath dist --workpath build viruswise.spec
~~~

**等第三条构建成功后**，再运行第四条：

~~~powershell
python -B installer/build.py --onedir "dist\VirusWise-$version-$channel-windows-x64-local-candidate" --version $version --channel $channel --iscc "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" --chinese-messages "$env:TEMP\viruswise-ChineseSimplified.isl"
~~~

成品在 `installer/`，正式版为 `viruswise_installer_v<版本>.exe`，预览版会加 `_preview`。这些命令只打包，不安装或上传。

## 构建说明

同一个 Setup 含 English 和简体中文。上面的命令使用当前用户安装的 Inno Setup 6；如果清空了临时目录，从 [Inno 官方语言页](https://jrsoftware.org/files/istrans/) 获取简体中文语言文件，并把最后一条的 `--chinese-messages` 改为它的实际路径。


构建脚本只接受可信的、已完成的 onedir。它不下载或运行载荷，也不以当前源码或目录名推断身份。脚本从两个 EXE 的内置 PE 资源读取实际构建版本及渠道，任一个缺失、格式错误或不匹配都在调用 ISCC 之前失败。旧 onedir 缺少身份资源，须重新构建，不能靠重命名变更渠道。此检查防止混用候选，不替代可信发布签名。

输出附件名（小写 v，无 `_offline` 或预览编号）：

| 渠道 | GitHub 标签（以 3.0.0 为例） | 安装器文件名 |
| --- | --- | --- |
| `stable` | `V3.0.0` | `viruswise_installer_v3.0.0.exe` |
| `preview` | `V3.0.0-preview`（Pre-release） | `viruswise_installer_v3.0.0_preview.exe` |

经核验的版本和渠道同时写入 Setup 的文件描述。产物写入 `installer/`。编译在临时目录进行，成功且通过 PE 头检查才替换同名产物，并打印 SHA-256。仅接受 x64、分别使用 GUI 和控制台子系统的 `VirusWiseLauncher.exe` 与 `VirusWise.exe`。只嵌入这两个程序、`_internal` 中的普通文件、[GPL 原文](../LICENSE)以及由 [build.py](build.py) 临时生成的 `viruswise-installed.marker`；另生成一个空的 `.viruswise-update.lock`，供普通用户读取。条款页另嵌安装须知。只为全机和仅为我模式生成卸载元数据和卸载器（应用的 `_setup` 子目录），不属于 PyInstaller 载荷。不会打包 onedir 根下其他文件。

同一标记文件按模式写入精确 ASCII 字节，不含 BOM 或换行：仅为我 `VirusWise Setup`（兼容旧记录）、全机 `VirusWise Machine Setup`、便携 `VirusWise Portable`。只检源码时，在上述命令加 `--syntax-only`：编译器使用 `ISCC /O-`，且不进入产物发布分支。

## 发布前怎么测三种模式

不用虚拟机，也不用为了测试删除或移动旧目录。先确认当前用户目标 %LOCALAPPDATA%\Programs\VirusWise 未使用，然后双击安装包（不要右键以管理员身份运行）。

1. 看启动页是否能选 English 和简体中文；可以先选一种，进到条款页点取消，再用另一种语言安装。
2. 在 Inno 权限对话框选择「不提权继续」，接受条款后选择「仅为我安装」，勾选桌面快捷方式。预期程序装到 %LOCALAPPDATA%\Programs\VirusWise，不需要 UAC；安装完成后可以勾选「打开 VirusWise」。
3. 从托盘菜单彻底退出 VirusWise 后，分别从开始菜单和桌面快捷方式打开，确认无黑框及意外 UAC；完成页的「打开 VirusWise」也应无黑框。改一个无关紧要的偏好，重开确认它记得住。个人数据目录是 %LOCALAPPDATA%\VirusWise。
4. 全机安装选择「为此电脑的所有用户安装」。如果 `C:\Program Files\VirusWise` 已存在，遇到提示就停，不清目录、不动 ACL，也不启停服务。全机安装后，检查开始菜单中默认入口及单独的「VirusWise（普通权限）」。
5. 另一轮从「不提权继续」进入，选择「释放便携版」。指定本地空文件夹（可新建），确认无卸载器、应用注册项、快捷方式和完成页自动启动选项，从目标目录手动打开启动器。从非空目录（包括只含隐藏文件）、重解析点、固定安装目标以及管理员会话分别尝试，预期拒绝。用「上一步」在便携与仅为我之间切换，确认目标、任务及最终行为随选择变化。

如果某一步表现不同，记下选择的语言、安装模式及报错原文；别贴密钥或配置文件内容。

## 桌面与命令行入口

已安装版本的默认开始菜单、可选桌面快捷方式和完成页均无参数启动 GUI 子系统的 `VirusWiseLauncher.exe`。全机另外建立开始菜单入口「VirusWise（普通权限）」，只向启动器传 `--desktop-standard`。便携版从释放目录手动运行无参数启动器。CLI 和 SCM 仍直接使用控制台子系统的 `VirusWise.exe`；启动器不是任意参数的转发器。

桌面无控制台时，打包运行时钩子也为 NiceGUI 的 multiprocessing 窗口子进程设置 `CREATE_NO_WINDOW`；仅隐藏首层进程不足以防止子进程另开控制台。关闭至托盘本来就应保留桌面和 WebView2；彻底退出时，pywebview 会释放 WebView2 私有实例并为对应浏览器进程等待最多 3 秒，但不是强制终止。发布前需实际确认各桌面入口不闪黑框，以及彻底退出后本应用的启动器、桌面/窗口进程和 WebView2 进程退出。不要把其他应用的 WebView2 进程算作残留。

## 行为与阻断条件

- Inno 原生权限对话框只有全机和当前用户两种作用域，不能增加第三个按钮。同一安装器保留真正的权限对话框：全机沿原生 UAC 流程；「不提权继续」之后，接受条款，再于向导选择「仅为我安装」或「释放便携版」。已经提权的进程不能执行当前用户安装或便携释放，请关闭后从普通会话重新打开；不会伪装降权。
- 全机固定安装到 Program Files，当前用户固定安装到 LocalAppData\Programs。便携可以选择普通权限能写入的本地固定盘或可移动盘上的空目录，但不能使用磁盘根目录、固定安装目录及其子目录。便携不做服务检查，不写应用/卸载注册表，不建快捷方式，不启动程序。
- 不接受 `/DIR`、应答文件或静默安装。Inno 的 `/ALLUSERS` / `/CURRENTUSER` 只指定初始权限作用域，不绕过协议、路径校验或覆盖边界；`/CURRENTUSER` 仍在向导选择仅为我或便携。已安装版本的完成页「打开 VirusWise」默认不选，勾选时 Inno 使用原始用户上下文。
- 未知同名目录、重解析点、文件类型冲突或路径读取失败直接阻断；不根据模式标记识别安装所有者。安装器文件清单写入相应安装作用域的普通应用注册表键，不写服务注册表。没有递归删除、终止应用或重启后替换。
- **现有目录不执行就地覆盖。** 安装记录匹配时向用户确认，再只读核验已知服务、服务镜像/服务 DLL、已有程序的 SHA-256 和排他打开检查。任意服务宿主仍可能通过间接加载、路径别名或注册变化使用本安装；已有目录的 ACL 和原子替换/失败恢复也未经验证，所以当前源码即使通过筛查也阻止写入，不提供放行开关。避免因此手动删除、搬动或重命名现有安装目录或隔离内容。
- 发布前在隔离 Windows VM 验证三种模式、UAC 接受/拒绝、协议拒绝、静默参数、`/DIR`、启动身份、程序退出/占用、未知或重解析目录、注册但未启动的服务、别名和包装器、安装/卸载后保留用户数据以及安装失败后的状态。固定安装路径仅描述首次安装的预期行为，不代表已经通过运行时测试。

参考 Inno 官方文档：[权限选择](https://jrsoftware.org/ishelp/topic_setup_privilegesrequiredoverridesallowed.htm)、[完成页运行标志](https://jrsoftware.org/ishelp/topic_runsection.htm)、[安装前事件](https://jrsoftware.org/ishelp/topic_scriptevents.htm)。

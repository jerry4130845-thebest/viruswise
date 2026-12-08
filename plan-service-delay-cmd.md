# 任务规划：开机防护延迟与 CMD 规则

> 状态：用户已确认，实施中；预计涉及服务安装和状态、服务入口、CMD 规则和设置页。

## Part 1：执行摘要

- **延迟 A（推荐）**：Windows 照常启动服务，只推迟防护生效。默认开机约 60 秒，可设置 1–3600 秒；开机窗口内从系统服务面板启动也等剩余时间，窗口过后重启服务不用再等。无计划任务，不改系统全局延迟。延迟 B：推迟服务进程本身，另走开机计划任务方案。
- **CMD A（推荐）**：仅暂停命中规则且能独立核实由 CMD 实际创建的下载子进程，30 秒自动恢复，不暂停父终端。证据不足只告警。CMD B：这一轮只补后台告警，不启用挂起。
- 不改变已验收的 PowerShell 行为。不部署、不重启、不改既有配置或依赖，不引入 ETW。源码和隔离测试通过后，再请用户自行部署测试包。

### 验收
- [ ] 区分配置了延迟、确实在等、已经就绪；无有效启动证据不能假报。
- [ ] CMD 只在可信归因和规则都满足时暂停，回环文件在解除后完整写出；否则只告警。PowerShell 不退化。

## Part 2：执行蓝图

1. **延迟**：在服务控制和向导增加独立的防护延迟选项；将新的延迟值存放在受保护的部署数据内，不改原配置。原系统管理延迟仍是另一个选项。使用 Windows 单调开机计时，不从每次启动服务重新计时，不猜测开机/手动原因。验证安装失败回滚及切回手动。
2. **状态**：等待记录沿用当前服务实例和时间证明校验。停止、旧记录、无有效基线、时钟或权限异常不能显示「服务已延迟-等待中」。超过延迟只允许进入初始化，不直接显示「服务已准备好」。
3. **CMD**：先评估现有事件是否能证明实际创建者，普通父 PID 或 WMI 父 PID 不足，不降低阈值、不用 ETW。若不能取得独立可信证据，保留审计并报告无法交付暂停。不放宽 WTS 普通用户边界，复用同一核验句柄和有期限的暂停。
4. **测试**：受控时钟与 SCM/监控替身检查超时、撤销、错误配置与归因失败；Python 语法、`git diff --check`；用无害本机回环另验有效路径，遵守非 GUI 自动化白名单一小时时效。不修改已有测试文件。

### 实施与验证

- 已接入自定义开机防护延迟：服务仍是 SCM 自动启动，防护从 Windows 开机时刻计时，默认 60 秒。受保护的等待状态与就绪状态分开。以 180 秒做首次实机测试，留出登录/打开应用的时间。
- CMD 后台仅审计：现有 WMI 提供的是记录的父 PID，不是独立的创建者证明；不挂起 CMD 或 curl。对命中且核验关联的事件记 `creator_unverified`。没有启动 ETW。
- 向导 8 条模拟路径及 3 组状态/去重检查通过；后端计时、停止、回滚、记录过期和 CMD 审计模拟通过；5 份 Python 文件语法检查、git diff --check、PyInstaller onedir 构建通过。未部署或重启，未验新版实机。
- 完整测试包：`C:\Users\zhenz\AppData\Local\Temp\VirusWiseDelayCheck-20261207\dist\VirusWise`。旧服务不会自动迁移。
- 实机交接前只读核对：系统登记的是旧包（EXE SHA-256 前缀 `48BBB7D8`，测试包为 `953FDE0E`），服务为 `Stopped / Disabled`，描述仍是旧格式，没有防护延迟字段。需要由用户部署测试包，并用新版向导配置延迟后重启；已存在服务不会被安装向导覆盖。

### 重启后补查（只读，不启停服务）

如果登录时已经过了等待期，可以在 PowerShell 看应用事件；以同一次开机的两条事件和 SCM 设定为准。

```powershell
$svc = Get-CimInstance Win32_Service -Filter "Name='VirusWiseActiveDefense'"
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$svc | Select-Object State, StartMode, Description | Format-List
"Windows boot: $($boot.ToString('o'))"
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='VirusWiseActiveDefense'; StartTime=$boot} -ErrorAction SilentlyContinue | Where-Object {$_.Message -match 'waiting for the boot protection window|PowerShell enforcement initialized'} | Sort-Object TimeCreated | Select-Object TimeCreated, @{Name='SecondsAfterBoot';Expression={[math]::Round(($_.TimeCreated - $boot).TotalSeconds,1)}}, Message | Format-List
```

预期：描述包含 `ProtectionDelaySeconds=180`；先出现 `waiting for the boot protection window`，然后出现 `PowerShell enforcement initialized`。后者相对 Windows 开机不应早于设定时间（墙上时钟可能校准，遇到明显偏差另查）；初始化可能多花几秒。旧包实查只能看到无延迟字段的 `Stopped / Disabled`，没有得到新版验收事件。

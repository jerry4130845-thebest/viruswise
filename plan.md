# VirusWise 自动更新与发布指南

## 1. 目标与边界

- 当前本地版本基线为 **2.6.6**。
- 在左侧导航栏最底部放“检查更新”按钮，所有页面均可使用。
- 启动约 1.5 秒后，后台读取上次检查时间：从未检查或已满 24 小时才联网。
- 持续运行时按“最近一次检查尝试时间 + 24 小时”继续安排自动检查。
- 手动按钮不受 24 小时限制；手动检查也重新计算下次自动检查时间。
- 成功、断网、超时、限流、不规范标签等**已经发起的检查尝试都计时**。
- Windows 新布局打包版：有可用资产时，征得确认后下载，由独立更新器安装。源码模式、旧平铺版或无合规资产仅提供发布页。
- 不修改查杀、主动防御、服务管理、依赖或现有用户配置数据。

## 2. 文件范围

| 文件 | 职责 |
| --- | --- |
| [ui/app.py](<ui/app.py>) | 左下角按钮、后台线程、结果队列、主线程提示、周期调度与退出清理 |
| [utils/config.py](<utils/config.py>)（本轮未改） | 时间解析、磁盘权威元数据保护、跨进程原子检查预约 |
| [utils/update_checker.py](<utils/update_checker.py>) | 版本常量、版本比较、GitHub 查询、结构化结果与错误处理 |
| [main.py](<main.py>) | 打包版启动门禁和新版就绪确认 |
| [updater.py](<updater.py>)、[updater.spec](<updater.spec>) | 独立 Windows 更新器、安装与恢复协议 |
| [utils/updater.py](<utils/updater.py>) | 下载、ZIP/PE 验证、Windows 安装锁与覆盖回滚 |
| [viruswise.spec](<viruswise.spec>) | 构建 Windows onedir、收集更新器和内置版本清单 |
| [plan.md](<plan.md>) | 实现方案、发布要求与验证清单 |

## 3. 版本与 GitHub Release 约定

仓库：[jerry4130845-thebest/viruswise](https://github.com/jerry4130845-thebest/viruswise)。

查询地址：

~~~text
https://api.github.com/repos/jerry4130845-thebest/viruswise/releases/latest
~~~

- 使用 GitHub 的 **Latest 正式 Release**，不是仓库 tag 列表，也不遍历所有历史版本。
- 新 tag 必须为大写 V 加三段非负整数、两个英文句点，例如 V2.6.7、V3.0.1、V3.5.6。
- “三段”不是固定三字符：也支持 V3.10.0，按整数元组比较，不按文本或小数比较。
- 不接受缺段、多段、后缀、前后空白或小写前缀，例如 V3.0、V3.0.1-beta、v3.0.1。
- 只有远端版本严格大于本地版本才提示更新。相等或更旧不提示升级，不提供降级。
- 旧版不规范 tag 无须改写：遇到时提示“暂时无法判断更新”，不崩溃，也不谎报“已最新”。
- 不把 Release 标题当成版本号；不接受草稿或预发布版本。
- 浏览器链接由固定仓库和验证过的 tag 构造，不采用响应中的任意链接。

> 本方案依赖 GitHub 的 Latest 指向你要推广的版本；它不保证是所有历史 Release 中数值最大的版本。发布新正式版时请确认其被设为 Latest。

## 4. 时间持久化与并发

配置使用程序既有位置，由 [utils/config.py](<utils/config.py>) 的路径逻辑决定。新增字段示例：

~~~ini
last_update_check_at=1794873600.0
~~~

- 时间为 Unix 秒，可跨重启、跨时区比较；24 小时等于 86400 秒。
- 缺失、空值、无效、非有限数、非正数视作需要检查；未来时间视为时钟回拨，重新检查并修正。
- 在现有稳定 sidecar 文件锁内，重读磁盘、判定到期、记录本次尝试，再释放锁做网络请求。
- 默认在获得锁后取当前时间，避免排队线程把另一线程稍新的时间误判为时钟回拨。
- 多个程序实例同时自动检查时，只有首个到期预约成功者联网；手动操作仍可强制检查。
- 普通设置保存不能回退磁盘上的检查时间；窄事务也不会覆盖主题、API Key 或白名单元数据。
- 复用已有同目录临时文件、fsync、原子替换和跨进程锁，不引入第二套配置机制。
- 无法保存检查时间时不发请求：手动显示原因、自动记日志，本进程 24 小时后重试；手动仍可立即重试。因为未成功写盘，重启后会再次尝试预约。

## 5. UI 与错误策略

- 按钮固定在左侧导航底部；检查期间禁用并显示“正在检查…”，避免重复任务。
- 配置锁、磁盘及网络均在独立 daemon 线程执行，不阻塞主线程。
- 后台只投递结果，不调用 Tk，包括不从后台调用 after。
- 主线程每 100 毫秒轮询结果，恢复按钮并重排下次检查。
- 有更新且可自动安装：显示版本、大小和退出提示，由用户明确确认；下载可取消。否则提供固定仓库的发布页。
- 无更新：只在手动检查时弹提示。
- 失败、无 Release 或标签不规范：手动提示，自动只记录日志。
- HTTP 连接超时 5 秒，读取超时 15 秒；这是请求阶段超时，不是整个流程的硬性总时限。
- 403/429 限流、404、HTTP 错误、无效 JSON、TLS/网络失败均不能当作“已最新”。
- 退出时取消自动检查/启动回调及结果轮询；迟到结果不会访问已销毁的界面。
- 检查请求不会阻塞关闭。下载中关窗会请求取消，网络调用返回后完成清理再结束进程；下载不被算作扫描。

## 6. 自动安装与恢复（协议 2）

1. 固定使用 `VirusWise-Vx.y.z.zip`（对应 Release tag），要求唯一同名上传资产、上传完成、大小有效、GitHub 提供 SHA-256、下载 URL 指向固定仓库。其他附件不会被选中。仅接受 GitHub 和允许的资产 CDN HTTPS 跳转。
2. 后台下载到受管理员保护的独占目录；流式检查长度和 SHA-256，代理/TLS 错误或取消时不覆盖。确认更新后，再从固定 tag `updater` 下载 `updater.zip`，按客户端内置的大小和 SHA-256 校验，解压到安装目录之外的受保护事务目录。只启动该事务中的更新器，它会重验主程序 ZIP。主程序 ZIP 的同源 SHA-256 不是独立的发布签名。
3. 更新器核实旧进程路径和创建时间，再发就绪信号。界面必须提交，更新器等待 Windows 进程句柄变为已退出，不能只等窗口销毁或固定睡眠。如果服务已运行、正在启动/停止，或者无法确认状态，拒绝安装，不会操作服务。
4. 独占安装锁内安全解压到同卷的受控目录并重新检查服务；拒绝越界路径、重复/冲突、链接、重解析点、非托管文件、错误版本/协议/PE 架构。先移开旧主 EXE，备份并替换运行时，最后放入新主 EXE。只更新主程序 EXE 和整个 `_internal`；不要把用户数据放在这个运行时子目录内。安装根的 `data`、配置、白名单、配置档、隔离区和其他文件原样保留。
5. 用明确的安装路径启动新版。在界面完成初始化后，新版必须确认 PID 和内置目标版本。确认后才释放门禁、清理包及备份，新版负责在独立进程退出后删除其临时副本；被占用时下次启动重试。无确认或覆盖失败时，更新器尝试还原原版，无法确认回滚时保留备份和日志。

如果机器在替换过程中断电或更新器被终止：**先保留安装根和更新事务目录，不要删除门禁或备份**。在管理员 PowerShell 中，确认其他 VirusWise 实例已退出、服务已手动停止；找到失败提示给出的受保护事务目录（系统 Program Files 下的 `VirusWise-update-<事务编号>`，编号可从安装根的 `.viruswise-update.pending` 查看）。保留该目录的 `runner` 子目录及其依赖，从该子目录运行 `VirusWiseUpdater.exe --recover <事务编号>`。恢复只处理同一事务；如果已持久记录新版确认，则仅收尾，否则尝试回滚。有占用或异常时不要强行覆盖，先保留 `error.json` 与备份。

## 7. 发布步骤

1. 修改 [CURRENT_VERSION](<versions.py#L3>) 为实际发布的三段数字版本，例如 `3.0.1`。使用与已发布更新器匹配的 Windows Python 架构，仅构建主程序（不需要本地更新器，也不会下载它）：

~~~powershell
python -m PyInstaller --noconfirm viruswise.spec
~~~

2. 从**从未运行过的干净构建产物**中归档；不要压缩外层 `VirusWise` 文件夹，也不要从已含运行数据的安装目录制作包。可在仓库根运行：

~~~powershell
python -m zipfile -c VirusWise-V3.0.1.zip dist/VirusWise/VirusWise.exe dist/VirusWise/_internal
~~~

3. ZIP 根目录只有 `VirusWise.exe` 和 `_internal/`；内含打包生成的版本/协议清单和运行时。发布正式 tag `V3.0.1` 并设为 Latest；确认 API 的 asset `digest` 字段已生成。
4. **首次切换到协议 2 需手动安装一次**。使用干净目录并按需迁移 `data` 和 `quarantine`。已有服务若指向旧路径，需单独迁移，不会自动重注册。后续更新由协议 2 客户端从 GitHub 自动下载独立更新器。

> 建议安装在本地 NTFS 上、仅受信人员可写的专用目录。不要使用网络共享、联接点或多人可写的安装目录；和原有管理员启动要求一样，安装目录的可执行文件必须可信。

## 8. 第一阶段检查更新验证（历史）

自动验证只用临时配置、模拟 HTTP 与 AST 提取的 UI 方法，不导入或启动完整 GUI，不触发查杀/主动防御，不修改用户运行数据，不安装包。

- [x] 三个 Python 模块语法通过。
- [x] 大版本、小版本、补丁版本及多位数字比较正确；严格拒绝非三段版本。
- [x] 首次检查、24 小时前一秒、恰好 24 小时、手动覆盖、失败记时与重新读取持久时间。
- [x] 无效/未来时间恢复；旧设置缓存不会回退新时间，白名单元数据及其他设置不丢失。
- [x] 8 个进程同时预约只有一个获准，未实际联网；原子替换失败保留旧配置并清理临时文件。
- [x] 模拟正式新版本、相等/较旧版本、不规范 tag、草稿/预发布、404/403/429/500、无效 JSON、超时、断网和 TLS 错误。
- [x] 模拟 UI 忙碌防重入、手动重排、主线程结果处理、关闭后不再调度或弹窗；真实后台线程执行提取的 worker 时没有调用 UI。
- [ ] 人工打开真实程序，检查左下角位置、点击反馈及浏览器跳转。
- [ ] 实际打包后复测检查和重启后的时间读取。

### 已执行验证的部分真实输出

~~~text
PASS: stale-save protection, persistence, automatic boundary, manual override
PASS: 8 concurrent processes reserve exactly one automatic check
PASS: HTTP failure persists, restart-style recheck skips, manual retry bypasses (mocked)
PASS: atomic-write failure leaves old config intact and removes temporary file
PASS: one worker, manual force, old timer cancelled, no worker UI calls (AST)
PASS: shutdown cancels both timers and is idempotent (AST; no application started)
~~~

验证命令使用系统 Python 3.11、-B 禁用字节码写入、临时目录注入配置路径、unittest.mock 模拟网络；UI 方法由 AST 提取，未导入完整应用。没有修改既有测试文件、用户配置或依赖。

真实 GUI、真实 GitHub 链路与打包属于单独的人工/发布验收；不能用模拟通过代替。

## 9. 自动安装验证（原内置更新器，历史）

PyInstaller 6.20 在 Windows 临时目录实际构建主程序和独立更新器。用发布命令生成 ZIP，并在本地磁盘临时安装目录验证。最终输出：

~~~text
PASS: 7 Python/spec files compile
PASS: publisher ZIP has expected layout: 1265 entries
PASS: real Windows replacement + mocked ACK + cleanup
PASS: failed startup restores old files and preserves user data
PASS: packaged --help exits 0 without initializing data
PASS: copied independent helper launches and rejects missing handoff (exit 2)
PASS: live Windows process path, creation time and wait handle
~~~

另验证了 Windows 共享/独占锁、49 种替换与回滚中断组合、重解析点及硬链接拦截，以及下载/服务状态/UI 的模拟分支。未运行真实 GUI，未用正式 Release 下载测试，未执行管理员态完整旧版升新版验收。在 `R:\Temp` 的替换测试遇到 WinError 1；上述通过记录来自本地 C 盘。

## 10. 关于按钮与统一版本号（已实现）

- 在左侧导航栏底部、「检查更新」上方加「关于」按钮。打开小窗口，显示 VirusWise 和当前版本。
- 提供 [GitHub 项目主页](https://github.com/jerry4130845-thebest/viruswise) 和 [B站空间](https://space.bilibili.com/435616692) 两个按钮；只有点击链接按钮才用默认浏览器打开。
- 在项目根目录新增 [versions.py](<versions.py>)，集中维护 `CURRENT_VERSION`，保留当前值 `2.6.6`。界面、更新检查、启动确认和打包清单沿用此值。
- 范围：新增 [versions.py](<versions.py>)，修改 [ui/app.py](<ui/app.py>)、[utils/update_checker.py](<utils/update_checker.py>)、[viruswise.spec](<viruswise.spec>) 和本文。不改更新流程、配置、依赖或既有测试。
- 已通过：5 个 Python/spec 文件语法检查；模拟更新版本比较；关于按钮、版本显示、两个链接、弹窗复用与关闭；打包清单版本生成。未启动完整程序或真实浏览器，本轮未重新打包。

## 11. 独立更新器发布与验证（协议 2，已实现）

- 主程序打包不再查找或收录本地更新器。保留现有无控制台设置，沿用版本清单，正常发布只构建主程序；打包时不联网。
- 仍从正式 Latest Release 选择主程序 ZIP。用户确认更新后，再从同仓库的固定 `updater` tag 下载 `updater.zip`；该 tag 不设为 Latest。更新器只存在于受保护的临时事务目录，不安装到主程序目录。
- 下载的更新器启动前须匹配客户端固定的 SHA-256，并通过路径、文件类型、协议和架构校验。下载、校验或启动失败时不退出旧程序，不回退执行其他来源。若替换这一 ZIP，需要用新摘要构建支持它的主程序。
- 更新安装协议切换为仅替换主程序 EXE 和运行时目录，保留用户数据、回滚和新版就绪确认。旧版在首次迁移到新协议时需手动升级一次；上一轮的备用更新器 ZIP 不能直接作为新协议产物。
- 本次已构建独立的 Windows x64 包。把这份 **原始** `updater.zip` 上传到 GitHub 的 `updater` Release，不能重压缩；该 Release 不设为 Latest。包大小 **12,925,800 字节**，SHA-256 为 `157b7aa148b124020b5c23be27484fb2aecca5cc4af077b9cc1515d4447f97d8`。
- 如确需重建更新器，使用 [updater.spec](<updater.spec>) 单独构建后，在其 `_internal` 中加入 UTF-8 `updater-release.json`，内容为 `{"protocol":2}`；把 `VirusWiseUpdater.exe` 和 `_internal` 放在 ZIP 根目录。重新核对并配置 [viruswise.spec](<viruswise.spec#L13-L15>) 的包大小和 SHA-256。**不要直接覆盖已发布且被旧客户端固定的 ZIP**，否则这些客户端会拒绝下载；需另做兼容发布安排。
- 已在空输出目录实际构建主程序，确认没有包含更新器。验证了模拟下载成功、404、摘要错误和取消；验证了下载后解压的更新器可启动、失败时不启动更新器，以及 Windows 临时目录的文件替换、回滚和用户数据保留。未上传 GitHub，也未通过真实发布地址做完整 GUI 更新。

## 12. VirusWise 扫描与防护扩展（分阶段）

### 12.1 一眼看懂

| 步骤 | 做什么 | 做完怎么看 |
| --- | --- | --- |
| 1. 本地离线扫描 | 用 ClamAV 扫文件或文件夹，Defender 保留为可选项 | 断网、没有 Defender 也能扫描；界面显示命中、未命中或未判定 |
| 2. WinPE 救援 | U 盘携带扫描器和病毒库，用命令行只读检查硬盘 | 原版 x64 WinPE 实际启动后能选盘、断网扫描、不改待查盘 |
| 3. 下载自动扫描 | Chrome、Edge、Firefox 下完文件后，后台调用选定引擎 | 临时文件不扫，下载完成后开始；扫不动就明确提示 |
| 4. PowerShell / CMD 防御 | 先对可疑启动告警；事前拦截另走 Windows 策略 | 正常脚本不因进程名被拦，告警能说明原因 |
| 5. 网页自动检查 | Chrome / Edge 打开或跳转就查云端；VirusTotal 留给手动深查 | 启用一次就能自动查，命中才提醒，不上传原始网址 |

实施顺序：用户确认 PE 用微软原版 x64，先完成普通 Windows 的 ClamAV 离线扫描，再试跑原版 WinPE 并做救援包，随后再接下载扫描和命令防御。网页检查为独立功能。此次验证临时文件只放工作区，不安装系统组件。

### 12.2 第一步：独立本地扫描

**给人看的说明：** 现在 Defender 路径靠系统的 MpCmdRun.exe。新增「本地离线（ClamAV）」后，没有 Defender 也能查；不上传文件，不自动删除。

- 拟新增 `core/clamav.py`，接入 [扫描核心](<core/scanning.py>) 和 [界面](<ui/app.py>)。复用现有任务取消、超时、结果回传方式，不改 VirusTotal 文件扫描与 Defender 行为。普通 Windows 先做手动单文件／指定目录扫描，首版引擎路径只在会话中生效，不增配置和 CLI 参数。
- 使用预先准备的固定兼容版本、官方病毒库和可信绝对路径。核验可执行文件及库来源与目录权限，禁止从 PATH、下载目录、临时目录或普通用户可写位置执行；不走 shell。病毒库更新独立处理，首版不自动安装、下载、更新或打包第三方组件。
- 扫描时间、大小与归档深度设限；不自行解包到磁盘。只在确认目标完成扫描时显示「未命中」；缺库、超限、加密、不可读或取消说清楚。显示可确认的库版本或日期；本地引擎失效不静默改用 Defender 或 VirusTotal。
- 验收：模拟命中、缺库、超时、取消、归档限额及不回退；获准后在预装环境断网运行，用无害标准检测文件验证命中并测量库加载开销。若必须完全不引入外部引擎，纯 Python SHA-256 黑名单只能作为有限补充，不能替代主引擎。

**普通 Windows 怎么用：** 从 [ClamAV 官方发布](https://github.com/Cisco-Talos/clamav/releases) 准备 Windows x64 程序和官方签名病毒库。先验证官方便携 ZIP 的摘要，再由管理员放到受保护的 NTFS 目录，例如 `C:\Program Files\ClamAV`；不在下载目录直接运行提权扫描，也不改系统 ACL。VirusWise 的「病毒查杀」页选择 ClamAV 单文件或文件夹模式，首次点击「ClamAV 位置」选择程序和病毒库目录，再选择目标；路径仅本次会话记住。

**实测状态（普通 Windows x64）：** 已接入 ClamAV 1.5.5。校验官方 ZIP 的 SHA-256 `90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4` 后，FreshClam 单次返回 0：主库 63、日库 28197、字节码库 339，含对应的分离签名。用真实扫描进程验证中文路径、安全样本及部分覆盖；工作区只作为非管理员测试目录，测试替换了部署位置检查和临时目录，另验证生产入口会拒绝从该目录启动。未做提权 GUI 验收，也没有启动 WinPE 或生成救援包。

**这台电脑不必重下：** 便携 ZIP、官方库和验证日志留在 Git 忽略的 `data/clamav-win-smoke-f135f2a7/`（约 460 MiB）。管理员解压已验摘要的 ZIP 到 Program Files 下的新目录；把 `official-db/` 的三份 `.cvd` 和对应三份 `.cvd.sign` **复制**到 Program Files 下新建的病毒库目录，勿从工作区剪切，以免沿用可写权限。留着程序目录的 DLL 和 `certs/`。更新用 [FreshClam](https://docs.clamav.net/manual/Usage/Configuration.html) 单独进行，维持 `ScriptedUpdates no` 以保留完整签名 CVD，不混用 CLD。

#### 12.2.1 扫描页改版与全盘验收（待确认）

**给人看的说明：** 在「病毒查杀」页直接选「引擎 + 扫描范围」，不再用设置页的启停开关来选引擎。VirusTotal 可扫单文件和文件夹；ClamAV 可扫单文件、文件夹、自定义范围及全盘。自定义可添加多个文件、文件夹或盘符，开始前可删选项；切换引擎后，不支持的模式不显示或禁用，不自动换引擎。

- 全盘定义为所有已挂载的本机固定卷上的可读取文件，不默认扫网络盘或移动盘；可在自定义中点选符合条件的本地卷。显示实际盘符、扫描项、命中和未扫原因。锁盘、重解析点、无权限、归档内部加密和文件超限按未扫或部分覆盖报告。
- [ClamAV 后端](<core/clamav.py>) 目前固定 4,096 个枚举条目并保留句柄；不能仅加「全盘」按钮或把上限改成无穷。改成逐卷、可取消的受限批次扫描，用唯一文件身份去重，批次完成释放句柄，遍历继续推进；批次数超限、超时、输出和引擎故障都要显式计入未完成。继续使用受保护引擎和只读扫描，不恢复云端上传。验收用隔离临时卷／虚拟机验证跨批次（超过 4,096 项）仍能走到末尾及多卷汇总，不先扫用户实际全盘。
- [界面](<ui/app.py>)、[扫描路由](<core/scanning.py>)、[ClamAV 后端](<core/clamav.py>) 和本计划为拟改范围；既有 VirusTotal 授权、API Key 设置、阈值及默认不上传的规则保持不变；不改配置文件、依赖、测试文件、浏览器扩展或 Minecraft 相关内容。
- Defender 尚未决定是否彻底移除。建议只从 VirusWise 图形界面的扫描和引擎设置退场，ClamAV 接管全盘；保留现有 CLI/后端兼容，不卸载 Defender、不关闭 Windows 实时防护。若改成删除 CLI/后端，需重新确认范围及对既有下载方案的影响。
- 阳性验收用 EICAR 无害标准测试件；真实 ClamAV 应报出签名，实际扫描页还需显示命中文件与签名，不把加密或限额写成病毒。EICAR 是阳性对照，不是运行真正的恶意样本，也不为验收停用系统防护。
- 已验证引擎阳性：Windows x64 下 ClamAV 1.5.5 与官方库对标准样本输出 `stdin: Eicar-Test-Signature FOUND`、`Infected files: 1`，退出码 1。仅验证真实引擎命中；扫描页报表、多目标、全盘验收尚待实现。

### 12.3 第二步：Windows PE 救援扫描

**给人看的说明：** Windows 起不来，也能从可信 U 盘启动工具扫盘。先做能用的命令行版，不把整套桌面程序搬进 PE。

- 先在 [微软 ADK 原版 x64 WinPE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-intro?view=windows-11) 试跑 [ClamAV 官方便携 ZIP](https://docs.clamav.net/manual/Installing.html)。验证运行库、病毒库、中文路径和内存后，再新增独立救援控制台入口及独立打包描述，复用本地引擎；不修改现有 GUI 打包和更新器。不依赖待查盘上的 Windows、Defender、WMI、PowerShell、已安装 Python 或服务；不从待查盘加载程序或 DLL。
- 按卷标、容量与当前盘符确认扫描目标，不假定系统盘是 C:。跳过 PE 启动卷和工具卷，默认只读、不改注册表、不隔离；BitLocker 锁定、驱动未识别或卷不可读时报告未扫描。报告默认显示在终端，只有指定独立介质才写文件。浏览器和命令监控不进入救援版。
- 验收：用可回滚虚拟机启动真正的 WinPE，断网测试命中、正常文件、中文路径、变更盘符、缺库及锁卷，核对待查文件未被修改。兼容失败先报缺口；第三方 PE 按用户指定镜像另验，x86/ARM64 不算首版。一体式救援 ZIP 是否附带引擎／病毒库，要先确认分发条款。

### 12.4 第三步：下载落盘后自动扫描

**给人看的说明：** 在 VirusWise 里开启后，文件下完就自动扫。默认看 Windows「下载」文件夹，也可添加浏览器的自定义下载目录。

- 拟新增 `core/download_monitor.py`，在 [界面](<ui/app.py>) 提供独立开关和 ClamAV／Defender 二选一。首版仅 GUI 运行且手动开启时监听当前用户选定的本地目录，不认定所有新文件都来自浏览器，不读历史、不装扩展、不自动补扫启用前的旧文件。
- 监听创建、写入、改名；忽略 .crdownload、.part，等最终文件稳定且无明显写入占用。用有界队列、文件身份和版本去重；事件溢出时有限补查。派发前复核身份和路径边界，跳过重解析点、网络路径和无法确认的文件。队列满、文件消失、超时、停用都要反馈；后台不直接操作 GUI。
- Defender 需要明确接受可能按系统策略处置文件；不改变它的云保护策略，也不把其返回成功写成「无毒」。VirusWise 不自动上传、删除或隔离。此功能是落盘后补查，不承诺先于用户打开文件。
- 验收：临时目录模拟慢写入、改名、占用、路径替换、同名覆盖、重复通知和停止监听；随后用无害文件实测 Chrome、Edge、Firefox，确认原有手动扫描不受影响。

### 12.5 第四步：PowerShell / CMD 命令防御

**给人看的说明：** 正常终端照常用；遇到可疑启动就说明原因。要在命令运行前拦，得另外配置 Windows 自己的安全策略。

- 拟新增 `core/command_guard.py`，接入 [进程监控核心](<core/active_defense.py>) 与 [界面](<ui/app.py>)。复用 WMI 进程创建事件和轮询兜底，覆盖 powershell.exe、pwsh.exe、cmd.exe；结合已核实的父进程、参数边界和脚本来源判断。按 PID 加创建时间核验与去重；系统解释器进了文件白名单也不代表本次命令安全。
- 首版仅 GUI 审计，默认关闭；提示规则原因、时间和脱敏来源，不保存完整命令行或脚本。权限不足、事件源降级都显示实际状态。不改 LocalSystem 服务交接、既有白名单记录与 CLI 时效规则，不挂起或杀进程。
- 启动事件无法保证抓到短命进程，也看不到已打开终端里的每条输入。事前拦截另评估 Defender ASR 和 App Control／AppLocker，先审计再决定是否启用和如何回退。VirusWise 自己的进程启动点先只读核对，发现需修复的问题单独确认，不混改。
- 验收：用无害模拟事件测试正常脚本、可疑场景、PID 复用、短命进程、WMI 降级、脱敏与误报；不跑真实破坏命令。

### 12.6 第五步：浏览器打开网页时自动检查

**给人看的说明：** Chrome／Edge 扩展开启一次后，打开网页或跳转时自动查最新的云端威胁情报；命中才提醒，不用每页点按钮。VirusTotal 保留为手动深查。页面行为检测单列，不混进首版。

- 先做独立 Manifest V3 扩展，拟放在新目录 `browser_extension/`。启用后用 [webNavigation](https://developer.chrome.com/docs/extensions/reference/api/webNavigation) 监听主框架导航提交，处理新开网页、客户端跳转及服务端重定向后的最终地址；不扫 iframe、历史、正文、Cookie、表单和无痕页，不为此开放调试端口或本地 HTTP 监听。首版在页面导航后提醒，不拦截或关标签。每次检查与标签页及该次导航绑定，旧结果不能贴到已跳转的新页面。Firefox、单页应用地址变化的补充监听及预加载一律等首版验收再评估。
- 自动查询采用 [Google Safe Browsing v5](https://developers.google.com/safe-browsing/reference)：按官方规则在浏览器本地规范化公开 HTTP(S) 地址并计算哈希，用 [hashes:search](https://developers.google.com/safe-browsing/reference/rest/v5/hashes/search) 把哈希前缀发给云端，本地比对返回的完整哈希；不能把前缀相同当威胁命中。遵守服务端缓存期限、去重、限流和退避，不维护静态本地黑名单作为主防线。不发送原始网址、不记录浏览历史；内网、环回、非公网 IP 和明显含凭证或令牌的地址不查。未命中不展示「安全」；断网、超时、额度用完或服务不可达在扩展状态里显示「暂未检查」，不每页弹窗，不回退成自动提交 VirusTotal。
- Safe Browsing 使用独立的用户自备 API Key，不打包共享密钥；真实接入前核对网络可用性、API 额度和警告文案。该 API 仅供[非商业用途](https://developers.google.com/safe-browsing/reference/Appropriate.Usage)，若用途不符合则另评估 Web Risk，不擅自替换服务。自动检查不依赖 VirusWise GUI 常驻，也不需要 Native Messaging。
- 手动深查另做桌面入口，拟新增 `core/url_reputation.py` 并接 [界面](<ui/app.py>)，复用现有 VirusTotal API Key。域名信誉走 [GET /domains/{domain}](https://docs.virustotal.com/reference/domain-info)，具体公开网址先查 [GET /urls/{id}](https://docs.virustotal.com/reference/url-info)；只有用户确认后才 [POST /urls](https://docs.virustotal.com/reference/scan-url) 并 [查询分析结果](https://docs.virustotal.com/reference/analysis)。查询或提交都可能把指标纳入公共数据集，只发用户确认可公开的目标，不发带查询参数、凭证或令牌的网址，不把域名信誉当作具体页面的结论。扩展与桌面深查的联动、Native Messaging 注册另行确认，不是自动查询的前置条件。
- 验收：用模拟 HTTP 验证新开和跳转自动查、前缀碰撞不报警、缓存到期后重新查、切页不串结果、敏感目标不外发、断网/限流状态及 VirusTotal 无自动调用；获准后用空白浏览器配置和官方公开测试地址验收 Chrome／Edge。页面行为检测（例如识别仿冒登录页）是后续独立提案，本轮不读取页面正文。

- **当前进度：** 自动查询扩展已实现，见 [安装与使用说明](<browser_extension/README.md>)。开启后由后台自动查，命中时工具栏显示红色 `!`，查询不可用时用黄色 `?`；不强制弹窗或阻断。扩展自身只保存开关和用户的 Key，运行时短期缓存不写浏览历史。
- **已通过模拟验收：** Manifest 及脚本语法、设置开关／清除密钥、主框架过滤、导航后不串报告、敏感地址零外发、四字节前缀和完整哈希确认、缓存过期、并发去重、429 与离线、关闭后取消网络。未在真实浏览器安装，未使用真实 Safe Browsing Key 联网验证；VirusTotal 桌面入口及页面行为检测仍未实现。

### 12.7 本次范围与待确认项

- 本轮只新增独立网页扩展目录并更新本节状态；第 1–11 节和其他四项方案不变。未修改既有测试、依赖、主程序配置、.env 或更新器，未安装软件或扩展。
- 后续确认：真实网页验收需要用户自备 Safe Browsing Key、测试浏览器配置及权限授权；Native Messaging 注册另行确认。ClamAV 及指定 PE 镜像仍按各步骤确认。

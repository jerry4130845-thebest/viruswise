#ifndef AppVersion
  #error Use installer/build.py to supply the onedir payload, version and channel.
#endif

[Setup]
AppId={{80F161EE-6735-43D7-B559-316A090B8477}
AppName=VirusWise
AppVersion={#AppVersion}
AppVerName=VirusWise {#AppVersion} ({#AppChannel})
VersionInfoDescription=VirusWise Setup ({#AppVersion}, {#AppChannel})
VersionInfoProductTextVersion={#AppVersion}
DefaultDirName={code:FixedDirectory}
DisableDirPage=no
AppendDefaultDirName=no
AllowUNCPath=no
AllowNetworkDrive=no
AllowRootDirectory=no
DefaultGroupName=VirusWise
DisableProgramGroupPage=yes
DisableWelcomePage=no
UsePreviousAppDir=no
UsePreviousPrivileges=no
UsePreviousTasks=no
UsePreviousLanguage=no
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
ShowLanguageDialog=yes
DirExistsWarning=no
CloseApplications=no
RestartApplications=no
AllowCancelDuringInstall=yes
Uninstallable=IsInstalledMode
CreateUninstallRegKey=IsInstalledMode
UninstallFilesDir={app}\_setup
UninstallDisplayIcon={app}\VirusWise.exe
SetupMutex=VirusWiseOfflineInstaller80F161EE,Global\VirusWiseOfflineInstaller80F161EE
OutputDir={#GeneratedDir}\out
OutputBaseFilename={#InstallerOutputName}
Compression=lzma2
SolidCompression=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"; LicenseFile: "{#GeneratedDir}\terms.en.txt"
Name: "zhcn"; MessagesFile: "{#ChineseMessages}"; LicenseFile: "{#GeneratedDir}\terms.zh-CN.txt"

[Messages]
english.WelcomeLabel1=Welcome to VirusWise
english.WelcomeLabel2=This wizard will install VirusWise on this computer without an internet connection.%n%nFully exit VirusWise, including from the notification area, before clicking Next.
english.PrivilegesRequiredOverrideAllUsers=Install for &all users on this computer
english.PrivilegesRequiredOverrideAllUsersRecommended=Install for &all users on this computer (recommended)
english.PrivilegesRequiredOverrideCurrentUser=Continue &without elevation (for me only or portable)
english.FinishedHeadingLabel=Thank you for installing VirusWise
zhcn.WelcomeLabel1=欢迎使用 VirusWise
zhcn.WelcomeLabel2=此向导将在这台电脑上离线安装 VirusWise。%n%n请先完全退出 VirusWise，包括通知区域中的程序，然后单击「下一步」。
zhcn.PrivilegesRequiredOverrideAllUsers=为此电脑的所有用户安装(&A)
zhcn.PrivilegesRequiredOverrideAllUsersRecommended=为此电脑的所有用户安装（推荐）(&A)
zhcn.PrivilegesRequiredOverrideCurrentUser=不提权继续（仅为我安装或便携释放）(&M)
zhcn.FinishedHeadingLabel=感谢安装 VirusWise

[CustomMessages]
english.VWUserModeTitle=Choose how to deploy VirusWise
zhcn.VWUserModeTitle=选择 VirusWise 的部署方式
english.VWUserModeDescription=These options do not use administrator privileges.
zhcn.VWUserModeDescription=以下选项均不使用管理员权限。
english.VWUserModePrompt=Install for the current Windows user, or extract a portable copy with no system integration.
zhcn.VWUserModePrompt=为当前 Windows 用户安装，或仅释放不集成到系统的便携副本。
english.VWUserModeInstall=Install for me only
zhcn.VWUserModeInstall=仅为我安装
english.VWUserModePortable=Extract a portable copy
zhcn.VWUserModePortable=释放便携版
english.VWFixedDirectoryHint=This installation mode uses the fixed folder shown below.
zhcn.VWFixedDirectoryHint=此安装方式使用下方的固定目录。
english.VWPortableDirectoryHint=Choose an empty folder for the portable copy, or enter a new folder path.
zhcn.VWPortableDirectoryHint=请为便携版选择空目录，或输入一个新目录的路径。
english.VWPortableDirectoryInvalid=Choose a local folder outside the fixed installation folders, not a drive root: %1
zhcn.VWPortableDirectoryInvalid=请选择固定安装目录以外的本地目录，不能选择磁盘根目录：%1
english.VWPortableDirectoryNotEmpty=The portable destination must be empty (including hidden items): %1
zhcn.VWPortableDirectoryNotEmpty=便携目标必须为空（不能含隐藏项目）：%1
english.VWStandardShortcut=VirusWise (standard privileges)
zhcn.VWStandardShortcut=VirusWise（普通权限）
english.VWRequireOrdinaryToken=For a current-user installation or portable extraction, close Setup and reopen it without administrator privileges.
zhcn.VWRequireOrdinaryToken=仅为我安装和便携释放均要求普通权限。请关闭安装器后，以非管理员方式重新打开。
english.VWPortableFinishedHeading=VirusWise portable files were extracted
zhcn.VWPortableFinishedHeading=VirusWise 便携版已释放
english.VWPortableFinishedLabel=Open VirusWiseLauncher.exe in the destination folder to start VirusWise. No Windows shortcuts or uninstall entry were created.
zhcn.VWPortableFinishedLabel=请在目标目录中打开 VirusWiseLauncher.exe 启动。未创建 Windows 快捷方式或卸载项。
english.VWCreateDesktopShortcut=Create a desktop shortcut
zhcn.VWCreateDesktopShortcut=创建桌面快捷方式
english.VWOpenVirusWise=Open VirusWise
zhcn.VWOpenVirusWise=打开 VirusWise
english.VWInteractiveRequired=VirusWise requires interactive license and overwrite decisions.
zhcn.VWInteractiveRequired=VirusWise 需要您在安装向导中决定是否接受许可协议和确认覆盖。
english.VWUnsupportedArgs=Setup does not accept /DIR or /LOADINF. Choose the destination in the wizard when extracting a portable copy.
zhcn.VWUnsupportedArgs=此安装包不接受 /DIR 或 /LOADINF。便携释放的目标目录请在向导中选择。
english.VWNotFixedDrive=Could not verify that the path is on a fixed local drive: %1
zhcn.VWNotFixedDrive=无法确认路径位于固定本地磁盘：%1
english.VWPathNotVerified=Could not access or verify the path: %1
zhcn.VWPathNotVerified=无权访问或无法验证路径：%1
english.VWReparseOrTypeConflict=Reparse point or file type conflict: %1
zhcn.VWReparseOrTypeConflict=拒绝重解析点或类型冲突：%1
english.VWFileInUse=The file is in use or could not be verified: %1
zhcn.VWFileInUse=文件正在使用或无法验证：%1
english.VWFileInfoUnavailable=Could not read file information: %1
zhcn.VWFileInfoUnavailable=无法读取文件信息：%1
english.VWLinkOrTypeConflict=Hard link, reparse point, or file type conflict: %1
zhcn.VWLinkOrTypeConflict=拒绝硬链接、重解析点或类型冲突：%1
english.VWUnknownExistingFile=An unexpected file already exists at the installation path: %1
zhcn.VWUnknownExistingFile=安装前出现未知同名文件：%1
english.VWUnownedFile=Setup will not overwrite a file it does not own: %1
zhcn.VWUnownedFile=不覆盖不属于本安装器的文件：%1
english.VWModifiedFile=Setup will not overwrite a modified file: %1
zhcn.VWModifiedFile=不覆盖已修改的文件：%1
english.VWUnknownProgramSubdirectory=Setup will not use an unrecognized program subdirectory: %1
zhcn.VWUnknownProgramSubdirectory=不使用来源不明的程序子目录：%1
english.VWServiceManagerUnavailable=Could not connect to the Windows Service Control Manager.
zhcn.VWServiceManagerUnavailable=无法连接 Windows 服务控制管理器。
english.VWProductServiceRegistered=The VirusWise Active Defense service is registered. Setup will not overwrite the installation even if the service is stopped. Address the service separately before trying again.
zhcn.VWProductServiceRegistered=已注册 VirusWise 主动防御服务（即使已停止也不会覆盖）。请单独处理服务后重试。
english.VWProductServiceStatusUnknown=Could not verify that the VirusWise Active Defense service is absent. Windows error: %1
zhcn.VWProductServiceStatusUnknown=无法确认 VirusWise 主动防御服务不存在。Windows 错误：%1
english.VWServiceListUnavailable=Could not read the list of Windows service configurations.
zhcn.VWServiceListUnavailable=无法读取 Windows 服务配置清单。
english.VWServiceTypeUnknown=Could not verify the Windows service type: %1
zhcn.VWServiceTypeUnknown=无法核验 Windows 服务类型：%1
english.VWServiceImageUnknown=Could not verify the Windows service image: %1
zhcn.VWServiceImageUnknown=无法核验 Windows 服务映像：%1
english.VWServiceDependencyUnknown=Could not rule out a Windows service dependency on this installation: %1
zhcn.VWServiceDependencyUnknown=无法排除 Windows 服务对本安装的依赖：%1
english.VWServiceConfigUnknown=Could not verify the Windows service configuration: %1
zhcn.VWServiceConfigUnknown=无法核验 Windows 服务配置：%1
english.VWServiceDllUnknown=Could not verify the Windows service DLL: %1
zhcn.VWServiceDllUnknown=无法核验 Windows 服务 DLL：%1
english.VWServiceSubkeysUnknown=Could not verify the Windows service registry subkeys: %1
zhcn.VWServiceSubkeysUnknown=无法核验 Windows 服务子项：%1
english.VWServiceParametersUnknown=Could not verify the Windows service parameters: %1
zhcn.VWServiceParametersUnknown=无法核验 Windows 服务参数：%1
english.VWUnownedUninstallDirectory=Setup will not use an unrecognized uninstall directory.
zhcn.VWUnownedUninstallDirectory=不使用来源不明的卸载目录。
english.VWUninstallDirectoryUnknown=Could not verify the uninstall directory.
zhcn.VWUninstallDirectoryUnknown=无法验证卸载目录。
english.VWUnknownUninstallEntry=The uninstall directory contains an unknown entry: %1
zhcn.VWUnknownUninstallEntry=卸载目录含未知项目：%1
english.VWUninstallFileChanged=An uninstall file has changed: %1
zhcn.VWUninstallFileChanged=卸载文件已更改：%1
english.VWFixedDirectoryRequired=The fixed installation directory cannot be changed.
zhcn.VWFixedDirectoryRequired=不允许修改固定的安装目录。
english.VWUnknownInstallation=The destination directory already exists, but Setup does not recognize the installation. The directory was left unchanged: %1
zhcn.VWUnknownInstallation=目标目录已存在，但不是本安装器可识别的安装。目录保持原状：%1
english.VWConfirmOverwrite=Setup found a VirusWise installation it manages. Proceed with checks for overwriting verified program files?%nSetup will not remove settings, allowlists, quarantine data, or other non-program files.%n%1
zhcn.VWConfirmOverwrite=已找到本安装器维护的 VirusWise。是否覆盖已验证的程序文件？%n不会清理配置、白名单、隔离数据或其他非程序文件。%n%1
english.VWOverwriteNotConfirmed=Overwrite was not confirmed. Setup did not proceed.
zhcn.VWOverwriteNotConfirmed=未确认覆盖。安装未进行。
english.VWDestinationChanged=The destination directory changed during validation.
zhcn.VWDestinationChanged=目标目录在检查期间发生变化。
english.VWInPlaceOverwriteBlocked=Setup could not verify that no service depends indirectly on the existing installation or that its program files can be safely replaced in place. Setup blocked the overwrite and left the existing installation unchanged.
zhcn.VWInPlaceOverwriteBlocked=尚不能证明现有部署不存在服务的间接依赖，或能安全地就地替换程序。已阻止覆盖，原安装保持不变。

[Tasks]
Name: "desktopicon"; Description: "{cm:VWCreateDesktopShortcut}"; Flags: unchecked; Check: IsInstalledMode

[Files]
#include GeneratedDir + "\payload-files.iss"

[Registry]
#include GeneratedDir + "\payload-registry.iss"
Root: HKA; Subkey: "{#ManifestKey}"; ValueType: string; ValueName: "InstallPath"; ValueData: "{app}"; Flags: uninsdeletevalue uninsdeletekeyifempty; Check: IsInstalledMode

[Icons]
Name: "{autoprograms}\VirusWise"; Filename: "{app}\VirusWiseLauncher.exe"; WorkingDir: "{app}"; Check: IsInstalledMode
Name: "{autodesktop}\VirusWise"; Filename: "{app}\VirusWiseLauncher.exe"; WorkingDir: "{app}"; Tasks: desktopicon; Check: IsInstalledMode
Name: "{autoprograms}\{cm:VWStandardShortcut}"; Filename: "{app}\VirusWiseLauncher.exe"; Parameters: "--desktop-standard"; WorkingDir: "{app}"; Check: IsMachineMode

[Run]
Filename: "{app}\VirusWiseLauncher.exe"; WorkingDir: "{app}"; Description: "{cm:VWOpenVirusWise}"; Flags: postinstall nowait runasoriginaluser skipifsilent unchecked; Check: IsInstalledMode

[Code]
#include SafetyInclude

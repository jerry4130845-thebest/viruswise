# VirusWise Defense Lab

Windows x64 的独立控制台工具。只存源码，不随 VirusWise 安装。默认普通权限，不操作其他进程或真实服务。

## 从仓库根目录构建（Visual Studio x64 开发者 PowerShell）

```powershell
$out = Join-Path $env:TEMP ("VWLab-build-" + [guid]::NewGuid())
cmake -S DefenseLab -B $out -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build $out
& "$out\VWLab.exe" --self-test
```

`--self-test` 只演练内存状态并在 TEMP 创建 UTF-8 日志。去掉参数进入交互菜单。

- 1 / 2：桌面替身退出、服务注册缺失或崩溃重启。模拟结果永远标注 [模拟]。服务缺失无法靠 SCM 崩溃恢复重建。
- 3 / 4：在本地用户目录随机新建 VWLab-{GUID} 文件夹及一个空文件；5 / 6 创建 24 个。输入 y 才对本轮空文件写入或请求删除。准备、取消和结束后均不递归清理，核对完请自行移除相应保护项和测试目录。
- 测文件处置时从资源管理器启动工具。准备阶段选择本轮文件或目录加入对应保护范围，在防护已授权且新策略生效后再确认。测试程序必须符合现有进程身份和白名单策略。首次操作可能已生效；请以安全日志核实来源，不按耗时推断谁拦截。
- 7：确认后在 HKCU 的 Software 下创建随机易失键，写入一个 DWORD 并请求清理，返回码 0 表示成功。异常中断可能留下易失键。

## 观察真实服务（可选，使用项目的 Windows Python 环境）

```powershell
python -B -m DefenseLab.observe
```

每 2 秒只读查询一次。Ctrl+C 结束，日志路径在第一行。只在先见到运行实例、再看到新的 SCM 7031/7034、180 秒内看到不同 PID 且项目确认 PowerShell 防护就绪时庆祝。未安装、仅运行、同 PID、超时均不计。只说明先后关系，无法判断是谁拉起服务，也不证明全部模块已经就绪。轮询可能漏掉短暂变化；没有日志权限时不判成功。

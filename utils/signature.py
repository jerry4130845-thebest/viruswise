# 文件作用：signature：属于工具模块，提供本文件相关的功能。
import subprocess

# 说明：下面名为 check digital signature 的函数负责实现本模块中的一项具体功能。
def check_digital_signature(filepath):
    try:
        safe_path = filepath.replace("'", "''")
        ps_command = f"""
$file = '{safe_path}'
if (Test-Path $file) {{
    $sig = Get-AuthenticodeSignature $file
    if ($sig.Status -eq 'Valid') {{ Write-Output "Valid" }}
    else {{ Write-Output "Invalid" }}
}} else {{ Write-Output "NotFound" }}
"""
        result = subprocess.run(['powershell', '-Command', ps_command],
                              capture_output=True, text=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
        return result.stdout.strip() == "Valid"
    except: return False

# 桌面版启动冒烟测试：启动已安装的程序，确认 ≥15 秒不退出，读窗口标题并截屏。
#   pwsh win-gui.ps1 -Exe <已安装的 exe> -Shot <png 路径>
param(
    [Parameter(Mandatory)] [string]$Exe,
    [Parameter(Mandatory)] [string]$Shot
)
. "$PSScriptRoot/lib.ps1"

Section "desktop app launch: $(Split-Path $Exe -Leaf)"
$wv = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue
Summary "- WebView2 runtime: $($wv.pv)"
Summary "- session: $([Environment]::UserInteractive) interactive, user $env:USERNAME, session id $((Get-Process -Id $PID).SessionId)"

$p = Start-Process -FilePath $Exe -PassThru
Start-Sleep 15
$p.Refresh()
Check (-not $p.HasExited) "process still running after 15 s (pid $($p.Id))"
if ($p.HasExited) {
    Summary "- exit code: $($p.ExitCode)"
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-2) } -ErrorAction SilentlyContinue |
        Where-Object { $_.LevelDisplayName -in 'Error', 'Critical' } | Select-Object -First 5 | Format-List TimeCreated, ProviderName, Message | Out-String
    Block "Application event log errors" $ev
    Finish
}
$title = $p.MainWindowTitle
Summary "- main window title: '$title'"
Check ($title -eq 'HomeNet Guard 家网卫士') "window title is the product name"
$children = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" | Select-Object -ExpandProperty Name
Summary "- child processes: $($children -join ', ')"
Check (@($children | Where-Object { $_ -like 'msedgewebview2*' }).Count -ge 1) "WebView2 child process started"
$ws = [math]::Round($p.WorkingSet64 / 1MB)
Summary "- working set: $ws MB"
# 不监听任何端口（产品承诺）
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $p.Id
Check (@($listen).Count -eq 0) "desktop app does not listen on any TCP port"
$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $p.Id
Check (@($udp).Count -eq 0) "desktop app has no UDP endpoints while idle"

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class HngWin {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
}
'@
[void][HngWin]::ShowWindow($p.MainWindowHandle, 3)   # 最大化，方便截图
[void][HngWin]::SetForegroundWindow($p.MainWindowHandle)
Start-Sleep 2
try {
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = [System.Drawing.Bitmap]::new($b.Width, $b.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    New-Item -ItemType Directory -Force -Path (Split-Path $Shot) | Out-Null
    $bmp.Save($Shot, [System.Drawing.Imaging.ImageFormat]::Png)
    # 粗略判断截图不是全黑/全白：统计采样点颜色种类
    $colors = @{}
    for ($x = 0; $x -lt $b.Width; $x += 37) { for ($y = 0; $y -lt $b.Height; $y += 37) { $colors[$bmp.GetPixel($x, $y).ToArgb()] = 1 } }
    $g.Dispose(); $bmp.Dispose()
    Pass "screenshot saved ($($b.Width)x$($b.Height), $((Get-Item $Shot).Length) bytes, $($colors.Count) distinct sampled colours)"
    Check ($colors.Count -gt 5) "screenshot is not blank"
} catch {
    Fail "screenshot failed: $($_.Exception.Message)"
}

$p.Refresh()
Check (-not $p.HasExited) "still running after screenshot"
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
Get-Process -Name msedgewebview2 -ErrorAction SilentlyContinue | Where-Object { $_.Parent.Id -eq $p.Id } | Stop-Process -Force -ErrorAction SilentlyContinue
Finish

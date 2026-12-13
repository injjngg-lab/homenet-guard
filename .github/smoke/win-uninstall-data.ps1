# 卸载时的用户数据处理（在 GUI 测试做过真实体检之后运行，此时本机已有真实数据）：
#   1) 普通静默卸载（相当于不勾“删除应用程序数据”）→ 数据保留（升级、用户想保留时）。
#   2) 重新安装后带 /DELETEAPPDATA 卸载（相当于勾选复选框）→ 引擎数据、WebView2 数据、注册表残留全部删除。
param([Parameter(Mandatory)] [string]$Installer)
. "$PSScriptRoot/lib.ps1"

$engineDir = Join-Path $env:LOCALAPPDATA 'HomeNetGuard'
$webDir = Join-Path $env:LOCALAPPDATA 'org.homenetguard.app'
$roamDir = Join-Path $env:APPDATA 'org.homenetguard.app'
$regKeys = 'HKCU:\Software\org.homenetguard.app', 'HKCU:\Software\homenetguard'

function Entry {
    Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object DisplayName -like '*HomeNet*' | Select-Object -First 1
}
function Uninstall([string[]]$argv) {
    $e = Entry
    if (-not $e) { Fail "no uninstall entry found"; return }
    $dir = Split-Path -Parent $e.UninstallString.Trim('"')
    $p = Start-Process $e.UninstallString.Trim('"') -ArgumentList $argv -Wait -PassThru
    for ($i = 0; $i -lt 60 -and ((Test-Path $dir) -or (Entry)); $i++) { Start-Sleep 1 }
    Check ($p.ExitCode -eq 0) "uninstall $($argv -join ' ') exit code $($p.ExitCode)"
    Check (-not (Entry)) "uninstall entry removed"
}
function Files([string]$d) { if (Test-Path $d) { @(Get-ChildItem $d -Recurse -Force -File) } else { @() } }

Section "uninstall: user data handling"
$before = Files $engineDir
Summary "- engine data before uninstall: $($before.Count) files ($((($before | ForEach-Object Name) | Select-Object -First 8) -join ', '))"
Check ($before.Count -gt 0) "engine data exists after the GUI scan (so the test is meaningful)"
Summary "- WebView2 data before: $((Files $webDir).Count) files"

Uninstall @('/S')
Check ((Files $engineDir).Count -eq $before.Count) "plain uninstall keeps the user's data ($engineDir)"

$p = Start-Process -FilePath $Installer -ArgumentList '/S' -Wait -PassThru
Check ($p.ExitCode -eq 0) "reinstall exit code $($p.ExitCode)"
Uninstall @('/S', '/DELETEAPPDATA')
Check (-not (Test-Path $engineDir)) "delete-app-data uninstall removes engine data (encrypted device list, key, fix backups): $engineDir"
Check (-not (Test-Path $webDir)) "delete-app-data uninstall removes WebView2 data: $webDir"
Check (-not (Test-Path $roamDir)) "no roaming app data left: $roamDir"
foreach ($k in $regKeys) { Check (-not (Test-Path $k)) "no registry key left: $k" }
$left = @(Get-ChildItem $env:LOCALAPPDATA, $env:APPDATA -Directory -ErrorAction SilentlyContinue | Where-Object Name -match 'homenet|hng|家网')
Check ($left.Count -eq 0) "no other HomeNet folders in AppData ($(($left | ForEach-Object FullName) -join ', '))"
Finish

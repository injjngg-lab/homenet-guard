# Windows 安装包冒烟测试：静默安装 → 检查文件与开始菜单快捷方式 → 静默卸载 → 检查清理干净。
#   pwsh win-install.ps1 -Kind nsis|msi -Installer <路径> [-KeepInstalled]
param(
    [Parameter(Mandatory)] [ValidateSet('nsis', 'msi')] [string]$Kind,
    [Parameter(Mandatory)] [string]$Installer,
    [switch]$KeepInstalled
)
. "$PSScriptRoot/lib.ps1"

$Installer = (Resolve-Path $Installer).Path
$logDir = Join-Path $env:RUNNER_TEMP 'hng-install-logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

function Get-UninstallEntries {
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($k in $keys) {
        Get-ItemProperty $k -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like '*HomeNet*' -or $_.DisplayName -like '*家网卫士*' }
    }
}

function Get-Shortcuts {
    $dirs = @(
        [Environment]::GetFolderPath('Programs'),            # 当前用户开始菜单
        [Environment]::GetFolderPath('CommonPrograms'),      # 所有用户开始菜单
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('CommonDesktopDirectory')
    )
    foreach ($d in $dirs) {
        if ($d -and (Test-Path $d)) {
            Get-ChildItem -Path $d -Recurse -Filter *.lnk -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -like '*HomeNet*' -or $_.Name -like '*家网卫士*' -or $_.Name -like '*hng*' }
        }
    }
}

function Show-MsiLogTail([string]$log) {
    if (Test-Path $log) {
        $lines = Get-Content -Path $log -ErrorAction SilentlyContinue
        $errs = $lines | Select-String -Pattern 'Return value 3|error \d{4}|Error \d{4}|CustomAction .* returned actual error' -Context 3, 3 |
            Select-Object -First 10 | Out-String
        Block "MSI log: error context ($log)" $errs 8000
        Block "MSI log: last 120 lines ($log)" (($lines | Select-Object -Last 120) -join "`n") 12000
    } else {
        Summary "- MSI log $log not found"
    }
}

Section "$Kind installer: $(Split-Path $Installer -Leaf)"
$size = (Get-Item $Installer).Length
Summary ("- installer size: {0:N1} MB" -f ($size / 1MB))
$sig = Get-AuthenticodeSignature $Installer
Summary "- Authenticode status: $($sig.Status) (unsigned is expected for now)"

# 先清理可能残留的旧安装
$pre = @(Get-UninstallEntries)
Check ($pre.Count -eq 0) "no previous HomeNet Guard installation present (found $($pre.Count))"

# ---------------------------------------------------------------- 安装
$installLog = Join-Path $logDir "$Kind-install.log"
$t0 = Get-Date
if ($Kind -eq 'nsis') {
    $p = Start-Process -FilePath $Installer -ArgumentList '/S' -Wait -PassThru
} else {
    $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$Installer`"", '/qn', '/norestart', '/l*v', "`"$installLog`"") -Wait -PassThru
}
$secs = ((Get-Date) - $t0).TotalSeconds
$okCodes = if ($Kind -eq 'msi') { @(0, 3010) } else { @(0) }
Check ($okCodes -contains $p.ExitCode) ("silent install exit code {0} ({1:N0}s)" -f $p.ExitCode, $secs)
if ($Kind -eq 'msi' -and $p.ExitCode -notin $okCodes) { Show-MsiLogTail $installLog }

$entry = @(Get-UninstallEntries) | Select-Object -First 1
Check ($null -ne $entry) "uninstall registry entry created"
if (-not $entry) {
    if ($Kind -eq 'msi') { Show-MsiLogTail $installLog }
    Finish
}
Summary "- DisplayName: $($entry.DisplayName); DisplayVersion: $($entry.DisplayVersion); Publisher: $($entry.Publisher)"
Summary "- registry key: $($entry.PSPath -replace '^.*::', '')"
Summary "- UninstallString: $($entry.UninstallString)"
Summary "- InstallLocation: $($entry.InstallLocation)"

$installDir = $entry.InstallLocation
if (-not $installDir -and $entry.UninstallString -match '^"?([^"]+\\)[^\\"]+\.exe') { $installDir = $Matches[1] }
if (-not $installDir -or -not (Test-Path $installDir)) {
    # MSI 的 InstallLocation 可能为空：在常见位置找
    foreach ($c in @("$env:ProgramFiles\HomeNet Guard 家网卫士", "$env:LOCALAPPDATA\HomeNet Guard 家网卫士", "$env:LOCALAPPDATA\Programs\HomeNet Guard 家网卫士")) {
        if (Test-Path $c) { $installDir = $c; break }
    }
}
Check ($installDir -and (Test-Path $installDir)) "install directory exists: $installDir"
$exe = $null
if ($installDir -and (Test-Path $installDir)) {
    $files = Get-ChildItem -Path $installDir -Recurse -File
    Block "installed files" (($files | ForEach-Object { "{0,12:N0}  {1}" -f $_.Length, $_.FullName.Substring($installDir.Length) }) -join "`n")
    $exe = $files | Where-Object { $_.Extension -eq '.exe' -and $_.Name -notmatch '^uninstall' } | Sort-Object Length -Descending | Select-Object -First 1
    Check ($null -ne $exe) "main executable installed: $($exe.Name) ($([math]::Round($exe.Length / 1MB, 1)) MB)"
}

$lnks = @(Get-Shortcuts)
Check ($lnks.Count -ge 1) "Start-menu shortcut created ($($lnks.Count) found)"
$wsh = New-Object -ComObject WScript.Shell
$shellApp = New-Object -ComObject Shell.Application
foreach ($l in $lnks) {
    $t1 = $wsh.CreateShortcut($l.FullName).TargetPath
    $t2 = $null
    try { $t2 = $shellApp.NameSpace($l.DirectoryName).ParseName($l.Name).GetLink.Path } catch { $t2 = "error: $($_.Exception.Message)" }
    # .lnk 里的 Unicode 路径字符串（LinkInfo 之后的 StringData），兜底用
    $raw = [System.Text.Encoding]::Unicode.GetString([System.IO.File]::ReadAllBytes($l.FullName))
    $t3 = ([regex]::Matches($raw, '[A-Za-z]:\\[^\x00]+?\.exe') | Select-Object -First 1).Value
    Summary "- shortcut: $($l.FullName) ($($l.Length) bytes) -> WScript='$t1' Shell.Application='$t2' raw='$t3'"
    $t = @($t1, $t2, $t3) | Where-Object { $_ -and $_ -notlike 'error:*' } | Select-Object -First 1
    Check ($t -and (Test-Path $t)) "shortcut target exists: $t"
}
$startMenuLnk = $lnks | Where-Object { $_.FullName -like "*Start Menu*" }
Check ($startMenuLnk.Count -ge 1) "at least one shortcut is in a Start Menu folder"

if ($exe) {
    Set-Content -Path (Join-Path $env:RUNNER_TEMP "installed-$Kind-exe.txt") -Value $exe.FullName -Encoding utf8
    if ($KeepInstalled) { "HNG_INSTALLED_EXE=$($exe.FullName)" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8 }
    $vi = $exe.VersionInfo
    Summary "- exe version info: FileVersion=$($vi.FileVersion) ProductName=$($vi.ProductName)"
}

if ($KeepInstalled) {
    Summary "- kept installed for GUI tests"
    Finish
}

# ---------------------------------------------------------------- 卸载
$uninstallLog = Join-Path $logDir "$Kind-uninstall.log"
$t0 = Get-Date
if ($Kind -eq 'nsis') {
    $un = $entry.UninstallString.Trim('"')
    if ($entry.QuietUninstallString) { Summary "- QuietUninstallString: $($entry.QuietUninstallString)" }
    $p = Start-Process -FilePath $un -ArgumentList '/S' -Wait -PassThru
    # NSIS 卸载程序会把自己复制到临时目录再运行，这里等待真正完成。
    for ($i = 0; $i -lt 60 -and ((Test-Path $installDir) -or @(Get-UninstallEntries).Count -gt 0); $i++) { Start-Sleep 1 }
} else {
    $code = Split-Path -Leaf ($entry.PSPath)
    Summary "- MSI ProductCode: $code"
    $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', $code, '/qn', '/norestart', '/l*v', "`"$uninstallLog`"") -Wait -PassThru
}
$secs = ((Get-Date) - $t0).TotalSeconds
Check ($okCodes -contains $p.ExitCode) ("silent uninstall exit code {0} ({1:N0}s)" -f $p.ExitCode, $secs)
if ($Kind -eq 'msi' -and $p.ExitCode -notin $okCodes) { Show-MsiLogTail $uninstallLog }

Check (@(Get-UninstallEntries).Count -eq 0) "uninstall registry entry removed"
$left = if ($installDir -and (Test-Path $installDir)) { @(Get-ChildItem -Path $installDir -Recurse -Force) } else { @() }
Check (-not ($installDir -and (Test-Path $installDir))) "install directory removed ($($left.Count) leftover items)"
if ($left.Count -gt 0) { Block "leftover files" (($left | ForEach-Object FullName) -join "`n") }
Check (@(Get-Shortcuts).Count -eq 0) "shortcuts removed"
# 卸载后残留的注册表键（Tauri 安装器记录安装目录的位置）：不算失败，但会影响之后另一种安装包的安装位置
foreach ($k in 'HKCU:\Software\homenetguard', 'HKLM:\Software\homenetguard', 'HKCU:\Software\org.homenetguard.app', 'HKLM:\Software\org.homenetguard.app') {
    if (Test-Path $k) {
        $vals = @(Get-Item $k) + @(Get-ChildItem $k -Recurse -ErrorAction SilentlyContinue) | ForEach-Object {
            $key = $_
            "$($key.Name): " + (($key.Property | ForEach-Object { "$_=$($key.GetValue($_))" }) -join '; ')
        }
        Note "registry key left after $Kind uninstall: $k $(($vals | Out-String).Trim())"
    }
}
Finish

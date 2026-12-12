# 命令行版冒烟测试（Windows / macOS 通用）。
#   pwsh cli-smoke.ps1 -Hng <hng 可执行文件> [-RealNetScan]
# 只做不需要网络的检查；-RealNetScan 时在“确认会被引擎的安全边界拒绝”的前提下，
# 才在 runner 的真实网络上运行一次确认过的体检（期望被拒绝）。
param(
    [Parameter(Mandatory)] [string]$Hng,
    [switch]$RealNetScan
)
. "$PSScriptRoot/lib.ps1"

$Hng = (Resolve-Path $Hng).Path
$repo = (Resolve-Path "$PSScriptRoot/../..").Path
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("hng-smoke-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

Section "CLI: help / version"
$r = Run $Hng @('--help')
Check ($r.Code -eq 0 -and $r.Out -match 'scan' -and $r.Out -match 'fix' -and $r.Out -match 'wipe') "hng --help exits 0 and lists scan/fix/wipe (exit $($r.Code))"
Block "hng --help" $r.Out
$r = Run $Hng @('--version')
Check ($r.Code -eq 0 -and $r.Out -match '^hng \d+\.\d+\.\d+') "hng --version -> '$($r.Out.Trim())'"
foreach ($sub in 'scan', 'fix', 'wipe') {
    $r = Run $Hng @($sub, '--help')
    Check ($r.Code -eq 0 -and $r.Out.Length -gt 50) "hng $sub --help exits 0 (exit $($r.Code), $($r.Out.Length) chars)"
}
$r = Run $Hng @('scan', '--help')
Check ($r.Out -match '--yes-this-is-my-network' -and $r.Out -match '--no-internet') "scan --help documents --yes-this-is-my-network and --no-internet"
Block "hng scan --help" $r.Out
$r = Run $Hng @('bogus-subcommand')
Check ($r.Code -ne 0) "unknown subcommand is rejected (exit $($r.Code))"

Section "CLI: own-network confirmation is mandatory"
$t0 = Get-Date
$r = Run $Hng @('scan', '--no-internet', '--data-dir', (Join-Path $tmp 'd0')) -timeoutSec 60
$secs = ((Get-Date) - $t0).TotalSeconds
Check ($r.Code -ne 0) "hng scan without --yes-this-is-my-network refuses (exit $($r.Code))"
Check ($r.Err -match 'yes-this-is-my-network') "refusal message tells the user to confirm: $($r.Err.Trim())"
Check ($secs -lt 10) ("refusal is immediate ({0:N1}s, no scanning happened)" -f $secs)
Check (-not (Test-Path (Join-Path $tmp 'd0/state.key'))) "no data written when refused"
$r = Run $Hng @('scan', '--json-stdout') -stdin "y`n" -timeoutSec 60
Check ($r.Code -ne 0 -and $r.Out.Trim() -eq '') "piping 'y' into a non-terminal stdin does NOT count as confirmation (exit $($r.Code))"
$r = Run $Hng @('scan', '--yes-this-is-my-network', '--router-user', 'admin') -timeoutSec 60
Check ($r.Code -ne 0 -and $r.Err -match 'router-password-prompt') "--router-user without --router-password-prompt is rejected before scanning"

Section "CLI: fix (sample report)"
$sample = Join-Path $repo 'apps/desktop/tests/sample-report.json'
$r = Run $Hng @('fix', '--list', '--report', $sample)
Check ($r.Code -eq 0) "hng fix --list --report sample-report.json exits 0 (exit $($r.Code))"
Block "hng fix --list (sample)" ($r.Out + $r.Err)
$r = Run $Hng @('fix', '--report', $sample, '--apply', 'not-a-real-fix', '--data-dir', (Join-Path $tmp 'd1'))
Check ($r.Code -ne 0 -and $r.Err -match 'not-a-real-fix') "fix --apply with an id not in the plan is rejected"
$r = Run $Hng @('fix', '--list')
Check ($r.Code -ne 0 -and $r.Err -match '--report') "fix without --report asks for a report"
$bad = Join-Path $tmp 'bad.json'
Set-Content -Path $bad -Value '{"not":"a report"}' -Encoding utf8
$r = Run $Hng @('fix', '--list', '--report', $bad)
Check ($r.Code -ne 0) "fix --list with a malformed report fails cleanly (exit $($r.Code)): $($r.Err.Trim())"
Check ($r.Err -notmatch 'panicked') "malformed report does not panic"
$r = Run $Hng @('fix', '--backups', '--data-dir', (Join-Path $tmp 'd1'))
Check ($r.Code -eq 0) "fix --backups on an empty data dir exits 0: $($r.Out.Trim())"
$r = Run $Hng @('fix', '--rollback', 'nonexistent-1', '--no-internet', '--data-dir', (Join-Path $tmp 'd1'))
Check ($r.Code -ne 0 -and $r.Err -notmatch 'panicked') "fix --rollback with unknown id fails cleanly: $($r.Err.Trim())"
$r = Run $Hng @('fix', '--rollback', '..\..\evil', '--no-internet', '--data-dir', (Join-Path $tmp 'd1'))
Check ($r.Code -ne 0) "fix --rollback rejects path-like backup ids"

Section "CLI: wipe"
$wd = Join-Path $tmp 'wipe'
New-Item -ItemType Directory -Force -Path $wd | Out-Null
$r = Run $Hng @('wipe', '--data-dir', $wd)
Check ($r.Code -eq 0) "hng wipe on an empty temp data dir exits 0: $($r.Out.Trim())"
$keep = Join-Path $wd 'unrelated.txt'
Set-Content -Path $keep -Value 'keep me'
$r = Run $Hng @('wipe', '--data-dir', $wd)
Check ($r.Code -eq 0 -and (Test-Path $keep)) "hng wipe leaves unrelated files in the data dir alone"

if ($RealNetScan) {
    Section "CLI: confirmed scan on the runner's real network (expect scope refusal)"
    $src = Get-DefaultSourceV4
    $pl = Get-PrefixLength $src
    $prefix = if ($pl) { $pl.Prefix } else { -1 }
    $nic = if ($pl) { $pl.Nic } else { '?' }
    Summary "- default-route source address: $src/$prefix on '$nic'"
    $private = Test-PrivateV4 $src
    $wouldScan = $private -and $prefix -ge 22
    if ($wouldScan) {
        Note "runner network $src/$prefix is a small private subnet: the engine would scan it, so the confirmed real-network scan is SKIPPED (we never scan GitHub/Azure infrastructure). Scope behaviour is covered by the isolated test LAN instead."
    } else {
        $why = if (-not $private) { 'not a private address' } else { "prefix /$prefix is larger than /22" }
        Summary "- predicted: engine must refuse ($why)"
        $fwRule = $null
        if ($IsWindows) {
            # 额外保险：扫描期间禁止向本机网段发起任何出站连接。
            $net = (Get-NetIPAddress -IPAddress $src.ToString()).PrefixLength
            $fwRule = New-NetFirewallRule -DisplayName 'hng-smoke-block-runner-subnet' -Direction Outbound -Action Block `
                -RemoteAddress "$src/$net" -Profile Any
        }
        try {
            $t0 = Get-Date
            $r = Run $Hng @('scan', '--yes-this-is-my-network', '--no-internet', '--json-stdout', '--data-dir', (Join-Path $tmp 'real')) -timeoutSec 120
            $secs = ((Get-Date) - $t0).TotalSeconds
        } finally {
            if ($fwRule) { $fwRule | Remove-NetFirewallRule }
        }
        Check ($r.Code -ne 0) "confirmed scan on the runner network is refused by the scope guard (exit $($r.Code))"
        Check ($r.Err -match '不是私有地址段|过大|不像家庭网络') "refusal reason is the scope rule: $($r.Err.Trim())"
        Check ($r.Out.Trim() -eq '') "no report produced"
        Check ($secs -lt 15) ("refused before scanning ({0:N1}s)" -f $secs)
        Check ($r.Err -notmatch 'panicked') "no panic"
    }
}

Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
Finish

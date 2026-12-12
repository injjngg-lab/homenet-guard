# 冒烟测试公共函数（pwsh 7，Windows / macOS 通用）。
# 结果同时写到：控制台、步骤摘要（GITHUB_STEP_SUMMARY）、失败时的 ::error:: 注解。
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$script:SmokeFailures = [System.Collections.Generic.List[string]]::new()
$script:SmokeSection = ''

# 除了步骤摘要，还追加到 $RUNNER_TEMP/smoke-report.md；任务结束时 post-report.sh 把它发布成一个 check run，
# 这样不用下载日志也能通过 API 读到完整结果。
$script:SmokeReport = if ($env:RUNNER_TEMP) { Join-Path $env:RUNNER_TEMP 'smoke-report.md' } else { $null }

function Summary([string]$text) {
    Write-Host $text
    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $text -Encoding utf8
    }
    if ($script:SmokeReport) {
        Add-Content -Path $script:SmokeReport -Value $text -Encoding utf8
    }
}

function Section([string]$name) {
    $script:SmokeSection = $name
    Summary ""
    Summary "### $name"
    Summary ""
}

function Esc([string]$s) {
    # 注解消息里的换行/百分号需要转义
    return ($s -replace '%', '%25' -replace "`r", '%0D' -replace "`n", '%0A')
}

function Pass([string]$msg) { Summary "- PASS: $msg" }
function Note([string]$msg) {
    Summary "- NOTE: $msg"
    Write-Host "::notice title=$($script:SmokeSection)::$(Esc $msg)"
}
function Fail([string]$msg) {
    $script:SmokeFailures.Add("[$($script:SmokeSection)] $msg")
    Summary "- **FAIL**: $msg"
    Write-Host "::error title=$($script:SmokeSection)::$(Esc $msg)"
}
function Check([bool]$cond, [string]$msg) { if ($cond) { Pass $msg } else { Fail $msg } }

# 代码块形式把一段文本写进摘要（截断，避免摘要过大）
function Block([string]$title, [string]$text, [int]$max = 6000) {
    if ($null -eq $text) { $text = '' }
    if ($text.Length -gt $max) { $text = $text.Substring(0, $max) + "`n...(truncated, $($text.Length) chars)" }
    $text = $text -replace '```', "'''"
    Summary ""
    Summary "<details><summary>$title</summary>"
    Summary ""
    Summary '```'
    Summary $text
    Summary '```'
    Summary "</details>"
    Summary ""
}

# 运行一个程序，返回 @{ Code; Out; Err }；stdin 来自给定文本（默认空，保证不是终端）。
function Run([string]$exe, [string[]]$argv, [string]$stdin = '', [int]$timeoutSec = 600) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
    foreach ($a in $argv) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if ($stdin) { $p.StandardInput.Write($stdin) }
    $p.StandardInput.Close()
    if (-not $p.WaitForExit($timeoutSec * 1000)) {
        try { $p.Kill($true) } catch {}
        return @{ Code = -999; Out = $outTask.Result; Err = "TIMEOUT after ${timeoutSec}s`n" + $errTask.Result }
    }
    $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $outTask.Result; Err = $errTask.Result }
}

function Finish {
    Summary ""
    if ($script:SmokeFailures.Count -gt 0) {
        Summary "**$($script:SmokeFailures.Count) failure(s)**"
        foreach ($f in $script:SmokeFailures) { Write-Host "FAILED: $f" }
        exit 1
    }
    Summary "**all checks passed**"
    exit 0
}

# 与引擎 scope.rs 相同的规则：私有（含链路本地）且前缀 ≥ /22 才会扫描。
function Test-PrivateV4([System.Net.IPAddress]$ip) {
    $b = $ip.GetAddressBytes()
    return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
           ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)
}

# 与 netdev 相同的方法确定“默认网卡”的源地址：连接（不发送）到 10.254.254.254。
function Get-DefaultSourceV4 {
    $u = [System.Net.Sockets.UdpClient]::new([System.Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $u.Connect('10.254.254.254', 1)
        return ([System.Net.IPEndPoint]$u.Client.LocalEndPoint).Address
    } finally { $u.Dispose() }
}

function Get-PrefixLength([System.Net.IPAddress]$ip) {
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        foreach ($ua in $nic.GetIPProperties().UnicastAddresses) {
            if ($ua.Address.Equals($ip)) { return @{ Prefix = [int]$ua.PrefixLength; Nic = $nic.Name } }
        }
    }
    return $null
}

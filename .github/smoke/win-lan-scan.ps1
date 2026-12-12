# 在隔离测试网里运行真实的 hng 体检、数据清除，以及本机 DNS 一键修复（只作用于测试网卡）+ 回滚。
#   pwsh win-lan-scan.ps1 -Hng <hng.exe> [-DnsTestExe <windows_local_dns 测试程序>]
param([Parameter(Mandatory)] [string]$Hng, [string]$DnsTestExe = '')
. "$PSScriptRoot/lib.ps1"
. "$PSScriptRoot/win-lan-mocks.ps1"

$Hng = (Resolve-Path $Hng).Path
$Net = '192.168.77'
$idx = [int]$env:HNG_LAN_IFINDEX
$name = $env:HNG_LAN_NAME
$out = Join-Path $env:RUNNER_TEMP 'hng-lan'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$dd = Join-Path $out 'data'

Section "test LAN scan: safety precondition"
$src = Get-DefaultSourceV4
if ($src.ToString() -ne "$Net.10") {
    Fail "engine default interface would be $src, not the test LAN: refusing to scan"
    Finish
}
Pass "engine default interface is the isolated test adapter ($src)"
$mainIf = (Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -First 1).InterfaceIndex
$mainDnsBefore = (Get-DnsClientServerAddress -InterfaceIndex $mainIf -AddressFamily IPv4).ServerAddresses -join ','
Summary "- runner's real NIC: ifIndex $mainIf, DNS $mainDnsBefore (must stay unchanged)"
Block "arp -a (raw output parsed by netinfo::read_neighbors)" ((& arp -a) -join "`n")
if (-not (Start-LanMocks)) { Fail "mock devices not reachable: scan results below will be incomplete" }

Section "test LAN scan: hng scan --yes-this-is-my-network --no-internet"
$json = Join-Path $out 'lan.json'
$t0 = Get-Date
$r = Run $Hng @('scan', '--yes-this-is-my-network', '--no-internet', '--json', $json, '--html', (Join-Path $out 'lan.html'), '--data-dir', $dd, '--guides') -timeoutSec 900
$secs = ((Get-Date) - $t0).TotalSeconds
Check ($r.Code -eq 0) ("hng scan exit code {0} ({1:N0}s)" -f $r.Code, $secs)
Check ($r.Err -notmatch 'panicked') "no panic"
Block "hng scan stdout" $r.Out 12000
Block "hng scan stderr (progress)" $r.Err
if ($r.Code -ne 0 -or -not (Test-Path $json)) { Finish }
Check ((Get-Item (Join-Path $out 'lan.html')).Length -gt 1000) "HTML report written"
$html = Get-Content (Join-Path $out 'lan.html') -Raw
Check ($html -match "default-src 'none'") "HTML report carries the strict CSP"
$rep = Get-Content $json -Raw -Encoding utf8 | ConvertFrom-Json
Block "report: network + devices (raw)" (($rep.network | ConvertTo-Json -Compress) + "`n" + (($rep.devices | ForEach-Object { "$($_.ip) self=$($_.is_self) gw=$($_.is_gateway) mac=$($_.mac) src=$($_.sources -join ',') ports=$(($_.open_ports | ForEach-Object { "$($_.port)/$($_.service)[$($_.tags -join '|')]" }) -join ',')" }) -join "`n"))
Block "report: findings (raw)" (($rep.findings | ForEach-Object { "$($_.severity) $($_.rule_id) @$($_.target): $($_.title) | $($_.evidence -join ' ; ')" }) -join "`n") 10000
# 诊断：从另一个进程直接访问模拟服务（区分“服务不可达”与“引擎没识别”）
$probe = @'
import socket, struct, sys
q = struct.pack("!HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"\x07hngtest\x03com\x00" + struct.pack("!HH", 1, 1)
for ip in ("192.168.77.1", "192.168.77.20"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (ip, 53)); d = s.recv(512); print(ip, "dns rcode", d[3] & 15, "answers", struct.unpack("!H", d[6:8])[0])
    except Exception as e:
        print(ip, "dns error", repr(e))
for ip, port in (("192.168.77.20", 23), ("192.168.77.1", 23), ("192.168.77.20", 6379)):
    try:
        c = socket.create_connection((ip, port), 3); c.settimeout(2)
        if port == 6379: c.sendall(b"PING\r\n")
        print(ip, port, "banner", c.recv(200))
    except Exception as e:
        print(ip, port, "error", repr(e))
'@
$probeFile = Join-Path $out 'probe.py'
Set-Content -Path $probeFile -Value $probe -Encoding utf8
Block "direct probe of mock services (python)" ((python $probeFile 2>&1) -join "`n")
python "$PSScriptRoot/assert_winlan.py" $json
Check ($LASTEXITCODE -eq 0) "JSON report assertions (see list above)"
Check (Test-Path (Join-Path $dd 'state.key')) "encrypted state written to --data-dir"
$k = Get-Acl (Join-Path $dd 'state.key')
Block "state.key ACL" ($k.Access | Format-Table IdentityReference, FileSystemRights, AccessControlType -AutoSize | Out-String)

Section "test LAN scan: second scan (same data dir)"
$json2 = Join-Path $out 'lan2.json'
$r = Run $Hng @('scan', '--yes-this-is-my-network', '--no-internet', '--json', $json2, '--data-dir', $dd) -timeoutSec 900
Check ($r.Code -eq 0) "second scan exit code $($r.Code)"
if ($r.Code -eq 0) {
    python "$PSScriptRoot/assert_winlan.py" $json2 --second
    Check ($LASTEXITCODE -eq 0) "second report assertions"
}

Section "one-click fix: local DNS (test adapter only)"
$r = Run $Hng @('fix', '--list', '--report', $json)
Check ($r.Code -eq 0 -and $r.Out -match 'local-dns-auto') "fix --list offers local-dns-auto"
Block "hng fix --list" $r.Out
$regKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$((Get-NetAdapter -InterfaceIndex $idx).InterfaceGuid)"
function LanDns { (Get-ItemProperty -Path $regKey -Name NameServer -ErrorAction SilentlyContinue).NameServer }
Summary "- before: registry NameServer='$(LanDns)'"
Check ((LanDns) -eq "$Net.20") "test adapter DNS before fix is $Net.20"
$fixJson = Join-Path $out 'fix.json'
$repObj = Get-Content $json -Raw -Encoding utf8 | ConvertFrom-Json
$hasGw = [bool]$repObj.network.gateway_ip
# 先拒绝：不确认（输入 n）时不得做任何修改
$r = Run $Hng @('fix', '--report', $json, '--apply', 'local-dns-auto', '--no-internet', '--data-dir', $dd) -stdin "n`n" -timeoutSec 120
Check ($r.Code -ne 0 -and (LanDns) -eq "$Net.20") "answering 'n' changes nothing (exit $($r.Code), DNS '$(LanDns)')"
$r = Run $Hng @('fix', '--report', $json, '--apply', 'local-dns-auto', '--no-internet', '--data-dir', $dd, '--json-out', $fixJson) -stdin "y`ny`ny`n" -timeoutSec 300
Block "hng fix --apply local-dns-auto (stdout+stderr)" ($r.Out + "`n" + $r.Err)
if (-not $hasGw) {
    # 没有网关时引擎拒绝修复（修改前必须能确认网关在本网段内并可达），这是正确的安全行为。
    Check ($r.Code -ne 0 -and $r.Err -match '网关' -and (LanDns) -eq "$Net.20") "without a gateway the fix is refused before any change: $($r.Err.Trim())"
    Note "this lab has no reachable gateway (Windows rewrites a local next hop), so the CLI apply/rollback flow stops at its safety pre-check; the netsh apply/restore code is exercised by the windows_local_dns integration test below"
} else {
Check ($r.Code -eq 0) "fix --apply exit code $($r.Code)"
$after = LanDns
Summary "- after apply: registry NameServer='$after'"
$res = if (Test-Path $fixJson) { Get-Content $fixJson -Raw | ConvertFrom-Json } else { $null }
if ($res) {
    $st = ($res.items | ForEach-Object { "$($_.id)=$($_.status) $($_.reason)" }) -join '; '
    Summary "- result: $st; backup_id=$($res.backup_id); message=$($res.message)"
    $item = $res.items | Select-Object -First 1
    if ($item.status -eq 'applied') {
        Check ([string]::IsNullOrEmpty($after)) "applied: test adapter DNS switched to automatic (NameServer empty)"
        $r = Run $Hng @('fix', '--rollback', $res.backup_id, '--no-internet', '--data-dir', $dd, '--json-out', (Join-Path $out 'rollback.json')) -timeoutSec 300
        Block "hng fix --rollback" ($r.Out + "`n" + $r.Err)
        Check ($r.Code -eq 0) "rollback exit code $($r.Code)"
        Check ((LanDns) -eq "$Net.20") "rollback restored test adapter DNS to $Net.20 (now '$(LanDns)')"
        $r = Run $Hng @('fix', '--backups', '--data-dir', $dd)
        Check ($r.Out -match $res.backup_id) "fix --backups lists the backup: $($r.Out.Trim())"
    } elseif ($item.status -eq 'rolled_back') {
        Note "fix applied but post-change self-check failed and was auto-reverted: $($item.reason)"
        Check ((LanDns) -eq "$Net.20") "auto-revert restored test adapter DNS to $Net.20 (now '$(LanDns)')"
    } else {
        Fail "unexpected fix status $($item.status): $($item.reason)"
    }
} else {
    Fail "no fix result JSON written"
}
}
# 无论如何恢复测试网卡的 DNS
if ((LanDns) -ne "$Net.20") { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses "$Net.20" }
$mainDnsAfter = (Get-DnsClientServerAddress -InterfaceIndex $mainIf -AddressFamily IPv4).ServerAddresses -join ','
Check ($mainDnsAfter -eq $mainDnsBefore) "runner's real NIC DNS unchanged ($mainDnsAfter)"

if ($DnsTestExe) {
    Section "Windows local DNS fix: netsh apply/restore on the test adapter (integration test)"
    $env:HNG_LAN_DNS_TEST = $env:HNG_LAN_NAME
    $r = Run $DnsTestExe @('--ignored', '--nocapture', '--test-threads=1') -timeoutSec 300
    Remove-Item Env:HNG_LAN_DNS_TEST
    Block "windows_local_dns test output" ($r.Out + "`n" + $r.Err)
    Check ($r.Code -eq 0 -and $r.Out -match 'test result: ok. 1 passed') "netsh: automatic -> restore -> trusted (223.5.5.5, 119.29.29.29) -> restore on '$env:HNG_LAN_NAME' (exit $($r.Code))"
    Check ((LanDns) -eq "$Net.20") "test adapter DNS back to $Net.20 after the integration test (now '$(LanDns)')"
    if ((LanDns) -ne "$Net.20") { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses "$Net.20" }
    $mainDnsAfter = (Get-DnsClientServerAddress -InterfaceIndex $mainIf -AddressFamily IPv4).ServerAddresses -join ','
    Check ($mainDnsAfter -eq $mainDnsBefore) "runner's real NIC DNS still unchanged ($mainDnsAfter)"
}

Section "wipe"
$r = Run $Hng @('wipe', '--data-dir', $dd)
Check ($r.Code -eq 0) "hng wipe exit code $($r.Code)"
$left = @(Get-ChildItem -Path $dd -Force -ErrorAction SilentlyContinue)
Check (-not (Test-Path (Join-Path $dd 'state.key'))) "state.key deleted"
Check ($left.Count -eq 0) "data dir empty after wipe (left: $(($left | ForEach-Object Name) -join ', '))"
Stop-LanMocks
Finish

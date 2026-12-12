# 拆除隔离测试网：停止模拟服务、删除路由、卸载环回网卡。
. "$PSScriptRoot/lib.ps1"
Section "test LAN teardown"
if ($env:HNG_LAN_PID) { Stop-Process -Id ([int]$env:HNG_LAN_PID) -Force -ErrorAction SilentlyContinue }
$a = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object InterfaceDescription -like '*KM-TEST*'
foreach ($x in $a) {
    Get-NetRoute -InterfaceIndex $x.ifIndex -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    $dev = Get-PnpDevice -FriendlyName $x.InterfaceDescription -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($dev) {
        $r = & pnputil /remove-device $dev.InstanceId 2>&1 | Out-String
        Summary "- pnputil /remove-device $($dev.InstanceId): $($r.Trim() -replace "`r?`n", ' ')"
    }
}
Start-Sleep 2
$src = Get-DefaultSourceV4
Summary "- default-route source address after teardown: $src"
Check ($src.ToString() -notlike '192.168.77.*') "engine default interface is back to the runner NIC"
Finish

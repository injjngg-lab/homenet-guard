# 在 Windows runner 上搭一个与外界隔离的“家庭局域网”：KM-TEST 环回网卡 + 192.168.77.0/24。
#
#   .10 本机（源地址）   .1 “路由器”（SkipAsSource）   .20 “摄像头”（SkipAsSource）
#
# 三个地址都在本机，发往其他地址的包会被环回网卡丢弃，所以测试流量不会离开这台虚拟机。
# 为了让引擎（netdev 用“去往 10.254.254.254 的源地址”判断默认网卡）选中测试网卡，加一条
# 10.254.254.254/32 的主机路由指向测试网卡；真实的默认路由不变，runner 照常联网。
# 测试网卡上的 0.0.0.0/0 → .1 路由跃点数很高（只为让系统报告“默认网关”），不会被实际使用。
. "$PSScriptRoot/lib.ps1"

$Name = 'HNG Test LAN'   # 带空格：顺便测试 netsh name=... 的参数传递
$Net = '192.168.77'

Section "test LAN: install Microsoft KM-TEST loopback adapter"
$inf = Join-Path $env:WINDIR 'INF\netloop.inf'
Check (Test-Path $inf) "in-box driver present: $inf"

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class HngDevInst {
    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVINFO_DATA { public int cbSize; public Guid ClassGuid; public int DevInst; public IntPtr Reserved; }
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool SetupDiGetINFClassW(string inf, out Guid cls, StringBuilder name, int size, out int req);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid cls, IntPtr hwnd);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool SetupDiCreateDeviceInfoW(IntPtr set, string name, ref Guid cls, string desc, IntPtr hwnd, int flags, ref SP_DEVINFO_DATA d);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr set, ref SP_DEVINFO_DATA d, int prop, byte[] buf, int size);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiCallClassInstaller(int fn, IntPtr set, ref SP_DEVINFO_DATA d);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("newdev.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr hwnd, string hwid, string inf, int flags, out bool reboot);
    static void Ok(bool b, string what) { if (!b) throw new Win32Exception(Marshal.GetLastWin32Error(), what); }
    // 与 devcon install <inf> <hwid> 相同的步骤。
    public static bool Install(string inf, string hwid) {
        Guid cls; var name = new StringBuilder(256); int req;
        Ok(SetupDiGetINFClassW(inf, out cls, name, 256, out req), "SetupDiGetINFClass");
        IntPtr set = SetupDiCreateDeviceInfoList(ref cls, IntPtr.Zero);
        if (set == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "SetupDiCreateDeviceInfoList");
        try {
            var d = new SP_DEVINFO_DATA(); d.cbSize = Marshal.SizeOf(typeof(SP_DEVINFO_DATA));
            Ok(SetupDiCreateDeviceInfoW(set, name.ToString(), ref cls, null, IntPtr.Zero, 1 /*DICD_GENERATE_ID*/, ref d), "SetupDiCreateDeviceInfo");
            byte[] hw = Encoding.Unicode.GetBytes(hwid + "\0\0");
            Ok(SetupDiSetDeviceRegistryPropertyW(set, ref d, 1 /*SPDRP_HARDWAREID*/, hw, hw.Length), "SetupDiSetDeviceRegistryProperty");
            Ok(SetupDiCallClassInstaller(0x19 /*DIF_REGISTERDEVICE*/, set, ref d), "DIF_REGISTERDEVICE");
        } finally { SetupDiDestroyDeviceInfoList(set); }
        bool reboot;
        Ok(UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, hwid, inf, 1 /*INSTALLFLAG_FORCE*/, out reboot), "UpdateDriverForPlugAndPlayDevices");
        return reboot;
    }
}
'@

# 新建一块 KM-TEST 环回网卡并改名，返回 NetAdapter。
function New-LoopbackAdapter([string]$newName) {
    $known = @(Get-NetAdapter -IncludeHidden | ForEach-Object ifIndex)
    try {
        $reboot = [HngDevInst]::Install($inf, '*MSLOOP')
        Pass "loopback device created via SetupAPI (reboot needed: $reboot)"
    } catch {
        Fail "SetupAPI install failed: $($_.Exception.Message)"
        return $null
    }
    $a = $null
    for ($i = 0; $i -lt 30 -and -not $a; $i++) {
        $a = Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*KM-TEST*' -and $_.ifIndex -notin $known } | Select-Object -First 1
        if (-not $a) { Start-Sleep 1 }
    }
    if (-not $a) { Fail "new KM-TEST adapter did not appear"; return $null }
    Rename-NetAdapter -Name $a.Name -NewName $newName
    for ($i = 0; $i -lt 20 -and (Get-NetAdapter -Name $newName).Status -ne 'Up'; $i++) { Start-Sleep 1 }
    $a = Get-NetAdapter -Name $newName
    Check ($a.Status -eq 'Up') "adapter '$newName' is Up ($($a.InterfaceDescription), ifIndex $($a.ifIndex), MAC $($a.MacAddress))"
    Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -Dhcp Disabled -InterfaceMetric 9000
    Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    return $a
}

$a = New-LoopbackAdapter $Name
if (-not $a) { Finish }
$idx = $a.ifIndex

Section "test LAN: addresses, gateway, DNS"
New-NetIPAddress -InterfaceIndex $idx -IPAddress "$Net.10" -PrefixLength 24 | Out-Null
# 默认网关：Windows 会把“下一跳是本机地址”的路由改写成在链路上（下一跳 0.0.0.0，报告里网关为空）。
# 尝试：先加路由（此时 .1 还不存在），再把 .1 放到另一块环回网卡“HNG Test Router”上。
try {
    New-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -NextHop "$Net.1" -RouteMetric 9000 -PolicyStore ActiveStore | Out-Null
    Pass "high-metric default route via $Net.1 on the test adapter"
} catch {
    Fail "could not add gateway route: $($_.Exception.Message)"
}
$r = New-LoopbackAdapter 'HNG Test Router'
if ($r) {
    New-NetIPAddress -InterfaceIndex $r.ifIndex -IPAddress "$Net.1" -PrefixLength 32 -SkipAsSource $true | Out-Null
    "HNG_LAN_ROUTER_IFINDEX=$($r.ifIndex)" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
} else {
    New-NetIPAddress -InterfaceIndex $idx -IPAddress "$Net.1" -PrefixLength 24 -SkipAsSource $true | Out-Null
}
New-NetIPAddress -InterfaceIndex $idx -IPAddress "$Net.20" -PrefixLength 24 -SkipAsSource $true | Out-Null
Start-Sleep 3
$gwNow = (Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).NextHop
if ($gwNow -ne "$Net.1") { Note "Windows rewrote the test adapter's default-route next hop to '$gwNow' because $Net.1 is a local address; the engine will see no gateway (gateway-dependent checks and the one-click-fix pre-check cannot run in this lab)" }
else { Pass "test adapter default gateway is $Net.1" }
# 本机 DNS 指向“摄像头”（局域网里的非路由器设备，且会劫持 NXDOMAIN）→ 期望 DNS-001/DNS-002 黄，一键修复计划含 local-dns-auto。
Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses "$Net.20"
Start-Sleep 3
Block "Get-NetIPConfiguration '$Name'" ((Get-NetIPConfiguration -InterfaceIndex $idx -Detailed | Out-String))
Block "IPv4 routes on '$Name'" ((Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 | Format-Table -AutoSize | Out-String))

Section "test LAN: make it the engine's default interface"
$route = $null
try {
    $route = New-NetRoute -InterfaceIndex $idx -DestinationPrefix '10.254.254.254/32' -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore
} catch { Fail "could not add 10.254.254.254/32 host route: $($_.Exception.Message)" }
# 引擎在测试网之外只会主动连接这几个固定地址（上游光猫的常见管理地址，scope.rs 允许的私有地址）
# 和 DNS 拦截探针 198.51.100.53（TEST-NET-2）。把它们也指向测试网卡，保证测试流量不会离开本机。
foreach ($h in '192.168.1.1', '192.168.0.1', '192.168.100.1', '192.168.1.254', '198.51.100.53') {
    New-NetRoute -InterfaceIndex $idx -DestinationPrefix "$h/32" -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
}
Pass "upstream-ONT probe addresses and DNS trap address routed into the test adapter"
Start-Sleep 1
$src = Get-DefaultSourceV4
Check ($src.ToString() -eq "$Net.10") "netdev-style default-interface probe now selects $src (expected $Net.10)"
$real = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -First 1
Summary "- real internet traffic still uses ifIndex $($real.InterfaceIndex) / source $($real.IPAddress) (unchanged)"
Check ($real.InterfaceIndex -ne $idx) "internet traffic does not go through the test adapter"

"HNG_LAN_IFINDEX=$idx" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
"HNG_LAN_NAME=$Name" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
Finish

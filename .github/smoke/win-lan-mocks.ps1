# 测试网里的模拟设备（winlan_services.py）。GitHub Actions 会在每个步骤结束时结束该步骤启动的进程，
# 所以需要模拟设备的步骤各自 dot-source 本文件并调用 Start-LanMocks / Stop-LanMocks。
$script:LanNet = '192.168.77'

function Start-LanMocks {
    Section "test LAN: mock home devices"
    # runner 上可能有服务占着 0.0.0.0:80 等端口（IIS/HTTP.sys），会导致模拟服务无法绑定到测试地址。
    $busy = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 23, 53, 80, 554, 6379 }
    foreach ($b in $busy) {
        $pn = (Get-Process -Id $b.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        Summary "- port $($b.LocalPort) already listening on $($b.LocalAddress) by pid $($b.OwningProcess) ($pn)"
    }
    foreach ($svc in 'W3SVC', 'WAS') {
        $s = Get-Service $svc -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { Stop-Service $svc -Force -ErrorAction SilentlyContinue; Summary "- stopped service $svc (HTTP.sys owner of port 80)" }
    }
    $ready = Join-Path $env:RUNNER_TEMP 'winlan.ready'
    Remove-Item $ready -ErrorAction SilentlyContinue
    $py = (Get-Command python).Source
    $svcLog = Join-Path $env:RUNNER_TEMP ("winlan-services-{0}.log" -f (Get-Date -Format 'HHmmss'))
    $script:LanMockProc = Start-Process -FilePath $py -ArgumentList @("`"$PSScriptRoot\winlan_services.py`"", '--router', "$LanNet.1", '--camera', "$LanNet.20", '--ready', "`"$ready`"") `
        -RedirectStandardError $svcLog -RedirectStandardOutput "$svcLog.out" -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 50 -and -not (Test-Path $ready); $i++) { Start-Sleep -Milliseconds 200 }
    Check (Test-Path $ready) "mock services ready (pid $($script:LanMockProc.Id))"
    Block "mock services log" (Get-Content $svcLog -Raw -ErrorAction SilentlyContinue)
    if (Test-Path $ready) {
        $st = Get-Content $ready -Raw | ConvertFrom-Json
        Check ($st.failed.Count -eq 0) "all mock services bound $($st.failed -join '; ')"
    }
    $allOk = $true
    foreach ($t in @(@("$LanNet.1", 80), @("$LanNet.1", 23), @("$LanNet.20", 23), @("$LanNet.20", 554), @("$LanNet.20", 6379))) {
        $c = [System.Net.Sockets.TcpClient]::new()
        try { $c.Connect($t[0], $t[1]); $ok = $c.Connected } catch { $ok = $false } finally { $c.Dispose() }
        Check $ok "mock service reachable at $($t[0]):$($t[1])"
        $allOk = $allOk -and $ok
    }
    return $allOk
}

function Stop-LanMocks {
    if ($script:LanMockProc) { Stop-Process -Id $script:LanMockProc.Id -Force -ErrorAction SilentlyContinue }
}

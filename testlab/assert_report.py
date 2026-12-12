#!/usr/bin/env python3
"""检查 hng 的 JSON 报告是否符合实验室场景的预期。

    assert_report.py dirty REPORT.json
    assert_report.py clean REPORT.json [--first-scan] [--expect-new IP]
"""

import argparse
import json
import sys

NET = "192.168.50"
GW, PC, CAM, TV, IOT, ROGUE = (f"{NET}.{i}" for i in (1, 10, 20, 30, 40, 66))

GW_MAC = "00:14:78:5a:00:01"  # TP-Link OUI，与 run.sh 一致

failures = []
passes = []


def check(cond, msg):
    (passes if cond else failures).append(msg)


def findings(rep, rule=None, sev=None, target=None):
    out = []
    for f in rep["findings"]:
        if rule and f["rule_id"] != rule:
            continue
        if sev and f["severity"] != sev:
            continue
        if target and f.get("target") != target:
            continue
        out.append(f)
    return out


def expect(rep, rule, sev, target=None, count=None):
    got = findings(rep, rule, sev, target)
    where = f" @ {target}" if target else ""
    if count is None:
        check(len(got) >= 1, f"{rule} = {sev}{where}")
    else:
        check(len(got) == count, f"{rule} = {sev}{where} ×{count}（实际 {len(got)}）")


def forbid(rep, rule, sev=None, target=None):
    got = findings(rep, rule, sev, target)
    what = f"{rule}{'=' + sev if sev else ''}{' @ ' + target if target else ''}"
    check(not got, f"不应出现 {what}" + (f"（实际：{[g['title'] for g in got]}）" if got else ""))


def device(rep, ip):
    for d in rep["devices"]:
        if d["ip"] == ip:
            return d
    return None


def expect_kind(rep, ip, kind):
    d = device(rep, ip)
    check(d is not None and d["kind"] == kind,
          f"设备 {ip} 识别为 {kind}（实际 {d and d['kind']}，置信度 {d and d['confidence']}）")


def port(rep, ip, p):
    d = device(rep, ip)
    if not d:
        return None
    for o in d["open_ports"]:
        if o["port"] == p:
            return o
    return None


def common(rep):
    net = rep["network"]
    check(net.get("local_ip") == PC, f"本机地址 {PC}（实际 {net.get('local_ip')}）")
    check(net.get("gateway_ip") == GW, f"网关 {GW}（实际 {net.get('gateway_ip')}）")
    check(net.get("gateway_mac") == GW_MAC, f"网关 MAC {GW_MAC}（实际 {net.get('gateway_mac')}）")
    check(net.get("dns_servers") == [GW], f"DNS 服务器 [{GW}]（实际 {net.get('dns_servers')}）")
    expect_kind(rep, GW, "router")
    expect_kind(rep, PC, "this_computer")
    expect_kind(rep, CAM, "camera")
    expect_kind(rep, TV, "tv")
    expect_kind(rep, IOT, "iot_module")
    tv = device(rep, TV) or {}
    check("MiBOX4" in (tv.get("model") or ""), f"电视盒子型号来自 mDNS TXT md=MiBOX4（实际 {tv.get('model')}）")
    gw = device(rep, GW) or {}
    check("TL-WDR5620" in (gw.get("model") or ""), f"路由器型号来自 UPnP 描述（实际 {gw.get('model')}）")
    expect(rep, "DNS-001", "green")
    # GW-CVE：离线漏洞库按 UPnP 型号 TL-WDR5620 命中 CVE-2024-46486（不在 KEV、固件版本未知）→ 绿色提示
    expect(rep, "GW-CVE", "green")
    cve = findings(rep, "GW-CVE")
    ev = " ".join(cve[0]["evidence"]) if cve else ""
    check("CVE-2024-46486" in ev and "数据截至" in ev, "GW-CVE 证据列出 CVE-2024-46486 与数据截止日期")
    expect(rep, "EXP-TELNET", "yellow", GW)
    # --no-internet：外网相关项必须如实标“未检测”，不能当作安全
    for r in ("DNS-004", "TLS-000", "HTTP-001"):
        if findings(rep, r):
            expect(rep, r, "gray")


def dirty(rep):
    common(rep)
    ips = sorted(d["ip"] for d in rep["devices"])
    check(len(rep["devices"]) == 6, f"发现 6 台设备（实际 {len(ips)}：{ips}）")
    check(device(rep, ROGUE) is not None, f"发现冒充 DHCP 的设备 {ROGUE}")
    expect(rep, "DNS-002", "yellow")
    expect(rep, "DNS-003", "yellow")
    expect(rep, "DHCP-001", "red")
    dh = findings(rep, "DHCP-001", "red")
    check(bool(dh) and any(ROGUE in e for e in dh[0]["evidence"]), f"DHCP-001 证据中包含冒充者 {ROGUE}")
    expect(rep, "EXP-SHELL", "red", CAM)
    expect(rep, "EXP-RTSP", "yellow", CAM)
    expect(rep, "EXP-ADB", "red", TV)
    expect(rep, "EXP-UNAUTH", "yellow", IOT, count=2)
    expect(rep, "UPNP-001", "red")
    up = findings(rep, "UPNP-001")
    check(bool(up) and any(f"{CAM}:554" in e for e in up[0]["evidence"]), "UPNP-001 证据中列出指向摄像头 554 的映射")
    expect(rep, "NAT-001", "green")
    check(rep["network"].get("wan_ip") == "58.20.1.2", f"外网地址 58.20.1.2（实际 {rep['network'].get('wan_ip')}）")
    forbid(rep, "EXP-TELNET", target=CAM)  # 已作为 EXP-SHELL 报告，不应重复
    forbid(rep, "DEV-NEW")


def clean(rep, first_scan, expect_new):
    common(rep)
    n = 6 if expect_new else 5
    ips = sorted(d["ip"] for d in rep["devices"])
    check(len(rep["devices"]) == n, f"发现 {n} 台设备（实际 {len(ips)}：{ips}）")
    reds = findings(rep, sev="red")
    check(not reds, f"没有红色结论（实际：{[(f['rule_id'], f['title']) for f in reds]}）")
    expect(rep, "DNS-002", "green")
    expect(rep, "DNS-003", "green")
    expect(rep, "DHCP-001", "green")
    dh = findings(rep, "DHCP-001", "green")
    check(bool(dh) and len(dh[0]["evidence"]) == 1 and GW in dh[0]["evidence"][0],
          f"只有路由器 {GW} 一个 DHCP 服务器（实际 {dh and dh[0]['evidence']}）")
    for r in ("EXP-SHELL", "EXP-ADB", "EXP-RTSP", "EXP-UNAUTH"):
        forbid(rep, r)
    for r in ("DNS-002", "DNS-003", "DHCP-001", "DHCP-002"):
        forbid(rep, r, "yellow")
    rtsp = port(rep, CAM, 554)
    check(rtsp is not None and "auth_required" in rtsp["tags"], f"摄像头 RTSP 需要认证（实际 {rtsp}）")
    expect(rep, "EXP-TELNET", "yellow", CAM)
    expect(rep, "UPNP-001", "yellow")  # UPnP 开着但没有映射
    up = findings(rep, "UPNP-001")
    check(bool(up) and "共有 0 条映射" in up[0]["what"], "UPnP 映射表为空")
    if expect_new:
        expect(rep, "DEV-NEW", "yellow")
        dn = findings(rep, "DEV-NEW")
        ev = dn[0]["evidence"] if dn else []
        check(len(ev) == 1 and expect_new in ev[0], f"DEV-NEW 只列出新设备 {expect_new}（实际 {ev}）")
        d = device(rep, expect_new)
        check(d is not None and d.get("is_new"), f"设备 {expect_new} 标记为 is_new")
        others = [x["ip"] for x in rep["devices"] if x.get("is_new") and x["ip"] != expect_new]
        check(not others, f"其他设备不应标记为新设备（实际 {others}）")
    else:
        forbid(rep, "DEV-NEW")
    if first_scan:
        ls = findings(rep, "DEV-LIST")
        check(bool(ls) and "第一次" in ls[0]["what"], "首次体检提示已记住设备清单")


def table(rep):
    rows = [f for f in rep["findings"] if f["severity"] != "gray"]
    print(f"  {'rule_id':<12}{'severity':<9}{'target':<16}title")
    for f in rows:
        print(f"  {f['rule_id']:<12}{f['severity']:<9}{str(f.get('target') or ''):<16}{f['title']}")
    gray = sorted({f["rule_id"] for f in rep["findings"] if f["severity"] == "gray"})
    print(f"  未检测(gray)：{', '.join(gray)}")
    print("  设备：")
    for d in rep["devices"]:
        print(f"    {d['ip']:<15} {d.get('mac') or '':<18} {d['kind']:<14} conf={d['confidence']:<3} "
              f"ports={[p['port'] for p in d['open_ports']]} vendor={d.get('vendor')} model={d.get('model')}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["dirty", "clean"])
    ap.add_argument("report")
    ap.add_argument("--first-scan", action="store_true")
    ap.add_argument("--expect-new")
    a = ap.parse_args()
    rep = json.load(open(a.report, encoding="utf-8"))
    print(f"\n=== {a.scenario}: {a.report}（得分 {rep['score']}，用时 {rep['duration_secs']:.0f} 秒）")
    table(rep)
    if a.scenario == "dirty":
        dirty(rep)
    else:
        clean(rep, a.first_scan, a.expect_new)
    for m in passes:
        print(f"  [ok]   {m}")
    for m in failures:
        print(f"  [FAIL] {m}")
    print(f"  => {len(passes)} 通过, {len(failures)} 失败")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()

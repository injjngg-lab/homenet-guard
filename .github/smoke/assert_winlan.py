#!/usr/bin/env python3
"""检查 Windows 隔离测试网（win-lan-setup.ps1）里真实 hng 体检的 JSON 报告。

    assert_winlan.py REPORT.json [--second]

结果以 Markdown 追加到 $GITHUB_STEP_SUMMARY，失败时输出 ::error:: 注解并以非 0 退出。
"""

import json
import os
import sys

NET = "192.168.77"
PC, GW, CAM = f"{NET}.10", f"{NET}.1", f"{NET}.20"

out = []
fails = []


def check(cond, msg):
    out.append(("- PASS: " if cond else "- **FAIL**: ") + msg)
    if not cond:
        fails.append(msg)
        print(f"::error title=test LAN report::{msg}")


def find(rep, rule, sev=None, target=None):
    return [
        f
        for f in rep["findings"]
        if f["rule_id"] == rule
        and (sev is None or f["severity"] == sev)
        and (target is None or f.get("target") == target)
    ]


def dev(rep, ip):
    return next((d for d in rep["devices"] if d["ip"] == ip), None)


def main():
    path = sys.argv[1]
    second = "--second" in sys.argv
    with open(path, encoding="utf-8") as fh:
        rep = json.load(fh)

    net = rep["network"]
    out.append(f"- network: `{json.dumps(net, ensure_ascii=False)}`")
    check(net.get("local_ip") == PC, f"engine picked the test adapter: local_ip={net.get('local_ip')}")
    check(net.get("subnet") == f"{NET}.0/24", f"subnet={net.get('subnet')}")
    has_gw = net.get("gateway_ip") is not None
    if has_gw:
        check(net.get("gateway_ip") == GW, f"gateway_ip={net.get('gateway_ip')} (expected {GW})")
    else:
        out.append(f"- NOTE: no gateway reported (Windows rewrote the lab's local next hop to on-link); gateway checks skipped")
    dns = net.get("dns_servers") or []
    check(CAM in dns, f"DNS servers read from Windows: {dns}")
    odd = [d for d in dns if d.lower().startswith("fec0:")]
    check(not odd, f"no deprecated site-local placeholder DNS (fec0::/10) reported as real servers: {odd}")
    check("HNG Test LAN" in (net.get("interface") or ""), f"interface name: {net.get('interface')}")

    check(isinstance(rep.get("score"), int) and 0 <= rep["score"] <= 100, f"score present: {rep.get('score')}")
    ips = sorted(d["ip"] for d in rep["devices"])
    out.append(f"- devices: {ips}")
    for d in rep["devices"]:
        ports = ",".join(f"{p['port']}/{p['service']}" + (f"[{'|'.join(p.get('tags') or [])}]" if p.get("tags") else "") for p in d["open_ports"])
        out.append(
            f"  - {d['ip']} kind={d['kind']} conf={d['confidence']} self={d['is_self']} gw={d['is_gateway']} "
            f"mac={d.get('mac')} src={d['sources']} ports={ports}"
        )
    outside = [ip for ip in ips if not ip.startswith(NET + ".")]
    check(not outside, f"no device outside the test LAN: {outside}")
    me = dev(rep, PC)
    check(me is not None and me["is_self"], "devices include this computer (is_self)")
    gw = dev(rep, GW)
    check(gw is not None and (gw["is_gateway"] or not has_gw), f"router {GW} found" + (" and marked as gateway" if has_gw else ""))
    cam = dev(rep, CAM)
    check(cam is not None, f"camera {CAM} found")
    if gw:
        gp = {p["port"] for p in gw["open_ports"]}
        check({23, 80} <= gp, f"router ports 23 and 80 found: {sorted(gp)}")
    if cam:
        cp = {p["port"] for p in cam["open_ports"]}
        check({23, 554, 6379} <= cp, f"camera ports 23, 554, 6379 found: {sorted(cp)}")

    sev = {}
    for f in rep["findings"]:
        sev.setdefault(f["severity"], []).append(f"{f['rule_id']}@{f.get('target') or '-'}")
    for s in ("red", "yellow", "green", "gray"):
        out.append(f"- {s}: {sorted(sev.get(s, []))}")

    check(bool(find(rep, "EXP-SHELL", "red", CAM)), "EXP-SHELL red @ camera (backdoor shell on telnet)")
    check(bool(find(rep, "EXP-RTSP", "yellow", CAM)), "EXP-RTSP yellow @ camera (unauthenticated RTSP)")
    check(bool(find(rep, "EXP-UNAUTH", None, CAM)), "EXP-UNAUTH @ camera (Redis without password)")
    check(bool(find(rep, "EXP-TELNET", None, GW)), "EXP-TELNET @ router")
    check(bool(find(rep, "DNS-001", "yellow")), "DNS-001 yellow (DNS points at a LAN device that is not the router)")
    check(bool(find(rep, "DNS-002", "yellow")), "DNS-002 yellow (NXDOMAIN hijack by that DNS)")
    wifi = [f for f in rep["findings"] if f["module"] == "wifi" and f["rule_id"] != "WIFI-PW"]
    out.append(f"- wifi findings: {[(f['rule_id'], f['severity'], f['title']) for f in wifi]}")
    check(bool(wifi) and all(f["severity"] == "gray" for f in wifi), "WiFi module degrades to gray (no WLAN on the runner)")
    for f in wifi:
        out.append(f"  - {f['rule_id']}: {f['title']} / {f.get('what')}")
    # --no-internet：需要外网的检测必须是灰色，联网记录里不能有外部地址
    for rule in ("TLS-000", "TLS-OK", "HTTP-001", "DNS-004"):
        got = [f for f in rep["findings"] if f["rule_id"] == rule]
        if got:
            check(all(f["severity"] == "gray" for f in got), f"{rule} is gray under --no-internet")
    dests = [str(n.get("destination", "")) for n in rep.get("netlog", [])]
    out.append(f"- netlog destinations: {dests}")
    check(not [d for d in dests if d.endswith(":443")], f"no HTTPS to the internet under --no-internet: {dests}")
    dns_fix = [f for f in rep["findings"] if (f.get("fix_action") or {}).get("id") == "local-dns-auto"]
    check(bool(dns_fix), "report offers the local-dns-auto one-click fix")
    if second:
        check(not find(rep, "DEV-NEW"), "second scan with the same data dir: no DEV-NEW")

    text = "\n".join(out) + ("\n\n**report assertions: %d failed**\n" % len(fails) if fails else "\n\n**report assertions passed**\n")
    print(text)
    for s in (os.environ.get("GITHUB_STEP_SUMMARY"), os.path.join(os.environ.get("RUNNER_TEMP", ""), "smoke-report.md") if os.environ.get("RUNNER_TEMP") else None):
        if not s:
            continue
        with open(s, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()

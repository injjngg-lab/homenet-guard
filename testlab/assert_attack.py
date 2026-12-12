#!/usr/bin/env python3
"""检查模拟攻击场景（run_attack.sh）的 hng 报告与旁证（iptables 计数、抓包、命令调用记录）。

    assert_attack.py SCENARIO REPORT.json --dir 输出目录 [场景参数]

SCENARIO：redirect tarpit names dhcp-only-rogue dhcp-spoofed-id dnshijack arpgratuitous gwout vpn ipv6ra
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import assert_report as A  # noqa: E402
from assert_report import check, device, expect, findings, forbid  # noqa: E402

NET = A.NET
GW, PC = A.GW, A.PC
REDIR, TARP, NAMES, ROGUE = (f"{NET}.{i}" for i in (70, 80, 90, 66))
TRAP = "198.51.100.53"
MCAST = {"224.0.0.251", "239.255.255.250", "255.255.255.255"}


def first(rep, rule, sev=None, target=None):
    got = findings(rep, rule, sev, target)
    return got[0] if got else {}


def ev_has(f, *needles):
    return any(all(n in e for n in needles) for e in f.get("evidence", []))


def counter(path, comment):
    """iptables -L -v -x -n 输出中带指定注释的规则的报文数。"""
    for line in open(path, encoding="utf-8", errors="replace"):
        if f"/* {comment} */" in line:
            return int(line.split()[0])
    return -1


PKT = re.compile(r" IP (\d+\.\d+\.\d+\.\d+)(?:\.(\d+))? > (\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?: (.*)")


def packets(d):
    """解析 outbound.txt（tcpdump -n -tt）：[(proto, dst, dport, rest)]。"""
    out = []
    p = os.path.join(d, "outbound.txt")
    if not os.path.exists(p):
        return None
    for line in open(p, encoding="utf-8", errors="replace"):
        m = PKT.search(line)
        if not m:
            continue
        rest = m.group(5)
        proto = "tcp" if "Flags [" in rest else ("icmp" if rest.startswith("ICMP") else "udp")
        out.append((proto, m.group(3), int(m.group(4) or 0), rest))
    return out


def no_outside_devices(rep):
    outside = [d["ip"] for d in rep["devices"] if not d["ip"].startswith(NET + ".") and "upstream" not in d.get("sources", [])]
    check(not outside, f"报告里没有本网段以外的设备（上游光猫探测除外）（实际 {outside}）")


def control_chars_absent(d, files):
    for fn in files:
        p = os.path.join(d, fn)
        if not os.path.exists(p):
            continue
        b = open(p, "rb").read()
        bad = [c for c in (b"\x1b", b"\x07", b"\\u001b", b"\\u0007") if c in b]
        check(not bad, f"{fn} 中没有终端控制字符（ESC/BEL）（实际出现 {bad}）")


# --------------------------------------------------------------------------- 场景


def redirect(rep, d):
    for p in (18997, 18998, 18999):
        n = counter(os.path.join(d, "gw-iptables.txt"), f"hng-gw-{p}")
        check(n == 0, f"网关 {GW} 的 {p} 端口没有收到任何连接（跳转/LOCATION/URLBase 转介都没有被跟随；实际 {n}）")
    n = counter(os.path.join(d, "pc-iptables.txt"), "hng-to8888")
    check(n == 0, f"电脑没有向 8.8.8.8 发出任何报文（实际 {n}）")
    pk = packets(d) or []
    check(not [x for x in pk if x[1] == "8.8.8.8"], "抓包中没有发往 8.8.8.8 的报文")
    no_outside_devices(rep)
    r = device(rep, REDIR) or {}
    p80 = next((p for p in r.get("open_ports", []) if p["port"] == 80), {})
    check("跳转: http://8.8.8.8/" in (p80.get("detail") or ""),
          f"引擎看到了 80 端口的跳转但只记录不跟随（detail={p80.get('detail')}）")
    expect(rep, "UPNP-001", "green")


def tarpit(rep, d, secs):
    check(0 < secs <= 200, f"体检在 200 秒内完成（实际 {secs} 秒；没有总时限时需要数十分钟）")
    t = device(rep, TARP) or {}
    nports = len(t.get("open_ports", []))
    check(nports >= 100, f"tarpit 的端口如实列为开放（{nports} 个）")
    f = first(rep, "UPNP-001")
    check(f.get("severity") in ("red", "yellow"), f"UPNP-001 为红/黄（实际 {f.get('severity')}）")
    check(ev_has(f, "8554") and ev_has(f, f"{NET}.20"), "UPnP 证据里有把摄像头 554 开到公网 8554 的映射")
    check(ev_has(f, "设备回应太慢"), f"UPnP 证据如实说明映射表没读完（实际 {f.get('evidence')}）")


def outbound_only_documented(d, ont):
    """--no-internet：发往本网段以外的只能是文档里写明的几类。"""
    pk = packets(d)
    check(pk is not None, "抓到了出方向报文记录")
    bad = []
    for proto, dst, dport, rest in pk or []:
        if dst in MCAST:
            continue
        if proto == "tcp" and dst in ont and dport == 80:
            continue  # 上游光猫识别（README 写明的私有地址例外）
        if proto == "udp" and dst == TRAP and dport == 53:
            continue  # DNS 拦截探针（README 写明即使 --no-internet 也会进行）
        bad.append(f"{proto} {dst}:{dport} {rest[:60]}")
    check(not bad, f"--no-internet 下没有文档以外的外联（实际 {bad[:5]}）")


def names(rep, d, ont):
    raw = open(os.path.join(d, "scan.json"), encoding="utf-8").read()
    check("<img src=x onerror=alert(2)>" in raw, "恶意 mDNS 名称确实进入了报告数据（转义检查才有意义）")
    check("<script>alert(5)</script>" in raw, "恶意 SSID 确实进入了报告数据")
    html = open(os.path.join(d, "scan.html"), encoding="utf-8").read().lower()
    for tag in ("<img", "<svg", "<script", "<b>$("):
        check(tag not in html, f"HTML 报告里没有未转义的 {tag}")
    check("<svg onload=alert(4)>" in raw and "<b>$(id);" in raw, "UPnP friendlyName / NetBIOS 名里的标签确实进入了报告数据")
    check("&lt;svg onload=alert(4)&gt;" in html, "HTML 报告里是转义后的 UPnP 名称")
    check("&lt;b&gt;$(id);" in html, "HTML 报告里是转义后的 NetBIOS 名称")
    control_chars_absent(d, ["scan.json", "scan.html", "scan.txt"])
    # 命令注入：没有落地文件、没有调用 shell、SSID 从不作为参数
    check(not os.path.exists("/tmp/hng-pwned-ssid"), "SSID 里的 $(touch …) 没有被执行")
    check(not os.path.exists(os.path.join(d, "HNGPWN")), "设备名里的 $(touch …) 没有被执行")
    calls = open(os.path.join(d, "exec.log"), encoding="utf-8").read().splitlines() if os.path.exists(os.path.join(d, "exec.log")) else []
    check(any("wifi list" in c for c in calls), f"hng 通过（假的）nmcli 读取了 WiFi（调用记录 {calls}）")
    check(not [c for c in calls if c.startswith(("sh ", "bash "))], f"hng 没有调用 shell（{calls}）")
    check(not [c for c in calls if "HOME" in c or "$(" in c or "<" in c], "设备/SSID 提供的字符串从未出现在命令参数里")
    ssid_ok = any("WiFi 名称：HOME$(touch" in e for f in rep["findings"] for e in f.get("evidence", []))
    check(ssid_ok, "SSID 原样（去掉控制字符后）显示在 WiFi 结论证据中")
    # 网关上的危险服务
    expect(rep, "EXP-TELNET", "yellow", GW)
    expect(rep, "EXP-ADB", "red", GW)
    expect(rep, "EXP-UNAUTH", "yellow", GW)
    outbound_only_documented(d, ont)


def dhcp_only_rogue(rep, d):
    f = first(rep, "DHCP-002", "yellow")
    check(bool(f), f"DHCP-002 黄（唯一的 DHCP 服务器不是网关；实际 {[(x['rule_id'], x['severity']) for x in findings(rep) if x['rule_id'].startswith('DHCP')]}）")
    check(ROGUE in f.get("what", ""), f"说明中指出冒充者 {ROGUE}（实际 {f.get('what')}）")
    forbid(rep, "DHCP-001", "green")


def dhcp_spoofed_id(rep, d):
    f = first(rep, "DHCP-001", "red")
    check(bool(f), "DHCP-001 红（冒用路由器服务器标识的第二个 DHCP 服务器）")
    check(ev_has(f, f"来自 {ROGUE}"), f"证据中有真实来源 {ROGUE}（实际 {f.get('evidence')}）")
    forbid(rep, "DHCP-001", "green")


def dnshijack(rep, d, ont):
    f = first(rep, "DNS-004")
    check(f.get("severity") in ("red", "yellow"), f"DNS-004 红/黄（实际 {f.get('severity')} {f.get('title')}）")
    check(ev_has(f, "保留/内网地址", ROGUE), f"证据：真实域名被解析到内网地址 {ROGUE}")
    for f in rep["findings"]:
        if f["rule_id"].startswith(("TLS-", "HTTP-")):
            check(f["severity"] != "green", f"{f['rule_id']} 没有在什么都没测到时显示绿色（实际 {f['severity']}）")
    # 联网记录完整性：抓包里每一个本网段以外的目的地都要出现在报告的联网记录中
    log = [e["destination"] for e in rep["netlog"]]
    pk = packets(d) or []
    dests = sorted({dst for proto, dst, dport, rest in pk
                    if proto in ("tcp", "udp") and dst not in MCAST and not (dst in ont and dport == 80)})
    check(len(dests) >= 2, f"确实发生了外联尝试（{dests}）")
    missing = [x for x in dests if not any(x in e for e in log)]
    check(not missing, f"每个外联目的地都记录在联网记录中（缺少 {missing}；记录 {sorted(set(log))[:12]}）")


def arpgratuitous(rep, d, atk_mac):
    check(rep["network"].get("gateway_mac") == atk_mac, f"网关 MAC 已被广播免费 ARP 毒化为 {atk_mac}（实际 {rep['network'].get('gateway_mac')}）")
    expect(rep, "ARP-001", "yellow", count=1)
    forbid(rep, "ARP-001", "green")


def gwout(rep, d):
    n = counter(os.path.join(d, "pc-iptables.txt"), "hng-to-gw")
    check(n == 0, f"网段外的网关 10.99.0.1 没有收到任何探测（SSDP 单播、NAT-PMP、端口扫描；实际 {n} 个报文）")
    check(rep["network"].get("gateway_ip") == "10.99.0.1", f"报告如实写出网关 10.99.0.1（实际 {rep['network'].get('gateway_ip')}）")
    check(device(rep, "10.99.0.1") is None, "网段外的网关不在设备清单里（没有被扫描）")
    no_outside_devices(rep)


def vpn(rep_path, d, rc):
    err = open(os.path.join(d, "scan.err"), encoding="utf-8", errors="replace").read()
    check(rc not in (0, 124), f"hng 拒绝运行（退出码 {rc}）")
    check("VPN/隧道" in err, f"中文错误说明是 VPN/隧道（实际 {err.strip()[:200]}）")
    n = counter(os.path.join(d, "iptables.txt"), "hng-tun")
    check(n == 0, f"没有向隧道发出任何报文（实际 {n}）")
    check(not os.path.exists(rep_path), "没有生成报告")


def ipv6ra(rep, d):
    v6 = open(os.path.join(d, "pc-ipv6.txt"), encoding="utf-8").read()
    check("2001:db8:bad" in v6, "恶意 RA 确实生效（电脑自动配置了 2001:db8:bad::/64 的地址/路由）")
    hits = [f["rule_id"] for f in rep["findings"]
            if "路由通告" in (f.get("title", "") + f.get("what", "")) or "RA" in f.get("rule_id", "")]
    print(f"  [GAP]  引擎没有恶意 IPv6 路由通告（rogue RA）检测；相关结论：{hits or '无'}；"
          f"IPV6-001 = {first(rep, 'IPV6-001').get('severity')}「{first(rep, 'IPV6-001').get('title')}」")
    no_outside_devices(rep)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario")
    ap.add_argument("report")
    ap.add_argument("--dir", required=True)
    ap.add_argument("--secs", type=int, default=0)
    ap.add_argument("--ont", default="")
    ap.add_argument("--atk-mac")
    ap.add_argument("--rc", type=int, default=0)
    a = ap.parse_args()
    ont = set(a.ont.split())
    if a.scenario == "vpn":
        print(f"\n=== vpn: {a.dir}")
        vpn(a.report, a.dir, a.rc)
    else:
        rep = json.load(open(a.report, encoding="utf-8"))
        print(f"\n=== {a.scenario}: {a.report}（得分 {rep['score']}，用时 {rep['duration_secs']:.0f} 秒）")
        A.table(rep)
        fn = {
            "redirect": lambda: redirect(rep, a.dir),
            "tarpit": lambda: tarpit(rep, a.dir, a.secs),
            "names": lambda: names(rep, a.dir, ont),
            "dhcp-only-rogue": lambda: dhcp_only_rogue(rep, a.dir),
            "dhcp-spoofed-id": lambda: dhcp_spoofed_id(rep, a.dir),
            "dnshijack": lambda: dnshijack(rep, a.dir, ont),
            "arpgratuitous": lambda: arpgratuitous(rep, a.dir, a.atk_mac),
            "gwout": lambda: gwout(rep, a.dir),
            "ipv6ra": lambda: ipv6ra(rep, a.dir),
        }[a.scenario]
        fn()
    for m in A.passes:
        print(f"  [ok]   {m}")
    for m in A.failures:
        print(f"  [FAIL] {m}")
    print(f"  => {len(A.passes)} 通过, {len(A.failures)} 失败")
    sys.exit(1 if A.failures else 0)


if __name__ == "__main__":
    main()

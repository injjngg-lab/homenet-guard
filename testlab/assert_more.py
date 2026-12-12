#!/usr/bin/env python3
"""检查扩展场景（run_more.sh）的 hng 报告。复用 assert_report.py 的断言工具。

    assert_more.py arpspoof   REPORT.json --atk-mac MAC
    assert_more.py arpchange1 REPORT.json
    assert_more.py arpchange2 REPORT.json --old-mac MAC --new-mac MAC
    assert_more.py doublenat  REPORT.json
    assert_more.py cgnat      REPORT.json
    assert_more.py services   REPORT.json
    assert_more.py hostile    REPORT.json --html REPORT.html --secs N --to8888 N --syn-public N
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import assert_report as A  # noqa: E402
from assert_report import check, device, expect, findings, forbid  # noqa: E402

NET = A.NET
GW, PC, CAM, IOT = A.GW, A.PC, A.CAM, A.IOT
ATK, SRV, IOTB, UNK, EVIL = (f"{NET}.{i}" for i in (66, 50, 41, 60, 99))
ONT = "192.168.1.1"
XSS = "<script>alert(1)</script>"
XSS_ESC = "&lt;script&gt;alert(1)&lt;/script&gt;"


def ev_has(f, *needles):
    """finding 的证据（任一条）同时包含所有 needles。"""
    return any(all(n in e for n in needles) for e in f.get("evidence", []))


def first(rep, rule, sev=None, target=None):
    got = findings(rep, rule, sev, target)
    return got[0] if got else {}


def base(rep):
    net = rep["network"]
    check(net.get("local_ip") == PC, f"本机地址 {PC}（实际 {net.get('local_ip')}）")
    check(net.get("gateway_ip") == GW, f"网关 {GW}（实际 {net.get('gateway_ip')}）")
    forbid(rep, "EXP-SHELL")


def arpspoof(rep, atk_mac):
    base(rep)
    net = rep["network"]
    check(net.get("gateway_mac") == atk_mac, f"本机看到的网关 MAC 已被毒化为攻击者 {atk_mac}（实际 {net.get('gateway_mac')}）")
    gw, atk = device(rep, GW) or {}, device(rep, ATK) or {}
    check(gw.get("mac") == atk_mac and atk.get("mac") == atk_mac,
          f"网关 {GW} 与攻击者 {ATK} 显示同一个 MAC（实际 {gw.get('mac')} / {atk.get('mac')}）")
    expect(rep, "ARP-001", "yellow", count=1)
    f = first(rep, "ARP-001", "yellow")
    check(ATK in f.get("what", "") and atk_mac in f.get("what", ""), f"ARP-001 说明中列出冒充者 {ATK} 和 MAC（实际 {f.get('what')}）")
    check(ev_has(f, f"网关 {GW} 的 MAC：{atk_mac}"), f"ARP-001 证据：网关 MAC = {atk_mac}（实际 {f.get('evidence')}）")
    forbid(rep, "ARP-001", "green")
    forbid(rep, "ARP-002")
    # 攻击者开启了转发：网关的服务仍可通过它访问（真实中间人不会断网）
    expect(rep, "EXP-TELNET", "yellow", GW)


def arpchange1(rep):
    base(rep)
    expect(rep, "ARP-001", "green")
    forbid(rep, "ARP-002")
    forbid(rep, "ARP-001", "yellow")
    ls = first(rep, "DEV-LIST")
    check("第一次" in ls.get("what", ""), "首次体检")


def arpchange2(rep, old, new):
    base(rep)
    check(rep["network"].get("gateway_mac") == new, f"网关 MAC 现在是 {new}（实际 {rep['network'].get('gateway_mac')}）")
    expect(rep, "ARP-002", "yellow", count=1)
    f = first(rep, "ARP-002", "yellow")
    check(old in f.get("what", "") and new in f.get("what", ""), f"ARP-002 说明中有新旧 MAC（实际 {f.get('what')}）")
    check(ev_has(f, f"上次体检记录的网关 MAC：{old}"), f"ARP-002 证据：上次网关 MAC {old}（实际 {f.get('evidence')}）")
    check(ev_has(f, f"网关 {GW} 的 MAC：{new}"), f"ARP-002 证据：本次网关 MAC {new}")
    forbid(rep, "ARP-001")
    ls = first(rep, "DEV-LIST")
    check("已与上次" in ls.get("what", ""), f"沿用上次的设备清单（不是“第一次体检”）（实际 {ls.get('what')}）")
    # 换了 MAC 的网关本身是新设备；其他设备都认识
    dn = first(rep, "DEV-NEW", "yellow")
    ev = dn.get("evidence", [])
    check(len(ev) == 1 and GW in ev[0] and new in ev[0], f"DEV-NEW 只列出换了 MAC 的网关（实际 {ev}）")


def doublenat(rep):
    base(rep)
    ont = device(rep, ONT) or {}
    check(bool(ont), f"发现上游光猫 {ONT}")
    check("upstream" in ont.get("sources", []), f"{ONT} 来源为 upstream（实际 {ont.get('sources')}）")
    check(ont.get("kind") == "ont", f"{ONT} 识别为光猫 ont（实际 {ont.get('kind')}）")
    check((ont.get("confidence") or 0) >= 80, f"{ONT} 置信度 ≥80（光猫特征明显）（实际 {ont.get('confidence')}）")
    ports = sorted(p["port"] for p in ont.get("open_ports", []))
    check(all(p in ports for p in (23, 80, 7547)), f"{ONT} 开放 23/80/7547（实际 {ports}）")
    check(any("HG8546M" in c for c in ont.get("clues", [])), f"{ONT} 线索中有管理页标题 HG8546M（实际 {ont.get('clues')}）")
    expect(rep, "EXP-TELNET", "yellow", ONT)
    f = first(rep, "EXP-TELNET", "yellow", ONT)
    check(ev_has(f, "HG8546M login"), f"EXP-TELNET 证据中有光猫 telnet 提示（实际 {f.get('evidence')}）")
    g = first(rep, "GW-ID", "green")
    check(ev_has(g, f"上游设备 {ONT}", "华为"), f"GW-ID 证据：上游设备 {ONT}，品牌华为（实际 {g.get('evidence')}）")
    check(ev_has(g, f"上游设备 {ONT} 开放了 TR-069 端口 7547"), "GW-ID 证据：上游 TR-069 7547")
    expect(rep, "EXP-TELNET", "yellow", GW)
    # 路由器的 WAN 口是光猫分配的私有地址：没有公网 IPv4，且应说明是双层 NAT（而不是运营商级 NAT）
    check(rep["network"].get("wan_ip") == "192.168.1.2", f"外网地址 192.168.1.2（实际 {rep['network'].get('wan_ip')}）")
    n = first(rep, "NAT-001", "green")
    check("没有独立的公网 IPv4" in n.get("title", "") and "双层" in n.get("title", "") + n.get("what", ""),
          f"NAT-001 绿：没有公网 IPv4，说明双层 NAT（实际 {n.get('title')} / {n.get('what')}）")
    check(not any(d["ip"] not in (GW, PC, ONT) for d in rep["devices"]), f"只有 3 台设备（实际 {[d['ip'] for d in rep['devices']]}）")


def cgnat(rep):
    base(rep)
    net = rep["network"]
    check(net.get("wan_ip") == "100.72.3.4", f"外网地址 100.72.3.4（实际 {net.get('wan_ip')}）")
    check(net.get("cgnat") is True, f"network.cgnat = true（实际 {net.get('cgnat')}）")
    expect(rep, "NAT-001", "green")
    n = first(rep, "NAT-001", "green")
    check("运营商级 NAT" in n.get("title", ""), f"NAT-001 标题含“运营商级 NAT”（实际 {n.get('title')}）")
    check(ev_has(n, "100.72.3.4"), "NAT-001 证据中有 100.72.3.4")
    expect(rep, "UPNP-001", "yellow", count=1)
    forbid(rep, "UPNP-001", "red")
    u = first(rep, "UPNP-001", "yellow")
    check(ev_has(u, f"{CAM}:554"), f"UPNP-001 证据列出指向摄像头 554 的映射（实际 {u.get('evidence')}）")
    check("公网上开了" not in u.get("title", ""), f"CGNAT 下标题不应声称“在公网上开了端口”（实际 {u.get('title')}）")
    check("运营商级 NAT" in u.get("risk", ""), "UPNP-001 风险说明提到运营商级 NAT")
    check(ev_has(u, "NAT-PMP 已开启，外网地址 100.72.3.4"), f"UPNP-001 证据：NAT-PMP 外网地址（实际 {u.get('evidence')}）")
    check("NAT-PMP" in u.get("what", ""), "UPNP-001 说明中提到 NAT-PMP")


def services(rep):
    base(rep)
    expect(rep, "EXP-FTP", "yellow", SRV, count=1)
    f = first(rep, "EXP-FTP", "yellow", SRV)
    check(ev_has(f, "vsFTPd"), f"EXP-FTP 证据中有 FTP 欢迎信息（实际 {f.get('evidence')}）")
    expect(rep, "EXP-DOCKER", "red", SRV, count=1)
    f = first(rep, "EXP-DOCKER", "red", SRV)
    check(ev_has(f, "2375", "docker", "unauth"), f"EXP-DOCKER 证据：2375/docker/unauth（实际 {f.get('evidence')}）")
    expect(rep, "EXP-UNAUTH", "yellow", SRV, count=1)
    f = first(rep, "EXP-UNAUTH", "yellow", SRV)
    check("memcached" in f.get("title", "") and ev_has(f, "11211"), f"EXP-UNAUTH 是 memcached 11211（实际 {f.get('title')}）")
    check(ev_has(f, "VERSION 1.6.21"), "EXP-UNAUTH 证据中有 memcached 版本回应")
    expect(rep, "EXP-KNOWN", "yellow", IOTB, count=1)
    f = first(rep, "EXP-KNOWN", "yellow", IOTB)
    check("37215" in f.get("title", "") and "CVE-2017-17215" in f.get("what", ""), f"EXP-KNOWN 是 37215 / CVE-2017-17215（实际 {f.get('title')}）")
    expect(rep, "EXP-SUSP", "yellow", IOTB, count=1)
    f = first(rep, "EXP-SUSP", "yellow", IOTB)
    check("4444" in f.get("title", "") and ev_has(f, "4444/tcp"), f"EXP-SUSP 是 4444（实际 {f.get('title')}）")
    A.expect_kind(rep, IOTB, "iot_module")
    expect(rep, "EXP-VNC", "yellow", UNK, count=1)
    f = first(rep, "EXP-VNC", "yellow", UNK)
    check(ev_has(f, "RFB 003.008"), f"EXP-VNC 证据中有 RFB 欢迎信息（实际 {f.get('evidence')}）")
    A.expect_kind(rep, UNK, "unknown")
    # 不应误报
    forbid(rep, "EXP-SUSP", target=SRV)
    forbid(rep, "EXP-SUSP", target=UNK)
    forbid(rep, "EXP-DOCKER", target=IOTB)


def hostile(rep, html_path, secs, to8888, syn_public):
    base(rep)
    check(secs <= 90, f"体检在 90 秒内完成（实际 {secs} 秒）")
    check(to8888 == 0, f"没有向 8.8.8.8 发出任何报文（iptables 计数 {to8888}）")
    check(syn_public == 0, f"没有向任何公网地址发起 TCP 连接（iptables SYN 计数 {syn_public}）")
    evil = device(rep, EVIL) or {}
    check(bool(evil), f"发现恶意设备 {EVIL}")
    ports = sorted(p["port"] for p in evil.get("open_ports", []))
    check(all(p in ports for p in (23, 80, 4444, 8080, 8081, 8088)), f"恶意设备的端口都扫描完成（实际 {ports}）")
    p8088 = next((p for p in evil.get("open_ports", []) if p["port"] == 8088), {})
    check("中文管理页面" in (p8088.get("detail") or ""), f"标题前有 'İ' 也能正确取出中文标题（实际 {p8088.get('detail')}）")
    tel = next((p for p in evil.get("open_ports", []) if p["port"] == 23), {})
    b = tel.get("banner") or ""
    check(XSS in b and len(b) <= 200, f"无尽 telnet 流：欢迎信息被截断到 160 字以内（长度 {len(b)}）")
    expect(rep, "EXP-TELNET", "yellow", EVIL)
    check(any(XSS in h for h in evil.get("hostnames", [])),
          f"SSDP 里夹在外网/file:// 地址之后的真实描述文件也被读取（friendlyName）（实际 {evil.get('hostnames')}）")
    outside = [d["ip"] for d in rep["devices"] if not d["ip"].startswith(NET + ".")]
    check(not outside, f"报告里没有本网段以外的设备（实际 {outside}）")
    # 恶意设备的 SSDP 声称自己是 IGD，但 LOCATION/controlURL 指向外网或 file://：不能被当成 UPnP 网关
    expect(rep, "UPNP-001", "green")
    # 畸形 DHCP OFFER 不能被当成第二个 DHCP 服务器，也不能让解析崩溃
    expect(rep, "DHCP-001", "green")
    raw = json.dumps(rep, ensure_ascii=False)
    check(XSS in raw, "恶意脚本确实进入了报告数据（否则 HTML 转义检查没有意义）")
    html = open(html_path, encoding="utf-8").read()
    check(XSS not in html and "<script" not in html.lower(), "HTML 报告中没有未转义的 <script>")
    check(XSS_ESC in html, f"HTML 报告中有转义后的 {XSS_ESC}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["arpspoof", "arpchange1", "arpchange2", "doublenat", "cgnat", "services", "hostile"])
    ap.add_argument("report")
    ap.add_argument("--atk-mac")
    ap.add_argument("--old-mac")
    ap.add_argument("--new-mac")
    ap.add_argument("--html")
    ap.add_argument("--secs", type=int, default=0)
    ap.add_argument("--to8888", type=int, default=-1)
    ap.add_argument("--syn-public", type=int, default=-1)
    a = ap.parse_args()
    rep = json.load(open(a.report, encoding="utf-8"))
    print(f"\n=== {a.scenario}: {a.report}（得分 {rep['score']}，用时 {rep['duration_secs']:.0f} 秒）")
    A.table(rep)
    if a.scenario == "arpspoof":
        arpspoof(rep, a.atk_mac)
    elif a.scenario == "arpchange1":
        arpchange1(rep)
    elif a.scenario == "arpchange2":
        arpchange2(rep, a.old_mac, a.new_mac)
    elif a.scenario == "doublenat":
        doublenat(rep)
    elif a.scenario == "cgnat":
        cgnat(rep)
    elif a.scenario == "services":
        services(rep)
    else:
        hostile(rep, a.html, a.secs, a.to8888, a.syn_public)
    for m in A.passes:
        print(f"  [ok]   {m}")
    for m in A.failures:
        print(f"  [FAIL] {m}")
    print(f"  => {len(A.passes)} 通过, {len(A.failures)} 失败")
    sys.exit(1 if A.failures else 0)


if __name__ == "__main__":
    main()

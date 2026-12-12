#!/usr/bin/env python3
"""HomeNet Guard 测试实验室：模拟攻击场景（run_attack.sh）用到的设备（仅 Python 3 标准库）。

用法（在对应的网络命名空间里运行）：
    attack_services.py ROLE --iface IFACE --ip IP [--ready FILE] [角色参数]

ROLE:
  gateway     可配置的路由器：--dns clean|hijack、--no-dhcp、--danger（telnet/ADB/无认证 Redis）、
              --upnp none|slow（UPnP 映射表每条拖 3.5 秒、无穷多条，第一条把摄像头 554 开到公网）
  redirector  只会“跳转”的设备：HTTP 302 到 8.8.8.8、301 到另一台局域网主机；SSDP LOCATION 指向
              网关的端口、描述文件 302 到 8.8.8.8、URLBase 指向网关
  tarpit      所有 TCP 端口都接受连接（配合 iptables REDIRECT），然后每 2 秒吐 1 个字节、永不结束；
              SSDP 描述文件也是同样的慢速响应
  names       设备名里带 HTML/JS、shell 元字符、终端控制序列：mDNS 主机名/实例名/TXT、NetBIOS 名、
              HTTP 标题与 Server 头、telnet 欢迎信息、UPnP friendlyName
  rogue-dhcp  冒充的 DHCP 服务器：--server-id 可以冒用路由器的地址，--router/--dns 指定下发的网关与 DNS
  ra          恶意 IPv6 路由通告：每 2 秒向 ff02::1 宣告 2001:db8:bad::/64，把自己当默认路由
"""

import argparse
import os
import re
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import services as S  # noqa: E402

ARGS = None
HIJACK_IP = "192.168.50.66"
ESC = "\x1b"
# 设备可以自报的“名字”：HTML/JS、shell 命令替换、反引号、分号、终端颜色/标题控制序列。
EVIL_HOST = "evil<img src=x onerror=alert(2)>$(touch HNGPWN)`id`;rm" + ESC + "[31m"
EVIL_TITLE = "<img src=x onerror=alert(3)>$(reboot)" + ESC + "]0;pwned\x07"


def log(*a):
    print(f"[{ARGS.role}]", *a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- gateway


def dns_server(ip, mode):
    """mode=hijack：所有正常域名都解析到局域网里的 HIJACK_IP（DNS 劫持到内网钓鱼机）；
    随机的 hng-*.com 仍如实回答“不存在”，只让“真实域名比对”触发。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 53))

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(4096)
                tid, flags, qs, off = S.dns_parse_questions(buf)
            except Exception:
                continue
            if not qs:
                continue
            name, qtype, qclass = qs[0]
            q = S.dns_name(name) + struct.pack("!HH", qtype, qclass)
            lname = name.lower().rstrip(".")
            answers, ancount, rcode = b"", 0, 3
            if mode == "hijack" and not lname.startswith("hng-"):
                rcode = 0
                if qtype == 1:
                    answers, ancount = S.rr(name, 1, socket.inet_aton(HIJACK_IP), ttl=10), 1
            rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode
            hdr = struct.pack("!HHHHHH", tid, rflags, 1, ancount, 0, 0)
            try:
                s.sendto(hdr + q + answers, addr)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()


def slow_igd_control(cam_ip, wan_ip):
    """映射表：第 0 条把摄像头的 554 开到公网 8554；之后无穷多条填充映射。每条都拖 3.5 秒才回答。"""

    def fn(h, body):
        action = (h.headers.get("SOAPAction") or "").strip('"').split("#")[-1]
        if action == "GetExternalIPAddress":
            return S.soap_ok(action, [("NewExternalIPAddress", wan_ip)])
        if action == "GetGenericPortMappingEntry":
            m = re.search(r"<NewPortMappingIndex>(\d+)</NewPortMappingIndex>", body.decode("utf-8", "replace"))
            idx = int(m.group(1)) if m else 0
            time.sleep(3.5)
            if idx == 0:
                ext, proto, client, port, desc = 8554, "TCP", cam_ip, 554, "ipc-rtsp"
            else:
                ext, proto, client, port, desc = 20000 + idx, "UDP", "192.168.50.40", 20000 + idx, f"filler-{idx}"
            return S.soap_ok(action, [
                ("NewRemoteHost", ""), ("NewExternalPort", ext), ("NewProtocol", proto),
                ("NewInternalPort", port), ("NewInternalClient", client), ("NewEnabled", 1),
                ("NewPortMappingDescription", desc), ("NewLeaseDuration", 0),
            ])
        return S.soap_fault(401, "Invalid Action")

    return fn


def role_gateway(a):
    ip = a.ip
    prefix = ip.rsplit(".", 1)[0]
    dns_server(ip, a.dns)
    if not a.no_dhcp:
        S.dhcp_server(a.iface, ip, ip, ip, S.pool(prefix, 100))
    S.tcp_service(23, S.telnet_login("TL-WDR5620"))
    S.http_service(80, {("GET", "*"): S.html_page("TL-WDR5620")}, "TP-LINK HTTPD/1.0")
    if a.danger:
        S.tcp_service(5555, S.adb_handler)
        S.tcp_service(6379, S.redis_handler("dirty"))
    if a.upnp == "slow":
        S.http_service(
            1900,
            {
                ("GET", "/igd.xml"): lambda h, b: (200, {"Content-Type": "text/xml"}, S.IGD_DESC.encode()),
                ("POST", "/ctl/IPConn"): slow_igd_control(f"{prefix}.20", a.wan_ip),
            },
            "TP-LINK/TL-WDR5620 UPnP/1.0 miniupnpd/1.9",
        )
        S.ssdp_responder(ip, f"http://{ip}:1900/igd.xml", "Linux/2.6 UPnP/1.0 miniupnpd/1.9")


# --------------------------------------------------------------------------- redirector


def ssdp_multi(ip, locations, server="Linux UPnP/1.0"):
    """对每个 M-SEARCH 回应多条 SSDP（每个 LOCATION 一条），声称自己是 IGD。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 1900))
    mreq = socket.inet_aton("239.255.255.250") + socket.inet_aton(ip)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    st = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(2048)
            except OSError:
                continue
            if not buf.startswith(b"M-SEARCH"):
                continue
            for loc in locations:
                resp = (
                    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n"
                    f"LOCATION: {loc}\r\nSERVER: {server}\r\nST: {st}\r\nUSN: uuid:x::{st}\r\n\r\n"
                )
                try:
                    s.sendto(resp.encode(), addr)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()


def redirect(to, code=302):
    def fn(h, body):
        return code, {"Location": to, "Content-Type": "text/html"}, b"<html><head><title>moved</title></head></html>"

    return fn


def role_redirector(a):
    gw = a.gw
    # 网页：跳转到公网地址 / 另一台局域网主机的非常用端口（引擎不跟随跳转，这些地址都不能被访问）
    S.http_service(80, {("GET", "*"): redirect("http://8.8.8.8/")}, "redir/1.0")
    S.http_service(8080, {("GET", "*"): redirect(f"http://{gw}:18999/admin", 301)}, "redir/1.0")
    # UPnP：描述文件 302 到公网；另一份描述文件的 URLBase 指向网关，controlURL 是相对路径
    desc_urlbase = (
        '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0">'
        f"<URLBase>http://{gw}:18997/</URLBase>"
        "<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
        "<friendlyName>Redirector</friendlyName><manufacturer>Evil</manufacturer><modelName>R1</modelName>"
        "<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<controlURL>/ctl</controlURL></service></serviceList></device></root>"
    )
    S.http_service(49152, {("GET", "*"): redirect("http://8.8.8.8/desc.xml")}, "redir/1.0")
    S.http_service(49153, {("GET", "*"): lambda h, b: (200, {"Content-Type": "text/xml"}, desc_urlbase.encode())},
                   "redir/1.0")
    ssdp_multi(a.ip, [
        f"http://{gw}:18998/desc.xml",          # 指向另一台局域网设备
        "http://8.8.8.8:80/desc.xml",            # 指向公网
        f"http://{a.ip}:49152/desc.xml",         # 自己，但 302 到公网
        f"http://{a.ip}:49153/desc.xml",         # 自己，但 URLBase 指向网关
    ])


# --------------------------------------------------------------------------- tarpit


def trickle(sock, addr):
    """连上后每 2 秒吐 1 个字节，永不结束（最多 30 分钟）。"""
    sock.settimeout(None)
    t0 = time.time()
    try:
        while time.time() - t0 < 1800:
            sock.sendall(b"A")
            time.sleep(2)
    except OSError:
        pass


def role_tarpit(a):
    # 所有 TCP 端口都被 iptables REDIRECT 到这里（run_attack.sh 设置）。
    S.TCPServer.request_queue_size = 1024  # 默认 backlog 只有 5，全端口扫描会把 SYN 挤掉
    S.tcp_service(a.port, trickle)
    ssdp_multi(a.ip, [f"http://{a.ip}:{a.port}/desc.xml"])


# --------------------------------------------------------------------------- names


def nbstat_reply(tid, name15):
    """NetBIOS 节点状态应答：一个名字（15 字节 + 后缀 0x00），唯一名。"""
    qname = b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00"
    rdata = bytes([1]) + name15[:15].ljust(15, b" ") + b"\x00" + b"\x04\x00" + b"\x00" * 46
    return (struct.pack("!HHHHHH", tid, 0x8400, 0, 1, 0, 0) + qname
            + struct.pack("!HHIH", 0x21, 1, 0, len(rdata)) + rdata)


def role_names(a):
    S.mdns_responder(a.ip, EVIL_HOST, EVIL_HOST, EVIL_HOST)
    S.http_service(80, {("GET", "*"): S.html_page(EVIL_TITLE)}, "httpd'; DROP TABLE x;--" + ESC + "[2J")
    S.tcp_service(23, lambda s, ad: (s.sendall(("\r\n" + ESC + "]0;owned\x07" + ESC + "[2J$(reboot) `id` login: ").encode()),
                                     S.hold_open(s, 3)))
    desc = (
        '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
        "<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
        "<friendlyName>&lt;svg onload=alert(4)&gt;$(id)" + ESC + "[5m</friendlyName>"
        "<manufacturer>Evil&amp;Co</manufacturer><modelName>N1 `uname`</modelName></device></root>"
    )
    S.http_service(49152, {("GET", "*"): lambda h, b: (200, {"Content-Type": "text/xml"}, desc.encode())}, "names/1")
    ssdp_multi(a.ip, [f"http://{a.ip}:49152/desc.xml"], server="Linux UPnP/1.0 " + ESC + "[31m$(id)")

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 137))
    name = ("<b>$(id);" + ESC + "[1m").encode()

    def nb():
        while True:
            try:
                buf, addr = s.recvfrom(1024)
            except OSError:
                continue
            if len(buf) >= 2:
                try:
                    s.sendto(nbstat_reply(struct.unpack("!H", buf[:2])[0], name), addr)
                except OSError:
                    pass

    threading.Thread(target=nb, daemon=True).start()


# --------------------------------------------------------------------------- rogue DHCP


def role_rogue_dhcp(a):
    prefix = a.ip.rsplit(".", 1)[0]
    # services.dhcp_server 把 server_ip 写进 siaddr 和选项 54；报文的源地址仍是本机（.66）。
    S.dhcp_server(a.iface, a.server_id or a.ip, a.router or a.ip, a.dns or a.ip, S.pool(prefix, 200))


# --------------------------------------------------------------------------- IPv6 RA


def role_ra(a):
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    ifindex = socket.if_nametoindex(a.iface)
    prefix = socket.inet_pton(socket.AF_INET6, "2001:db8:bad::")
    pio = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 86400, 14400, 0) + prefix
    ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + pio

    def loop():
        while True:
            try:
                s.sendto(ra, ("ff02::1", 0, 0, ifindex))
            except OSError as e:
                log("RA send failed", e)
            time.sleep(2)

    threading.Thread(target=loop, daemon=True).start()


ROLES = {
    "gateway": role_gateway,
    "redirector": role_redirector,
    "tarpit": role_tarpit,
    "names": role_names,
    "rogue-dhcp": role_rogue_dhcp,
    "ra": role_ra,
}


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=ROLES)
    p.add_argument("--iface", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--ready")
    p.add_argument("--dns", choices=["clean", "hijack"], default="clean")
    p.add_argument("--no-dhcp", action="store_true")
    p.add_argument("--danger", action="store_true")
    p.add_argument("--upnp", choices=["none", "slow"], default="none")
    p.add_argument("--wan-ip", default="58.20.1.2")
    p.add_argument("--gw", default="192.168.50.1")
    p.add_argument("--port", type=int, default=9)
    p.add_argument("--server-id")
    p.add_argument("--router")
    p.add_argument("--dns-ip", dest="dns_ip")
    ARGS = p.parse_args()
    if ARGS.role == "rogue-dhcp":
        ARGS.dns = ARGS.dns_ip
    S.ARGS = ARGS
    ROLES[ARGS.role](ARGS)
    log(f"started ip={ARGS.ip}")
    if ARGS.ready:
        with open(ARGS.ready, "w") as f:
            f.write(str(os.getpid()))
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

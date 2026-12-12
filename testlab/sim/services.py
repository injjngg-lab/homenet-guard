#!/usr/bin/env python3
"""HomeNet Guard 测试实验室：模拟家庭网络中各类设备的服务（仅用 Python 3 标准库）。

用法（在对应的网络命名空间里运行）：
    services.py ROLE --profile dirty|clean --iface IFACE --ip IP [--ready FILE]

ROLE: gateway | camera | tvbox | iot | rogue | newdev

所有服务都是“行为足够真实的最小实现”，只为让体检引擎的探测得到与真实设备一致的回应。
"""

import argparse
import os
import random
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def log(*a):
    print(f"[{ARGS.role}]", *a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- TCP 基础


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def tcp_service(port, handler_fn):
    """handler_fn(sock, addr) 在独立线程中处理每个连接。"""

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            try:
                handler_fn(self.request, self.client_address)
            except (OSError, socket.timeout):
                pass

    srv = TCPServer(("0.0.0.0", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def recv_some(sock, n=4096):
    try:
        return sock.recv(n)
    except (OSError, socket.timeout):
        return b""


def hold_open(sock, secs=8):
    """保持连接直到对方关闭或超时（像真实 telnet 一样等待输入）。"""
    sock.settimeout(secs)
    try:
        while sock.recv(1024):
            pass
    except (OSError, socket.timeout):
        pass


# --------------------------------------------------------------------------- telnet


def telnet_login(prompt):
    def h(sock, addr):
        # IAC DO TERMINAL-TYPE, IAC WILL ECHO, IAC WILL SUPPRESS-GO-AHEAD
        sock.sendall(b"\xff\xfd\x18\xff\xfb\x01\xff\xfb\x03")
        time.sleep(0.1)
        sock.sendall(b"\r\n" + prompt.encode() + b" login: ")
        hold_open(sock)

    return h


def telnet_shell(sock, addr):
    # 被入侵设备上常见的后门：连上即给出 root shell，没有任何认证。
    sock.sendall(b"\r\n\r\nBusyBox v1.22.1 built-in shell (ash)\n# ")
    hold_open(sock)


# --------------------------------------------------------------------------- HTTP


def http_service(port, routes, server_hdr):
    """routes: {(method, path): fn(handler, body) -> (status, headers, body_bytes)}"""

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = server_hdr
        sys_version = ""

        def log_message(self, *a):
            pass

        def _do(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            path = self.path.split("?")[0]
            fn = routes.get((method, path)) or routes.get((method, "*"))
            if fn is None:
                status, hdrs, data = 404, {"Content-Type": "text/html"}, b"<html><head><title>404</title></head></html>"
            else:
                status, hdrs, data = fn(self, body)
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")

    class S(socketserver.ThreadingMixIn, HTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = S(("0.0.0.0", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def html_page(title):
    def fn(h, body):
        page = f"<html><head><meta charset=\"utf-8\"><title>{title}</title></head><body>{title}</body></html>"
        return 200, {"Content-Type": "text/html; charset=utf-8"}, page.encode()

    return fn


# --------------------------------------------------------------------------- DNS 报文


def dns_name(name):
    out = b""
    for part in name.rstrip(".").split("."):
        b = part.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def dns_read_name(buf, off):
    labels = []
    jumped = False
    end = off
    for _ in range(64):
        l = buf[off]
        if l == 0:
            off += 1
            break
        if l & 0xC0 == 0xC0:
            ptr = ((l & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            continue
        labels.append(buf[off + 1 : off + 1 + l].decode("latin1"))
        off += 1 + l
    if not jumped:
        end = off
    return ".".join(labels), end


def dns_parse_questions(buf):
    tid, flags, qd = struct.unpack("!HHH", buf[:6])
    off = 12
    qs = []
    for _ in range(qd):
        name, off = dns_read_name(buf, off)
        qtype, qclass = struct.unpack("!HH", buf[off : off + 4])
        off += 4
        qs.append((name, qtype, qclass))
    return tid, flags, qs, off


def rr(name, rtype, rdata, ttl=120, rclass=1):
    return dns_name(name) + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


# --------------------------------------------------------------------------- 网关：DNS


AD_IP = "61.160.200.88"  # 运营商“DNS 纠错/导航页”劫持常见的广告服务器（模拟值）


def dns_server(ip, profile):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 53))

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(4096)
                tid, flags, qs, off = dns_parse_questions(buf)
            except Exception:
                continue
            if not qs:
                continue
            name, qtype, qclass = qs[0]
            q = dns_name(name) + struct.pack("!HH", qtype, qclass)
            answers = b""
            ancount = 0
            rcode = 0
            lname = name.lower().rstrip(".")
            if lname in ("tplogin.cn", "router.lan"):
                if qtype == 1:
                    answers = rr(name, 1, socket.inet_aton(ip))
                    ancount = 1
            elif profile == "dirty":
                # 被篡改的路由器/运营商“纠错”：任何查不到的名字都解析到广告服务器。
                if qtype == 1:
                    answers = rr(name, 1, socket.inet_aton(AD_IP), ttl=10)
                    ancount = 1
            else:
                # 干净的路由器：实验室里没有上游，全部如实回答“不存在”。
                rcode = 3
            rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode  # QR, RD 回显, RA
            hdr = struct.pack("!HHHHHH", tid, rflags, 1, ancount, 0, 0)
            try:
                s.sendto(hdr + q + answers, addr)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()


# --------------------------------------------------------------------------- DHCP 服务器


def dhcp_server(iface, server_ip, router_ip, dns_ip, pool_base):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode() + b"\0")
    s.bind(("0.0.0.0", 67))
    leases = {}

    def opt(code, data):
        return bytes([code, len(data)]) + data

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(2048)
            except OSError:
                continue
            if len(buf) < 240 or buf[0] != 1 or buf[236:240] != b"\x63\x82\x53\x63":
                continue
            # 解析消息类型
            mtype = None
            i = 240
            while i < len(buf):
                c = buf[i]
                if c == 255:
                    break
                if c == 0:
                    i += 1
                    continue
                l = buf[i + 1]
                if c == 53:
                    mtype = buf[i + 2]
                i += 2 + l
            if mtype not in (1, 3):  # DISCOVER / REQUEST
                continue
            xid = buf[4:8]
            chaddr = buf[28:44]
            key = bytes(chaddr[:6])
            if key not in leases:
                leases[key] = pool_base + len(leases)
            yiaddr = leases[key]
            reply_type = 2 if mtype == 1 else 5  # OFFER / ACK
            p = bytearray(240)
            p[0] = 2
            p[1] = 1
            p[2] = 6
            p[4:8] = xid
            p[10:12] = buf[10:12]
            p[16:20] = socket.inet_aton(yiaddr)
            p[20:24] = socket.inet_aton(server_ip)
            p[28:44] = chaddr
            p[236:240] = b"\x63\x82\x53\x63"
            p += opt(53, bytes([reply_type]))
            p += opt(54, socket.inet_aton(server_ip))
            p += opt(51, struct.pack("!I", 3600))
            p += opt(1, socket.inet_aton("255.255.255.0"))
            p += opt(3, socket.inet_aton(router_ip))
            p += opt(6, socket.inet_aton(dns_ip))
            p += b"\xff"
            try:
                s.sendto(bytes(p), ("255.255.255.255", 68))
            except OSError as e:
                log("dhcp send failed", e)

    threading.Thread(target=loop, daemon=True).start()


def pool(prefix, start):
    class P:
        def __init__(self):
            self.n = start

        def __add__(self, k):
            return f"{prefix}.{start + k}"

    return P()


# --------------------------------------------------------------------------- 网关：UPnP IGD


IGD_DESC = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>TL-WDR5620</friendlyName>
<manufacturer>TP-LINK</manufacturer>
<manufacturerURL>http://www.tp-link.com.cn</manufacturerURL>
<modelDescription>Wireless Router</modelDescription>
<modelName>TL-WDR5620</modelName>
<modelNumber>3.0</modelNumber>
<serialNumber>12345678</serialNumber>
<UDN>uuid:9f0865b3-f5da-4ad5-85b7-7404637fdf37</UDN>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
<serviceId>urn:upnp-org:serviceId:L3Forwarding1</serviceId>
<controlURL>/l3f</controlURL><eventSubURL>/l3f/ev</eventSubURL><SCPDURL>/l3f.xml</SCPDURL>
</service></serviceList>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<friendlyName>WANDevice</friendlyName>
<manufacturer>TP-LINK</manufacturer><modelName>TL-WDR5620</modelName>
<UDN>uuid:9f0865b3-f5da-4ad5-85b7-7404637fdf38</UDN>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<friendlyName>WANConnectionDevice</friendlyName>
<manufacturer>TP-LINK</manufacturer><modelName>TL-WDR5620</modelName>
<UDN>uuid:9f0865b3-f5da-4ad5-85b7-7404637fdf39</UDN>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>/ctl/IPConn</controlURL><eventSubURL>/evt/IPConn</eventSubURL><SCPDURL>/WANIPCn.xml</SCPDURL>
</service></serviceList>
</device></deviceList>
</device></deviceList>
</device>
</root>
"""

SOAP_ENV = (
    '<?xml version="1.0"?>\r\n<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>{}</s:Body></s:Envelope>\r\n'
)
WANIP = "urn:schemas-upnp-org:service:WANIPConnection:1"


def soap_fault(code, desc):
    body = (
        "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>"
        '<UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
        f"<errorCode>{code}</errorCode><errorDescription>{desc}</errorDescription>"
        "</UPnPError></detail></s:Fault>"
    )
    return 500, {"Content-Type": 'text/xml; charset="utf-8"'}, SOAP_ENV.format(body).encode()


def soap_ok(action, fields):
    inner = "".join(f"<{k}>{v}</{k}>" for k, v in fields)
    body = f'<u:{action}Response xmlns:u="{WANIP}">{inner}</u:{action}Response>'
    return 200, {"Content-Type": 'text/xml; charset="utf-8"'}, SOAP_ENV.format(body).encode()


def igd_control(mappings, wan_ip):
    def fn(h, body):
        action = (h.headers.get("SOAPAction") or "").strip('"').split("#")[-1]
        text = body.decode("utf-8", "replace")
        if action == "GetExternalIPAddress":
            return soap_ok(action, [("NewExternalIPAddress", wan_ip)])
        if action == "GetGenericPortMappingEntry":
            import re

            m = re.search(r"<NewPortMappingIndex>(\d+)</NewPortMappingIndex>", text)
            idx = int(m.group(1)) if m else -1
            if 0 <= idx < len(mappings):
                ext, proto, client, port, desc = mappings[idx]
                return soap_ok(
                    action,
                    [
                        ("NewRemoteHost", ""),
                        ("NewExternalPort", ext),
                        ("NewProtocol", proto),
                        ("NewInternalPort", port),
                        ("NewInternalClient", client),
                        ("NewEnabled", 1),
                        ("NewPortMappingDescription", desc),
                        ("NewLeaseDuration", 0),
                    ],
                )
            return soap_fault(713, "SpecifiedArrayIndexInvalid")
        return soap_fault(401, "Invalid Action")

    return fn


def ssdp_responder(ip, location, server_hdr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 1900))
    mreq = socket.inet_aton("239.255.255.250") + socket.inet_aton(ip)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    usn = "uuid:9f0865b3-f5da-4ad5-85b7-7404637fdf37"
    targets = [
        "upnp:rootdevice",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
    ]

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(2048)
            except OSError:
                continue
            text = buf.decode("latin1")
            if not text.startswith("M-SEARCH"):
                continue
            st = ""
            for line in text.split("\r\n"):
                if line.lower().startswith("st:"):
                    st = line[3:].strip()
            if st in ("ssdp:all", ""):
                sts = targets
            elif st in targets:
                sts = [st]
            else:
                continue
            for t in sts:
                resp = (
                    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n"
                    f"LOCATION: {location}\r\nSERVER: {server_hdr}\r\nST: {t}\r\nUSN: {usn}::{t}\r\n\r\n"
                )
                # 单播回复到 M-SEARCH 的源地址和源端口（UPnP DA 1.1 §1.3.3）。
                try:
                    s.sendto(resp.encode(), addr)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()


# --------------------------------------------------------------------------- 摄像头：RTSP


def rtsp_handler(profile, ip):
    def h(sock, addr):
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = recv_some(sock)
            if not d:
                return
            buf += d
        head = buf.decode("latin1")
        cseq = "1"
        for line in head.split("\r\n"):
            if line.lower().startswith("cseq:"):
                cseq = line.split(":", 1)[1].strip()
        method = head.split(" ", 1)[0]
        server = "Server: Hikvision-Webs\r\n"
        if method == "OPTIONS":
            sock.sendall(
                f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n{server}Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n".encode()
            )
            return
        if profile == "dirty":
            sdp = (
                "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=Media Presentation\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n"
                "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=1\r\n"
            ).format(ip=ip)
            resp = (
                f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n{server}Content-Base: rtsp://{ip}:554/\r\n"
                f"Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}"
            )
        else:
            nonce = "%032x" % random.getrandbits(128)
            resp = (
                f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n{server}"
                f'WWW-Authenticate: Digest realm="IP Camera(C2183)", nonce="{nonce}", stale="FALSE"\r\n\r\n'
            )
        sock.sendall(resp.encode())

    return h


# --------------------------------------------------------------------------- 电视盒子：ADB / mDNS


def adb_packet(cmd, arg0, arg1, payload):
    c = struct.unpack("<I", cmd)[0]
    return struct.pack(
        "<6I", c, arg0, arg1, len(payload), sum(payload) & 0xFFFFFFFF, c ^ 0xFFFFFFFF
    ) + payload


def adb_handler(sock, addr):
    hdr = b""
    while len(hdr) < 24:
        d = recv_some(sock)
        if not d:
            return
        hdr += d
    cmd = hdr[:4]
    if cmd != b"CNXN":
        return
    payload = b"device::ro.product.name=MiBOX4;ro.product.model=MiBOX4;ro.product.device=once;features=shell_v2,cmd\x00"
    # 未开启 RSA 认证的 adbd 直接回 CNXN（相当于已授权）。
    sock.sendall(adb_packet(b"CNXN", 0x01000001, 256 * 1024, payload))
    hold_open(sock, 3)


def mdns_responder(ip, instance, hostname, model):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("0.0.0.0", 5353))
    mreq = socket.inet_aton("224.0.0.251") + socket.inet_aton(ip)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
    svc = "_googlecast._tcp.local"
    inst = f"{instance}.{svc}"
    host = f"{hostname}.local"

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(9000)
                tid, flags, qs, _ = dns_parse_questions(buf)
            except Exception:
                continue
            if flags & 0x8000:
                continue  # 是应答，不是查询
            answers = []
            additionals = []
            for name, qtype, qclass in qs:
                n = name.lower().rstrip(".")
                if qtype in (12, 255) and n == "_services._dns-sd._udp.local":
                    answers.append(rr("_services._dns-sd._udp.local", 12, dns_name(svc), 4500))
                elif qtype in (12, 255) and n == svc.lower():
                    answers.append(rr(svc, 12, dns_name(inst), 4500))
                    additionals.append(
                        rr(inst, 33, struct.pack("!HHH", 0, 0, 8009) + dns_name(host), 120, 0x8001)
                    )
                    txt = b""
                    for kv in (f"id=4d1b2b4c5e6f", f"md={model}", f"fn={instance}", "ve=05"):
                        b = kv.encode()
                        txt += bytes([len(b)]) + b
                    additionals.append(rr(inst, 16, txt, 4500, 0x8001))
                    additionals.append(rr(host, 1, socket.inet_aton(ip), 120, 0x8001))
            if not answers:
                continue
            legacy_unicast = addr[1] != 5353
            # RFC 6762 §6.7：来自非 5353 源端口的查询，直接单播回复到源地址/端口，
            # 回显报文 ID 与问题段，且不设置 cache-flush 位。
            if legacy_unicast:
                q = b""
                for name, qtype, qclass in qs:
                    q += dns_name(name) + struct.pack("!HH", qtype, qclass & 0x7FFF)
                hdr = struct.pack("!HHHHHH", tid, 0x8400, len(qs), len(answers), 0, len(additionals))
                pkt = hdr + q + b"".join(answers) + b"".join(additionals)
                dst = addr
            else:
                hdr = struct.pack("!HHHHHH", 0, 0x8400, 0, len(answers), 0, len(additionals))
                pkt = hdr + b"".join(answers) + b"".join(additionals)
                unicast_bit = any(qc & 0x8000 for _, _, qc in qs)
                dst = addr if unicast_bit else ("224.0.0.251", 5353)
            try:
                s.sendto(pkt, dst)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()


# --------------------------------------------------------------------------- IoT：MQTT / Redis


def mqtt_handler(profile):
    def h(sock, addr):
        d = recv_some(sock)
        if not d or d[0] >> 4 != 1:  # CONNECT
            return
        rc = 0 if profile == "dirty" else 5  # 5 = not authorized
        sock.sendall(bytes([0x20, 0x02, 0x00, rc]))
        hold_open(sock, 3)

    return h


def redis_handler(profile):
    def h(sock, addr):
        while True:
            d = recv_some(sock)
            if not d:
                return
            if b"PING" in d.upper():
                if profile == "dirty":
                    sock.sendall(b"+PONG\r\n")
                else:
                    sock.sendall(b"-NOAUTH Authentication required.\r\n")
            else:
                sock.sendall(b"-ERR unknown command\r\n")

    return h


# --------------------------------------------------------------------------- 角色


def role_gateway(a):
    ip = a.ip
    prefix = ip.rsplit(".", 1)[0]
    dns_server(ip, a.profile)
    if not a.no_dhcp:
        dhcp_server(a.iface, ip, ip, ip, pool(prefix, 100))
    tcp_service(23, telnet_login("TL-WDR5620"))
    http_service(80, {("GET", "*"): html_page("TL-WDR5620")}, "TP-LINK HTTPD/1.0")
    if a.profile == "dirty":
        cam = f"{prefix}.20"
        mappings = [
            (8554, "TCP", cam, 554, "ipc-rtsp"),
            (51413, "UDP", f"{prefix}.40", 51413, "Transmission at 51413"),
        ]
    else:
        mappings = []
    loc = f"http://{ip}:1900/igd.xml"
    http_service(
        1900,
        {
            ("GET", "/igd.xml"): lambda h, b: (200, {"Content-Type": "text/xml"}, IGD_DESC.encode()),
            ("POST", "/ctl/IPConn"): igd_control(mappings, "58.20.1.2"),
        },
        "TP-LINK/TL-WDR5620 UPnP/1.0 miniupnpd/1.9",
    )
    ssdp_responder(ip, loc, "Linux/2.6 UPnP/1.0 miniupnpd/1.9")


def role_camera(a):
    tcp_service(554, rtsp_handler(a.profile, a.ip))
    if a.profile == "dirty":
        tcp_service(23, telnet_shell)
    else:
        tcp_service(23, telnet_login("IPCamera"))
    http_service(80, {("GET", "*"): html_page("Network Camera")}, "App-webs/")


def role_tvbox(a):
    if a.profile == "dirty":
        tcp_service(5555, adb_handler)
    tcp_service(8008, lambda s, ad: (recv_some(s), s.sendall(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")))
    mdns_responder(a.ip, "MiBOX4-1a2b", "MiBOX4-1a2b", "MiBOX4")


def role_iot(a):
    tcp_service(1883, mqtt_handler(a.profile))
    tcp_service(6379, redis_handler(a.profile))


def role_rogue(a):
    # 冒充路由器的 DHCP 服务器：把网关和 DNS 都指向自己（中间人）。
    prefix = a.ip.rsplit(".", 1)[0]
    dhcp_server(a.iface, a.ip, a.ip, a.ip, pool(prefix, 200))


def role_newdev(a):
    http_service(80, {("GET", "*"): html_page("Smart Plug")}, "lwIP/2.1")


ROLES = {
    "gateway": role_gateway,
    "camera": role_camera,
    "tvbox": role_tvbox,
    "iot": role_iot,
    "rogue": role_rogue,
    "newdev": role_newdev,
}


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=ROLES)
    p.add_argument("--profile", choices=["dirty", "clean"], required=True)
    p.add_argument("--iface", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--ready")
    p.add_argument("--no-dhcp", action="store_true", help="网关的 DHCP 由 dnsmasq 提供")
    ARGS = p.parse_args()
    ROLES[ARGS.role](ARGS)
    log(f"started profile={ARGS.profile} ip={ARGS.ip}")
    if ARGS.ready:
        with open(ARGS.ready, "w") as f:
            f.write(str(os.getpid()))
    while True:
        time.sleep(3600)


ARGS = None
if __name__ == "__main__":
    main()

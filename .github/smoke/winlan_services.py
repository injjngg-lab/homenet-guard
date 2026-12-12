#!/usr/bin/env python3
"""Windows 冒烟测试：在 KM-TEST 环回网卡上的隔离测试网（192.168.77.0/24）里模拟家庭设备。

复用 testlab/sim/services.py 中的协议实现（telnet、RTSP、Redis、HTTP 标题页、DNS 报文工具），
但每个服务都绑定到**指定的 IP**（Windows 上没有网络命名空间，也没有 SO_BINDTODEVICE），
所以这些服务只在测试网卡上的地址上可达。

    winlan_services.py --router 192.168.77.1 --camera 192.168.77.20 --ready FILE

- 路由器 .1：HTTP 80（标题 TL-WDR5620）、telnet 23（`TL-WDR5620 login:`）、DNS 53/udp（干净：不存在的名字回 NXDOMAIN）
- 摄像头 .20：telnet 23 后门 shell、RTSP 554 无密码、Redis 6379 无密码、DNS 53/udp（冒充 DNS：任何名字都解析到广告服务器）
"""

import argparse
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "testlab", "sim"))
import services as S  # noqa: E402  (testlab/sim/services.py)


def log(*a):
    print("[winlan]", *a, file=sys.stderr, flush=True)


S.log = log  # services.log 依赖其命令行参数，这里替换掉


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True


def tcp_on(ip, port, handler_fn):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            try:
                handler_fn(self.request, self.client_address)
            except (OSError, socket.timeout):
                pass

    srv = TCPServer((ip, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"tcp {ip}:{port} listening")
    return srv


def http_on(ip, port, title, server_hdr):
    page = f'<html><head><meta charset="utf-8"><title>{title}</title></head><body>{title}</body></html>'.encode()

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = server_hdr
        sys_version = ""

        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(page)

    class Srv(socketserver.ThreadingMixIn, HTTPServer):
        daemon_threads = True

    srv = Srv((ip, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"http {ip}:{port} listening")
    return srv


def dns_on(ip, hijack_to=None):
    """hijack_to=None：任何名字都回 NXDOMAIN（除了 router.lan）；否则全部解析到 hijack_to。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 53))

    def loop():
        while True:
            try:
                buf, addr = s.recvfrom(4096)
                tid, flags, qs, _ = S.dns_parse_questions(buf)
            except Exception:
                continue
            if not qs:
                continue
            name, qtype, qclass = qs[0]
            q = S.dns_name(name) + struct.pack("!HH", qtype, qclass)
            answers, ancount, rcode = b"", 0, 0
            lname = name.lower().rstrip(".")
            if lname == "router.lan" and qtype == 1:
                answers, ancount = S.rr(name, 1, socket.inet_aton(ip)), 1
            elif hijack_to:
                if qtype == 1:
                    answers, ancount = S.rr(name, 1, socket.inet_aton(hijack_to), ttl=10), 1
            else:
                rcode = 3
            rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode
            hdr = struct.pack("!HHHHHH", tid, rflags, 1, ancount, 0, 0)
            try:
                s.sendto(hdr + q + answers, addr)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    log(f"dns {ip}:53/udp listening (hijack_to={hijack_to})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--router", required=True)
    ap.add_argument("--camera", required=True)
    ap.add_argument("--ready", required=True)
    a = ap.parse_args()

    jobs = [
        ("router http 80", lambda: http_on(a.router, 80, "TL-WDR5620", "TP-LINK HTTPD/1.0")),
        ("router telnet 23", lambda: tcp_on(a.router, 23, S.telnet_login("TL-WDR5620"))),
        ("router dns 53", lambda: dns_on(a.router)),
        ("camera telnet 23", lambda: tcp_on(a.camera, 23, S.telnet_shell)),
        ("camera rtsp 554", lambda: tcp_on(a.camera, 554, S.rtsp_handler("dirty", a.camera))),
        ("camera redis 6379", lambda: tcp_on(a.camera, 6379, S.redis_handler("dirty"))),
        ("camera dns 53", lambda: dns_on(a.camera, hijack_to=S.AD_IP)),
    ]
    failed = []
    for name, fn in jobs:
        try:
            fn()
        except OSError as e:
            log(f"FAILED to start {name}: {e!r}")
            failed.append(f"{name}: {e}")

    with open(a.ready, "w") as f:
        f.write(json.dumps({"pid": os.getpid(), "failed": failed}))
    log("ready")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

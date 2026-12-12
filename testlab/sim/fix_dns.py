#!/usr/bin/env python3
"""一键修复实验室用的极简 DNS 服务器（仅 Python 3 标准库）。

    fix_dns.py MODE --bind IP[,IP...] [--answer IP] [--ready FILE]

MODE:
  hijack : 冒充 DNS 的局域网设备：任何 A 查询（包括不存在的随机域名）都回答 --answer 地址
           → 触发 DNS-001（DNS 指向局域网内的另一台设备）与 DNS-002（不存在的网址被解析）。
  normal : 正常的 DNS：随机生成的 hng-*.com 等不存在的名字回答 NXDOMAIN，其余名字回答 --answer。

只绑定 --bind 列出的地址。“修改后 DNS 不通”的故障注入就是：不绑定 223.5.5.5/119.29.29.29，
发往它们的查询收到 ICMP 端口不可达，系统解析器立即失败。
"""

import argparse
import socket
import struct
import sys
import threading
import time


def dns_name(name):
    out = b""
    for part in name.rstrip(".").split("."):
        b = part.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def read_name(buf, off):
    labels = []
    for _ in range(64):
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0:
            raise ValueError("compressed name in question")
        labels.append(buf[off + 1:off + 1 + n].decode("latin1"))
        off += 1 + n
    return ".".join(labels), off


def serve(ip, mode, answer):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 53))
    while True:
        try:
            buf, addr = s.recvfrom(4096)
            tid, flags, qd = struct.unpack("!HHH", buf[:6])
            if qd < 1:
                continue
            name, off = read_name(buf, 12)
            qtype, qclass = struct.unpack("!HH", buf[off:off + 4])
        except Exception:
            continue
        q = dns_name(name) + struct.pack("!HH", qtype, qclass)
        lname = name.lower().rstrip(".")
        nx = mode == "normal" and (lname.startswith("hng-") or lname.endswith(".invalid"))
        answers = b""
        ancount = 0
        rcode = 3 if nx else 0
        if not nx and qtype == 1:
            rdata = socket.inet_aton(answer)
            answers = dns_name(name) + struct.pack("!HHIH", 1, 1, 30, len(rdata)) + rdata
            ancount = 1
        rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode
        hdr = struct.pack("!HHHHHH", tid, rflags, 1, ancount, 0, 0)
        try:
            s.sendto(hdr + q + answers, addr)
        except OSError:
            pass


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["hijack", "normal"])
    p.add_argument("--bind", required=True)
    p.add_argument("--answer", required=True)
    p.add_argument("--ready")
    a = p.parse_args()
    for ip in a.bind.split(","):
        threading.Thread(target=serve, args=(ip.strip(), a.mode, a.answer), daemon=True).start()
    time.sleep(0.3)
    print(f"[fix_dns] {a.mode} on {a.bind}", file=sys.stderr, flush=True)
    if a.ready:
        with open(a.ready, "w") as f:
            f.write("ok")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

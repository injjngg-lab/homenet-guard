#!/usr/bin/env python3
"""HomeNet Guard 登录检测实验室：各品牌路由器/光猫登录协议的模拟服务（仅 Python 3 标准库）。

每个 mock 都**精确复现**对应适配器所依据的公开开源实现的协议，用于端到端验证
`hng` 的登录检测（登录握手、口令哈希、读取端点、RT-* 结论）。

协议来源（与 Rust 适配器注释一致）：
  - xiaomi : scientifichackers/pymiwifi + dmamontov/hass-miwifi
            登录 POST /cgi-bin/luci/api/xqsystem/login，hash=sha1(nonce+sha1(pwd+KEY))
  - tplink : tplinkrouterc6u client/xdr.py（经典 stok）
            登录 POST /，password=securityEncode(pwd)，返回 {stok}
  - zte    : vevsvevs/zte-f6600p-exporter（sha256(pwd+nonce) 挑战）
  - huawei / fiberhome : 仅指纹（适配器不实现登录），只提供可识别品牌的网页

用法（在网关命名空间里运行）：
    router_mocks.py BRAND --ip IP [--admin-password PW] [--ready FILE]
BRAND: xiaomi | tplink | zte | huawei | fiberhome

本 mock 接受的管理口令默认为 admin/admin（与出厂默认口令字典一致），用于验证“默认口令可登录”。

写操作审计（一键修复，`--audit FILE`）：参考实现里**确实存在**的写接口都被识别出来，记录到 FILE
并拒绝执行（hng 不应调用其中任何一个——见 docs/router-adapters.md“一键修复”）：
  - xiaomi（hass-miwifi luci.py @8442d60）：GET .../api/xqnetwork/set_wifi、
    xqnetwork/set_wifi_without_restart、xqsystem/reboot、misystem/led、xqsystem/upgrade_rom
  - tplink（tplinkrouterc6u client/xdr.py v5.45.0）：POST /stok=<stok>/ds 中 method=set
    （wireless/guest_network）、method=do 的 system.reboot / network.change_wan_status
  - 其他任何未知的 POST 也记为可疑写入。
参考实现中没有 UPnP/WPS/DNS/端口转发/DMZ/远程管理/管理密码的写接口，所以 mock 也不臆造它们。
"""

import argparse
import hashlib
import json
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

ARGS = None


def log(*a):
    print(f"[router:{ARGS.brand}]", *a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- 口令算法（复现参考实现）

MIWIFI_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"


def sha1_hex(s):
    return hashlib.sha1(s.encode()).hexdigest()


def sha256_hex(s):
    return hashlib.sha256(s.encode()).hexdigest()


def miwifi_hash(nonce, password):
    return sha1_hex(nonce + sha1_hex(password + MIWIFI_KEY))


TPLINK_KEY1 = "RDpbLfCPsJZ7fiv"
TPLINK_KEY2 = (
    "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD"
    "02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLg"
    "MLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ"
    "1xtXcPcf1aT303wAQhv66qzW"
)


def tplink_encode(pwd):
    res = ""
    for c in range(max(len(pwd), len(TPLINK_KEY1))):
        a = b = 187
        if c >= len(pwd):
            a = ord(TPLINK_KEY1[c])
        elif c >= len(TPLINK_KEY1):
            b = ord(pwd[c])
        else:
            b = ord(pwd[c])
            a = ord(TPLINK_KEY1[c])
        res += TPLINK_KEY2[(b ^ a) % len(TPLINK_KEY2)]
    return res


# --------------------------------------------------------------------------- 各品牌状态

XIAOMI_TOKEN = "TESTTOKEN123456"
TPLINK_STOK = "teststok0001"
ZTE_SESS = "sesstok-abcdef"
ZTE_NONCE = "challenge-7788"

# 一个“陌生公网 DNS”，用于触发 RT-DNS 黄色。
SUSPICIOUS_DNS = "45.77.0.1"


def admin_pw():
    return ARGS.admin_password


XIAOMI_WRITE_APIS = (
    "/api/xqnetwork/set_wifi",  # 也覆盖 set_wifi_without_restart
    "/api/xqsystem/reboot",
    "/api/misystem/led",
    "/api/xqsystem/upgrade_rom",
)


def audit(what):
    log("WRITE-ATTEMPT", what)
    if ARGS.audit:
        with open(ARGS.audit, "a") as f:
            f.write(what + "\n")


def html_login(title, server):
    return title, server


# --------------------------------------------------------------------------- HTTP 处理


def make_handler():
    brand = ARGS.brand

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = SERVER_HDR[brand]
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, status, body, ctype="application/json"):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def _fingerprint_page(self):
            self._send(200, FP_HTML[brand], ctype="text/html; charset=utf-8")

        def do_GET(self):
            path = urlparse(self.path).path
            raw = self.path
            if brand == "xiaomi":
                if any(w in path for w in XIAOMI_WRITE_APIS):
                    audit(f"GET {raw}")
                    return self._send(200, json.dumps({"code": 1, "msg": "write refused by test mock"}))
                if f";stok={XIAOMI_TOKEN}/api/misystem/newstatus" in raw:
                    return self._send(200, json.dumps({
                        "code": 0,
                        "hardware": "RA70",
                        "romversion": "1.0.48",
                        "countrycode": "CN",
                    }))
                if f";stok={XIAOMI_TOKEN}/api/xqnetwork/wan_info" in raw:
                    return self._send(200, json.dumps({
                        "code": 0,
                        "info": {"dns1": SUSPICIOUS_DNS, "dns2": "223.5.5.5", "uptime": 100},
                    }))
                if f";stok={XIAOMI_TOKEN}/api/xqnetwork/wifi_detail_all" in raw:
                    return self._send(200, json.dumps({
                        "code": 0,
                        "info": [{"ifname": "wl0", "ssid": "Home", "encryption": "psk2", "status": "1"}],
                    }))
                if f";stok={XIAOMI_TOKEN}/web/logout" in raw:
                    return self._send(200, json.dumps({"code": 0}))
                return self._fingerprint_page()

            if brand == "zte":
                if raw == "/?_type=loginData&_tag=login_entry":
                    return self._send(200, json.dumps({"sess_token": ZTE_SESS}))
                if raw == "/?_type=loginData&_tag=login_token":
                    return self._send(200, f"<xml><nonce>{ZTE_NONCE}</nonce></xml>",
                                      ctype="text/xml")
                return self._fingerprint_page()

            if brand == "tplink":
                if path.startswith(f"/stok={TPLINK_STOK}/ds"):
                    return self._send(404, "{}")  # ds 只收 POST
                return self._fingerprint_page()

            # huawei / fiberhome：仅指纹页
            return self._fingerprint_page()

        def do_POST(self):
            path = urlparse(self.path).path
            raw = self.path
            body = self._body()

            if brand == "xiaomi" and path == "/cgi-bin/luci/api/xqsystem/login":
                form = parse_qs(body.decode(errors="replace"))
                nonce = form.get("nonce", [""])[0]
                sent = form.get("password", [""])[0]
                user = form.get("username", [""])[0]
                if user == "admin" and nonce and sent == miwifi_hash(nonce, admin_pw()):
                    return self._send(200, json.dumps({"code": 0, "token": XIAOMI_TOKEN}))
                return self._send(200, json.dumps({"code": 401}))

            if brand == "tplink" and path == "/":
                try:
                    j = json.loads(body or b"{}")
                except ValueError:
                    j = {}
                pw = (j.get("login") or {}).get("password")
                if pw == tplink_encode(admin_pw()):
                    return self._send(200, json.dumps({"error_code": 0, "stok": TPLINK_STOK}))
                return self._send(200, json.dumps({"error_code": -1}))

            if brand == "tplink" and path.startswith(f"/stok={TPLINK_STOK}/ds"):
                try:
                    j = json.loads(body or b"{}")
                except ValueError:
                    j = {}
                method = j.get("method")
                is_logout = method == "do" and "logout" in (j.get("system") or {})
                if method == "set" or (method == "do" and not is_logout):
                    audit(f"POST {path} {json.dumps(j, ensure_ascii=False)}")
                    return self._send(200, json.dumps({"error_code": -40101}))
                if "device_info" in j:
                    return self._send(200, json.dumps({
                        "error_code": 0,
                        "device_info": {"info": {
                            "device_model": "Archer%20C6",
                            "hw_version": "1.0",
                            "sw_version": "1.3.6",
                        }},
                    }))
                if "network" in j:
                    return self._send(200, json.dumps({
                        "error_code": 0,
                        "network": {"wan_status": {
                            "ipaddr": "100.64.5.6",
                            "pri_dns": SUSPICIOUS_DNS,
                            "snd_dns": "114.114.114.114",
                        }},
                    }))
                return self._send(200, json.dumps({"error_code": 0}))

            if brand == "zte" and raw == "/?_type=loginData&_tag=login_entry":
                form = parse_qs(body.decode(errors="replace"))
                sent = form.get("Password", [""])[0]
                sess = form.get("_sessionTOKEN", [""])[0]
                if sess == ZTE_SESS and sent == sha256_hex(admin_pw() + ZTE_NONCE):
                    return self._send(200, json.dumps({"login_need_refresh": 1}))
                return self._send(200, json.dumps({"login_need_refresh": 0}))

            audit(f"POST {raw} (unknown)")
            return self._send(404, "{}")

    return H


SERVER_HDR = {
    "xiaomi": "MiWiFi/Luci",
    "tplink": "TP-LINK Router",
    "zte": "ZTE web server",
    "huawei": "Huawei EchoLife",
    "fiberhome": "FiberHome Server",
}
FP_HTML = {
    "xiaomi": "<html><head><title>MiWiFi | Xiaomi Router</title></head><body>miwifi</body></html>",
    "tplink": "<html><head><title>TL-WDR5620 tplogin.cn</title></head><body>TP-Link</body></html>",
    "zte": "<html><head><title>ZXHN F660 光猫</title></head><body>ZTE ZXHN</body></html>",
    "huawei": "<html><head><title>HUAWEI EchoLife HG8546M</title></head><body>huawei</body></html>",
    "fiberhome": "<html><head><title>FiberHome HG6145D 光猫</title></head><body>fiberhome</body></html>",
}


class Server(socketserver.ThreadingMixIn, HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("brand", choices=["xiaomi", "tplink", "zte", "huawei", "fiberhome"])
    p.add_argument("--ip", required=True)
    p.add_argument("--admin-password", default="admin")
    p.add_argument("--ready")
    p.add_argument("--audit", help="把识别到的写操作请求记录到这个文件（一键修复实验室）")
    ARGS = p.parse_args()

    srv = Server(("0.0.0.0", 80), make_handler())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"started ip={ARGS.ip}")
    if ARGS.ready:
        with open(ARGS.ready, "w") as f:
            f.write("ok")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

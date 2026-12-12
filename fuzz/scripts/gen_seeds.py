#!/usr/bin/env python3
"""生成模糊测试的初始语料（真实样本，取自 testlab/sim 的模拟设备与常见设备的真实输出）。

用法：python3 -I fuzz/scripts/gen_seeds.py fuzz/corpus
只写入 <输出目录>/<目标名>/seed-*，不覆盖 libFuzzer 自己生成的语料。
"""
import json
import os
import struct
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "fuzz/corpus"
XSS = "<script>alert(1)</script>\"'><img src=x onerror=alert(1)>"


def put(target, name, data):
    d = os.path.join(OUT, target)
    os.makedirs(d, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    with open(os.path.join(d, "seed-" + name), "wb") as f:
        f.write(data)


def u16(n):
    return struct.pack(">H", n)


# ---------------------------------------------------------------- DNS / mDNS
def name(n):
    out = b""
    for label in n.strip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def rr(nm, typ, rdata, ttl=120, cls=1):
    n = name(nm) if isinstance(nm, str) else nm
    return n + u16(typ) + u16(cls) + struct.pack(">I", ttl) + u16(len(rdata)) + rdata


def dns(answers, qd=b"", flags=0x8180, ident=0x1234, qdcount=0, ar=()):
    h = u16(ident) + u16(flags) + u16(qdcount) + u16(len(answers)) + u16(0) + u16(len(ar))
    return h + qd + b"".join(answers) + b"".join(ar)


q = name("www.baidu.com") + u16(1) + u16(1)
put("dns_answer", "a", dns([rr(b"\xc0\x0c", 1, bytes([180, 101, 49, 12]))], qd=q, qdcount=1))
put("dns_answer", "cname", dns([rr(b"\xc0\x0c", 5, name("www.a.shifen.com")), rr("www.a.shifen.com", 1, bytes([1, 2, 3, 4]))], qd=q, qdcount=1))
put("dns_answer", "aaaa", dns([rr(b"\xc0\x0c", 28, bytes(16))], qd=q, qdcount=1))
put("dns_answer", "nxdomain", dns([], qd=q, qdcount=1, flags=0x8183))
# 压缩指针环：指向自己
put("dns_answer", "ptrloop", dns([rr(b"\xc0\x0c", 1, b"\x01\x02\x03\x04")], qd=b"\xc0\x0c" + u16(1) + u16(1), qdcount=1))
put("dns_answer", "ptrloop2", u16(1) + u16(0x8180) + u16(1) + u16(1) + u16(0) + u16(0) + b"\xc0\x12" + u16(1) + u16(1) + b"\xc0\x0c")

srv = u16(0) + u16(0) + u16(7000) + name("Living-Room.local")
txt = b"".join(bytes([len(x)]) + x for x in [b"md=AppleTV6,2", b"model=J105aAP", b"ty=" + XSS.encode()])
mdns = dns(
    [
        rr("_services._dns-sd._udp.local", 12, name("_airplay._tcp.local")),
        rr("_airplay._tcp.local", 12, name("Living Room._airplay._tcp.local")),
        rr("Living Room._airplay._tcp.local", 33, srv, cls=0x8001),
        rr("Living Room._airplay._tcp.local", 16, txt, cls=0x8001),
        rr("Living-Room.local", 1, bytes([192, 168, 1, 23]), cls=0x8001),
    ],
    flags=0x8400,
    ident=0,
)
put("mdns_packet", "airplay", mdns)
put("mdns_packet", "miio", dns([rr("_miio._udp.local", 12, name("zhimi-airpurifier-v6_miio123._miio._udp.local")), rr("zhimi-airpurifier-v6_miio123._miio._udp.local", 16, b"\x0bmodel=zhimi")], flags=0x8400, ident=0))
put("mdns_packet", "ptrloop", dns([rr(b"\xc0\x0c", 12, b"\xc0\x0c")], qd=b"\xc0\x0c" + u16(12) + u16(1), qdcount=1, flags=0x8400))

# ---------------------------------------------------------------- HTTP
http = [
    b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nContent-Type: text/html\r\nContent-Length: 64\r\n\r\n<html><head><title>MiWiFi</title></head><body></body></html>\n",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: x\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\nffffffffffffffff\r\n<title>chunk</title>\r\n0\r\n\r\n",
    b"HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"HG8546M\"\r\nServer: WebServer\r\n\r\n",
    b"HTTP/1.1 302 Found\r\nLocation: http://192.168.1.1/cgi-bin/luci/web\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 204 No Content\r\n\r\n",
    ("HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + "İ" * 7 + "Ⱥ" * 3 + "<html><head><title>中文管理页面</title></head></html>").encode(),
    ("HTTP/1.1 200 OK\r\nServer: " + XSS + "\r\nSet-Cookie: sid=abc; Path=/; HttpOnly\r\nSet-Cookie: stok=1\r\n\r\n<title>" + XSS + "</title>").encode(),
]
for i, h in enumerate(http):
    put("http_response", f"{i}", h)
    put("http_progress", f"{i}", b"\x00" * 2 + h)

# ---------------------------------------------------------------- UPnP / SSDP
IGD = open(os.path.join(os.path.dirname(__file__), "..", "..", "testlab", "sim", "services.py"), encoding="utf-8").read()
start = IGD.index('IGD_DESC = """') + len('IGD_DESC = """')
igd_desc = IGD[start:IGD.index('"""', start)]
put("upnp_xml", "igd", igd_desc)
put("upnp_xml", "soap_ip", '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>100.64.1.2</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>')
put("upnp_xml", "fault", "<s:Fault><detail><UPnPError><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault>")
put("upnp_xml", "hostile", '<root><URLBase>http://8.8.8.8/</URLBase><device><friendlyName>&lt;script&gt;alert(1)&lt;/script&gt;</friendlyName><manufacturer>Evil &amp; Co</manufacturer><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>http://8.8.8.8/ctl</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>file:///etc/passwd</controlURL></service></serviceList></device></root>\nhttp://192.168.1.1:1900/igd.xml\nhttp://8.8.8.8/x\nfile:///etc/passwd')
put("upnp_xml", "unclosed", "<service>" * 200 + "<serviceType>WANIPConnection" + "<controlURL>/x" * 50)

ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: {loc}\r\nSERVER: {srv}\r\nST: {st}\r\nUSN: uuid:9f0865b3::{st}\r\n\r\n"
put("ssdp_response", "igd", ssdp.format(loc="http://192.168.1.50:1900/igd.xml", srv="Linux/3.10 UPnP/1.0 miniupnpd/2.1", st="urn:schemas-upnp-org:device:InternetGatewayDevice:1"))
put("ssdp_response", "hostile", ssdp.format(loc="file:///etc/passwd", srv=XSS, st="upnp:rootdevice") + "\0" + ssdp.format(loc="http://8.8.8.8/x.xml", srv="a", st="b") + "\0NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nLocation: http://192.168.1.50:49152/desc.xml\r\n\r\n")
put("ssdp_response", "binary", bytes(range(256)) + b"\r\nLOCATION:" + bytes(range(256)))

# ---------------------------------------------------------------- NetBIOS / DHCP
nb = bytearray(57)
nb[56] = 2
nb += b"DESKTOP-AB12   \x00\x04\x00" + b"WORKGROUP      \x00\x84\x00"
put("nbstat", "two", bytes(nb))


def dhcp(opts, xid=0x12345678):
    p = bytearray(240)
    p[0] = 2
    p[1] = 1
    p[2] = 6
    p[4:8] = struct.pack(">I", xid)
    p[16:20] = bytes([192, 168, 1, 100])
    p[236:240] = bytes([99, 130, 83, 99])
    return bytes(p) + opts


put("dhcp_offer", "offer", dhcp(bytes([53, 1, 2, 54, 4, 192, 168, 1, 1, 3, 4, 192, 168, 1, 1, 6, 8, 223, 5, 5, 5, 114, 114, 114, 114, 255])))
put("dhcp_offer", "pad", dhcp(bytes([0, 0, 53, 1, 2, 0, 6, 255] + [1] * 255)))
put("dhcp_offer", "trunc", dhcp(bytes([53, 1, 2, 54])))

# ---------------------------------------------------------------- 系统输出
put("arp_neighbors", "linux", "IP address       HW type     Flags       HW address            Mask     Device\n192.168.3.1      0x1         0x2         a4:5e:60:00:11:22     *        eth0\n192.168.3.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n")
put("arp_neighbors", "win", "\n接口: 192.168.1.5 --- 0x7\n  Internet 地址         物理地址              类型\n  192.168.1.1           48-7d-2e-aa-bb-cc     动态\n  192.168.1.255         ff-ff-ff-ff-ff-ff     静态\n  224.0.0.22            01-00-5e-00-00-16     静态\n")
put("arp_neighbors", "mac", "? (192.168.0.1) at 0:1e:2a:b:c:d on en0 ifscope [ethernet]\n? (192.168.0.7) at (incomplete) on en0 ifscope [ethernet]\n")
put("os_text", "neigh", b"\x00? (192.168.0.1) at 0:1e:2a:b:c:d on en0 ifscope [ethernet]\n")
put("os_text", "reg", b"\x01\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\...\\{4D36E972-E325-11CE-BFC1-08002BE10318}\r\n    NameServer    REG_SZ    223.5.5.5,119.29.29.29\r\n")
put("os_text", "networksetup", b"\x02There aren't any DNS Servers set on Wi-Fi.\n1.1.1.1\n")
put("os_text", "hwports", b"\x03Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: a4:5e:60:00:11:22\n\nHardware Port: -rf \"x\nDevice: en0\n")
put("os_text", "resolvectl", b"\x04Global:\nLink 2 (eth0): 192.168.1.1 fe80::1%eth0\n")
put("os_text", "nmcli", b"\x05223.5.5.5,119.29.29.29\nyes\n")
put("os_text", "guid", b"\x06{4D36E972-E325-11CE-BFC1-08002BE10318}")

put("wifi_text", "nmcli", "*:Home\\:5G:AA\\:BB\\:CC\\:DD\\:EE\\:FF:WPA2:80\n :Home\\:5G:11\\:22\\:33\\:44\\:55\\:66:WPA1 WPA2:40\n :Cafe:22\\:22\\:22\\:22\\:22\\:22::30\n")
put("wifi_text", "sp", json.dumps({"SPAirPortDataType": [{"spairport_airport_interfaces": [{"_name": "en0", "spairport_current_network_information": {"_name": "Home" + XSS, "spairport_security_mode": "spairport_security_mode_wpa2_personal"}}]}]}))


def ie(i, body):
    return bytes([i, len(body)]) + body


rsn = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 2) + b"\x00\x0f\xac\x02\x00\x0f\xac\x08" + struct.pack("<H", 0x80)
wps = b"\x00\x50\xf2\x04" + b"\x10\x44\x00\x01\x02" + b"\x10\x21\x00\x06TPLINK" + b"\x10\x23\x00\x09WDR5620\x1b<"
wpa = b"\x00\x50\xf2\x01" + struct.pack("<H", 1) + b"\x00\x50\xf2\x02" + struct.pack("<H", 1) + b"\x00\x50\xf2\x02" + struct.pack("<H", 1) + b"\x00\x50\xf2\x02"
put("wifi_ies", "sae_wps", b"\x01" + ie(0, b"Home") + ie(48, rsn) + ie(221, wps))
put("wifi_ies", "wpa1", b"\x01" + ie(221, wpa))

# ---------------------------------------------------------------- 横幅 / 探测应答
banners = [
    b"\x17\x00\x00\x00\x00SSH-2.0-dropbear_2019.78\r\n",
    b"\x17\x00\x00\x00\x00\xff\xfd\x18\xff\xfb\x01\xff\xfa\x18\x01\xff\xf0BusyBox v1.22.1 (2019-01-01) built-in shell (ash)\r\n# ",
    b"\x17\x00\x00\x00\x00HG8546M Login: ",
    b"\xea\x18\x00\x00\x00+PONG\r\n",
    b"\xea\x18\x00\x00\x00-NOAUTH Authentication required.\r\n",
    b"\xbb\x2b\x01\x00\x00VERSION 1.6.21\r\n",
    b"\x2a\x02\x02\x00\x00RTSP/1.0 200 OK\r\nCSeq: 2\r\nServer: Hikvision-Webs\r\nContent-Type: application/sdp\r\n\r\nv=0\r\nm=video 0 RTP/AVP 96\r\n",
    b"\x5b\x07\x03\x00\x00\x20\x02\x00\x00",
    b"\xb3\x15\x04\x00\x00CNXN\x00\x00\x00\x01\x00\x10\x00\x00\x07\x00\x00\x00\x32\x02\x00\x00\xbc\xb1\xa7\xb1device::ro.product.name=" + XSS.encode(),
]
for i, b in enumerate(banners):
    put("banner", f"{i}", b)

# ---------------------------------------------------------------- 路由器响应
router = [
    (0, {"code": 0, "token": "TESTTOKEN123456"}),
    (0, {"code": 0, "token": "a\r\nX: 1"}),
    (1, {"code": 0, "hardware": "RA70", "romversion": "1.0.48", "countrycode": "CN"}),
    (1, {"hardware": {"platform": "R3600", "version": "3.0.34"}}),
    (2, {"code": 0, "info": {"dns1": "45.33.21.9", "dns2": "223.5.5.5", "dnsList": ["1.1.1.1", " 8.8.8.8 "]}}),
    (3, {"code": 0, "info": [{"ifname": "wl0", "ssid": "Home", "encryption": "psk2", "status": "1"}]}),
    (4, {"error_code": 0, "stok": "teststok0001"}),
    (4, {"error_code": -40401}),
    (5, {"error_code": 0, "device_info": {"info": {"device_model": "Archer%20C6", "hw_version": "1.0", "sw_version": "1.3.6%E4%B8%AD%"}}}),
    (6, {"error_code": 0, "network": {"wan_status": {"pri_dns": "45.33.21.9", "snd_dns": "0.0.0.0"}}}),
    (7, {"sess_token": "sesstok-abcdef"}),
    (9, {"login_need_refresh": 1}),
]
for i, (w, j) in enumerate(router):
    put("router_json", f"{i}", bytes([w]) + json.dumps(j, ensure_ascii=False).encode())
put("router_json", "zte_nonce", b"\x08<xml><nonce>8f3c2a1b</nonce></xml>")
put("router_json", "deep", b"\x01" + b"[" * 200 + b"]" * 200)

put("cookie_jar", "basic", b"sid=abc; Path=/; HttpOnly\x00stok=1; Path=/\x00")

# ---------------------------------------------------------------- 固件漏洞匹配
put("fwvuln", "huawei", b"\x06\x00\x00\x00\x00\x00\x00\x00huawei\x06\x00\x00\x00\x00\x00\x00\x00HG532e\x0c\x00\x00\x00\x00\x00\x00\x00V100R001C01B016")
put("fwvuln", "tplink", b"\x07\x00\x00\x00\x00\x00\x00\x00TP-Link\x0b\x00\x00\x00\x00\x00\x00\x00TL-WDR5620\x1c\x00\x00\x00\x00\x00\x00\x001.1.4 Build 20230219 rel.536")

# ---------------------------------------------------------------- 备份 / 存储
put("fix_backup", "local", json.dumps({"platform": "Windows", "iface": "以太网", "handle": "{4D36E972-E325-11CE-BFC1-08002BE10318}", "automatic": False, "servers": ["223.5.5.5"], "nm_ignore_auto": None}, ensure_ascii=False))
put("fix_backup", "local_nm", json.dumps({"platform": "LinuxNm", "iface": "wlan0", "handle": "Home\nWiFi", "automatic": True, "servers": [], "nm_ignore_auto": True}))
put("store_load", "state", b"\x00" + json.dumps({"networks": {"a4:5e:60:00:11:22": {"gateway_mac": "a4:5e:60:00:11:22", "devices": {"11:22:33:44:55:66": {"first_seen": "x", "last_seen": "y", "last_ip": "192.168.1.5", "label": None, "vendor": None}}, "scans": 3, "subnet": "192.168.1.0/24"}}}).encode())
put("store_load", "magic", b"\x01HNG1" + bytes(12) + bytes(40))

put("report_html", "xss", b"\x05\x00\x00\x00\x00\x00\x00\x00" + XSS.encode())
print("seeds written to", OUT)

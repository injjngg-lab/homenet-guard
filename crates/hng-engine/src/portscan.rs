//! 模块 3：内网端口与服务扫描。
//!
//! 采用 TCP 全连接扫描（不需要管理员权限、不需要抓包驱动），每台设备限制并发，
//! 连接成功后做轻量的协议探测：读取欢迎信息、HTTP 标题、TLS 证书、以及几类常见
//! “无需认证即可访问”的服务（RTSP、Redis、MQTT、ADB、Docker 等）。
//! 探测只读取公开的握手信息，不尝试任何密码，不读取设备上的数据。

use crate::context::Context;
use crate::http::{self, Tls};
use crate::model::OpenPort;
use crate::util::clean_text;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// 常规体检扫描的端口：家庭网络中常见的管理、IoT、远程访问、文件共享端口，以及与已知
/// 后门/僵尸网络相关的端口。列表为本项目自行整理（未使用 Nmap 的端口频率数据）。
pub const COMMON_PORTS: &[u16] = &[
    // 远程登录与管理
    21, 22, 23, 2222, 2323, 23231, 992, 3389, 5900, 5901, 5800, 5938, 6568, 7070, 4899,
    // Web 管理
    80, 81, 82, 83, 88, 443, 4443, 5000, 5001, 7080, 7443, 8000, 8001, 8008, 8009, 8010, 8060, 8080,
    8081, 8082, 8083, 8086, 8088, 8089, 8090, 8181, 8443, 8800, 8880, 8888, 8899, 9000, 9001, 9080,
    9090, 9443, 10000, 18080, // 路由器/光猫特有
    7547, 4567, 5555, 8291, 8728, 37215, 52869, 49152, 49153, 49154, 49155, 1900, 5431, 2048, 2049,
    8022, 17998, // 文件共享与 NAS
    139, 445, 548, 873, 111, 3260, 6000, 5005, 5006, 32400, 8200, 9091, 51413, 6881,
    // 数据库与中间件（IoT 网关、家庭服务器常见）
    1433, 1521, 3306, 5432, 6379, 11211, 27017, 9200, 9300, 5984, 2375, 2376, 4243, 8500, 1883,
    8883, 5683, 61616, // 摄像头与流媒体
    554, 8554, 10554, 1935, 34567, 34599, 37777, 37778, 8999, 9527, 9530, 6036, 5050, 8200,
    // 打印
    515, 631, 9100, // 投屏与智能家居
    7000, 7100, 8008, 8009, 8060, 9080, 55443, 1400, 3000, 3001, 6466, 6467, 8123, 1080, 3128,
    8118, 54321, 4321, 49000, 62078, 5353, 5357, 5040, 2869,
    // 常见后门/反弹 shell 端口（开放即可疑，需结合欢迎信息判断）
    1337, 4444, 5554, 6666, 6667, 9999, 12345, 31337, 65535, // 邮件/DNS/其他
    25, 53, 110, 143, 465, 587, 993, 995, 161, 69, 123, 179, 389, 636, 1723, 500, 4500,
];

/// 已知属于 TLS 的端口。
const TLS_PORTS: &[u16] = &[
    443, 4443, 5001, 7443, 8443, 9443, 992, 993, 995, 465, 2376, 8883, 636,
];
/// 会说 HTTP 的端口（含不确定的，读取不到欢迎信息时尝试 HTTP）。
const HTTP_PORTS: &[u16] = &[
    80, 81, 82, 83, 88, 5000, 7080, 8000, 8001, 8008, 8010, 8060, 8080, 8081, 8082, 8083, 8086,
    8088, 8089, 8090, 8181, 8800, 8880, 8888, 8899, 9000, 9001, 9080, 9090, 10000, 18080, 7547,
    37215, 52869, 49152, 49153, 49154, 49155, 5431, 2869, 1400, 3000, 8123, 9200, 2375, 4243, 8500,
    5984, 49000, 5357, 8200, 9091, 32400, 55443, 4567,
];

pub fn port_list(deep: bool) -> Vec<u16> {
    if deep {
        (1..=65535).collect()
    } else {
        let mut v = COMMON_PORTS.to_vec();
        v.sort_unstable();
        v.dedup();
        v
    }
}

pub fn guess_service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 | 2222 | 8022 => "ssh",
        23 | 2323 | 23231 | 9527 => "telnet",
        25 | 465 | 587 => "smtp",
        53 => "dns",
        80 | 81 | 82 | 83 | 88 | 8000 | 8008 | 8080 | 8081 | 8088 | 8888 | 9000 | 9080 | 10000 => {
            "http"
        }
        110 | 995 => "pop3",
        139 | 445 => "smb",
        143 | 993 => "imap",
        161 => "snmp",
        443 | 4443 | 7443 | 8443 | 9443 => "https",
        515 | 631 | 9100 => "printer",
        548 => "afp",
        554 | 8554 | 10554 => "rtsp",
        873 => "rsync",
        1433 => "mssql",
        1883 | 8883 => "mqtt",
        1900 | 5431 | 2869 | 49152..=49155 | 49000 => "upnp",
        2049 => "nfs",
        2375 | 2376 | 4243 => "docker",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5555 => "adb",
        5900 | 5901 | 5800 => "vnc",
        6379 => "redis",
        7547 => "tr069-cwmp",
        8291 | 8728 => "mikrotik",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        34567 | 34599 => "dvrip(雄迈)",
        37777 | 37778 => "dahua-dvr",
        37215 => "huawei-upnp",
        52869 => "realtek-miniigd",
        62078 => "iphone-sync",
        8009 => "googlecast",
        32400 => "plex",
        8123 => "home-assistant",
        _ => "unknown",
    }
}

/// 扫描一台设备。返回开放端口（已做服务探测）。
pub async fn scan_host(
    ctx: &Context,
    ip: IpAddr,
    ports: &[u16],
    global: Arc<Semaphore>,
) -> Vec<OpenPort> {
    if ctx.scope.check(ip).is_err() {
        return vec![];
    }
    let per_host = Arc::new(Semaphore::new(ctx.opts.per_host_concurrency.max(1)));
    let timeout = Duration::from_millis(if ctx.opts.deep { 500 } else { 800 });
    let mut tasks = Vec::with_capacity(ports.len());
    for &port in ports {
        let g = global.clone();
        let h = per_host.clone();
        tasks.push(tokio::spawn(async move {
            let _g = g.acquire_owned().await.ok()?;
            let _h = h.acquire_owned().await.ok()?;
            let addr = SocketAddr::new(ip, port);
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    drop(s);
                    Some(port)
                }
                _ => None,
            }
        }));
    }
    let mut open = vec![];
    for t in tasks {
        if let Ok(Some(p)) = t.await {
            open.push(p);
        }
    }
    open.sort_unstable();
    let (to_probe, rest) = split_probe_set(&open);
    // 服务探测：每台设备串行进行少量并发，避免压垮低端设备。
    // 每台设备的服务探测有总时限：“所有端口都接受连接、然后每个都慢吞吞回应”的设备（tarpit）
    // 不能把整个体检拖上几十分钟。超时的端口仍如实列为开放，只是没有识别出服务。
    let deadline = tokio::time::Instant::now() + probe_budget(ctx.opts.deep);
    let sem = Arc::new(Semaphore::new(4));
    let futs = to_probe.iter().map(|&p| {
        let sem = sem.clone();
        async move {
            let addr = SocketAddr::new(ip, p);
            let fut = async {
                let _s = sem.acquire().await.ok();
                probe(addr).await
            };
            tokio::time::timeout_at(deadline, fut)
                .await
                .unwrap_or_else(|_| unprobed(addr))
        }
    });
    let mut out = futures::future::join_all(futs).await;
    out.extend(rest.into_iter().map(|port| OpenPort {
        port,
        proto: "tcp".into(),
        service: guess_service(port).into(),
        banner: None,
        tags: vec![],
        detail: None,
    }));
    out.sort_by_key(|p| p.port);
    out
}

/// 每台设备最多做服务探测的端口数。
///
/// 每个端口的探测要几秒（等欢迎信息、HTTP/TLS 请求）。恶意设备（或“端口欺骗”蜜罐）可以让
/// 所有端口都显示开放：深度扫描时 65535 个端口 × 数秒 ÷ 4 路并发 ≈ 一整天，体检永远结束不了。
/// 超过上限时优先探测常见端口，其余只按端口号猜服务、不连接。
pub(crate) const MAX_PROBED_PORTS: usize = 256;

pub(crate) fn split_probe_set(open: &[u16]) -> (Vec<u16>, Vec<u16>) {
    if open.len() <= MAX_PROBED_PORTS {
        return (open.to_vec(), vec![]);
    }
    let (mut common, mut other): (Vec<u16>, Vec<u16>) =
        open.iter().partition(|p| COMMON_PORTS.contains(p));
    common.append(&mut other);
    let rest = common.split_off(MAX_PROBED_PORTS);
    (common, rest)
}

/// 每台设备服务探测的总时限。
pub fn probe_budget(deep: bool) -> Duration {
    Duration::from_secs(if deep { 180 } else { 60 })
}

/// 没来得及做服务探测的开放端口：只按端口号猜服务名，不臆造任何探测结果。
fn unprobed(addr: SocketAddr) -> OpenPort {
    OpenPort {
        port: addr.port(),
        proto: "tcp".into(),
        service: guess_service(addr.port()).into(),
        banner: None,
        tags: vec![],
        detail: None,
    }
}

/// 对一个开放端口做服务探测。
pub async fn probe(addr: SocketAddr) -> OpenPort {
    let port = addr.port();
    let mut op = OpenPort {
        port,
        proto: "tcp".into(),
        service: guess_service(port).into(),
        banner: None,
        tags: vec![],
        detail: None,
    };

    // 1) 被动读取欢迎信息
    let banner = read_banner(addr, Duration::from_millis(1500)).await;
    if let Some(b) = &banner {
        let text = strip_telnet(b);
        let clean = clean_text(&text, 160);
        if !clean.is_empty() {
            op.banner = Some(clean.clone());
            classify_banner(&mut op, &clean, b);
        }
    }

    // 2) 主动协议探测
    match port {
        554 | 8554 | 10554 => rtsp_probe(addr, &mut op).await,
        6379 => {
            if let Some(r) = exchange(addr, b"PING\r\n", Duration::from_secs(2)).await {
                classify_redis(&mut op, &r);
            }
        }
        1883 => mqtt_probe(addr, &mut op).await,
        5555 => adb_probe(addr, &mut op).await,
        11211 => {
            if let Some(r) = exchange(addr, b"version\r\n", Duration::from_secs(2)).await {
                classify_memcached(&mut op, &r);
            }
        }
        _ => {}
    }

    if op.banner.is_none() && op.tags.is_empty() {
        if TLS_PORTS.contains(&port) {
            http_probe(addr, Tls::NoVerify, &mut op).await;
        } else if HTTP_PORTS.contains(&port) {
            http_probe(addr, Tls::None, &mut op).await;
            if op.detail.is_none() && op.banner.is_none() {
                // 有些端口其实是 HTTPS
                http_probe(addr, Tls::NoVerify, &mut op).await;
            }
        }
    }
    op
}

async fn read_banner(addr: SocketAddr, wait: Duration) -> Option<Vec<u8>> {
    let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let mut buf = vec![0u8; 2048];
    let mut got = vec![];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                got.extend_from_slice(&buf[..n]);
                // telnet 协商：拒绝所有选项，促使对方给出登录提示。
                let reply = telnet_refuse(&buf[..n]);
                if !reply.is_empty() {
                    // 对方可以只发协商、从不读取：发送缓冲区满后 write_all 会永远阻塞，
                    // 所以写也必须受同一个截止时间约束。
                    if tokio::time::timeout_at(deadline, s.write_all(&reply))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                if got.len() > 4096 {
                    break;
                }
            }
        }
    }
    if got.is_empty() {
        None
    } else {
        Some(got)
    }
}

/// 对 telnet IAC 协商一律回复拒绝（DO→WONT，WILL→DONT）。
pub(crate) fn telnet_refuse(b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0;
    while i + 2 < b.len() {
        if b[i] == 0xFF {
            let cmd = b[i + 1];
            let opt = b[i + 2];
            match cmd {
                0xFD => out.extend_from_slice(&[0xFF, 0xFC, opt]), // DO -> WONT
                0xFB => out.extend_from_slice(&[0xFF, 0xFE, opt]), // WILL -> DONT
                _ => {}
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

/// 去掉 telnet IAC 序列。
pub fn strip_telnet(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0xFF && i + 1 < b.len() {
            let cmd = b[i + 1];
            if (0xFB..=0xFE).contains(&cmd) {
                i += 3;
                continue;
            }
            if cmd == 0xFA {
                // 子协商直到 IAC SE
                let mut j = i + 2;
                while j + 1 < b.len() && !(b[j] == 0xFF && b[j + 1] == 0xF0) {
                    j += 1;
                }
                i = j + 2;
                continue;
            }
            i += 2;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

pub(crate) fn classify_banner(op: &mut OpenPort, clean: &str, raw: &[u8]) {
    let l = clean.to_lowercase();
    if l.starts_with("ssh-") {
        op.service = "ssh".into();
    } else if l.starts_with("220") && (l.contains("ftp") || op.port == 21) {
        op.service = "ftp".into();
    } else if raw.first() == Some(&0xFF)
        || op.service == "telnet"
        || l.contains("login:")
        || l.contains("username:")
    {
        if raw.first() == Some(&0xFF)
            || l.contains("login")
            || l.contains("username")
            || l.contains("password")
            || op.service == "telnet"
        {
            op.service = "telnet".into();
        }
    } else if l.starts_with("http/") {
        op.service = "http".into();
    } else if l.starts_with("rfb ") {
        op.service = "vnc".into();
    } else if l.contains("mysql") || (raw.len() > 5 && raw[4] == 0x0a && op.port == 3306) {
        op.service = "mysql".into();
    }
    if (op.service == "telnet"
        || [4444, 31337, 1337, 6666, 12345, 9999, 9527, 23231, 2323].contains(&op.port))
        && looks_like_open_shell(clean)
    {
        op.tags.push("shell".into());
    }
    if l.contains("busybox") {
        op.tags.push("busybox".into());
    }
}

/// 欢迎信息直接是命令行提示符（没有要求输入用户名/密码）。
pub fn looks_like_open_shell(clean: &str) -> bool {
    let l = clean.to_lowercase();
    if l.contains("login")
        || l.contains("username")
        || l.contains("password")
        || l.contains("用户名")
        || l.contains("密码")
        || l.contains("user name")
    {
        return false;
    }
    let t = clean.trim_end();
    t.ends_with('#')
        || t.ends_with("# ")
        || t.ends_with('$')
        || l.contains("busybox v") && t.ends_with('#')
        || l.contains("built-in shell (ash)")
}

async fn exchange(addr: SocketAddr, send: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let mut s = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(timeout, s.write_all(send))
        .await
        .ok()?
        .ok()?;
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(timeout, s.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        None
    } else {
        Some(buf[..n].to_vec())
    }
}

async fn http_probe(addr: SocketAddr, tls: Tls, op: &mut OpenPort) {
    let host = addr.ip().to_string();
    let mut req = http::Request::get(addr, &host, "/", tls);
    req.timeout = Duration::from_secs(4);
    req.max_bytes = 64 * 1024;
    let Ok(r) = http::send(req).await else { return };
    op.service = match (tls, op.service.as_str()) {
        (Tls::None, s) if s == "unknown" || s == "http" => "http".into(),
        (Tls::None, s) => s.to_string(),
        (_, s) if s == "unknown" || s == "https" || s == "http" => "https".into(),
        (_, s) => s.to_string(),
    };
    if tls != Tls::None {
        op.tags.push("tls".into());
    }
    let mut parts = vec![format!("HTTP {}", r.status)];
    if let Some(s) = r.header("server") {
        parts.push(format!("Server: {}", clean_text(s.as_bytes(), 60)));
    }
    if let Some(a) = r.header("www-authenticate") {
        parts.push(format!("认证: {}", clean_text(a.as_bytes(), 60)));
        op.tags.push("auth_required".into());
    }
    if let Some(t) = http::html_title(&r.body) {
        parts.push(format!("标题: {t}"));
    }
    if let Some(loc) = r.header("location") {
        parts.push(format!("跳转: {}", clean_text(loc.as_bytes(), 80)));
    }
    if let Some(c) = r.certs.first() {
        if let Some(subj) = cert_subject(c) {
            parts.push(format!("证书: {subj}"));
        }
    }
    // Docker API 未授权：GET /version 返回 JSON 含 ApiVersion
    if op.service == "docker" || [2375, 4243].contains(&op.port) {
        let mut req = http::Request::get(addr, &host, "/version", tls);
        req.timeout = Duration::from_secs(3);
        if let Ok(v) = http::send(req).await {
            if v.status == 200 && v.body_text().contains("ApiVersion") {
                op.service = "docker".into();
                op.tags.push("unauth".into());
            }
        }
    }
    if op.port == 9200 && r.status == 200 && r.body_text().contains("cluster_name") {
        op.service = "elasticsearch".into();
        op.tags.push("unauth".into());
    }
    op.detail = Some(parts.join("；"));
}

pub fn cert_subject(der: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let s = c.subject().to_string();
    Some(clean_text(s.as_bytes(), 100))
}

async fn rtsp_probe(addr: SocketAddr, op: &mut OpenPort) {
    let url = format!("rtsp://{}:{}/", addr.ip(), addr.port());
    let req = format!("DESCRIBE {url} RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\nUser-Agent: HomeNetGuard\r\n\r\n");
    if let Some(r) = exchange(addr, req.as_bytes(), Duration::from_secs(3)).await {
        classify_rtsp(op, &r);
    }
}

pub(crate) fn classify_redis(op: &mut OpenPort, r: &[u8]) {
    let s = String::from_utf8_lossy(r);
    op.service = "redis".into();
    if s.starts_with("+PONG") {
        op.tags.push("unauth".into());
    } else if s.contains("NOAUTH") || s.contains("AUTH") {
        op.tags.push("auth_required".into());
    }
}

pub(crate) fn classify_memcached(op: &mut OpenPort, r: &[u8]) {
    if r.starts_with(b"VERSION") {
        op.service = "memcached".into();
        op.tags.push("unauth".into());
        op.detail = Some(clean_text(r, 60));
    }
}

pub(crate) fn classify_rtsp(op: &mut OpenPort, r: &[u8]) {
    let s = String::from_utf8_lossy(r);
    if s.starts_with("RTSP/1.0") {
        op.service = "rtsp".into();
        let code: u16 = s
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if code == 200 && s.contains("m=video") {
            op.tags.push("unauth".into());
        } else if code == 401 || code == 403 {
            op.tags.push("auth_required".into());
        }
        if let Some(line) = s.lines().find(|l| l.to_lowercase().starts_with("server:")) {
            op.detail = Some(clean_text(line.as_bytes(), 80));
        }
    }
}

async fn mqtt_probe(addr: SocketAddr, op: &mut OpenPort) {
    // MQTT 3.1.1 CONNECT，客户端 ID "hng"，无用户名密码，clean session。
    let pkt: [u8; 17] = [
        0x10, 15, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x1e, 0x00, 0x03, b'h',
        b'n', b'g',
    ];
    if let Some(r) = exchange(addr, &pkt, Duration::from_secs(3)).await {
        classify_mqtt(op, &r);
    }
}

pub(crate) fn classify_mqtt(op: &mut OpenPort, r: &[u8]) {
    if r.len() >= 4 && r[0] == 0x20 && r[1] == 0x02 {
        op.service = "mqtt".into();
        if r[3] == 0x00 {
            op.tags.push("unauth".into());
        } else {
            op.tags.push("auth_required".into());
        }
    }
}

async fn adb_probe(addr: SocketAddr, op: &mut OpenPort) {
    // ADB CNXN 报文
    let payload = b"host::\0";
    let mut m = vec![];
    let cmd: u32 = 0x4e584e43; // "CNXN"
    m.extend_from_slice(&cmd.to_le_bytes());
    m.extend_from_slice(&0x01000000u32.to_le_bytes());
    m.extend_from_slice(&(256 * 1024u32).to_le_bytes());
    m.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let sum: u32 = payload.iter().map(|&b| b as u32).sum();
    m.extend_from_slice(&sum.to_le_bytes());
    m.extend_from_slice(&(cmd ^ 0xffffffff).to_le_bytes());
    m.extend_from_slice(payload);
    if let Some(r) = exchange(addr, &m, Duration::from_secs(3)).await {
        classify_adb(op, &r);
    }
}

pub(crate) fn classify_adb(op: &mut OpenPort, r: &[u8]) {
    if r.len() >= 4 {
        match &r[0..4] {
            b"CNXN" => {
                op.service = "adb".into();
                op.tags.push("unauth".into());
                op.tags.push("shell".into());
                if r.len() > 24 {
                    op.detail = Some(clean_text(&r[24..], 100));
                }
            }
            b"AUTH" => {
                op.service = "adb".into();
                op.tags.push("auth_required".into());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn telnet_strip_and_refuse() {
        let raw = [
            0xFF, 0xFD, 0x18, 0xFF, 0xFB, 0x01, b'l', b'o', b'g', b'i', b'n', b':', b' ',
        ];
        assert_eq!(strip_telnet(&raw), b"login: ");
        assert_eq!(
            telnet_refuse(&raw),
            vec![0xFF, 0xFC, 0x18, 0xFF, 0xFE, 0x01]
        );
    }
    #[test]
    fn open_shell_detection() {
        assert!(looks_like_open_shell("BusyBox v1.22.1 (2019-01-01) built-in shell (ash) Enter 'help' for a list of built-in commands. #"));
        assert!(looks_like_open_shell("~ #"));
        assert!(!looks_like_open_shell("HG8546M Login:"));
        assert!(!looks_like_open_shell("Password:"));
    }
    fn op(port: u16) -> OpenPort {
        OpenPort {
            port,
            proto: "tcp".into(),
            service: guess_service(port).into(),
            banner: None,
            tags: vec![],
            detail: None,
        }
    }

    #[test]
    fn protocol_classifiers() {
        let mut o = op(6379);
        classify_redis(&mut o, b"+PONG\r\n");
        assert_eq!(o.tags, ["unauth"]);
        let mut o = op(6379);
        classify_redis(&mut o, b"-NOAUTH Authentication required.\r\n");
        assert_eq!(o.tags, ["auth_required"]);
        let mut o = op(554);
        classify_rtsp(
            &mut o,
            b"RTSP/1.0 401 Unauthorized\r\nServer: \x1b<script>\r\n\r\n",
        );
        assert_eq!(o.tags, ["auth_required"]);
        assert!(!o.detail.unwrap().contains('\x1b'));
        let mut o = op(1883);
        classify_mqtt(&mut o, &[0x20, 0x02, 0x00, 0x00]);
        assert_eq!(o.tags, ["unauth"]);
        let mut o = op(1883);
        classify_mqtt(&mut o, &[0x20, 0x02]);
        assert!(o.tags.is_empty());
        let mut o = op(5555);
        classify_adb(&mut o, b"CNXN");
        assert_eq!(o.tags, ["unauth", "shell"]);
        let mut o = op(11211);
        classify_memcached(&mut o, b"VERSION 1.6.21\r\n");
        assert_eq!(o.detail.as_deref(), Some("VERSION 1.6.21"));
    }

    #[tokio::test]
    async fn hostile_telnet_flood_is_bounded() {
        // 只发 IAC 协商、从不读取的设备：读取必须在截止时间内结束，且数据量有上限。
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let flood = [0xFFu8, 0xFD, 0x01].repeat(1 << 16);
            loop {
                if s.write_all(&flood).await.is_err() {
                    break;
                }
            }
        });
        let start = std::time::Instant::now();
        let got = read_banner(addr, Duration::from_millis(500)).await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(got.len() <= 4096 + 2048);
    }

    #[test]
    fn probe_set_is_capped_and_prefers_common_ports() {
        let all: Vec<u16> = (1..=65535).collect();
        let (probe, rest) = split_probe_set(&all);
        assert_eq!(probe.len(), MAX_PROBED_PORTS);
        assert_eq!(probe.len() + rest.len(), all.len());
        assert!(probe.contains(&80) && probe.contains(&23) && probe.contains(&554));
        let few = [22u16, 80, 40000];
        assert_eq!(split_probe_set(&few), (few.to_vec(), vec![]));
    }

    #[test]
    fn port_list_sane() {
        let l = port_list(false);
        assert!(l.len() > 150 && l.len() < 400);
        assert!(l.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(port_list(true).len(), 65535);
    }
}

//! 模块 1：资产发现。多路并行，结果合并：
//! - 主动探测：对本网段每个地址发起 TCP 连接尝试，触发系统 ARP 解析，再读取 ARP 表（无需管理员权限）；
//! - mDNS（苹果、投屏、打印机、HomeKit、小米等）；
//! - SSDP/UPnP（电视、机顶盒、路由器、摄像头），并读取设备描述文件中的厂商和型号；
//! - NetBIOS 名称查询（Windows 电脑、NAS）。

use crate::context::Context;
use crate::model::Device;
use crate::netinfo;
use crate::util::{clean_text, is_locally_administered};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

/// 用于判断在线的少量常见端口。连接被拒绝（RST）也说明主机在线。
const ALIVE_PORTS: &[u16] = &[80, 443, 22, 445, 8080, 62078, 554, 5353];

pub async fn sweep(ctx: &Context) -> HashSet<Ipv4Addr> {
    let hosts = ctx.scope.v4_hosts();
    let sem = Arc::new(Semaphore::new(ctx.opts.global_concurrency.min(256)));
    let mut tasks = vec![];
    for ip in hosts {
        if Some(ip) == ctx.net.local_ip() {
            continue;
        }
        let sem = sem.clone();
        let scope = ctx.scope.clone();
        tasks.push(tokio::spawn(async move {
            if scope.check(IpAddr::V4(ip)).is_err() {
                return None;
            }
            let _p = sem.acquire().await.ok()?;
            // 一个 UDP 包即可触发 ARP 解析（发往 discard 端口）。
            if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
                let _ = s.send_to(b"", SocketAddr::new(IpAddr::V4(ip), 9));
            }
            for &p in ALIVE_PORTS.iter().take(4) {
                match tokio::time::timeout(Duration::from_millis(700), TcpStream::connect((ip, p)))
                    .await
                {
                    Ok(Ok(_)) => return Some(ip),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        return Some(ip)
                    }
                    _ => {}
                }
            }
            None
        }));
    }
    let mut alive = HashSet::new();
    for t in tasks {
        if let Ok(Some(ip)) = t.await {
            alive.insert(ip);
        }
    }
    alive
}

#[derive(Debug, Clone, Default)]
pub struct MdnsInfo {
    pub hostnames: Vec<String>,
    pub services: Vec<String>,
    pub instance_names: Vec<String>,
    /// TXT 中的型号字段（md=、model=、am=）。
    pub models: Vec<String>,
}

const MDNS_SERVICES: &[&str] = &[
    "_services._dns-sd._udp.local",
    "_http._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_pdl-datastream._tcp.local",
    "_hap._tcp.local",
    "_homekit._tcp.local",
    "_miio._udp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",
    "_device-info._tcp.local",
    "_companion-link._tcp.local",
    "_rtsp._tcp.local",
    "_workstation._tcp.local",
    "_sftp-ssh._tcp.local",
    "_ssh._tcp.local",
    "_amzn-wplay._tcp.local",
    "_spotify-connect._tcp.local",
    "_androidtvremote2._tcp.local",
    "_dlna._tcp.local",
    "_matter._tcp.local",
    "_meshcop._udp.local",
    "_onvif._tcp.local",
];

/// mDNS 发现。使用随机源端口发送查询：按 RFC 6762 §6.7，响应方会直接单播回复（无需占用 5353 端口）。
/// 同时尝试加入组播组监听 5353（若被系统服务占用则跳过）。
pub async fn mdns(ctx: &Context) -> BTreeMap<Ipv4Addr, MdnsInfo> {
    let mut out: BTreeMap<Ipv4Addr, MdnsInfo> = BTreeMap::new();
    let Some(local) = ctx.net.local_ip() else {
        return out;
    };
    let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), 0)).await else {
        return out;
    };
    let dst: SocketAddr = "224.0.0.251:5353".parse().unwrap();
    let _ = sock.set_multicast_ttl_v4(1);
    // 分批发送，每个报文多个问题。
    for chunk in MDNS_SERVICES.chunks(6) {
        let mut m = Message::new(0, MessageType::Query, OpCode::Query);
        for s in chunk {
            if let Ok(n) = Name::from_ascii(s) {
                let mut q = Query::query(n, RecordType::PTR);
                q.mdns_unicast_response = true;
                m.add_query(q);
            }
        }
        if let Ok(b) = m.to_vec() {
            let _ = sock.send_to(&b, dst).await;
        }
    }
    let mut buf = vec![0u8; 9000];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
    let mut asked_types: HashSet<String> = MDNS_SERVICES.iter().map(|s| s.to_string()).collect();
    loop {
        let r = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await;
        let Ok(Ok((n, from))) = r else { break };
        let IpAddr::V4(src) = from.ip() else { continue };
        if ctx.scope.check(IpAddr::V4(src)).is_err() {
            continue;
        }
        let Ok(msg) = Message::from_vec(&buf[..n]) else {
            continue;
        };
        let info = out.entry(src).or_default();
        let new_types = apply_mdns_message(info, &msg, &mut asked_types);
        if !new_types.is_empty() {
            let mut m = Message::new(0, MessageType::Query, OpCode::Query);
            for t in new_types.iter().take(10) {
                if let Ok(n) = Name::from_utf8(t) {
                    let mut q = Query::query(n, RecordType::PTR);
                    q.mdns_unicast_response = true;
                    m.add_query(q);
                }
            }
            if let Ok(b) = m.to_vec() {
                let _ = sock.send_to(&b, dst).await;
            }
        }
    }
    out.retain(|_, v| !(v.hostnames.is_empty() && v.services.is_empty() && v.models.is_empty()));
    out
}

/// 每台设备每类 mDNS/SSDP 信息最多保留的条数。恶意设备可以在收包窗口内不停发包，
/// 不设上限会让列表无限增长（且 push_unique 去重是 O(n²)），还会把报告撑爆。
pub(crate) const MAX_ITEMS_PER_DEVICE: usize = 32;
/// 最多追问的服务类型数（防止被诱导无限发送查询）。
const MAX_ASKED_TYPES: usize = 128;

/// 把一个 mDNS 报文中的信息合并进 `info`，返回需要追问的新服务类型。纯函数，便于模糊测试。
pub(crate) fn apply_mdns_message(
    info: &mut MdnsInfo,
    msg: &Message,
    asked_types: &mut HashSet<String>,
) -> Vec<String> {
    let mut new_types = vec![];
    for r in msg.answers.iter().chain(msg.additionals.iter()) {
        let rname = r.name.to_utf8();
        match &r.data {
            RData::PTR(p) => {
                let target = p.0.to_utf8();
                if rname.starts_with("_services._dns-sd") {
                    // 服务类型枚举结果：再问一次具体实例。
                    if asked_types.len() < MAX_ASKED_TYPES && asked_types.insert(target.clone()) {
                        new_types.push(target);
                    }
                } else {
                    push_unique(&mut info.services, service_of(&rname));
                    let inst = target.split("._").next().unwrap_or("").to_string();
                    push_unique(&mut info.instance_names, clean_text(inst.as_bytes(), 60));
                }
            }
            RData::SRV(s) => {
                push_unique(
                    &mut info.hostnames,
                    s.target
                        .to_utf8()
                        .trim_end_matches('.')
                        .trim_end_matches(".local")
                        .to_string(),
                );
                push_unique(&mut info.services, service_of(&rname));
            }
            RData::A(_) => {
                push_unique(
                    &mut info.hostnames,
                    rname
                        .trim_end_matches('.')
                        .trim_end_matches(".local")
                        .to_string(),
                );
            }
            RData::TXT(t) => {
                for kv in t.txt_data.iter() {
                    let s = String::from_utf8_lossy(kv);
                    for key in ["md=", "model=", "am=", "ty=", "usb_MDL=", "product="] {
                        if let Some(v) = s.strip_prefix(key) {
                            push_unique(&mut info.models, clean_text(v.as_bytes(), 60));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    new_types
}

fn service_of(name: &str) -> String {
    // "Living Room._airplay._tcp.local." -> "_airplay._tcp"
    let parts: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let n = parts.len();
    if n >= 3 && parts[n - 1] == "local" {
        format!("{}.{}", parts[n - 3], parts[n - 2])
    } else {
        name.to_string()
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if v.len() >= MAX_ITEMS_PER_DEVICE {
        return;
    }
    let s = clean_text(s.trim().as_bytes(), 200);
    if !s.is_empty() && !v.contains(&s) {
        v.push(s);
    }
}

#[derive(Debug, Clone, Default)]
pub struct SsdpInfo {
    pub locations: Vec<String>,
    pub servers: Vec<String>,
    pub sts: Vec<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_type: Option<String>,
    pub serial_present: bool,
}

/// 把一个 SSDP 回应（HTTP 风格的头部）合并进 `info`。纯函数，便于模糊测试。
///
/// 只保留指向回应者自己的 LOCATION（其他地址反正不会被访问）：否则恶意设备可以先发一串
/// 无效地址把列表占满，挤掉真正的描述文件地址。
pub(crate) fn apply_ssdp_response(info: &mut SsdpInfo, src: Ipv4Addr, data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let v = clean_text(v.trim().as_bytes(), 200);
            match k.trim().to_ascii_lowercase().as_str() {
                "location" if parse_location(src, &v).is_some() => {
                    push_unique(&mut info.locations, v)
                }
                "server" => push_unique(&mut info.servers, v),
                "st" | "nt" => push_unique(&mut info.sts, v),
                _ => {}
            }
        }
    }
}

/// SSDP 发现：M-SEARCH ssdp:all，收集回应，再读取每台设备的 UPnP 描述文件。
pub async fn ssdp(ctx: &Context) -> BTreeMap<Ipv4Addr, SsdpInfo> {
    let mut out: BTreeMap<Ipv4Addr, SsdpInfo> = BTreeMap::new();
    let Some(local) = ctx.net.local_ip() else {
        return out;
    };
    let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), 0)).await else {
        return out;
    };
    let _ = sock.set_multicast_ttl_v4(2);
    let dst: SocketAddr = "239.255.255.250:1900".parse().unwrap();
    for st in [
        "ssdp:all",
        "upnp:rootdevice",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    ] {
        let msg = format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n");
        let _ = sock.send_to(msg.as_bytes(), dst).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // 对网关单播一次（部分路由器不回应组播）。
    if let Some(gw) = ctx
        .net
        .gateway_v4
        .filter(|g| ctx.scope.contains(IpAddr::V4(*g)))
    {
        let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        let _ = sock
            .send_to(msg.as_bytes(), SocketAddr::new(IpAddr::V4(gw), 1900))
            .await;
    }
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3000);
    loop {
        let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        else {
            break;
        };
        let IpAddr::V4(src) = from.ip() else { continue };
        if ctx.scope.check(IpAddr::V4(src)).is_err() {
            continue;
        }
        apply_ssdp_response(out.entry(src).or_default(), src, &buf[..n]);
    }
    // 读取描述文件（只读，限制大小；只访问本网段内、端口与 SSDP 回应一致的地址）。
    // 各设备并行读取：一台故意慢吞吞回应的设备不能把其他设备（以及整个体检）拖住。
    let futs = out.iter_mut().map(|(ip, info)| async move {
        // 只尝试指向回应者自己的 LOCATION：恶意/异常设备可能先发一串指向外网、file:// 的地址，
        // 如果先截取前 3 个再过滤，真正的描述文件地址就会被挤掉。
        let locs: Vec<String> = info
            .locations
            .iter()
            .filter(|l| parse_location(*ip, l).is_some())
            .take(3)
            .cloned()
            .collect();
        for loc in &locs {
            if let Some(d) = fetch_description(ctx, *ip, loc).await {
                info.friendly_name = info.friendly_name.take().or(d.friendly_name);
                info.manufacturer = info.manufacturer.take().or(d.manufacturer);
                info.model_name = info.model_name.take().or(d.model_name);
                info.model_number = info.model_number.take().or(d.model_number);
                info.device_type = info.device_type.take().or(d.device_type);
                info.serial_present |= d.serial_present;
                if info.model_name.is_some() {
                    break;
                }
            }
        }
    });
    futures::future::join_all(futs).await;
    out
}

pub struct UpnpDesc {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_type: Option<String>,
    pub serial_present: bool,
    pub raw: String,
}

/// 解析 LOCATION 并确认它指向回应者本身（防止被诱导去访问别的地址）。
pub fn parse_location(ip: Ipv4Addr, loc: &str) -> Option<(SocketAddr, String, String)> {
    let u = url::Url::parse(loc).ok()?;
    if u.scheme() != "http" {
        return None;
    }
    let host = u.host_str()?.to_string();
    let hip: Ipv4Addr = host.parse().ok()?;
    if hip != ip {
        return None;
    }
    let port = u.port().unwrap_or(80);
    let mut path = u.path().to_string();
    if let Some(q) = u.query() {
        path.push('?');
        path.push_str(q);
    }
    Some((SocketAddr::new(IpAddr::V4(ip), port), host, path))
}

pub async fn fetch_description(ctx: &Context, ip: Ipv4Addr, loc: &str) -> Option<UpnpDesc> {
    let (addr, host, path) = parse_location(ip, loc)?;
    ctx.scope.check(addr.ip()).ok()?;
    let mut req = crate::http::Request::get(addr, &host, &path, crate::http::Tls::None);
    req.timeout = Duration::from_secs(4);
    req.max_bytes = 128 * 1024;
    let r = crate::http::send(req).await.ok()?;
    if r.status != 200 {
        return None;
    }
    let raw = r.body_text();
    Some(UpnpDesc {
        friendly_name: xml_tag(&raw, "friendlyName"),
        manufacturer: xml_tag(&raw, "manufacturer"),
        model_name: xml_tag(&raw, "modelName"),
        model_number: xml_tag(&raw, "modelNumber"),
        device_type: xml_tag(&raw, "deviceType"),
        serial_present: xml_tag(&raw, "serialNumber").is_some(),
        raw,
    })
}

/// 取第一个指定标签的文本（容忍命名空间前缀）。用正则而不是完整 XML 解析：输入来自不可信设备，
/// 只需要几个简单字段，越简单越不容易出问题。
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    // 编译好的正则按标签名缓存：读端口映射表时每条 SOAP 应答要取 8 个标签、最多 512 条，
    // 每次都重新编译正则很慢。调用方传入的标签名都是常量，缓存不会无限增长。
    static CACHE: once_cell::sync::Lazy<
        std::sync::Mutex<std::collections::HashMap<String, regex::Regex>>,
    > = once_cell::sync::Lazy::new(Default::default);
    let re = {
        let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        match c.get(tag) {
            Some(re) => re.clone(),
            None => {
                let re = regex::Regex::new(&format!(
                    r"(?s)<(?:[A-Za-z0-9_]+:)?{}(?:\s[^>]*)?>([^<]*)</(?:[A-Za-z0-9_]+:)?{}\s*>",
                    regex::escape(tag),
                    regex::escape(tag)
                ))
                .ok()?;
                c.insert(tag.to_string(), re.clone());
                re
            }
        }
    };
    let raw = re.captures(xml)?.get(1)?.as_str();
    let s = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    let s = clean_text(s.as_bytes(), 120);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// NetBIOS 节点状态查询（UDP 137），返回机器名。
pub async fn netbios_name(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut q = vec![];
    let id: u16 = rand::random();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    q.push(0x20);
    // 名称 "*" 填充到 16 字节后做半字节编码
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        q.push(b'A' + (b >> 4));
        q.push(b'A' + (b & 0x0f));
    }
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]);
    sock.send_to(&q, (ip, 137)).await.ok()?;
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_nbstat(&buf[..n])
}

pub fn parse_nbstat(b: &[u8]) -> Option<String> {
    // 头部 12 字节 + 名称 34 字节 + 类型/类/TTL/长度 10 字节 = 56，然后是名称个数
    if b.len() < 57 {
        return None;
    }
    let count = b[56] as usize;
    let mut off = 57;
    for _ in 0..count {
        if off + 18 > b.len() {
            break;
        }
        let name = String::from_utf8_lossy(&b[off..off + 15])
            .trim()
            .to_string();
        let suffix = b[off + 15];
        let flags = u16::from_be_bytes([b[off + 16], b[off + 17]]);
        off += 18;
        let group = flags & 0x8000 != 0;
        if suffix == 0x00 && !group && !name.is_empty() {
            return Some(clean_text(name.as_bytes(), 15));
        }
    }
    None
}

/// 汇总发现结果。
pub async fn discover(ctx: &Context) -> (Vec<Device>, BTreeMap<Ipv4Addr, SsdpInfo>) {
    ctx.progress("发现设备：探测本网段", 5);
    let (alive, mdns_res, ssdp_res) = tokio::join!(sweep(ctx), mdns(ctx), ssdp(ctx));
    // 稍等系统完成 ARP 解析后读取邻居表。
    tokio::time::sleep(Duration::from_millis(300)).await;
    let neigh = netinfo::read_neighbors().await;
    ctx.progress("发现设备：识别名称", 15);

    let mut devs: BTreeMap<Ipv4Addr, Device> = BTreeMap::new();
    fn get<'a>(
        devs: &'a mut BTreeMap<Ipv4Addr, Device>,
        ctx: &Context,
        ip: Ipv4Addr,
    ) -> Option<&'a mut Device> {
        if ctx.scope.check(IpAddr::V4(ip)).is_err() {
            return None;
        }
        Some(
            devs.entry(ip)
                .or_insert_with(|| Device::new(IpAddr::V4(ip))),
        )
    }
    for (ip, mac) in &neigh {
        if let Some(d) = get(&mut devs, ctx, *ip) {
            d.mac = Some(mac.clone());
            d.add_source("arp");
        }
    }
    for ip in &alive {
        if let Some(d) = get(&mut devs, ctx, *ip) {
            d.add_source("tcp");
        }
    }
    for (ip, m) in &mdns_res {
        if let Some(d) = get(&mut devs, ctx, *ip) {
            d.add_source("mdns");
            for h in &m.hostnames {
                d.add_hostname(h);
            }
            for s in &m.services {
                d.clues.push(format!("mDNS 服务 {s}"));
            }
            for i in &m.instance_names {
                d.clues.push(format!("mDNS 名称「{i}」"));
            }
            if let Some(md) = m.models.first() {
                d.model = Some(md.clone());
                d.clues.push(format!("mDNS 型号「{md}」"));
            }
        }
    }
    for (ip, s) in &ssdp_res {
        if let Some(d) = get(&mut devs, ctx, *ip) {
            d.add_source("ssdp");
            if let Some(f) = &s.friendly_name {
                d.add_hostname(f);
            }
            let model = [
                s.manufacturer.clone(),
                s.model_name.clone(),
                s.model_number.clone(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
            if !model.trim().is_empty() {
                d.model = Some(model.clone());
                d.clues.push(format!("UPnP 描述「{model}」"));
            }
            if let Some(t) = &s.device_type {
                d.clues.push(format!("UPnP 类型 {t}"));
            }
            for sv in &s.servers {
                d.clues.push(format!("SSDP Server「{sv}」"));
            }
        }
    }
    // 本机
    if let Some(lip) = ctx.net.local_ip() {
        let d = devs
            .entry(lip)
            .or_insert_with(|| Device::new(IpAddr::V4(lip)));
        d.is_self = true;
        d.mac = ctx.net.mac.clone();
        d.add_source("self");
    }
    // 网关
    if let Some(gw) = ctx.net.gateway_v4 {
        if let Some(d) = devs.get_mut(&gw) {
            d.is_gateway = true;
            if d.mac.is_none() {
                d.mac = ctx.net.gateway_mac.clone();
            }
        } else if ctx.scope.contains(IpAddr::V4(gw)) {
            let mut d = Device::new(IpAddr::V4(gw));
            d.is_gateway = true;
            d.mac = ctx.net.gateway_mac.clone();
            d.add_source("route");
            devs.insert(gw, d);
        }
    }
    // NetBIOS 名称
    let ips: Vec<Ipv4Addr> = devs.keys().cloned().collect();
    let names = futures::future::join_all(ips.iter().map(|ip| netbios_name(*ip))).await;
    for (ip, n) in ips.iter().zip(names) {
        if let (Some(n), Some(d)) = (n, devs.get_mut(ip)) {
            d.add_hostname(&n);
            d.add_source("netbios");
            d.clues.push(format!("NetBIOS 名称「{n}」"));
        }
    }
    // 厂商
    for d in devs.values_mut() {
        if let Some(mac) = &d.mac {
            d.random_mac = is_locally_administered(mac);
            if !d.random_mac {
                if let Some(v) = crate::oui::lookup(mac) {
                    d.vendor = Some(v);
                }
            }
        }
    }
    (devs.into_values().collect(), ssdp_res)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn location_must_match_responder() {
        let ip: Ipv4Addr = "192.168.1.1".parse().unwrap();
        assert!(parse_location(ip, "http://192.168.1.1:1900/igd.xml").is_some());
        assert!(parse_location(ip, "http://8.8.8.8/igd.xml").is_none());
        assert!(parse_location(ip, "http://evil.example/igd.xml").is_none());
        assert!(parse_location(ip, "file:///etc/passwd").is_none());
    }
    #[test]
    fn xml_parse() {
        let x = r#"<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Xiaomi Router &amp; AX3000</friendlyName><manufacturer>Xiaomi</manufacturer><modelName>RA80</modelName></device></root>"#;
        assert_eq!(
            xml_tag(x, "friendlyName").unwrap(),
            "Xiaomi Router & AX3000"
        );
        assert_eq!(xml_tag(x, "modelName").unwrap(), "RA80");
        assert!(xml_tag(x, "modelNumber").is_none());
    }
    #[test]
    fn service_name() {
        assert_eq!(
            service_of("Living Room._airplay._tcp.local."),
            "_airplay._tcp"
        );
    }
    #[test]
    fn ssdp_lists_are_capped_and_filtered() {
        let ip: Ipv4Addr = "192.168.1.50".parse().unwrap();
        let mut info = SsdpInfo::default();
        // 恶意设备在收包窗口内狂发回应：先是一大堆指向外网/file:// 的 LOCATION。
        for i in 0..5000 {
            let pkt = format!(
                "HTTP/1.1 200 OK\r\nLOCATION: http://8.8.8.8/{i}.xml\r\nLOCATION: file:///{i}\r\nSERVER: s{i}\r\nST: st{i}\r\n\r\n"
            );
            apply_ssdp_response(&mut info, ip, pkt.as_bytes());
        }
        apply_ssdp_response(
            &mut info,
            ip,
            b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.50:49152/desc.xml\r\n\r\n",
        );
        assert_eq!(info.locations, ["http://192.168.1.50:49152/desc.xml"]);
        assert_eq!(info.servers.len(), MAX_ITEMS_PER_DEVICE);
        assert_eq!(info.sts.len(), MAX_ITEMS_PER_DEVICE);
    }

    #[test]
    fn mdns_lists_are_capped() {
        use hickory_proto::rr::rdata::{PTR, SRV};
        use hickory_proto::rr::Record;
        let mut msg = Message::new(0, MessageType::Response, OpCode::Query);
        for i in 0..400 {
            let n = Name::from_ascii(format!("h{i}._http._tcp.local.")).unwrap();
            let t = Name::from_ascii(format!("host{i}.local.")).unwrap();
            msg.add_answer(Record::from_rdata(
                n,
                120,
                RData::SRV(SRV::new(0, 0, 80, t)),
            ));
            let st = Name::from_ascii("_services._dns-sd._udp.local.").unwrap();
            let ty = Name::from_ascii(format!("_t{i}._tcp.local.")).unwrap();
            msg.add_answer(Record::from_rdata(st, 120, RData::PTR(PTR(ty))));
        }
        let b = msg.to_vec().unwrap();
        let msg = Message::from_vec(&b).unwrap();
        let mut info = MdnsInfo::default();
        let mut asked = HashSet::new();
        let mut total_new = 0;
        for _ in 0..10 {
            total_new += apply_mdns_message(&mut info, &msg, &mut asked).len();
        }
        assert_eq!(info.hostnames.len(), MAX_ITEMS_PER_DEVICE);
        assert!(info.services.len() <= MAX_ITEMS_PER_DEVICE);
        assert_eq!(total_new, MAX_ASKED_TYPES);
    }

    #[test]
    fn nbstat() {
        let mut b = vec![0u8; 57];
        b[56] = 1;
        let mut e = b"DESKTOP-AB12    ".to_vec();
        e[15] = 0x00;
        e.extend_from_slice(&[0x04, 0x00]);
        b.extend_from_slice(&e);
        assert_eq!(parse_nbstat(&b).unwrap(), "DESKTOP-AB12");
    }
}

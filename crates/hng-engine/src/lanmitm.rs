//! 模块 5（部分）：局域网内的欺骗检测——ARP 欺骗、恶意/多余的 DHCP 服务器。

use crate::context::Context;
use crate::model::{Device, Finding, Module, Severity, Strength};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

/// ARP 检查：网关 MAC 是否被其他 IP 共用、是否与上次体检不同。
pub fn check_arp(
    ctx: &Context,
    devices: &[Device],
    previous_gateway_mac: Option<&str>,
) -> Vec<Finding> {
    let mut out = vec![];
    let Some(gw) = ctx.net.gateway_v4 else {
        out.push(
            Finding::new("ARP-001", Module::Mitm, Severity::Gray, "未检测 ARP 欺骗")
                .what("没有找到默认网关。"),
        );
        return out;
    };
    let gw_mac = devices
        .iter()
        .find(|d| d.ip == IpAddr::V4(gw))
        .and_then(|d| d.mac.clone())
        .or(ctx.net.gateway_mac.clone());
    let Some(gw_mac) = gw_mac else {
        out.push(
            Finding::new("ARP-001", Module::Mitm, Severity::Gray, "未检测 ARP 欺骗")
                .what("没能读取到网关的 MAC 地址。"),
        );
        return out;
    };
    let mut by_mac: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for d in devices {
        if let Some(m) = &d.mac {
            by_mac.entry(m.clone()).or_default().insert(d.ip);
        }
    }
    let sharing: Vec<IpAddr> = by_mac
        .get(&gw_mac)
        .map(|s| {
            s.iter()
                .cloned()
                .filter(|ip| *ip != IpAddr::V4(gw))
                .collect()
        })
        .unwrap_or_default();
    let mut ev = vec![format!("网关 {gw} 的 MAC：{gw_mac}")];
    if let Some(p) = previous_gateway_mac {
        ev.push(format!("上次体检记录的网关 MAC：{p}"));
    }
    if !sharing.is_empty() {
        out.push(
            Finding::new("ARP-001", Module::Mitm, Severity::Yellow, "有其他设备和路由器使用同一个 MAC 地址")
                .strength(Strength::Medium)
                .what(format!("局域网里的 {:?} 和路由器 {gw} 对应同一个硬件地址 {gw_mac}。", sharing))
                .risk("这是 ARP 欺骗（冒充路由器截获全家流量）的典型特征。但如果你家用了无线中继器/扩展器，它们也会让多个地址显示同一个 MAC，属于正常现象。")
                .fix("如果没有使用中继器：断开可疑设备，重启路由器后重新体检。持续出现请联系懂网络的朋友排查。")
                .evidences(ev),
        );
    } else if let Some(p) = previous_gateway_mac.filter(|p| *p != gw_mac) {
        out.push(
            Finding::new(
                "ARP-002",
                Module::Mitm,
                Severity::Yellow,
                "路由器的硬件地址和上次体检不同",
            )
            .what(format!("上次体检时路由器的 MAC 是 {p}，这次是 {gw_mac}。"))
            .risk(
                "如果你最近换过路由器或光猫，这是正常的；否则可能有设备在冒充路由器（ARP 欺骗）。",
            )
            .fix("确认最近是否更换过路由器/光猫。如果没有，请断开陌生设备并重启路由器后重新体检。")
            .evidences(ev),
        );
    } else {
        out.push(
            Finding::new(
                "ARP-001",
                Module::Mitm,
                Severity::Green,
                "未发现 ARP 欺骗迹象",
            )
            .what("路由器的硬件地址没有被其他设备冒用。")
            .risk("一次体检只能看到当时的状态；间歇性的欺骗需要持续监控才能发现。")
            .evidences(ev),
        );
    }
    out
}

/// 构造 DHCPDISCOVER。使用随机的本地管理 MAC 作为客户端标识，并要求服务器广播回复。
pub fn build_discover(xid: u32, chaddr: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // broadcast flag
    p[28..34].copy_from_slice(&chaddr);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    p.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    p.extend_from_slice(&[55, 4, 1, 3, 6, 15]); // 请求：子网掩码、路由器、DNS、域名
    p.extend_from_slice(&[12, 3, b'h', b'n', b'g']);
    p.push(255);
    p
}

#[derive(Debug, Clone)]
pub struct Offer {
    pub from: Ipv4Addr,
    pub server_id: Option<Ipv4Addr>,
    pub offered: Ipv4Addr,
    pub router: Vec<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

pub fn parse_offer(b: &[u8], xid: u32, from: Ipv4Addr) -> Option<Offer> {
    if b.len() < 240
        || b[0] != 2
        || b[4..8] != xid.to_be_bytes()
        || b[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let offered = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
    let mut o = Offer {
        from,
        server_id: None,
        offered,
        router: vec![],
        dns: vec![],
    };
    let mut i = 240;
    let mut is_offer = false;
    while i < b.len() {
        let code = b[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= b.len() {
            // 选项头被截断：畸形报文，和选项值越界一样整体丢弃（不能当成一个 DHCP 服务器）。
            return None;
        }
        let len = b[i + 1] as usize;
        let v = b.get(i + 2..i + 2 + len)?;
        let ips = |v: &[u8]| {
            v.as_chunks::<4>()
                .0
                .iter()
                .map(|c| Ipv4Addr::from(*c))
                .collect::<Vec<_>>()
        };
        match code {
            53 => is_offer = v.first() == Some(&2),
            54 => o.server_id = ips(v).first().cloned(),
            3 => o.router = ips(v),
            6 => o.dns = ips(v),
            _ => {}
        }
        i += 2 + len;
    }
    if is_offer {
        Some(o)
    } else {
        None
    }
}

/// 最多记录的 OFFER 数。xid 是随机的，但同一广播域里的恶意设备能看到 DISCOVER，
/// 可以在 4 秒窗口里用不同的 server_id 狂发 OFFER：不设上限会无限增长（去重是 O(n²)），
/// 每条还会变成报告里的一行证据。2 个以上就已经是红色结论，32 条足够说明情况。
pub(crate) const MAX_OFFERS: usize = 32;

pub(crate) fn push_offer(offers: &mut Vec<Offer>, o: Offer) {
    if offers.len() < MAX_OFFERS
        && !offers
            .iter()
            .any(|x| x.server_id == o.server_id && x.from == o.from)
    {
        offers.push(o);
    }
}

/// 发送一次 DHCPDISCOVER，收集所有 OFFER。需要绑定 UDP 68 端口（通常需要管理员权限）。
pub async fn probe_dhcp() -> Result<Vec<Offer>, String> {
    let sock =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    sock.set_reuse_address(true).map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    let _ = sock.set_reuse_port(true);
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)).into())
        .map_err(|e| format!("无法监听 DHCP 客户端端口 68：{e}"))?;
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    let std_sock: std::net::UdpSocket = sock.into();
    let s = tokio::net::UdpSocket::from_std(std_sock).map_err(|e| e.to_string())?;
    let xid: u32 = rand::random();
    let mut mac: [u8; 6] = rand::random();
    mac[0] = (mac[0] | 0x02) & 0xFE; // 本地管理、单播
    let pkt = build_discover(xid, mac);
    s.send_to(&pkt, "255.255.255.255:67")
        .await
        .map_err(|e| e.to_string())?;
    let mut offers: Vec<Offer> = vec![];
    let mut buf = vec![0u8; 1500];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, s.recv_from(&mut buf)).await
        else {
            break;
        };
        let IpAddr::V4(f) = from.ip() else { continue };
        if let Some(o) = parse_offer(&buf[..n], xid, f) {
            push_offer(&mut offers, o);
        }
    }
    Ok(offers)
}

pub async fn check_dhcp(ctx: &Context) -> Vec<Finding> {
    match probe_dhcp().await {
        Err(e) => vec![Finding::new(
            "DHCP-001",
            Module::Mitm,
            Severity::Gray,
            "未检测是否存在恶意 DHCP 服务器",
        )
        .what("这项检测需要管理员权限（监听系统的 DHCP 端口）。")
        .risk("无法判断网络里是否有冒充路由器分配地址的设备。以管理员身份运行可检测此项。")
        .evidence(e)],
        Ok(offers) => evaluate_offers(&offers, ctx.net.gateway_v4, ctx.net.v4),
    }
}

/// 根据收到的 OFFER 判断是否有多余/冒充的 DHCP 服务器（纯函数，便于测试）。
///
/// `subnet` 是本次体检的网段。DHCP 探测是从系统选的网卡广播出去的：电脑有多块网卡
///（虚拟机网卡、Docker、第二块网卡）时，回应可能来自别的网络。只有来源地址或分配地址
/// 落在本网段的回应才算“本网络的 DHCP 服务器”，其余的只列在证据里，不参与判断，
/// 以免拿别的网络的结果给本网络打“正常”。
pub fn evaluate_offers(
    offers: &[Offer],
    gw: Option<Ipv4Addr>,
    subnet: Option<ipnet::Ipv4Net>,
) -> Vec<Finding> {
    let (local, foreign): (Vec<Offer>, Vec<Offer>) = match subnet {
        Some(net) => offers
            .iter()
            .cloned()
            .partition(|o| net.contains(&o.from) || net.contains(&o.offered)),
        None => (offers.to_vec(), vec![]),
    };
    let foreign_ev: Vec<String> = foreign
        .iter()
        .map(|o| {
            format!(
                "未计入：来自其他网络的回应 {}（分配 {}），可能是另一块网卡所在的网络",
                o.from, o.offered
            )
        })
        .collect();
    if local.is_empty() && !foreign.is_empty() {
        return vec![Finding::new(
            "DHCP-001",
            Module::Mitm,
            Severity::Gray,
            "未能在当前网络上完成 DHCP 检测",
        )
        .what(
            "发出了 DHCP 探测，但收到的回应都来自电脑上另一块网卡所在的网络，不是本次体检的网络。",
        )
        .risk("无法判断你家网络里是否有冒充路由器分配地址的设备。")
        .evidences(foreign_ev)];
    }
    let mut out = evaluate_local_offers(&local, gw);
    for f in &mut out {
        f.evidence.extend(foreign_ev.iter().cloned());
    }
    out
}

fn evaluate_local_offers(offers: &[Offer], gw: Option<Ipv4Addr>) -> Vec<Finding> {
    // 服务器身份同时看“报文来源地址”和报文里自称的“服务器标识”（选项 54）：
    // 冒充者可以在选项 54 里填路由器的地址，只看选项 54 会把两台服务器当成一台。
    let servers: BTreeSet<Ipv4Addr> = offers
        .iter()
        .flat_map(|o| std::iter::once(o.from).chain(o.server_id))
        .collect();
    let ev: Vec<String> = offers
        .iter()
        .map(|o| {
            format!(
                "DHCP 服务器 {}（来自 {}）：分配 {}，网关 {:?}，DNS {:?}",
                o.server_id.map(|s| s.to_string()).unwrap_or("?".into()),
                o.from,
                o.offered,
                o.router,
                o.dns
            )
        })
        .collect();
    if servers.len() >= 2 {
        return vec![Finding::new("DHCP-001", Module::Mitm, Severity::Red, "网络中有多个 DHCP 服务器在分配地址")
            .strength(Strength::Strong)
            .what(format!("检测到 {} 个不同的 DHCP 服务器（或自称的服务器地址与实际来源不一致）。正常家庭网络只应有一个（路由器）。", servers.len()))
            .risk("多出来的那个可能是被入侵的设备在冒充路由器，把你的流量引到它那里（中间人攻击）；也可能是误接了第二台没关 DHCP 的路由器。")
            .fix("找到多出来的服务器对应的设备：如果是第二台路由器，把它改为“AP/桥接模式”或关闭其 DHCP；如果不认识，立即断开它。")
            .evidences(ev)];
    }
    let Some(o) = offers.first() else {
        return vec![Finding::new(
            "DHCP-001",
            Module::Mitm,
            Severity::Gray,
            "未收到 DHCP 服务器的回应",
        )
        .what("发出了 DHCP 探测，但没有服务器回应（可能使用了固定 IP，或路由器不回应探测）。")];
    };
    let server = o.server_id.unwrap_or(o.from);
    let odd_router = !o.router.is_empty() && gw.is_some_and(|g| !o.router.contains(&g));
    if let Some(g) = gw.filter(|g| *g != server) {
        // 唯一的 DHCP 服务器不是当前网关：可能是冒充者抢先应答（真路由器没来得及或被压制），
        // 也可能是旁路由/主路由分离的正常布置。不能当作“未发现冒充者”。
        return vec![Finding::new(
            "DHCP-002",
            Module::Mitm,
            Severity::Yellow,
            "分配地址的 DHCP 服务器不是你的路由器",
        )
        .strength(Strength::Medium)
        .what(format!("唯一回应的 DHCP 服务器是 {server}，而你电脑当前的网关是 {g}。"))
        .risk("家庭网络里通常由路由器（网关）分配地址。别的设备在分配地址，可能是有设备在冒充路由器、引导新连上的设备走它那里；如果你用了旁路由或单独的 DHCP 服务器，则属于正常。")
        .fix("确认这个地址是不是你自己设置的旁路由/服务器。如果不认识，断开它，并在路由器里确认 DHCP 已开启。")
        .evidences(ev)];
    }
    if odd_router {
        return vec![Finding::new(
            "DHCP-002",
            Module::Mitm,
            Severity::Yellow,
            "DHCP 分配的网关与当前网关不一致",
        )
        .what("DHCP 服务器告诉新设备的“网关”和你电脑正在用的网关不同。")
        .risk("可能是网络配置不一致，也可能有设备在引导新连接的设备走它那里。")
        .fix("登录路由器检查 DHCP 设置中的网关和 DNS。")
        .evidences(ev)];
    }
    vec![Finding::new(
        "DHCP-001",
        Module::Mitm,
        Severity::Green,
        "只有一个 DHCP 服务器，未发现冒充者",
    )
    .evidences(ev)]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dhcp_roundtrip() {
        let xid = 0x12345678;
        let d = build_discover(xid, [2, 1, 2, 3, 4, 5]);
        assert_eq!(d[0], 1);
        // 伪造一个 OFFER
        let mut o = d.clone();
        o.truncate(240);
        o[0] = 2;
        o[16..20].copy_from_slice(&[192, 168, 1, 100]);
        o.extend_from_slice(&[
            53, 1, 2, 54, 4, 192, 168, 1, 1, 3, 4, 192, 168, 1, 1, 6, 8, 223, 5, 5, 5, 114, 114,
            114, 114, 255,
        ]);
        let p = parse_offer(&o, xid, "192.168.1.1".parse().unwrap()).unwrap();
        assert_eq!(p.server_id, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(p.dns.len(), 2);
        assert!(parse_offer(&o, xid + 1, "192.168.1.1".parse().unwrap()).is_none());
    }
    #[test]
    fn offer_flood_is_capped() {
        let mut offers = vec![];
        for i in 0..10_000u32 {
            push_offer(
                &mut offers,
                Offer {
                    from: "192.168.1.66".parse().unwrap(),
                    server_id: Some(Ipv4Addr::from(i)),
                    offered: Ipv4Addr::UNSPECIFIED,
                    router: vec![],
                    dns: vec![],
                },
            );
        }
        assert_eq!(offers.len(), MAX_OFFERS);
    }

    #[test]
    fn malformed_offers_rejected() {
        let xid = 7;
        let mut base = build_discover(xid, [2, 1, 2, 3, 4, 5]);
        base.truncate(240);
        base[0] = 2;
        let from = "192.168.1.66".parse().unwrap();
        // 选项头被截断（只有类型码，没有长度）
        let mut t = base.clone();
        t.extend_from_slice(&[53, 1, 2, 54]);
        assert!(parse_offer(&t, xid, from).is_none());
        // 选项值越界
        let mut t = base.clone();
        t.extend_from_slice(&[53, 1, 2, 6, 250, 1, 2, 3]);
        assert!(parse_offer(&t, xid, from).is_none());
        // 太短
        assert!(parse_offer(&base[..100], xid, from).is_none());
    }

    fn offer(from: &str, sid: Option<&str>, router: &str) -> Offer {
        Offer {
            from: from.parse().unwrap(),
            server_id: sid.map(|s| s.parse().unwrap()),
            offered: "192.168.1.100".parse().unwrap(),
            router: vec![router.parse().unwrap()],
            dns: vec![],
        }
    }

    #[test]
    fn dhcp_evaluation() {
        let gw = Some("192.168.1.1".parse().unwrap());
        let sev = |o: &[Offer]| {
            let f = evaluate_offers(o, gw, Some("192.168.1.0/24".parse().unwrap()));
            (f[0].rule_id.clone(), f[0].severity)
        };
        // 只有路由器
        let ok = offer("192.168.1.1", Some("192.168.1.1"), "192.168.1.1");
        assert_eq!(
            sev(std::slice::from_ref(&ok)),
            ("DHCP-001".into(), Severity::Green)
        );
        // 唯一的服务器不是网关（冒充者抢答，把网关填成真路由器）→ 不能是绿色
        let rogue = offer("192.168.1.66", Some("192.168.1.66"), "192.168.1.1");
        assert_eq!(
            sev(std::slice::from_ref(&rogue)),
            ("DHCP-002".into(), Severity::Yellow)
        );
        // 冒充者在选项 54 里冒用路由器的地址：来源不同，仍算两台
        let spoof = offer("192.168.1.66", Some("192.168.1.1"), "192.168.1.66");
        assert_eq!(
            sev(&[ok.clone(), spoof.clone()]),
            ("DHCP-001".into(), Severity::Red)
        );
        assert_eq!(sev(&[spoof]), ("DHCP-001".into(), Severity::Red));
        // 两台不同的服务器
        assert_eq!(sev(&[ok, rogue]), ("DHCP-001".into(), Severity::Red));
        // 网关一致但下发的网关不同
        let odd = offer("192.168.1.1", Some("192.168.1.1"), "192.168.1.2");
        assert_eq!(sev(&[odd]), ("DHCP-002".into(), Severity::Yellow));
        assert_eq!(sev(&[]).1, Severity::Gray);
    }

    #[test]
    fn dhcp_offers_from_other_adapters_are_not_counted() {
        // 实测于 GitHub Windows 机器：体检网段是 192.168.77.0/24，DHCP 回应却来自另一块网卡的 Azure 网络。
        let net = Some("192.168.77.0/24".parse().unwrap());
        let mut azure = offer("168.63.129.16", Some("168.63.129.16"), "10.1.0.1");
        azure.offered = "10.1.0.33".parse().unwrap();
        let f = evaluate_offers(std::slice::from_ref(&azure), None, net);
        assert_eq!(f[0].severity, Severity::Gray);
        assert!(f[0].evidence.iter().any(|e| e.contains("168.63.129.16")));
        // 本网络有一台正常服务器，另一网络的回应不应变成“多个 DHCP 服务器”
        let mut home = offer("192.168.77.1", Some("192.168.77.1"), "192.168.77.1");
        home.offered = "192.168.77.50".parse().unwrap();
        let gw = Some("192.168.77.1".parse().unwrap());
        let f = evaluate_offers(&[home, azure], gw, net);
        assert_eq!(
            (f[0].rule_id.as_str(), f[0].severity),
            ("DHCP-001", Severity::Green)
        );
        assert!(f[0].evidence.iter().any(|e| e.starts_with("未计入")));
    }
}

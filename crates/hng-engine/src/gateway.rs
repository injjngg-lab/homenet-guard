//! 模块 2：路由器与光猫（不登录时的外部检测部分）。
//! 识别网关与上游光猫的品牌型号，汇总 UPnP 端口映射、运营商 NAT 判断、IPv6 暴露情况；
//! 需要登录设备才能读取的配置项如实标为“未检测”。

use crate::context::Context;
use crate::model::{Device, DeviceKind, Finding, Module, OpenPort, Severity, Strength};
use crate::scope::{is_cgnat_v4, is_private};
use crate::upnp::IgdResult;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Brand {
    Huawei,
    Zte,
    Fiberhome,
    TpLink,
    Xiaomi,
    Other,
}

impl Brand {
    pub fn label(&self) -> &'static str {
        match self {
            Brand::Huawei => "华为",
            Brand::Zte => "中兴",
            Brand::Fiberhome => "烽火",
            Brand::TpLink => "TP-Link",
            Brand::Xiaomi => "小米",
            Brand::Other => "其他品牌",
        }
    }
}

pub fn detect_brand(text: &str) -> Brand {
    let t = text.to_lowercase();
    if t.contains("huawei") || t.contains("echolife") || t.contains("hg8") || t.contains("华为") {
        Brand::Huawei
    } else if t.contains("zte") || t.contains("zxhn") || t.contains("中兴") {
        Brand::Zte
    } else if t.contains("fiberhome")
        || t.contains("烽火")
        || t.contains("hg6")
        || t.contains("an5506")
    {
        Brand::Fiberhome
    } else if t.contains("tp-link")
        || t.contains("tplink")
        || t.contains("tplogin")
        || t.contains("tl-")
    {
        Brand::TpLink
    } else if t.contains("xiaomi")
        || t.contains("miwifi")
        || t.contains("小米")
        || t.contains("redmi")
    {
        Brand::Xiaomi
    } else {
        Brand::Other
    }
}

fn device_text(d: &Device) -> String {
    let mut s = format!(
        "{} {} {} {}",
        d.vendor.clone().unwrap_or_default(),
        d.model.clone().unwrap_or_default(),
        d.hostnames.join(" "),
        d.clues.join(" ")
    );
    for p in &d.open_ports {
        s.push(' ');
        s.push_str(&p.detail.clone().unwrap_or_default());
        s.push(' ');
        s.push_str(&p.banner.clone().unwrap_or_default());
    }
    s
}

fn looks_like_ont(text: &str) -> bool {
    let t = text.to_lowercase();
    [
        "光猫",
        "ont",
        "gpon",
        "epon",
        "echolife",
        "hg8",
        "zxhn f",
        "hg6",
        "an5506",
        "天翼网关",
        "智能网关",
        "中国电信",
        "中国移动",
        "中国联通",
        "chinamobile",
        "chinanet",
        "chinaunicom",
    ]
    .iter()
    .any(|k| t.contains(k))
}

/// 探测路由器上游的光猫（路由器 + 光猫两级结构时，光猫通常在 192.168.1.1 等地址）。
/// 只访问私有地址，只做与本网段设备相同的轻量端口探测与网页标题读取，不登录。
pub async fn probe_upstream_ont(ctx: &mut Context) -> Option<Device> {
    let candidates: [Ipv4Addr; 4] = [
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(192, 168, 100, 1),
        Ipv4Addr::new(192, 168, 1, 254),
    ];
    for ip in candidates {
        if ctx.scope.contains(IpAddr::V4(ip)) {
            continue; // 在本网段里，已经扫描过
        }
        let ok = matches!(
            tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::TcpStream::connect((ip, 80))
            )
            .await,
            Ok(Ok(_))
        );
        if !ok {
            continue;
        }
        if ctx.scope.allow_extra(IpAddr::V4(ip)).is_err() {
            continue;
        }
        let ports = [21u16, 22, 23, 80, 443, 7547, 8080, 2323, 9527, 8023];
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
        let open = crate::portscan::scan_host(ctx, IpAddr::V4(ip), &ports, sem).await;
        let mut d = Device::new(IpAddr::V4(ip));
        d.add_source("upstream");
        d.open_ports = open;
        let text = device_text(&d);
        d.kind = DeviceKind::Ont;
        d.confidence = if looks_like_ont(&text) { 85 } else { 50 };
        d.clues
            .push("位于路由器上游（不在本网段），通常是运营商光猫".into());
        if let Some(t) = d.open_ports.iter().find_map(|p| p.detail.clone()) {
            d.clues.push(format!("管理页面：{t}"));
        }
        return Some(d);
    }
    None
}

pub fn evaluate(
    ctx: &Context,
    devices: &[Device],
    upstream: Option<&Device>,
    igd: &IgdResult,
) -> (Vec<Finding>, Option<IpAddr>, Option<bool>) {
    let mut out = vec![];
    let gw = devices.iter().find(|d| d.is_gateway);

    // 1. 识别
    let mut ev = vec![];
    let mut brands = vec![];
    if let Some(g) = gw {
        let t = device_text(g);
        let b = detect_brand(&t);
        brands.push(b);
        ev.push(format!(
            "网关 {}：{}，识别为{}，品牌：{}",
            g.ip,
            g.display_name(),
            if looks_like_ont(&t) {
                "光猫（直接拨号）"
            } else {
                "路由器"
            },
            b.label()
        ));
        ev.extend(g.clues.iter().take(6).cloned());
        if tr069_open(&g.open_ports) {
            ev.push("网关在局域网侧开放了 TR-069 连接请求端口 7547（运营商远程管理用），远程管理服务器(ACS)地址需登录读取".into());
        }
    }
    if let Some(u) = upstream {
        let b = detect_brand(&device_text(u));
        brands.push(b);
        ev.push(format!(
            "上游设备 {}：{}，品牌：{}",
            u.ip,
            u.clues.last().cloned().unwrap_or_default(),
            b.label()
        ));
        if tr069_open(&u.open_ports) {
            ev.push(format!("上游设备 {} 开放了 TR-069 端口 7547", u.ip));
        }
    }
    if let Some(m) = &igd.model {
        ev.push(format!("UPnP 声明的型号：{m}"));
    }
    out.push(
        Finding::new(
            "GW-ID",
            Module::Gateway,
            if gw.is_some() {
                Severity::Green
            } else {
                Severity::Gray
            },
            "路由器与光猫识别",
        )
        .what(if gw.is_some() {
            "已识别到你家的网关设备（结果见技术细节）。"
        } else {
            "没有找到默认网关。"
        })
        .evidences(ev),
    );

    // 2. 需要登录才能检测的项目：如实标灰（未提供凭据时的默认结论；
    //    若运行了登录检测，scan.rs 会用 router::audit 的结果替换本条 GW-LOGIN）。
    //    这里按识别到的品牌给出“哪个适配器适用、你能做什么”的具体提示。
    let hint = brands
        .iter()
        .filter(|b| **b != Brand::Other)
        .find_map(|b| crate::router::adapter_hint(*b));
    let risk = match hint {
        Some((name, true)) => format!(
            "你的设备可用“{name}”适配器做登录检测：在选项里填写路由器管理用户名/密码（或勾选“尝试出厂默认口令”）即可读取这些项目。在此之前请按“怎么修”自查。"
        ),
        Some((name, false)) => format!(
            "已识别到你的设备（适配器“{name}”），但该型号的登录读取尚未适配，只能识别品牌型号。请按“怎么修”自查。"
        ),
        None => "登录检测首批适配华为/中兴/烽火光猫、TP-Link/小米路由器；未识别到这些品牌。请按“怎么修”自查。".to_string(),
    };
    out.push(
        Finding::new("GW-LOGIN", Module::Gateway, Severity::Gray, "路由器/光猫内部配置未检测")
            .what("默认管理密码、上游 DNS、端口转发与 DMZ、远程管理开关、光猫超级管理员账号、TR-069 远程管理地址，这些需要登录设备读取。")
            .risk(risk)
            .fix("手动登录路由器管理页面确认：1. 管理密码不是默认的 admin 或贴纸上的初始密码；2. 没有你不认识的端口转发或 DMZ；3. “远程管理/外网访问”已关闭；4. DNS 为自动获取或你信任的地址。"),
    );
    // GW-CVE：离线固件已知漏洞库（见 fwvuln.rs）。不登录时固件版本未知，结论最多为“可能受影响”；
    // 路由器登录检测读到固件版本后可调用 crate::fwvuln::evaluate_firmware 得到精确结论。
    out.push(crate::fwvuln::gateway_finding(
        gw,
        upstream,
        igd.model.as_deref(),
    ));

    // 3. 公网地址与 CGNAT
    let wan: Option<IpAddr> = igd.external_ip.or(igd.natpmp_external_ip.map(IpAddr::V4));
    let cgnat = wan.map(|ip| match ip {
        IpAddr::V4(v) => is_cgnat_v4(v) || v.is_private(),
        _ => false,
    });
    let double_nat = matches!(wan, Some(IpAddr::V4(v)) if v.is_private());
    match (wan, cgnat) {
        // 外网地址是 192.168.x.x 等私有地址：路由器上游还有一层光猫/路由器在做 NAT（双层 NAT），
        // 不能说成“运营商内部地址”。
        (Some(ip), Some(true)) if double_nat => out.push(
            Finding::new("NAT-001", Module::Exposure, Severity::Green, "你家没有独立的公网 IPv4 地址（双层 NAT）")
                .what(format!("路由器的外网地址是 {ip}，是私有地址：路由器上面还有一层光猫或路由器在做地址转换（双层 NAT）。"))
                .risk("互联网上的人无法直接通过 IPv4 访问路由器后面的设备；但上游光猫本身的端口转发、DMZ 设置会决定哪些设备暴露在外（见光猫相关项）。IPv6 可能仍然可以直接访问（见 IPv6 项）。")
                .evidence(format!("外网地址 {ip}（来源：UPnP/NAT-PMP）")),
        ),
        (Some(ip), Some(true)) => out.push(
            Finding::new("NAT-001", Module::Exposure, Severity::Green, "你家没有独立的公网 IPv4 地址（运营商级 NAT）")
                .what(format!("路由器的外网地址是 {ip}，属于运营商内部地址。"))
                .risk("这意味着互联网上的人无法直接通过 IPv4 访问你家的设备，端口转发在 IPv4 上不会生效。但 IPv6 可能仍然可以直接访问（见 IPv6 项）。")
                .evidence(format!("外网地址 {ip}（来源：UPnP/NAT-PMP）")),
        ),
        (Some(ip), Some(false)) => out.push(
            Finding::new("NAT-001", Module::Exposure, Severity::Green, "你家有公网 IPv4 地址")
                .what(format!("路由器的外网地址是 {ip}，是公网地址。"))
                .risk("路由器上的端口转发、UPnP 映射、远程管理会直接暴露在互联网上，需要格外注意下面的 UPnP 检查结果。")
                .evidence(format!("外网地址 {ip}（来源：UPnP/NAT-PMP）")),
        ),
        _ => out.push(
            Finding::new("NAT-001", Module::Exposure, Severity::Gray, "未能判断是否有公网 IPv4 地址")
                .what("路由器没有通过 UPnP/NAT-PMP 告诉我们外网地址（可能已关闭 UPnP，这本身是好事）。")
                .risk("从公网视角检测你家开放端口的功能需要我们部署公网探测节点，目前尚未上线。"),
        ),
    }

    // 4. UPnP
    if igd.found || igd.natpmp_enabled {
        let public = cgnat == Some(false);
        let dangerous_ports = [
            21u16, 22, 23, 445, 554, 3389, 5555, 5900, 8554, 2323, 37777, 34567, 6379, 1883, 2375,
        ];
        let mut risky = vec![];
        let mut lines = vec![];
        for m in &igd.mappings {
            let target = m.internal_client.parse::<IpAddr>().ok();
            let dev = target.and_then(|t| devices.iter().find(|d| d.ip == t));
            let who = dev
                .map(|d| format!("{}（{}）", d.display_name(), d.kind.label()))
                .unwrap_or_else(|| "未在本次扫描中发现的设备".into());
            let line = format!(
                "外网 {}/{} → {}:{}（{}），说明「{}」，{}",
                m.external_port,
                m.protocol,
                m.internal_client,
                m.internal_port,
                who,
                crate::util::clean_text(m.description.as_bytes(), 60),
                if m.enabled { "已启用" } else { "未启用" }
            );
            let is_risky = dangerous_ports.contains(&m.internal_port)
                || dev
                    .map(|d| {
                        matches!(
                            d.kind,
                            DeviceKind::Camera | DeviceKind::Nas | DeviceKind::IotModule
                        )
                    })
                    .unwrap_or(true);
            if is_risky && m.enabled {
                risky.push(line.clone());
            }
            lines.push(line);
        }
        if let Some(e) = &igd.mapping_read_error {
            lines.push(format!("读取映射表失败：{e}"));
        }
        if igd.natpmp_enabled {
            lines.push(format!(
                "NAT-PMP 已开启，外网地址 {}",
                igd.natpmp_external_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "未知".into())
            ));
        }
        let sev = if !risky.is_empty() && public {
            Severity::Red
        } else {
            Severity::Yellow
        };
        out.push(
            Finding::new("UPNP-001", Module::Gateway, sev, if risky.is_empty() {
                "路由器开启了 UPnP（自动端口映射）".to_string()
            } else if public {
                format!("有 {} 个设备通过 UPnP 在公网上开了端口", risky.len())
            } else {
                // 没有公网 IPv4（或未能确认）时，映射暂时不会暴露到公网，标题不能说“在公网上开了端口”。
                format!("有 {} 个设备通过 UPnP 在路由器上开了对外端口", risky.len())
            })
                .strength(if sev == Severity::Red { Strength::Strong } else { Strength::Medium })
                .what(format!(
                    "路由器开启了 UPnP{}，局域网里的任何设备都可以不经你同意，自动在路由器上打开对外端口。当前共有 {} 条映射。",
                    if igd.natpmp_enabled { " / NAT-PMP" } else { "" },
                    igd.mappings.len()
                ))
                .risk(if public {
                    "你家有公网 IP，这些映射会让对应设备直接暴露在互联网上。被感染的设备也常利用 UPnP 给自己开后门。"
                } else {
                    "当前处于运营商级 NAT 后面，IPv4 映射暂时不会暴露到公网；但一旦运营商分配公网 IP，这些映射会立即生效。被感染的设备也常利用 UPnP 给自己开后门。"
                })
                .fix("如果不玩需要联机的游戏、不需要远程访问 NAS，建议在路由器设置中关闭 UPnP。至少删除不认识的映射（尤其是指向摄像头、NAS 的）。")
                .evidences(lines),
        );
    } else {
        out.push(
            Finding::new(
                "UPNP-001",
                Module::Gateway,
                Severity::Green,
                "路由器没有开放 UPnP 自动端口映射",
            )
            .what("没有发现可用的 UPnP IGD 或 NAT-PMP 服务。"),
        );
    }

    // 5. IPv6
    if ctx.net.has_global_ipv6 {
        out.push(
            Finding::new("IPV6-001", Module::Exposure, Severity::Gray, "IPv6 防火墙未检测")
                .what("本机有公网 IPv6 地址。IPv6 下每台设备都有全球唯一地址，如果路由器的 IPv6 防火墙没开，设备会直接暴露在互联网上。")
                .risk("验证这一点需要从公网向你家发起连接测试，我们的公网探测节点尚未上线，因此本项未检测。")
                .fix("登录路由器，确认“IPv6 防火墙”或“IPv6 入站过滤”处于开启状态（大部分路由器默认开启）。")
                .evidences(ctx.net.v6.iter().filter(|n| !is_private(IpAddr::V6(n.addr()))).map(|n| format!("本机 IPv6：{}", n.addr()))),
        );
    } else {
        out.push(
            Finding::new(
                "IPV6-001",
                Module::Exposure,
                Severity::Green,
                "本机未使用公网 IPv6",
            )
            .what("本机没有公网 IPv6 地址，不存在 IPv6 直接暴露的问题（其他设备可能不同）。"),
        );
    }

    // 6. 管理页面是否只有明文 HTTP（提示项，放在证据里）
    if let Some(g) = gw {
        let http_only =
            g.open_ports.iter().any(|p| p.port == 80) && !g.open_ports.iter().any(|p| p.has("tls"));
        if http_only {
            out.push(
                Finding::new(
                    "GW-HTTP",
                    Module::Gateway,
                    Severity::Green,
                    "路由器管理页面只支持不加密的 HTTP",
                )
                .what("登录路由器时，密码在局域网内以明文传输。这在家用路由器中很普遍，风险有限。")
                .risk("如果家里网络有被入侵的设备，它可能截获你的路由器管理密码。")
                .fix("尽量只用网线或家中 WiFi 登录路由器，不要在连着公共 WiFi 的情况下远程登录。"),
            );
        }
    }
    (out, wan, cgnat)
}

fn tr069_open(ports: &[OpenPort]) -> bool {
    ports.iter().any(|p| p.port == 7547)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn brands() {
        assert_eq!(detect_brand("HUAWEI EchoLife HG8546M"), Brand::Huawei);
        assert_eq!(detect_brand("ZXHN F650"), Brand::Zte);
        assert_eq!(detect_brand("FiberHome HG6143D"), Brand::Fiberhome);
        assert_eq!(detect_brand("TL-WDR5620 tplogin.cn"), Brand::TpLink);
        assert_eq!(detect_brand("MiWiFi Router"), Brand::Xiaomi);
        assert_eq!(detect_brand("Netgear"), Brand::Other);
        assert!(looks_like_ont("天翼网关"));
    }
}

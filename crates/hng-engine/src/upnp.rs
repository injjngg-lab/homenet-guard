//! UPnP IGD 与 NAT-PMP 检查：路由器是否允许局域网设备自动在公网上开端口、目前开了哪些。
//! 只做读取（GetExternalIPAddress、GetGenericPortMappingEntry），绝不添加或删除映射。

use crate::context::Context;
use crate::discovery::{fetch_description, parse_location, xml_tag, SsdpInfo};
use crate::http::{self, Tls};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapping {
    pub external_port: u16,
    pub protocol: String,
    pub internal_client: String,
    pub internal_port: u16,
    pub description: String,
    pub enabled: bool,
    pub lease_secs: u64,
    pub remote_host: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IgdResult {
    pub found: bool,
    pub igd_ip: Option<Ipv4Addr>,
    pub model: Option<String>,
    pub external_ip: Option<IpAddr>,
    pub mappings: Vec<PortMapping>,
    pub mapping_read_error: Option<String>,
    pub natpmp_external_ip: Option<Ipv4Addr>,
    pub natpmp_enabled: bool,
}

/// 读取 UPnP 端口映射表的总时限。
const MAPPING_BUDGET: Duration = Duration::from_secs(30);

struct ControlPoint {
    addr: SocketAddr,
    host: String,
    path: String,
    service_type: String,
}

/// 从描述文件中找 WANIPConnection / WANPPPConnection 的 controlURL。
pub(crate) fn find_control(desc: &str, base: &url::Url) -> Vec<(String, String)> {
    static RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(r"(?s)<(?:\w+:)?service>(.*?)</(?:\w+:)?service>").unwrap()
    });
    let mut out = vec![];
    for c in RE.captures_iter(desc) {
        let block = &c[1];
        let Some(st) = xml_tag(block, "serviceType") else {
            continue;
        };
        if !(st.contains("WANIPConnection") || st.contains("WANPPPConnection")) {
            continue;
        }
        let Some(cu) = xml_tag(block, "controlURL") else {
            continue;
        };
        if let Ok(u) = base.join(&cu) {
            out.push((st, u.to_string()));
        }
    }
    out
}

async fn soap(cp: &ControlPoint, action: &str, args: &[(&str, String)]) -> anyhow::Result<String> {
    let mut body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{}\">",
        cp.service_type
    );
    for (k, v) in args {
        body.push_str(&format!("<{k}>{v}</{k}>"));
    }
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>\r\n"));
    let req = http::Request {
        addr: cp.addr,
        host: &cp.host,
        method: "POST",
        path: &cp.path,
        headers: vec![
            ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
            ("SOAPAction", format!("\"{}#{}\"", cp.service_type, action)),
        ],
        body: Some(body.into_bytes()),
        tls: Tls::None,
        timeout: Duration::from_secs(4),
        max_bytes: 64 * 1024,
    };
    let r = http::send(req).await?;
    let t = r.body_text();
    if r.status != 200 {
        let code = xml_tag(&t, "errorCode").unwrap_or_else(|| r.status.to_string());
        anyhow::bail!("UPnP 错误 {code}");
    }
    Ok(t)
}

pub async fn check_igd(ctx: &Context, ssdp: &BTreeMap<Ipv4Addr, SsdpInfo>) -> IgdResult {
    let mut res = IgdResult::default();
    // 候选：网关优先，其次声明为 IGD 的设备。
    let mut candidates: Vec<(Ipv4Addr, String)> = vec![];
    let gw = ctx.net.gateway_v4;
    let mut ips: Vec<&Ipv4Addr> = ssdp.keys().collect();
    ips.sort_by_key(|ip| if Some(**ip) == gw { 0 } else { 1 });
    for ip in ips {
        let info = &ssdp[ip];
        let is_igd = info.sts.iter().any(|s| {
            s.contains("InternetGatewayDevice")
                || s.contains("WANIPConnection")
                || s.contains("WANPPPConnection")
        }) || info
            .device_type
            .as_deref()
            .unwrap_or("")
            .contains("InternetGatewayDevice");
        if is_igd || Some(*ip) == gw {
            for l in &info.locations {
                candidates.push((*ip, l.clone()));
            }
        }
    }
    'outer: for (ip, loc) in candidates {
        let Some((addr, host, _)) = parse_location(ip, &loc) else {
            continue;
        };
        let Some(desc) = fetch_description(ctx, ip, &loc).await else {
            continue;
        };
        let Ok(base) = url::Url::parse(&xml_tag(&desc.raw, "URLBase").unwrap_or(loc.clone()))
        else {
            continue;
        };
        for (st, cu) in find_control(&desc.raw, &base) {
            let Ok(u) = url::Url::parse(&cu) else {
                continue;
            };
            // 控制地址必须仍指向同一台设备。
            if u.host_str() != Some(host.as_str()) {
                continue;
            }
            let mut path = u.path().to_string();
            if let Some(q) = u.query() {
                path = format!("{path}?{q}");
            }
            let cp = ControlPoint {
                addr: SocketAddr::new(addr.ip(), u.port().unwrap_or(80)),
                host: host.clone(),
                path,
                service_type: st,
            };
            if ctx.scope.check(cp.addr.ip()).is_err() {
                continue;
            }
            res.found = true;
            res.igd_ip = Some(ip);
            res.model = [desc.manufacturer.clone(), desc.model_name.clone()]
                .into_iter()
                .flatten()
                .reduce(|a, b| format!("{a} {b}"));
            if let Ok(t) = soap(&cp, "GetExternalIPAddress", &[]).await {
                res.external_ip = xml_tag(&t, "NewExternalIPAddress").and_then(|s| s.parse().ok());
            }
            // 整个映射表最多读 30 秒：恶意/故障设备可以每条都拖到超时前才回答（512 条 × 4 秒 ≈ 34 分钟）。
            let deadline = tokio::time::Instant::now() + MAPPING_BUDGET;
            let slow = |i: u32| {
                format!(
                    "设备回应太慢，{} 秒内只读到前 {i} 条映射，其余未读取",
                    MAPPING_BUDGET.as_secs()
                )
            };
            for i in 0..512u32 {
                let r = tokio::time::timeout_at(
                    deadline,
                    soap(
                        &cp,
                        "GetGenericPortMappingEntry",
                        &[("NewPortMappingIndex", i.to_string())],
                    ),
                )
                .await;
                let Ok(r) = r else {
                    res.mapping_read_error = Some(slow(i));
                    break;
                };
                match r {
                    Ok(t) => {
                        let g = |k: &str| xml_tag(&t, k).unwrap_or_default();
                        res.mappings.push(PortMapping {
                            external_port: g("NewExternalPort").parse().unwrap_or(0),
                            protocol: g("NewProtocol"),
                            internal_client: g("NewInternalClient"),
                            internal_port: g("NewInternalPort").parse().unwrap_or(0),
                            description: g("NewPortMappingDescription"),
                            enabled: g("NewEnabled") != "0",
                            lease_secs: g("NewLeaseDuration").parse().unwrap_or(0),
                            remote_host: g("NewRemoteHost"),
                        });
                    }
                    Err(e) => {
                        let m = e.to_string();
                        // 713 = SpecifiedArrayIndexInvalid，表示已读完；其他错误要如实报告。
                        if tokio::time::Instant::now() >= deadline {
                            res.mapping_read_error = Some(slow(i));
                        } else if i == 0 && !m.contains("713") && !m.contains("500") {
                            res.mapping_read_error = Some(m);
                        }
                        break;
                    }
                }
            }
            break 'outer;
        }
    }
    // NAT-PMP（UDP 5351）：请求外网地址。
    if let Some(gw) = gw.filter(|g| ctx.scope.contains(IpAddr::V4(*g))) {
        if let Some(ip) = natpmp_external(gw).await {
            res.natpmp_enabled = true;
            res.natpmp_external_ip = Some(ip);
        }
    }
    res
}

async fn natpmp_external(gw: Ipv4Addr) -> Option<Ipv4Addr> {
    let s = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    s.send_to(&[0u8, 0u8], (gw, 5351)).await.ok()?;
    let mut b = [0u8; 16];
    let (n, from) = tokio::time::timeout(Duration::from_millis(1200), s.recv_from(&mut b))
        .await
        .ok()?
        .ok()?;
    if from.ip() != IpAddr::V4(gw) || n < 12 || b[0] != 0 || b[1] != 128 {
        return None;
    }
    let rc = u16::from_be_bytes([b[2], b[3]]);
    if rc != 0 {
        return None;
    }
    Some(Ipv4Addr::new(b[8], b[9], b[10], b[11]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn xml_extraction_is_linear_on_hostile_input() {
        // 描述文件上限 128 KB、SOAP 应答 64 KB。构造对朴素回溯匹配最不利的输入：
        // 大量未闭合的开始标签 / 只有开始没有结束的 service 块。Rust regex 保证线性时间，
        // 这里确认在上限大小的输入上确实很快（调试构建下也在 1 秒级）。
        let cases = [
            "<service>".repeat(128 * 1024 / 9),
            "<serviceType a=".repeat(128 * 1024 / 15),
            format!("<friendlyName {}", " x".repeat(64 * 1024)),
            format!(
                "<service>{}",
                "<serviceType>WANIPConnection</serviceType><controlURL>/c".repeat(2000)
            ),
            "<s:service><s:service></s:service>".repeat(4000),
        ];
        let base = url::Url::parse("http://192.168.1.1/").unwrap();
        for c in &cases {
            let t = std::time::Instant::now();
            let _ = find_control(c, &base);
            for tag in ["friendlyName", "serviceType", "controlURL", "URLBase"] {
                let _ = xml_tag(c, tag);
            }
            assert!(
                t.elapsed() < std::time::Duration::from_secs(5),
                "{:?} 用时 {:?}",
                &c[..40],
                t.elapsed()
            );
        }
    }

    #[test]
    fn control_url() {
        let d = r#"<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service></serviceList>
        <deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>x</serviceId><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>"#;
        let base = url::Url::parse("http://192.168.1.1:5000/rootDesc.xml").unwrap();
        let c = find_control(d, &base);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].1, "http://192.168.1.1:5000/ctl/IPConn");
    }
}

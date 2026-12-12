//! 由归一化的 `RouterConfig` 推导检测结论（规则编号 RT-xxx）。
//!
//! 这些规则是产品价值所在，独立于具体适配器，可单独做单元测试。
//! 诚实原则：当适配器 `verified_on_real_device == false` 时，每条基于登录读数的结论都会
//! 追加一条证据“适配器依据公开开源实现编写，尚未在真机上验证”。

use super::model::RouterConfig;
use crate::model::{Finding, Module, Severity, Strength};
use crate::scope::{is_bogon, is_private};
use std::net::IpAddr;

const UNVERIFIED_NOTE: &str = "适配器依据公开开源实现编写，尚未在真机上验证";

/// 常见公共/运营商 DNS（命中即视为正常）。
const MAX_FORWARD_LINES: usize = 64;

fn is_known_public_dns(ip: IpAddr) -> bool {
    let s = ip.to_string();
    matches!(
        s.as_str(),
        "114.114.114.114"
            | "114.114.115.115"
            | "223.5.5.5"
            | "223.6.6.6"
            | "119.29.29.29"
            | "182.254.116.116"
            | "180.76.76.76"
            | "1.2.4.8"
            | "210.2.4.8"
            | "8.8.8.8"
            | "8.8.4.4"
            | "1.1.1.1"
            | "1.0.0.1"
            | "101.226.4.6"
            | "123.125.81.6"
            | "2400:3200::1"
            | "2400:3200:baba::1"
    )
}

/// TR-069 ACS 地址是否看起来属于运营商（私网/已知域名/ITMS），命中即视为正常。
fn acs_looks_like_isp(acs_url: &str) -> bool {
    let host = acs_host(acs_url);
    // 纯 IP：私有/CGNAT/bogon 视为运营商内网。
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_bogon(ip); // 私有、CGNAT、保留地址等
    }
    let h = host.to_lowercase();
    [
        "chinatelecom",
        "chinamobile",
        "chinaunicom",
        "ctc",
        "itms",
        "acs",
        "tr069",
        "ctacs",
        "10086",
        "189.cn",
        "gd.cn",
    ]
    .iter()
    .any(|k| h.contains(k))
}

fn acs_host(url: &str) -> String {
    let u = url.trim();
    let after = u.split("://").nth(1).unwrap_or(u);
    let hostport = after.split(['/', '?']).next().unwrap_or(after);
    // 去掉可能的用户名@ 与端口。
    let no_user = hostport.rsplit('@').next().unwrap_or(hostport);
    // IPv6 字面量 [..]:port
    if let Some(rest) = no_user.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    no_user.split(':').next().unwrap_or(no_user).to_string()
}

fn risky_forward_port(p: &str) -> bool {
    let n: u16 = p
        .split(['-', ','])
        .next()
        .unwrap_or("")
        .trim()
        .parse()
        .unwrap_or(0);
    [
        21, 22, 23, 445, 554, 3389, 5555, 5900, 8554, 2323, 37777, 34567, 6379, 1883, 2375, 9000,
    ]
    .contains(&n)
}

fn finish(mut f: Finding, verified: bool) -> Finding {
    if !verified {
        f = f.evidence(UNVERIFIED_NOTE.to_string());
    }
    f
}

/// 评估一份读到的配置。`gateway_ip` 用于判断 DNS 是否就是路由器自己；
/// `wan_public` 为路由器是否持有公网 IP（影响远程管理的严重度）。
pub fn evaluate(
    cfg: &RouterConfig,
    gateway_ip: Option<IpAddr>,
    wan_public: Option<bool>,
    verified: bool,
) -> Vec<Finding> {
    let mut out = vec![];

    // ---- RT-DNS：上游/下发 DNS 分类 ----
    let dns_pairs: [(&str, &Option<Vec<IpAddr>>); 2] = [
        ("WAN 上游 DNS", &cfg.wan_dns),
        ("DHCP 下发给设备的 DNS", &cfg.lan_dhcp_dns),
    ];
    for (what, list) in dns_pairs {
        let Some(list) = list else { continue };
        if list.is_empty() {
            continue;
        }
        let mut suspicious_private = vec![];
        let mut suspicious_public = vec![];
        let mut fine = vec![];
        for &ip in list {
            if Some(ip) == gateway_ip {
                fine.push(format!("{ip}（路由器自身，正常）"));
            } else if is_private(ip) {
                suspicious_private.push(ip);
            } else if is_known_public_dns(ip) {
                fine.push(format!("{ip}（常见公共 DNS）"));
            } else {
                suspicious_public.push(ip);
            }
        }
        let mut ev: Vec<String> = vec![];
        ev.extend(fine.iter().cloned());
        ev.extend(
            suspicious_private
                .iter()
                .map(|ip| format!("{ip}（局域网内的非路由器地址，可疑）")),
        );
        ev.extend(
            suspicious_public
                .iter()
                .map(|ip| format!("{ip}（陌生的公网 DNS）")),
        );
        if !suspicious_private.is_empty() || !suspicious_public.is_empty() {
            let mut f = Finding::new(
                "RT-DNS",
                Module::Gateway,
                Severity::Yellow,
                format!("{what}被设成了不常见的地址"),
            )
            .what(format!(
                "{what}里有不是常见公共 DNS、也不是你路由器自己的地址。DNS 决定你访问网站时解析到哪台服务器，被篡改可能把你导向钓鱼或广告站点。"
            ))
            .risk("如果这个地址不是你自己设置的，可能是设备被改了 DNS（DNS 劫持的常见手法）。")
            .fix("登录路由器，把 DNS 改回“自动获取”，或改成你信任的公共 DNS（如 114.114.114.114、223.5.5.5）。并对照本报告中的 DNS 劫持检测（DNS-002/003/004）结果。")
            .evidences(ev);
            if !suspicious_private.is_empty() {
                f = f.strength(Strength::Medium);
            }
            out.push(finish(f, verified));
        } else {
            out.push(finish(
                Finding::new(
                    "RT-DNS",
                    Module::Gateway,
                    Severity::Green,
                    format!("{what}正常"),
                )
                .what(format!("{what}是常见的公共/运营商 DNS 或你路由器自己。"))
                .evidences(ev),
                verified,
            ));
        }
    }

    // ---- RT-FWD：端口转发与 DMZ ----
    if let Some(forwards) = &cfg.port_forwards {
        let enabled: Vec<_> = forwards
            .iter()
            .filter(|f| f.enabled != Some(false))
            .collect();
        let mut lines = vec![];
        let mut risky = 0;
        for f in &enabled {
            let ext = f.external_port.clone().unwrap_or_default();
            let line = format!(
                "{} {}→{}:{}（{}）",
                f.proto.clone().unwrap_or_default(),
                ext,
                f.internal_client.clone().unwrap_or_default(),
                f.internal_port.clone().unwrap_or_default(),
                f.name.clone().unwrap_or_default(),
            );
            if f.external_port
                .as_deref()
                .map(risky_forward_port)
                .unwrap_or(false)
                || f.internal_port
                    .as_deref()
                    .map(risky_forward_port)
                    .unwrap_or(false)
            {
                risky += 1;
            }
            // 规则列表来自设备：证据最多列 64 条，其余只计数。
            if lines.len() < MAX_FORWARD_LINES {
                lines.push(line);
            }
        }
        if enabled.len() > MAX_FORWARD_LINES {
            lines.push(format!(
                "……另有 {} 条未列出",
                enabled.len() - MAX_FORWARD_LINES
            ));
        }
        if !enabled.is_empty() {
            let sev = if risky > 0 {
                Severity::Yellow
            } else {
                Severity::Green
            };
            out.push(finish(
                Finding::new(
                    "RT-FWD",
                    Module::Gateway,
                    sev,
                    format!("路由器上有 {} 条端口转发规则", enabled.len()),
                )
                .what("端口转发会把外网来的连接直接送到你家某台设备上。")
                .risk(if risky > 0 {
                    "其中有指向摄像头/NAS 或远程登录等高风险端口的规则，若非你本人设置，可能被用于远程入侵。"
                } else {
                    "请确认这些都是你自己为了远程访问/联机游戏而设置的。"
                })
                .fix("删除你不认识的端口转发规则；确有需要的，尽量用非默认端口并配强密码。")
                .evidences(lines),
                verified,
            ));
        }
    }
    if let Some(dmz) = &cfg.dmz_host {
        match dmz {
            Some(host) => out.push(finish(
                Finding::new(
                    "RT-DMZ",
                    Module::Gateway,
                    Severity::Yellow,
                    "路由器开启了 DMZ 主机",
                )
                .what(format!("DMZ 会把来自外网的几乎所有连接都直接转给 {host}。"))
                .risk("这台设备等于“裸奔”在互联网上，非常容易被扫描和入侵。")
                .fix("如非必要（例如某些特殊的服务器/游戏机），请在路由器里关闭 DMZ。")
                .evidence(format!("DMZ 主机：{host}")),
                verified,
            )),
            None => out.push(finish(
                Finding::new(
                    "RT-DMZ",
                    Module::Gateway,
                    Severity::Green,
                    "未开启 DMZ 主机",
                )
                .what("路由器没有把某台设备暴露为 DMZ 主机。"),
                verified,
            )),
        }
    }

    // ---- RT-UPNP：仅作为证据（详细判断在 UPNP-001） ----
    if let Some(upnp) = cfg.upnp_enabled {
        out.push(finish(
            Finding::new(
                "RT-UPNP",
                Module::Gateway,
                Severity::Green,
                if upnp { "路由器配置中 UPnP 为开启" } else { "路由器配置中 UPnP 为关闭" },
            )
            .what("UPnP 的风险判断见本报告的“UPnP 自动端口映射”（UPNP-001）项，这里只记录路由器自身的开关状态。")
            .evidence(format!("设置页显示 UPnP：{}", if upnp { "开" } else { "关" })),
            verified,
        ));
    }

    // ---- RT-WANMGMT：WAN 侧远程管理 ----
    if let Some(rm) = &cfg.remote_mgmt {
        if let Some(any) = rm.any_enabled() {
            let mut which = vec![];
            if rm.web == Some(true) {
                which.push("网页(HTTP/HTTPS)");
            }
            if rm.ssh == Some(true) {
                which.push("SSH");
            }
            if rm.telnet == Some(true) {
                which.push("Telnet");
            }
            if any {
                let public = wan_public == Some(true);
                let sev = if public {
                    Severity::Red
                } else {
                    Severity::Yellow
                };
                out.push(finish(
                    Finding::new("RT-WANMGMT", Module::Gateway, sev, "路由器开启了从外网管理的功能")
                        .strength(if public { Strength::Strong } else { Strength::Medium })
                        .what(format!("允许从互联网侧访问路由器管理（{}）。", which.join("、")))
                        .risk(if public {
                            "你家有公网 IP，互联网上的任何人都能尝试登录你的路由器，是极高风险，常被暴力破解。"
                        } else {
                            "当前在运营商级 NAT 后面，暂时无法从公网直接访问；但一旦分到公网 IP 就会立刻暴露。"
                        })
                        .fix("登录路由器，关闭“远程管理/外网访问/WAN 口管理”以及外网 SSH/Telnet。")
                        .evidence(format!("开启的远程管理方式：{}", which.join("、"))),
                    verified,
                ));
            } else {
                out.push(finish(
                    Finding::new(
                        "RT-WANMGMT",
                        Module::Gateway,
                        Severity::Green,
                        "未开启外网远程管理",
                    )
                    .what("路由器管理界面不允许从互联网侧访问。"),
                    verified,
                ));
            }
        }
    }

    // ---- RT-TR069：ACS 地址 ----
    if cfg.tr069_enabled == Some(true) {
        if let Some(acs) = &cfg.tr069_acs_url {
            if acs_looks_like_isp(acs) {
                out.push(finish(
                    Finding::new("RT-TR069", Module::Gateway, Severity::Green, "TR-069 远程管理指向运营商")
                        .what("路由器/光猫的 TR-069（运营商远程管理）地址看起来是运营商自己的服务器，属正常。")
                        .evidence(format!("ACS 地址：{acs}"))
                        .evidences(cfg.tr069_conn_req_port.map(|p| format!("连接请求端口：{p}"))),
                    verified,
                ));
            } else {
                out.push(finish(
                    Finding::new("RT-TR069", Module::Gateway, Severity::Red, "TR-069 远程管理指向了陌生的公网地址")
                        .strength(Strength::Strong)
                        .what(format!("TR-069 的管理服务器(ACS)地址是 {acs}，既不是运营商内网、也不是已知的运营商域名。"))
                        .risk("TR-069 能远程改路由器配置、升级固件。ACS 指向陌生公网地址意味着有人可能在远程完全控制你的网关，是非常严重的信号。")
                        .fix("立即联系运营商确认该地址；如非运营商下发，应恢复光猫出厂设置并修改管理密码。")
                        .evidence(format!("ACS 地址：{acs}"))
                        .evidences(cfg.tr069_conn_req_port.map(|p| format!("连接请求端口：{p}"))),
                    verified,
                ));
            }
        }
    }

    // ---- RT-WPS ----
    if let Some(wps) = cfg.wps_enabled {
        if wps {
            out.push(finish(
                Finding::new("RT-WPS", Module::Gateway, Severity::Yellow, "WiFi 开启了 WPS 一键连接")
                    .what("WPS（尤其是 PIN 码方式）存在已知弱点，可能被人在 WiFi 覆盖范围内暴力破解出密码。")
                    .fix("在路由器 WiFi 设置里关闭 WPS。")
                    .evidence("路由器报告 WPS：开"),
                verified,
            ));
        } else {
            out.push(finish(
                Finding::new(
                    "RT-WPS",
                    Module::Gateway,
                    Severity::Green,
                    "WiFi 未开启 WPS",
                )
                .what("路由器没有开启 WPS 一键连接。"),
                verified,
            ));
        }
    }

    // ---- RT-IPV6FW ----
    if let Some(fw) = cfg.ipv6_firewall {
        if !fw {
            out.push(finish(
                Finding::new(
                    "RT-IPV6FW",
                    Module::Gateway,
                    Severity::Yellow,
                    "路由器的 IPv6 防火墙是关闭的",
                )
                .what("关闭 IPv6 入站防火墙后，家里每台有公网 IPv6 的设备都可能被互联网直接访问。")
                .fix("登录路由器，开启“IPv6 防火墙/入站过滤”。")
                .evidence("路由器报告 IPv6 防火墙：关"),
                verified,
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::model::{PortForward, RemoteMgmt};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sev(out: &[Finding], rule: &str) -> Option<Severity> {
        out.iter().find(|f| f.rule_id == rule).map(|f| f.severity)
    }

    #[test]
    fn dns_classification() {
        let gw = Some(ip("192.168.1.1"));
        // 陌生公网 DNS → 黄
        let cfg = RouterConfig {
            wan_dns: Some(vec![ip("8.8.8.8")]),
            lan_dhcp_dns: Some(vec![ip("45.33.21.9")]),
            ..Default::default()
        };
        let out = evaluate(&cfg, gw, Some(false), false);
        // wan 是已知公共 → 绿；lan 陌生公网 → 黄
        assert!(out.iter().filter(|f| f.rule_id == "RT-DNS").count() == 2);
        assert!(out
            .iter()
            .any(|f| f.rule_id == "RT-DNS" && f.severity == Severity::Yellow));
        // 未验证标注
        assert!(out
            .iter()
            .any(|f| f.evidence.iter().any(|e| e.contains("尚未在真机上验证"))));
    }

    #[test]
    fn private_non_router_dns_is_yellow() {
        let gw = Some(ip("192.168.1.1"));
        let cfg = RouterConfig {
            wan_dns: Some(vec![ip("192.168.1.250")]),
            ..Default::default()
        };
        let out = evaluate(&cfg, gw, Some(false), true);
        assert_eq!(sev(&out, "RT-DNS"), Some(Severity::Yellow));
    }

    #[test]
    fn tr069_acs_public_is_red() {
        let cfg = RouterConfig {
            tr069_enabled: Some(true),
            tr069_acs_url: Some("http://45.33.21.9:7547/acs".into()),
            ..Default::default()
        };
        let out = evaluate(&cfg, None, None, true);
        assert_eq!(sev(&out, "RT-TR069"), Some(Severity::Red));

        let cfg2 = RouterConfig {
            tr069_enabled: Some(true),
            tr069_acs_url: Some("http://10.10.0.1:7547/acs".into()),
            ..Default::default()
        };
        assert_eq!(
            sev(&evaluate(&cfg2, None, None, true), "RT-TR069"),
            Some(Severity::Green)
        );

        let cfg3 = RouterConfig {
            tr069_enabled: Some(true),
            tr069_acs_url: Some("http://acs.sc.chinatelecom.com.cn:7547/".into()),
            ..Default::default()
        };
        assert_eq!(
            sev(&evaluate(&cfg3, None, None, true), "RT-TR069"),
            Some(Severity::Green)
        );
    }

    #[test]
    fn remote_mgmt_red_when_public() {
        let cfg = RouterConfig {
            remote_mgmt: Some(RemoteMgmt {
                web: Some(true),
                ssh: Some(false),
                telnet: None,
            }),
            ..Default::default()
        };
        assert_eq!(
            sev(&evaluate(&cfg, None, Some(true), true), "RT-WANMGMT"),
            Some(Severity::Red)
        );
        assert_eq!(
            sev(&evaluate(&cfg, None, Some(false), true), "RT-WANMGMT"),
            Some(Severity::Yellow)
        );
    }

    #[test]
    fn dmz_and_forwards_and_wps() {
        let cfg = RouterConfig {
            dmz_host: Some(Some("192.168.1.33".into())),
            wps_enabled: Some(true),
            port_forwards: Some(vec![PortForward {
                name: Some("cam".into()),
                proto: Some("TCP".into()),
                external_port: Some("8554".into()),
                internal_client: Some("192.168.1.20".into()),
                internal_port: Some("554".into()),
                enabled: Some(true),
            }]),
            ..Default::default()
        };
        let out = evaluate(&cfg, None, None, true);
        assert_eq!(sev(&out, "RT-DMZ"), Some(Severity::Yellow));
        assert_eq!(sev(&out, "RT-WPS"), Some(Severity::Yellow));
        assert_eq!(sev(&out, "RT-FWD"), Some(Severity::Yellow));
    }

    #[test]
    fn acs_host_parsing() {
        assert_eq!(acs_host("http://1.2.3.4:7547/acs"), "1.2.3.4");
        assert_eq!(acs_host("https://a.b.cn/x?y=1"), "a.b.cn");
        assert_eq!(acs_host("http://[2001:db8::1]:7547/"), "2001:db8::1");
    }
}

//! 一键修复：修复项的数据模型与“修复计划”（由体检报告推导出可修复的项）。
//!
//! 产品原则（不可违反）：
//! - 只修复计划里列出的项，逐项由用户确认；修复前把“会改什么、可能有什么副作用”讲清楚；
//! - 只对用户自己的网关/本机操作；
//! - 找不到可信公开实现的路由器写操作一律标为“不支持”，界面回退到手动教程，绝不臆造协议。

use crate::model::{Finding, Report, Severity};
use crate::router::adapter::Fingerprint;
use crate::router::model::PortForward;
use crate::router::AdapterId;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 可信公共 DNS（阿里、腾讯 DNSPod）。
pub const TRUSTED_DNS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];

pub fn trusted_dns() -> Vec<IpAddr> {
    TRUSTED_DNS.iter().filter_map(|s| s.parse().ok()).collect()
}

/// 本机 DNS 修复的目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTarget {
    /// 改回自动获取（DHCP，由路由器分配）。
    Automatic,
    /// 改为可信公共 DNS（223.5.5.5 / 119.29.29.29）。
    Trusted,
}

/// 修复动作的种类。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FixKind {
    /// 本机 DNS 改回自动获取，或改为可信公共 DNS。
    LocalDnsReset {
        target: DnsTarget,
    },
    RouterDisableUpnp,
    RouterDisableWps,
    /// 路由器 WAN 口 DNS 改为给定的可信 DNS。
    RouterSetDns {
        servers: Vec<IpAddr>,
    },
    /// 删除一条端口转发规则（规则内容来自登录读取）。
    RouterDeletePortForward {
        rule: PortForward,
    },
    RouterDisableDmz,
    RouterDisableRemoteMgmt,
    RouterChangeAdminPassword,
}

impl FixKind {
    pub fn is_router(&self) -> bool {
        !matches!(self, FixKind::LocalDnsReset { .. })
    }
}

/// 执行修复需要的条件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    /// 需要本机管理员权限（修改本机网络设置）。
    Admin,
    /// 需要路由器管理账号密码。
    RouterLogin,
    None,
}

/// 一个可以（或理论上可以）一键修复的项。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FixAction {
    /// 稳定的标识，例如 `local-dns-auto`、`router-upnp-off`。
    pub id: String,
    pub kind: FixKind,
    pub title: String,
    /// 会改什么（人话）。
    pub changes: Vec<String>,
    /// 可能的副作用（人话）。
    pub side_effects: Vec<String>,
    pub requires: Requirement,
    /// 是否已在真机上验证过。为 `false` 时界面/命令行要求用户再确认一次。
    pub verified_on_real_device: bool,
    /// 当前设备是否支持自动修复。`false` 时界面回退到手动教程。
    #[serde(default = "yes")]
    pub supported: bool,
    /// 不支持的原因（人话）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    /// 这项修复针对的规则编号（修复后只复查这些规则）。
    #[serde(default)]
    pub rule_ids: Vec<String>,
}

fn yes() -> bool {
    true
}

/// 未在真机验证的修复需要的第二次确认文字。
pub const UNVERIFIED_ROUTER_NOTE: &str =
    "此型号的自动修复尚未在真机验证，可能导致断网；已自动备份，可回滚";
pub const UNVERIFIED_LOCAL_NOTE: &str =
    "本机 DNS 自动修复尚未在你的系统上实测验证，可能导致断网；已自动备份，修改后会立即自检，失败会自动还原";

impl FixAction {
    /// 修复后需要复查、并做前后对比的规则：本机 DNS 一改，DNS-001～004 都可能变化。
    pub fn recheck_rules(&self) -> Vec<String> {
        let mut v = self.rule_ids.clone();
        let extra: &[&str] = match self.kind {
            FixKind::LocalDnsReset { .. } => &["DNS-001", "DNS-002", "DNS-003", "DNS-004"],
            FixKind::RouterSetDns { .. } => &["RT-DNS"],
            FixKind::RouterDisableUpnp => &["RT-UPNP"],
            _ => &[],
        };
        for r in extra {
            if !v.iter().any(|x| x == r) {
                v.push(r.to_string());
            }
        }
        v
    }

    pub fn unverified_note(&self) -> Option<&'static str> {
        if self.verified_on_real_device {
            None
        } else if self.kind.is_router() {
            Some(UNVERIFIED_ROUTER_NOTE)
        } else {
            Some(UNVERIFIED_LOCAL_NOTE)
        }
    }
}

fn is_problem(f: &Finding) -> bool {
    matches!(f.severity, Severity::Yellow | Severity::Red)
}

fn find<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == rule && is_problem(f))
        .collect()
}

/// 由报告中的网关设备识别路由器适配器（与登录检测相同的指纹规则）。
pub fn router_adapter(report: &Report) -> Option<AdapterId> {
    let gw = report.devices.iter().find(|d| d.is_gateway)?;
    let fp = Fingerprint::from_device(gw, None);
    crate::router::select(&fp).map(|(id, _)| id)
}

/// 生成修复计划：返回所有候选修复项（含不支持的项，`supported == false`，附原因）。
/// 纯函数，不访问网络，不改任何东西。
pub fn plan(report: &Report) -> Vec<FixAction> {
    let mut out = vec![];
    let gw = report.network.gateway_ip;
    let servers: Vec<IpAddr> = report
        .network
        .dns_servers
        .iter()
        .copied()
        .filter(|ip| !ip.to_string().starts_with("fe80"))
        .collect();
    let dns_from_router = gw.map(|g| servers.contains(&g)).unwrap_or(false);
    let list = if servers.is_empty() {
        "（未读到）".to_string()
    } else {
        servers
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join("、")
    };
    let adapter = router_adapter(report);

    // ---- 本机 DNS ----
    if !find(report, "DNS-001").is_empty() {
        out.push(local_dns_action(
            DnsTarget::Automatic,
            &list,
            vec!["DNS-001".into()],
        ));
    }
    let hijack: Vec<String> = ["DNS-002", "DNS-004"]
        .iter()
        .filter(|r| !find(report, r).is_empty())
        .map(|r| r.to_string())
        .collect();
    if !hijack.is_empty() {
        if dns_from_router {
            // 本机 DNS 就是路由器：问题出在路由器的上游 DNS，修复属于路由器。
            let mut a = router_action(
                adapter,
                FixKind::RouterSetDns {
                    servers: trusted_dns(),
                },
                hijack.clone(),
            );
            a.changes.push(
                "说明：本机的 DNS 来自路由器，问题出在路由器（或运营商）的上游 DNS，所以要在路由器上修复。"
                    .into(),
            );
            out.push(a);
        } else {
            out.push(local_dns_action(DnsTarget::Trusted, &list, hijack));
        }
    }

    // ---- 路由器 ----
    if !find(report, "UPNP-001").is_empty() {
        let mut rules = vec!["UPNP-001".to_string()];
        if report.findings.iter().any(|f| f.rule_id == "RT-UPNP") {
            rules.push("RT-UPNP".into());
        }
        out.push(router_action(adapter, FixKind::RouterDisableUpnp, rules));
    }
    if !find(report, "RT-WPS").is_empty() {
        out.push(router_action(
            adapter,
            FixKind::RouterDisableWps,
            vec!["RT-WPS".into()],
        ));
    }
    if !find(report, "RT-DNS").is_empty()
        && !out
            .iter()
            .any(|a| matches!(a.kind, FixKind::RouterSetDns { .. }))
    {
        out.push(router_action(
            adapter,
            FixKind::RouterSetDns {
                servers: trusted_dns(),
            },
            vec!["RT-DNS".into()],
        ));
    }
    for f in find(report, "RT-FWD") {
        for line in &f.evidence {
            if let Some(rule) = parse_forward_line(line) {
                out.push(router_action(
                    adapter,
                    FixKind::RouterDeletePortForward { rule },
                    vec!["RT-FWD".into()],
                ));
            }
        }
    }
    if !find(report, "RT-DMZ").is_empty() {
        out.push(router_action(
            adapter,
            FixKind::RouterDisableDmz,
            vec!["RT-DMZ".into()],
        ));
    }
    if !find(report, "RT-WANMGMT").is_empty() {
        out.push(router_action(
            adapter,
            FixKind::RouterDisableRemoteMgmt,
            vec!["RT-WANMGMT".into()],
        ));
    }
    if !find(report, "RT-PW").is_empty() {
        out.push(router_action(
            adapter,
            FixKind::RouterChangeAdminPassword,
            vec!["RT-PW".into()],
        ));
    }
    out
}

/// 把“支持的”修复项挂到对应的结论上（`Finding::fix_action`），供界面显示「一键修复」按钮。
/// 不支持的项不挂（界面回退到手动教程）。
pub fn annotate(report: &mut Report) {
    let actions = plan(report);
    for f in report.findings.iter_mut() {
        if !is_problem(f) || f.fix_action.is_some() {
            continue;
        }
        if let Some(a) = actions
            .iter()
            .find(|a| a.supported && a.rule_ids.iter().any(|r| r == &f.rule_id))
        {
            f.fix_action = Some(a.clone());
        }
    }
}

fn local_dns_action(target: DnsTarget, current: &str, rule_ids: Vec<String>) -> FixAction {
    let (id, title, change) = match target {
        DnsTarget::Automatic => (
            "local-dns-auto",
            "把本机 DNS 改回“自动获取”",
            format!("本机当前网卡的 DNS：{current} → 自动获取（由路由器通过 DHCP 分配）"),
        ),
        DnsTarget::Trusted => (
            "local-dns-trusted",
            "把本机 DNS 改为可信的公共 DNS",
            format!(
                "本机当前网卡的 DNS：{current} → {}（阿里公共 DNS、腾讯 DNSPod）",
                TRUSTED_DNS.join("、")
            ),
        ),
    };
    let mut side = vec![
        "只修改这台电脑的设置，不影响家里其他设备。".to_string(),
        "修改时网络可能中断几秒钟。".to_string(),
    ];
    match target {
        DnsTarget::Automatic => side.push(
            "如果那台局域网 DNS 是你自己搭的广告过滤（如 Pi-hole、AdGuard Home），修复后本机将不再经过它过滤。"
                .into(),
        ),
        DnsTarget::Trusted => {
            side.push("公司/学校内网里只有内部 DNS 才能解析的网址可能打不开（换回家庭网络不受影响）。".into());
            side.push("带着笔记本去别的网络时也会使用这两个 DNS。".into());
        }
    }
    FixAction {
        id: id.into(),
        kind: FixKind::LocalDnsReset { target },
        title: title.into(),
        changes: vec![change],
        side_effects: side,
        requires: Requirement::Admin,
        verified_on_real_device: false,
        supported: true,
        unsupported_reason: None,
        rule_ids,
    }
}

fn short_hash(s: &str) -> String {
    crate::util::sha256_hex(s.as_bytes())[..8].to_string()
}

fn router_action(adapter: Option<AdapterId>, kind: FixKind, rule_ids: Vec<String>) -> FixAction {
    let (id, title, changes, side): (String, &str, Vec<String>, Vec<&str>) = match &kind {
        FixKind::RouterDisableUpnp => (
            "router-upnp-off".into(),
            "关闭路由器的 UPnP 自动端口映射",
            vec!["路由器设置“UPnP”：开 → 关".into()],
            vec![
                "关闭 UPnP 后，部分游戏机联机可能受影响（NAT 类型变严格）。",
                "远程查看摄像头/NAS 的手机 App、P2P 下载可能变慢或连不上；需要时可在路由器里为它单独添加端口转发。",
            ],
        ),
        FixKind::RouterDisableWps => (
            "router-wps-off".into(),
            "关闭 WiFi 的 WPS 一键连接",
            vec!["路由器 WiFi 设置“WPS”：开 → 关".into()],
            vec!["关闭后不能再用路由器上的 WPS 按钮一键连接新设备，需要输入 WiFi 密码。"],
        ),
        FixKind::RouterSetDns { servers } => (
            "router-dns".into(),
            "把路由器的 DNS 改为可信的公共 DNS",
            vec![format!(
                "路由器上网（WAN）设置里的 DNS → {}",
                servers
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join("、")
            )],
            vec![
                "路由器可能需要重新连接，全家网络中断几十秒。",
                "个别运营商专属服务（如 IPTV、宽带测速页）可能依赖运营商 DNS。",
            ],
        ),
        FixKind::RouterDeletePortForward { rule } => (
            format!("router-pf-{}", short_hash(&forward_key(rule))),
            "删除一条端口转发规则",
            vec![format!("删除端口转发：{}", describe_forward(rule))],
            vec!["依赖这条规则的远程访问/联机功能将无法再从外网访问。"],
        ),
        FixKind::RouterDisableDmz => (
            "router-dmz-off".into(),
            "关闭路由器的 DMZ 主机",
            vec!["路由器“DMZ 主机”：开 → 关".into()],
            vec!["原来放在 DMZ 的设备（如游戏机）联机时 NAT 类型可能变严格。"],
        ),
        FixKind::RouterDisableRemoteMgmt => (
            "router-remote-off".into(),
            "关闭路由器的外网远程管理",
            vec!["路由器“远程管理/外网访问管理页面”：开 → 关".into()],
            vec!["你将无法从家以外的网络（公司、手机流量）打开路由器管理页面；在家里管理不受影响。"],
        ),
        FixKind::RouterChangeAdminPassword => (
            "router-admin-pw".into(),
            "把路由器管理密码改成强密码",
            vec!["路由器管理密码：公开的默认密码 → 本软件生成的强随机密码（或你指定的密码）".into()],
            vec![
                "新密码只显示一次，请立即保存到密码管理器；本软件不会保存它。",
                "已登录的管理页面和手机 App 需要用新密码重新登录。",
            ],
        ),
        FixKind::LocalDnsReset { .. } => unreachable!("本机修复不走这里"),
    };
    let (supported, reason) = match crate::remedy::router_fix::support(adapter, &kind) {
        Ok(()) => (true, None),
        Err(r) => (false, Some(r)),
    };
    FixAction {
        id,
        kind,
        title: title.into(),
        changes,
        side_effects: side.into_iter().map(String::from).collect(),
        requires: Requirement::RouterLogin,
        verified_on_real_device: false,
        supported,
        unsupported_reason: reason,
        rule_ids,
    }
}

fn forward_key(r: &PortForward) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        r.proto.clone().unwrap_or_default(),
        r.external_port.clone().unwrap_or_default(),
        r.internal_client.clone().unwrap_or_default(),
        r.internal_port.clone().unwrap_or_default(),
        r.name.clone().unwrap_or_default()
    )
}

fn describe_forward(r: &PortForward) -> String {
    format!(
        "{} 外网端口 {} → {}:{}{}",
        r.proto.clone().unwrap_or_default(),
        r.external_port.clone().unwrap_or_default(),
        r.internal_client.clone().unwrap_or_default(),
        r.internal_port.clone().unwrap_or_default(),
        r.name
            .as_deref()
            .filter(|n| !n.is_empty())
            .map(|n| format!("（{n}）"))
            .unwrap_or_default()
    )
}

/// 解析 RT-FWD 证据行（格式见 `router::rules`：`{proto} {ext}→{client}:{port}（{name}）`）。
///
/// 证据行里的每个字段都由路由器返回（不可信）。字段里如果含有分隔符，一行文字可以有多种拆法，
/// 恶意设备可以借此让“删除端口转发”指向另一条规则。所以只接受能唯一拆分的行：
/// 协议/外网端口/内网地址/内网端口里不能有空格、`→`、`（`、`）`、`:`，名称里不能有全角括号，
/// 任何字段都不能有控制字符；拆不唯一的行不生成自动修复项（仍会显示在报告里，可手动处理）。
fn parse_forward_line(line: &str) -> Option<PortForward> {
    if line.chars().any(|c| c.is_control()) {
        return None;
    }
    let (proto, rest) = line.split_once(' ')?;
    let (ext, rest) = rest.split_once('→')?;
    let (client_port, name) = match rest.split_once('（') {
        Some((cp, n)) => (cp, n.strip_suffix('）')?),
        None => (rest, ""),
    };
    let (client, port) = client_port.split_once(':')?;
    let field_ok = |s: &str| {
        !s.chars()
            .any(|c| matches!(c, ' ' | '→' | '（' | '）' | ':'))
    };
    if ![proto, ext, client, port].into_iter().all(field_ok) || name.contains(['（', '）']) {
        return None;
    }
    let opt = |s: &str| {
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    };
    Some(PortForward {
        name: opt(name),
        proto: opt(proto),
        external_port: opt(ext),
        internal_client: opt(client),
        internal_port: opt(port),
        enabled: Some(true),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::{Device, DeviceKind, Module, NetworkSummary};

    pub fn report(dns: &[&str], findings: Vec<Finding>, gw_clue: &str) -> Report {
        let mut gw = Device::new("192.168.1.1".parse().unwrap());
        gw.is_gateway = true;
        gw.kind = DeviceKind::Router;
        gw.clues.push(gw_clue.into());
        Report {
            tool_version: "t".into(),
            started_at: String::new(),
            finished_at: String::new(),
            duration_secs: 0.0,
            deep_scan: false,
            score: 50,
            network: NetworkSummary {
                interface: "eth0".into(),
                local_ip: Some("192.168.1.10".parse().unwrap()),
                local_mac: None,
                subnet: Some("192.168.1.0/24".into()),
                gateway_ip: Some("192.168.1.1".parse().unwrap()),
                gateway_mac: Some("00:e0:4c:00:00:01".into()),
                dns_servers: dns.iter().map(|s| s.parse().unwrap()).collect(),
                has_global_ipv6: false,
                wan_ip: None,
                cgnat: None,
            },
            devices: vec![gw],
            findings,
            netlog: vec![],
            out_of_scope: vec![],
        }
    }

    pub fn f(rule: &str, sev: Severity) -> Finding {
        Finding::new(rule, Module::Gateway, sev, "t")
    }

    #[test]
    fn lan_dns_offers_local_automatic() {
        let r = report(
            &["192.168.1.53"],
            vec![f("DNS-001", Severity::Yellow)],
            "miwifi",
        );
        let p = plan(&r);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].id, "local-dns-auto");
        assert_eq!(
            p[0].kind,
            FixKind::LocalDnsReset {
                target: DnsTarget::Automatic
            }
        );
        assert!(p[0].supported);
        assert_eq!(p[0].requires, Requirement::Admin);
        assert!(p[0].changes[0].contains("192.168.1.53"));
        assert!(p[0].unverified_note().is_some());
    }

    #[test]
    fn green_findings_offer_nothing() {
        let r = report(
            &["192.168.1.1"],
            vec![
                f("DNS-001", Severity::Green),
                f("DNS-002", Severity::Green),
                f("RT-WPS", Severity::Green),
            ],
            "miwifi",
        );
        assert!(plan(&r).is_empty());
    }

    #[test]
    fn hijack_with_static_dns_offers_trusted_local() {
        let r = report(
            &["45.77.0.1"],
            vec![f("DNS-002", Severity::Yellow), f("DNS-004", Severity::Red)],
            "miwifi",
        );
        let p = plan(&r);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].id, "local-dns-trusted");
        assert_eq!(p[0].rule_ids, vec!["DNS-002", "DNS-004"]);
        assert!(p[0].changes[0].contains("223.5.5.5"));
    }

    #[test]
    fn hijack_with_router_dns_belongs_to_router() {
        let r = report(
            &["192.168.1.1"],
            vec![f("DNS-002", Severity::Yellow)],
            "miwifi xiaomi",
        );
        let p = plan(&r);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].id, "router-dns");
        assert!(p[0].changes.iter().any(|c| c.contains("来自路由器")));
        // 小米参考实现没有写 DNS 的接口 → 不支持，回退教程。
        assert!(!p[0].supported);
        assert!(p[0].unsupported_reason.as_deref().unwrap().contains("教程"));
    }

    #[test]
    fn router_findings_map_to_kinds_and_are_unsupported_for_known_brands() {
        let mut fwd = f("RT-FWD", Severity::Yellow);
        fwd.evidence
            .push("TCP 8080→192.168.1.20:80（camera）".to_string());
        fwd.evidence
            .push("UDP 3074→192.168.1.30:3074（）".to_string());
        for clue in ["miwifi xiaomi", "tplogin tp-link", "huawei echolife", ""] {
            let r = report(
                &["192.168.1.1"],
                vec![
                    f("UPNP-001", Severity::Yellow),
                    f("RT-WPS", Severity::Yellow),
                    f("RT-DNS", Severity::Yellow),
                    fwd.clone(),
                    f("RT-DMZ", Severity::Yellow),
                    f("RT-WANMGMT", Severity::Red),
                    f("RT-PW", Severity::Yellow),
                ],
                clue,
            );
            let p = plan(&r);
            let ids: Vec<&str> = p.iter().map(|a| a.id.as_str()).collect();
            assert!(ids.contains(&"router-upnp-off"));
            assert!(ids.contains(&"router-wps-off"));
            assert!(ids.contains(&"router-dns"));
            assert!(ids.contains(&"router-dmz-off"));
            assert!(ids.contains(&"router-remote-off"));
            assert!(ids.contains(&"router-admin-pw"));
            assert_eq!(
                ids.iter().filter(|i| i.starts_with("router-pf-")).count(),
                2
            );
            for a in &p {
                assert_eq!(a.requires, Requirement::RouterLogin);
                assert!(!a.verified_on_real_device);
                assert!(!a.supported, "{clue}: {} 不应被标为支持", a.id);
                assert!(a.unsupported_reason.is_some());
            }
            let upnp = p.iter().find(|a| a.id == "router-upnp-off").unwrap();
            assert!(upnp.side_effects.iter().any(|s| s.contains("游戏机联机")));
        }
    }

    #[test]
    fn forward_line_parsing() {
        let r = parse_forward_line("TCP 8080→192.168.1.20:80（camera）").unwrap();
        assert_eq!(r.proto.as_deref(), Some("TCP"));
        assert_eq!(r.external_port.as_deref(), Some("8080"));
        assert_eq!(r.internal_client.as_deref(), Some("192.168.1.20"));
        assert_eq!(r.internal_port.as_deref(), Some("80"));
        assert_eq!(r.name.as_deref(), Some("camera"));
        assert!(parse_forward_line("garbage").is_none());
        assert_eq!(
            parse_forward_line("UDP 1000-2000→192.168.1.5:1000-2000（）")
                .unwrap()
                .name,
            None
        );
    }

    #[test]
    fn ambiguous_forward_lines_are_not_planned() {
        // 模糊测试发现：设备返回的协议字段带空格（"TCP 80"）时，证据行会被拆成另一条规则，
        // 自动修复就会去删一条设备上并不存在（或别的）规则。
        for line in [
            "TCP 80 1→192.168.1.2:80（x）",
            "TCP 1→2→192.168.1.2:80（x）",
            "TCP 80→192.168.1.2:80:90（x）",
            "TCP 80→::1:80（x）",
            "TCP 80→192.168.1.2（y:80（x）",
            "TCP 80→192.168.1.2:80（a（b）",
            "TCP 80→192.168.1.2:80（a））",
            "TCP\u{1} 80→192.168.1.2:80（a）",
        ] {
            assert!(parse_forward_line(line).is_none(), "{line}");
        }
    }

    proptest::proptest! {
        /// 任意（设备可控的）字段经 rules 生成证据行后，只要能被解析，解析结果就必须与原规则一致。
        #[test]
        fn forward_line_roundtrip_never_misleads(
            proto in "[ A-Z:→（）\u{1}]{0,4}",
            ext in "[ 0-9:→（）-]{0,4}",
            client in "[ 0-9.:→（）a-f]{0,6}",
            port in "[ 0-9:→（）]{0,4}",
            name in "[ a-z:→（）]{0,4}",
        ) {
            let line = format!("{proto} {ext}→{client}:{port}（{name}）");
            if let Some(r) = parse_forward_line(&line) {
                let n = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_string());
                proptest::prop_assert_eq!(r.proto, n(&proto));
                proptest::prop_assert_eq!(r.external_port, n(&ext));
                proptest::prop_assert_eq!(r.internal_client, n(&client));
                proptest::prop_assert_eq!(r.internal_port, n(&port));
                proptest::prop_assert_eq!(r.name, n(&name));
            }
        }
    }

    #[test]
    fn annotate_attaches_only_supported() {
        let mut r = report(
            &["192.168.1.53"],
            vec![
                f("DNS-001", Severity::Yellow),
                f("RT-WPS", Severity::Yellow),
            ],
            "miwifi",
        );
        annotate(&mut r);
        let dns = r.findings.iter().find(|x| x.rule_id == "DNS-001").unwrap();
        assert_eq!(dns.fix_action.as_ref().unwrap().id, "local-dns-auto");
        let wps = r.findings.iter().find(|x| x.rule_id == "RT-WPS").unwrap();
        assert!(wps.fix_action.is_none());
        // JSON 往返：fix_action 可选字段向后兼容
        let j = serde_json::to_string(&r).unwrap();
        let back: Report = serde_json::from_str(&j).unwrap();
        assert!(back.findings[0].fix_action.is_some() || back.findings[1].fix_action.is_some());
        let plain = serde_json::to_string(&f("X", Severity::Green)).unwrap();
        assert!(!plain.contains("fix_action"));
    }
}

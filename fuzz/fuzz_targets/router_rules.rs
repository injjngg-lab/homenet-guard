//! 登录后读到的路由器配置（全部由设备控制）→ RT-* 规则 → 一键修复计划。
//! 不变量：修复计划里“删除端口转发”的规则必须与设备上的某条规则一一对应（不能被设备构造的
//! 名称/字段误导去删别的规则）。
#![no_main]
use arbitrary::Arbitrary;
use hng_engine::router::model::{PortForward, RouterConfig};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Fwd {
    name: Option<String>,
    proto: Option<String>,
    ext: Option<String>,
    client: Option<String>,
    port: Option<String>,
}

#[derive(Arbitrary, Debug)]
struct In {
    fwds: Vec<Fwd>,
    model: Option<String>,
    firmware: Option<String>,
    acs: Option<String>,
    admins: Option<Vec<String>>,
    dmz: Option<Option<String>>,
    json: String,
}

fuzz_target!(|i: In| {
    let mut cfg = RouterConfig {
        model: i.model,
        firmware: i.firmware,
        tr069_acs_url: i.acs,
        tr069_enabled: Some(true),
        admin_accounts: i.admins,
        dmz_host: i.dmz,
        port_forwards: Some(
            i.fwds
                .into_iter()
                .map(|f| PortForward {
                    name: f.name,
                    proto: f.proto,
                    external_port: f.ext,
                    internal_client: f.client,
                    internal_port: f.port,
                    enabled: Some(true),
                })
                .collect(),
        ),
        ..Default::default()
    };
    if let Ok(c) = serde_json::from_str::<RouterConfig>(&i.json) {
        let _ = hng_engine::router::rules::evaluate(&c, None, Some(true), false);
    }
    let findings = hng_engine::router::rules::evaluate(
        &cfg,
        Some("192.168.1.1".parse().unwrap()),
        Some(true),
        false,
    );
    let report = hng_engine::model::Report {
        tool_version: "t".into(),
        started_at: String::new(),
        finished_at: String::new(),
        duration_secs: 0.0,
        deep_scan: false,
        score: 0,
        network: hng_engine::model::NetworkSummary {
            interface: String::new(),
            local_ip: None,
            local_mac: None,
            subnet: None,
            gateway_ip: Some("192.168.1.1".parse().unwrap()),
            gateway_mac: None,
            dns_servers: vec![],
            has_global_ipv6: false,
            wan_ip: None,
            cgnat: None,
        },
        devices: vec![],
        findings,
        netlog: vec![],
        out_of_scope: vec![],
    };
    let plan = hng_engine::remedy::actions::plan(&report);
    let fwds = cfg.port_forwards.take().unwrap_or_default();
    for a in &plan {
        if let hng_engine::remedy::actions::FixKind::RouterDeletePortForward { rule } = &a.kind {
            let norm = |s: &Option<String>| {
                s.as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            };
            assert!(
                fwds.iter().any(|f| norm(&f.proto) == rule.proto
                    && norm(&f.external_port) == rule.external_port
                    && norm(&f.internal_client) == rule.internal_client
                    && norm(&f.internal_port) == rule.internal_port
                    && norm(&f.name) == rule.name),
                "修复计划里的规则 {rule:?} 不对应设备上的任何规则：{fwds:?}"
            );
        }
    }
    let _ = hng_engine::report::to_html(&report);
});

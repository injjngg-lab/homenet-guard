//! 报告 HTML：任何设备可控字符串都不能逃出转义（不能出现 `<script`、属性截断等）。
//!
//! 做法：同一个报告结构，一次填入模糊字符串，一次全部填 "x"。转义正确时两份 HTML 里
//! `< > " '` 的个数必须完全相同——多出来的任何一个都意味着设备字符串改变了文档结构。
#![no_main]
use hng_engine::model::*;
use libfuzzer_sys::fuzz_target;

fn build(next: &mut dyn FnMut() -> String) -> Report {
    let mut d = Device::new("192.168.1.9".parse().unwrap());
    d.mac = Some(next());
    d.vendor = Some(next());
    d.model = Some(next());
    d.hostnames = vec![next(), next()];
    d.clues = vec![next()];
    d.open_ports.push(OpenPort {
        port: 80,
        proto: "tcp".into(),
        service: next(),
        banner: Some(next()),
        tags: vec![next()],
        detail: Some(next()),
    });
    let f = Finding::new("X-1", Module::Exposure, Severity::Red, next())
        .what(next())
        .risk(next())
        .fix(next())
        .evidence(next());
    Report {
        tool_version: next(),
        started_at: next(),
        finished_at: next(),
        duration_secs: 1.0,
        deep_scan: false,
        score: 50,
        network: NetworkSummary {
            interface: next(),
            local_ip: None,
            local_mac: Some(next()),
            subnet: Some(next()),
            gateway_ip: None,
            gateway_mac: Some(next()),
            dns_servers: vec![],
            has_global_ipv6: false,
            wan_ip: None,
            cgnat: None,
        },
        devices: vec![d],
        findings: vec![f],
        netlog: vec![NetLogEntry {
            time: next(),
            destination: next(),
            purpose: next(),
            bytes_sent: 0,
            bytes_received: 0,
        }],
        out_of_scope: vec![next()],
    }
}

fn counts(h: &str) -> [usize; 4] {
    ['<', '>', '"', '\''].map(|c| h.matches(c).count())
}

fuzz_target!(|strings: Vec<String>| {
    if strings.is_empty() {
        return;
    }
    // 前缀 "x" 保证字符串非空（与基线走相同的分支）。
    let mut it = strings.iter().map(|s| format!("x{s}")).cycle();
    let hostile = hng_engine::report::to_html(&build(&mut || it.next().unwrap()));
    let baseline = hng_engine::report::to_html(&build(&mut || "x".to_string()));
    assert_eq!(counts(&hostile), counts(&baseline));
    let lower = hostile.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    let _ = hng_engine::report::to_json(&build(&mut || "x".to_string()));
});

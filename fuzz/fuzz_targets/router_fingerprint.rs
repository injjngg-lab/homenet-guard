//! 设备线索（端口详情、横幅、主机名、UPnP 型号——全部由设备控制）→ 指纹/品牌识别/适配器选择/固件漏洞匹配。
#![no_main]
use arbitrary::Arbitrary;
use hng_engine::model::{Device, OpenPort};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct In {
    details: Vec<(u16, Option<String>, Option<String>)>,
    clues: Vec<String>,
    hostnames: Vec<String>,
    model: Option<String>,
    vendor: Option<String>,
    upnp: Option<String>,
}

fuzz_target!(|i: In| {
    let mut d = Device::new("192.168.1.1".parse().unwrap());
    d.is_gateway = true;
    for (port, detail, banner) in i.details.into_iter().take(16) {
        d.open_ports.push(OpenPort {
            port,
            proto: "tcp".into(),
            service: "http".into(),
            banner,
            tags: vec![],
            detail,
        });
    }
    d.clues = i.clues;
    for h in &i.hostnames {
        d.add_hostname(h);
    }
    d.model = i.model;
    d.vendor = i.vendor;
    let fp = hng_engine::router::adapter::Fingerprint::from_device(&d, i.upnp.as_deref());
    let _ = hng_engine::router::select(&fp);
    hng_engine::identify::identify(&mut d);
    let _ = hng_engine::exposure::evaluate_device(&d);
    let _ = hng_engine::fwvuln::gateway_finding(Some(&d), None, i.upnp.as_deref());
});

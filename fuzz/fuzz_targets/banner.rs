//! 端口服务探测：telnet IAC 处理、欢迎信息分类、Redis/memcached/RTSP/MQTT/ADB 应答分类。
#![no_main]
use hng_engine::model::OpenPort;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u16, u8, &[u8])| {
    let (port, which, raw) = input;
    let reply = hng_engine::fuzz_api::telnet_refuse(raw);
    assert!(reply.len() <= raw.len() + 2);
    let text = hng_engine::portscan::strip_telnet(raw);
    assert!(text.len() <= raw.len());
    let clean = hng_engine::util::clean_text(&text, 160);
    let mut op = OpenPort {
        port,
        proto: "tcp".into(),
        service: hng_engine::portscan::guess_service(port).into(),
        banner: Some(clean.clone()),
        tags: vec![],
        detail: None,
    };
    hng_engine::fuzz_api::classify_banner(&mut op, &clean, raw);
    let _ = hng_engine::portscan::looks_like_open_shell(&clean);
    hng_engine::fuzz_api::classify_probe_reply(which, &mut op, raw);
    if let Some(d) = &op.detail {
        assert!(!d.chars().any(|c| c.is_control()));
        assert!(d.chars().count() <= 101);
    }
    let _ = hng_engine::exposure::evaluate_device(&{
        let mut d = hng_engine::model::Device::new("192.168.1.20".parse().unwrap());
        d.open_ports.push(op);
        d
    });
});

//! 路由器适配器解析设备返回的 JSON/XML（小米、TP-Link、中兴）与字段解码。全部由设备控制。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u8, &[u8])| {
    let (which, body) = input;
    let (cfg, tok) = hng_engine::fuzz_api::router_response(which, body);
    if let Some(t) = tok {
        // 小米 token / TP-Link stok 会被拼进请求路径：绝不能含有能改写请求的字符。
        if which % 10 == 0 || which % 10 == 4 {
            assert!(t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b)));
            assert!(!t.is_empty() && t.len() <= 256);
        }
    }
    for s in [&cfg.model, &cfg.firmware, &cfg.wifi_security]
        .into_iter()
        .flatten()
    {
        assert!(s.chars().count() <= 121);
        assert!(!s.chars().any(|c| c.is_control()));
    }
    assert!(cfg.wan_dns.as_ref().map(|d| d.len()).unwrap_or(0) <= 11);
    let s = String::from_utf8_lossy(body);
    let _ = hng_engine::fuzz_api::tplink_url_unquote(&s);
    // 解析出的配置继续走规则评估，与真实流程一致。
    let _ = hng_engine::router::rules::evaluate(
        &cfg,
        Some("192.168.1.1".parse().unwrap()),
        None,
        false,
    );
});

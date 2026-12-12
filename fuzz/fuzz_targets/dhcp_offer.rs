//! DHCP OFFER 解析（恶意 DHCP 服务器检测）。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 让 xid 与报文一致，否则绝大部分输入会在第一步被丢弃。
    let xid = if data.len() >= 8 {
        u32::from_be_bytes([data[4], data[5], data[6], data[7]])
    } else {
        0
    };
    let from = "192.168.1.1".parse().unwrap();
    if let Some(o) = hng_engine::lanmitm::parse_offer(data, xid, from) {
        assert!(o.router.len() <= 64 && o.dns.len() <= 64);
    }
});

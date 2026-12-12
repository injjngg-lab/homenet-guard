//! UPnP 设备描述 / SOAP 应答中的 XML 标签提取、controlURL 查找。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    for tag in [
        "friendlyName",
        "modelName",
        "URLBase",
        "errorCode",
        "NewExternalIPAddress",
        "serviceType",
    ] {
        if let Some(v) = hng_engine::discovery::xml_tag(&s, tag) {
            assert!(!v.contains('\n') && !v.contains('\r'));
            assert!(v.chars().count() <= 121);
        }
    }
    let _ = hng_engine::fuzz_api::upnp_find_control(&s);
    let ip = "192.168.1.1".parse().unwrap();
    for line in s.lines().take(16) {
        if let Some((addr, _host, _path)) = hng_engine::discovery::parse_location(ip, line) {
            // LOCATION 只能指向回应者本身。
            assert_eq!(addr.ip(), std::net::IpAddr::V4(ip));
        }
    }
});

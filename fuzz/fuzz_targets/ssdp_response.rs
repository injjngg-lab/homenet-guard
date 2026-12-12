//! SSDP 回应（任何局域网设备都能发送）：合并进设备记录；LOCATION 只能指向回应者自己。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let src = "192.168.1.50".parse().unwrap();
    let mut packets: Vec<&[u8]> = vec![data; 2];
    packets.extend(data.split(|b| *b == 0).take(64));
    let info = hng_engine::fuzz_api::ssdp_responses(src, &packets);
    for l in [&info.locations, &info.servers, &info.sts] {
        assert!(l.len() <= hng_engine::fuzz_api::MAX_ITEMS_PER_DEVICE);
    }
    for loc in &info.locations {
        let (addr, _, _) =
            hng_engine::discovery::parse_location(src, loc).expect("只保留指向自己的 LOCATION");
        assert_eq!(addr.ip(), std::net::IpAddr::V4(src));
    }
});

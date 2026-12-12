//! mDNS 报文（任何局域网设备都能发送）：解析并合并进设备记录；条数必须有上限。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 同一个报文重复多次 + 把输入切成几段当作不同报文，模拟设备连续发包。
    let mut packets: Vec<&[u8]> = vec![data; 4];
    packets.extend(data.split(|b| *b == 0xA5).take(8));
    let (lens, asked) = hng_engine::fuzz_api::mdns_messages(&packets);
    for l in lens {
        assert!(l <= hng_engine::fuzz_api::MAX_ITEMS_PER_DEVICE);
    }
    assert!(asked <= 128);
    let _ = hng_engine::dnsmsg::parse_answer(data, "192.168.1.1:5353".parse().unwrap(), 0);
});

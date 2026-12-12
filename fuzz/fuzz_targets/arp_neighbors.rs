//! 系统邻居表（/proc/net/arp、Windows `arp -a`、macOS `arp -an`）的文本解析。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    for (ip, mac) in hng_engine::netinfo::parse_neighbors(&s) {
        assert!(!ip.is_multicast() && !ip.is_broadcast());
        assert_eq!(mac.len(), 17);
    }
});

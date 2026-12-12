//! NetBIOS 节点状态应答（UDP 137）。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(n) = hng_engine::discovery::parse_nbstat(data) {
        assert!(n.chars().count() <= 16);
    }
});

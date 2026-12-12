//! DNS 应答解析（DNS 劫持检测、DoH）。输入来自任意 DNS 服务器/中间人。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let from = "192.168.1.1:53".parse().unwrap();
    let _ = hng_engine::dnsmsg::parse_answer(data, from, 1);
});

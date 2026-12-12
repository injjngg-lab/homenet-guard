//! 802.11 信息元素（RSN / WPA / WPS）解析。输入来自附近任意 AP 的信标帧。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (bool, &[u8])| {
    let _ = hng_engine::wifi::parse_ies(input.1, input.0);
});

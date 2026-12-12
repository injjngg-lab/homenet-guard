//! nmcli 文本输出解析（SSID 由附近任意 AP 控制）。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let _ = hng_engine::wifi::parse_nmcli(&s);
});

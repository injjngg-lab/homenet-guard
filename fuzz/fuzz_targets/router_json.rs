//! 路由器适配器解析设备返回的字符串字段（TP-Link URL 解码等）。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let _ = hng_engine::fuzz_api::tplink_url_unquote(&s);
});

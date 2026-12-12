//! 路由器适配器的 Cookie 罐：Set-Cookie 头来自设备。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|cookies: Vec<String>| {
    let _ = hng_engine::fuzz_api::cookie_jar(&cookies);
});

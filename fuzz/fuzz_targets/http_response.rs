//! HTTP 响应解析（状态行、头部、chunked 解码）与 HTML 标题提取。输入来自局域网设备。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = hng_engine::http::parse_response(data) {
        // 解码后的 body 不可能比原始输入还大（chunked 只会删除字节）。
        assert!(r.body.len() <= data.len());
        let _ = r.header("server");
        let _ = r.body_text();
        let _ = hng_engine::http::html_title(&r.body);
    }
    let _ = hng_engine::http::html_title(data);
});

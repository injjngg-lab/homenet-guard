//! 证书解析（端口探测里的证书主题、中间人检测里的签发者、证书链校验）。证书来自设备/中间人。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|chain: Vec<Vec<u8>>| {
    if let Some(first) = chain.first() {
        let _ = hng_engine::portscan::cert_subject(first);
        let _ = hng_engine::tlscheck::issuer_of(first);
    }
    let v = hng_engine::tlscheck::verifier_webpki();
    let _ = hng_engine::tlscheck::verify_chain(&v, &chain, "www.baidu.com");
});

//! 固件漏洞库匹配：型号归一化、版本比较。型号/版本来自设备（UPnP、登录后读取的配置）。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, &str, &str, &str)| {
    let (brand, model, fw, other) = input;
    let _ = hng_engine::fwvuln::normalize_model(model);
    if let Some(o) = hng_engine::fwvuln::compare_versions(fw, other) {
        // 比较必须是反对称的。
        assert_eq!(
            hng_engine::fwvuln::compare_versions(other, fw),
            Some(o.reverse())
        );
    }
    let _ = hng_engine::fwvuln::lookup(brand, model, Some(fw));
    let _ = hng_engine::fwvuln::evaluate_firmware(brand, model, Some(fw));
});

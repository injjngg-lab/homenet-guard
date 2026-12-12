//! 系统命令输出解析：邻居表、注册表 NameServer、networksetup、resolvectl、nmcli DNS。
//! 这些文本里会混入设备可控的内容（主机名、SSID、连接名等）。
#![no_main]
use hng_engine::remedy::local;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u8, &str)| {
    let (which, s) = input;
    match which % 7 {
        0 => {
            let _ = hng_engine::netinfo::parse_neighbors(s);
        }
        1 => {
            let _ = local::parse_reg_nameserver(s);
        }
        2 => {
            let _ = local::parse_networksetup_dns(s);
        }
        3 => {
            if let Some(p) = local::parse_hardware_ports(s, "en0") {
                // 解析出来的服务名之后会作为参数传给 networksetup：校验必须拦住危险字符。
                if local::validate_name(&p).is_ok() {
                    assert!(!p.starts_with('-'));
                    assert!(!p.chars().any(|c| c.is_control() || "\"'`".contains(c)));
                }
            }
        }
        4 => {
            let _ = local::parse_resolvectl_dns(s);
        }
        5 => {
            let _ = local::parse_nmcli_dns(s);
        }
        _ => {
            let _ = local::validate_guid(s);
            let _ = hng_engine::util::normalize_mac(s);
        }
    }
});

//! 一键修复的备份（解密后的 JSON）：被篡改/损坏时不能崩溃，还原命令的参数必须安全。
#![no_main]
use hng_engine::remedy::apply::FixBackup;
use hng_engine::remedy::local;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(b) = serde_json::from_slice::<FixBackup>(data) else {
        if let Ok(l) = serde_json::from_slice::<local::LocalDnsBackup>(data) {
            check_local(&l);
        }
        return;
    };
    if let Some(l) = &b.local_dns {
        check_local(l);
    }
    let _ = serde_json::to_vec(&b);
});

fn check_local(l: &local::LocalDnsBackup) {
    // 真正执行还原前会校验网卡名/句柄（remedy::local::restore）。
    if local::validate_name(&l.iface).is_err() || local::validate_name(&l.handle).is_err() {
        return;
    }
    for c in local::restore_commands(l) {
        for a in &c.args {
            // 不经过 shell，但参数仍不能含控制字符（换行可能被系统工具当成多条命令）。
            assert!(
                !a.chars().any(|ch| ch == '\0' || ch == '\n' || ch == '\r'),
                "{a:?}"
            );
        }
    }
}

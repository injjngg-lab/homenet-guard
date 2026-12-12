//! Windows 本机 DNS 一键修复的真机测试：真的调用 netsh 修改、再从备份还原。
//!
//! 默认忽略。只在冒烟测试工作流（.github/workflows/smoke.yml）里、在隔离测试网卡上运行：
//! 必须以管理员身份运行，并用环境变量 `HNG_LAN_DNS_TEST` 给出测试网卡的名称。
//! 任何修改之前先确认引擎选中的默认网卡就是这块测试网卡，否则立即失败、不做任何修改。
#![cfg(windows)]

use hng_engine::remedy::actions::trusted_dns;
use hng_engine::remedy::local::{self, parse_reg_nameserver, LocalDnsBackup};
use hng_engine::remedy::DnsTarget;
use std::net::IpAddr;

fn registry_dns(b: &LocalDnsBackup) -> Vec<IpAddr> {
    let key = format!(
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{}",
        b.handle
    );
    let out = std::process::Command::new("reg")
        .args(["query", &key, "/v", "NameServer"])
        .output()
        .expect("reg query");
    parse_reg_nameserver(&String::from_utf8_lossy(&out.stdout)).expect("NameServer value")
}

#[tokio::test]
#[ignore = "会修改本机 DNS：只在冒烟测试的隔离测试网卡上运行"]
async fn apply_and_restore_on_test_adapter() {
    let expect_iface = std::env::var("HNG_LAN_DNS_TEST")
        .expect("设置 HNG_LAN_DNS_TEST=<测试网卡名称> 后才能运行（防止误改真实网卡）");

    let b = local::snapshot().await.expect("snapshot（需要管理员权限）");
    // 安全闸门：只允许改测试网卡。
    assert_eq!(
        b.iface, expect_iface,
        "引擎选中的默认网卡不是测试网卡，拒绝修改"
    );
    println!("backup: {b:?}");
    let original = registry_dns(&b);
    assert!(!original.is_empty(), "测试前测试网卡应设置了静态 DNS");
    assert_eq!(b.automatic, Some(false));
    assert_eq!(b.servers, original);

    // 改回自动获取
    let r = local::apply(&b, DnsTarget::Automatic).await;
    let after_auto = registry_dns(&b);
    local::restore(&b).await.expect("restore after automatic");
    let restored1 = registry_dns(&b);
    r.expect("apply automatic");
    assert!(
        after_auto.is_empty(),
        "改回自动获取后 NameServer 应为空：{after_auto:?}"
    );
    assert_eq!(restored1, original, "还原后应恢复原来的 DNS");

    // 改为可信公共 DNS（两条 netsh 命令：static + add index=2）
    let r = local::apply(&b, DnsTarget::Trusted).await;
    let after_trusted = registry_dns(&b);
    local::restore(&b).await.expect("restore after trusted");
    let restored2 = registry_dns(&b);
    r.expect("apply trusted");
    assert_eq!(after_trusted, trusted_dns(), "应设置为可信公共 DNS");
    assert_eq!(restored2, original, "还原后应恢复原来的 DNS");
}

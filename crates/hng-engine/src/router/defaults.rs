//! 弱口令/出厂默认口令字典（**仅在用户显式勾选 `try_default_router_password` 时使用**）。
//!
//! 使用约束（见产品方案“默认口令检测”）：每个品牌最多尝试 5 组常见 admin 默认口令，
//! 每次间隔 ≥2 秒、成功即停、立即退出登录；光猫“超级管理员”公开默认口令每组只尝试 1 次；
//! 口令字符串本身是公开知识，但在报告/证据中只写账号名、绝不写口令，传入登录时用
//! `Zeroizing` 包裹、用后清零。
//!
//! 光猫超级管理员默认口令来源（公开、可验证，均记录于多处）。
//! 中国电信 telecomadmin / nE7jA%5m；中国移动 CMCCAdmin / aDm8H%MdA；中国联通 CUAdmin / CUAdmin。
//! 公开出处示例：https://github.com/ddns6/ddns6.github.io （ipr.html，列出上述三组）；
//! https://github.com/chenglun11/blog （华为光猫改桥接一文）。
//! 注意：这些口令由各省管理中心下发，许多地区在光猫向 OLT 注册完成后会被改为随机值
//! （见 https://github.com/AITIAN-GH/CMModemPassword-HG6543C5 ），因此“尝试失败”并不代表安全。

use crate::gateway::Brand;

/// 一组候选凭据。`label` 用于报告（只写账号名/用途），`username`/`password` 用于实际尝试。
pub struct Credential {
    pub username: &'static str,
    pub password: &'static str,
    /// 给用户看的说明（例如“出厂默认 admin/admin”）——不含口令明文。
    pub label: &'static str,
    /// 是否为光猫“超级管理员”账号（只尝试一次，且用词更谨慎）。
    pub is_super_admin: bool,
}

/// 普通路由器/光猫后台的常见出厂默认口令（每品牌最多取前 5 组）。
pub fn common_admin_defaults(brand: Brand) -> Vec<Credential> {
    let generic = [
        Credential {
            username: "admin",
            password: "admin",
            label: "出厂默认 admin / admin",
            is_super_admin: false,
        },
        Credential {
            username: "admin",
            password: "",
            label: "admin / 空密码",
            is_super_admin: false,
        },
        Credential {
            username: "user",
            password: "user",
            label: "出厂默认 user / user",
            is_super_admin: false,
        },
    ];
    let mut v: Vec<Credential> = generic.into_iter().collect();
    // 品牌特有的常见默认（放在通用之后，整体裁剪到 5 组）。
    match brand {
        Brand::TpLink => v.push(Credential {
            username: "admin",
            password: "1234",
            label: "TP-Link 常见默认 admin / 1234",
            is_super_admin: false,
        }),
        Brand::Fiberhome => v.push(Credential {
            // 公开出处：ddns6/ddns6.github.io ipr.html。
            username: "fiberhomehg2x0",
            password: "hg2x0",
            label: "烽火常见默认 fiberhomehg2x0",
            is_super_admin: false,
        }),
        _ => {}
    }
    v.truncate(5);
    v
}

/// 光猫“超级管理员”公开默认口令（每组只尝试一次；来源见本文件头注释）。
pub fn ont_super_admin_defaults() -> Vec<Credential> {
    vec![
        Credential {
            username: "telecomadmin",
            password: "nE7jA%5m",
            label: "中国电信超级管理员 telecomadmin（公开默认口令）",
            is_super_admin: true,
        },
        Credential {
            username: "CMCCAdmin",
            password: "aDm8H%MdA",
            label: "中国移动超级管理员 CMCCAdmin（公开默认口令）",
            is_super_admin: true,
        },
        Credential {
            username: "CUAdmin",
            password: "CUAdmin",
            label: "中国联通超级管理员 CUAdmin（公开默认口令）",
            is_super_admin: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_most_five_admin_defaults() {
        for b in [
            Brand::TpLink,
            Brand::Xiaomi,
            Brand::Huawei,
            Brand::Zte,
            Brand::Fiberhome,
            Brand::Other,
        ] {
            assert!(common_admin_defaults(b).len() <= 5);
        }
    }

    #[test]
    fn super_admin_has_three_isp_accounts() {
        let s = ont_super_admin_defaults();
        assert_eq!(s.len(), 3);
        assert!(s.iter().all(|c| c.is_super_admin));
        assert!(s.iter().any(|c| c.username == "telecomadmin"));
    }
}

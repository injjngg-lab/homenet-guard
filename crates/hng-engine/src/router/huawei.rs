//! 华为 ONT（EchoLife HG8xxx）适配器——**仅指纹识别**。
//!
//! 现状：在公开开源实现中没有找到可信的 HG8xxx **网页管理界面**登录协议实现
//! （搜到的多为 telnet/串口或固件漏洞脚本，例如 sirjeannot/huawei-ont-2-mqtt 走 telnet，
//! 与网页登录无关）。按产品“不臆造协议”的原则，本适配器只识别品牌/型号，不实现登录，
//! `read_config` 返回空配置，结论如实标注“该型号登录检测尚未适配”。

use super::adapter::{Adapter, AdapterError, Fingerprint, Session};
use super::model::RouterConfig;
use crate::gateway::Brand;
use std::net::IpAddr;

pub struct HuaweiAdapter;

impl Session for () {}

impl Adapter for HuaweiAdapter {
    type Session = ();

    fn name(&self) -> &'static str {
        "华为 EchoLife HG8xxx（仅识别）"
    }
    fn brand(&self) -> Brand {
        Brand::Huawei
    }
    fn matches(&self, fp: &Fingerprint) -> u8 {
        if fp.brand == Brand::Huawei {
            85
        } else if fp.text.contains("echolife") || fp.text.contains("hg8") {
            70
        } else {
            0
        }
    }
    fn supports_login(&self) -> bool {
        false
    }

    async fn login(
        &self,
        _addr: IpAddr,
        _username: &str,
        _password: &str,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::NotAdapted)
    }

    async fn read_config(&self, _addr: IpAddr, _session: &()) -> RouterConfig {
        RouterConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_only() {
        let a = HuaweiAdapter;
        assert!(!a.supports_login());
        let fp = Fingerprint {
            brand: Brand::Huawei,
            title: None,
            server: None,
            upnp_model: None,
            text: "huawei echolife hg8546m".into(),
        };
        assert_eq!(a.matches(&fp), 85);
    }
}

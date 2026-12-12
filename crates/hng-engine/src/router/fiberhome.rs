//! 烽火 Fiberhome ONT（HG6xxx/AN55xx）适配器——**仅指纹识别**。
//!
//! 已知的公开开源实现 prasarjand/fiberhome-ont-exporter `fiberhome_exporter.py`
//! （commit fa72965）给出了登录**流程**：
//!   GET `/cgi-bin/ajax?ajaxmethod=get_refresh_sessionid` → sessionid；
//!   POST `/cgi-bin/ajax`，字段 username、loginpd=<口令哈希>、port=0、sessionid、
//!   ajaxmethod=do_login → JSON `session_valid`。
//! 但该脚本只硬编码了一个**已经算好的口令哈希**，口令→哈希的算法在设备网页 JS 里、
//! 并未在该实现中给出。按产品“不臆造协议”的原则，本适配器不实现登录（无法由明文口令
//! 正确生成 loginpd），只识别品牌/型号，结论如实标注“该型号登录检测尚未适配”。

use super::adapter::{Adapter, AdapterError, Fingerprint, Session};
use super::model::RouterConfig;
use crate::gateway::Brand;
use std::net::IpAddr;

pub struct FiberhomeAdapter;

pub struct FiberhomeSession;
impl Session for FiberhomeSession {}

impl Adapter for FiberhomeAdapter {
    type Session = FiberhomeSession;

    fn name(&self) -> &'static str {
        "烽火 HG6xxx/AN55xx（仅识别）"
    }
    fn brand(&self) -> Brand {
        Brand::Fiberhome
    }
    fn matches(&self, fp: &Fingerprint) -> u8 {
        if fp.brand == Brand::Fiberhome {
            85
        } else if fp.text.contains("fiberhome")
            || fp.text.contains("hg6")
            || fp.text.contains("an5506")
        {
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
    ) -> Result<FiberhomeSession, AdapterError> {
        Err(AdapterError::NotAdapted)
    }

    async fn read_config(&self, _addr: IpAddr, _session: &FiberhomeSession) -> RouterConfig {
        RouterConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_only() {
        let a = FiberhomeAdapter;
        assert!(!a.supports_login());
        let fp = Fingerprint {
            brand: Brand::Fiberhome,
            title: None,
            server: None,
            upnp_model: None,
            text: "fiberhome hg6145d".into(),
        };
        assert_eq!(a.matches(&fp), 85);
    }
}

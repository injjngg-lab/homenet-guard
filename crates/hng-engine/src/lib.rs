//! HomeNet Guard 检测引擎：本地运行，默认不上传任何数据。
#![deny(unsafe_code)]

pub mod context;
pub mod discovery;
pub mod dnscheck;
pub mod dnsmsg;
pub mod exposure;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz_api;
pub mod fwvuln;
pub mod gateway;
pub mod http;
pub mod httpinject;
pub mod identify;
pub mod lanmitm;
pub mod model;
pub mod netinfo;
pub mod oui;
pub mod portscan;
pub mod remedy;
pub mod report;
pub mod router;
pub mod scan;
pub mod scope;
pub mod score;
pub mod store;
pub mod tlscheck;
pub mod upnp;
pub mod util;
pub mod wifi;

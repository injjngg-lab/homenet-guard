//! 体检结果的数据模型。所有检测模块都输出 `Finding`，由评分模块汇总成 `Report`。

use crate::remedy::guides::Guide;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 信号灯等级。顺序即严重程度（Gray 不计分）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// 未检测：因权限、硬件或环境限制无法判断。绝不能当作“安全”。
    Gray,
    /// 未发现问题。
    Green,
    /// 明显弱点，尚无入侵迹象。
    Yellow,
    /// 已有入侵/劫持迹象，或可被直接远程利用。
    Red,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Red => "紧急",
            Severity::Yellow => "重要",
            Severity::Green => "正常",
            Severity::Gray => "未检测",
        }
    }
}

/// 检测模块（对应方案中的 10 个模块里 MVP 涉及的部分）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Module {
    Discovery,
    Gateway,
    Exposure,
    Wifi,
    Mitm,
    SelfCheck,
}

impl Module {
    pub fn label(&self) -> &'static str {
        match self {
            Module::Discovery => "设备发现",
            Module::Gateway => "路由器与光猫",
            Module::Exposure => "网络暴露面",
            Module::Wifi => "WiFi 安全",
            Module::Mitm => "劫持与中间人",
            Module::SelfCheck => "本软件自检",
        }
    }
}

/// 证据强度：红色结论需要一个强信号，或两个以上独立的中等信号（见方案“证据分级”）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    Weak,
    Medium,
    Strong,
}

/// 一条检测结论。四段式人话解释 + 技术证据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// 规则编号，例如 `DNS-002`，用于技术附录与去重。
    pub rule_id: String,
    pub module: Module,
    pub severity: Severity,
    pub strength: Strength,
    /// 标题（一句话）。
    pub title: String,
    /// 发生了什么。
    pub what: String,
    /// 有什么风险（绿色/灰色时可以说明含义或未检测原因）。
    pub risk: String,
    /// 怎么修（绿色时可为空）。
    pub fix: String,
    /// 技术证据：原始数据，给专业人士看。
    pub evidence: Vec<String>,
    /// 分步修复教程（红/黄及少数可操作的灰色结论才有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guide: Option<Guide>,
    /// 相关设备 IP（可选）。
    pub target: Option<IpAddr>,
    /// 可一键修复时附带的修复项（见 `remedy`）；没有则为 `None`，界面回退到手动教程。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_action: Option<crate::remedy::actions::FixAction>,
}

impl Finding {
    pub fn new(
        rule_id: &str,
        module: Module,
        severity: Severity,
        title: impl Into<String>,
    ) -> Self {
        Finding {
            rule_id: rule_id.to_string(),
            module,
            severity,
            strength: match severity {
                Severity::Red => Strength::Strong,
                Severity::Yellow => Strength::Medium,
                _ => Strength::Weak,
            },
            title: title.into(),
            what: String::new(),
            risk: String::new(),
            fix: String::new(),
            evidence: Vec::new(),
            guide: None,
            target: None,
            fix_action: None,
        }
    }
    pub fn what(mut self, s: impl Into<String>) -> Self {
        self.what = s.into();
        self
    }
    pub fn risk(mut self, s: impl Into<String>) -> Self {
        self.risk = s.into();
        self
    }
    pub fn fix(mut self, s: impl Into<String>) -> Self {
        self.fix = s.into();
        self
    }
    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        self.evidence.push(e.into());
        self
    }
    pub fn evidences<I: IntoIterator<Item = String>>(mut self, e: I) -> Self {
        self.evidence.extend(e);
        self
    }
    pub fn target(mut self, ip: IpAddr) -> Self {
        self.target = Some(ip);
        self
    }
    pub fn strength(mut self, s: Strength) -> Self {
        self.strength = s;
        self
    }
}

/// 设备类型（用于界面图标与风险判断）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
    Ont,
    Camera,
    Tv,
    Speaker,
    Phone,
    Computer,
    Printer,
    Nas,
    IotModule,
    GameConsole,
    ThisComputer,
    Unknown,
}

impl DeviceKind {
    pub fn label(&self) -> &'static str {
        match self {
            DeviceKind::Router => "路由器",
            DeviceKind::Ont => "光猫",
            DeviceKind::Camera => "摄像头",
            DeviceKind::Tv => "电视/盒子",
            DeviceKind::Speaker => "智能音箱",
            DeviceKind::Phone => "手机/平板",
            DeviceKind::Computer => "电脑",
            DeviceKind::Printer => "打印机",
            DeviceKind::Nas => "NAS/存储",
            DeviceKind::IotModule => "智能家居",
            DeviceKind::GameConsole => "游戏机",
            DeviceKind::ThisComputer => "本机",
            DeviceKind::Unknown => "未知设备",
        }
    }
}

/// 一个开放端口及识别到的服务。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    pub proto: String,
    /// 服务名，例如 `http`、`telnet`。
    pub service: String,
    /// 欢迎信息/标题等（已截断、去除控制字符）。
    pub banner: Option<String>,
    /// 探测得到的标记：unauth（无需认证即可访问）、shell（直接给出命令行）、auth_required、tls 等。
    #[serde(default)]
    pub tags: Vec<String>,
    /// HTTP 页面标题、证书主题等补充信息。
    #[serde(default)]
    pub detail: Option<String>,
}

impl OpenPort {
    pub fn has(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }
}

/// 局域网中的一台设备。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    /// MAC 是否为随机/本地管理地址（手机隐私地址）。
    pub random_mac: bool,
    pub hostnames: Vec<String>,
    pub kind: DeviceKind,
    /// 设备识别置信度 0–100。
    pub confidence: u8,
    /// 识别依据（人能读懂的线索列表）。
    pub clues: Vec<String>,
    pub model: Option<String>,
    pub open_ports: Vec<OpenPort>,
    /// 发现途径：arp、mdns、ssdp、netbios、tcp…
    pub sources: Vec<String>,
    pub is_gateway: bool,
    pub is_self: bool,
    /// 与上次体检相比首次出现。
    pub is_new: bool,
}

impl Device {
    pub fn new(ip: IpAddr) -> Self {
        Device {
            ip,
            mac: None,
            vendor: None,
            random_mac: false,
            hostnames: vec![],
            kind: DeviceKind::Unknown,
            confidence: 0,
            clues: vec![],
            model: None,
            open_ports: vec![],
            sources: vec![],
            is_gateway: false,
            is_self: false,
            is_new: false,
        }
    }
    pub fn add_source(&mut self, s: &str) {
        if !self.sources.iter().any(|x| x == s) {
            self.sources.push(s.to_string());
        }
    }
    pub fn add_hostname(&mut self, h: &str) {
        // 名称来自设备（mDNS/NetBIOS/UPnP），可能含终端控制序列（ESC[…）或超长内容：
        // 统一清洗后再保存，命令行直接打印也不会被注入终端转义序列。
        let h = crate::util::clean_text(h.trim().trim_end_matches('.').as_bytes(), 80);
        if !h.is_empty() && self.hostnames.len() < 16 && !self.hostnames.contains(&h) {
            self.hostnames.push(h);
        }
    }
    pub fn display_name(&self) -> String {
        let mut s = String::new();
        if let Some(m) = &self.model {
            s.push_str(m);
        } else if let Some(v) = &self.vendor {
            s.push_str(v);
        }
        if s.is_empty() {
            if let Some(h) = self.hostnames.first() {
                s.push_str(h);
            }
        }
        if s.is_empty() {
            s.push_str(self.kind.label());
        }
        s
    }
}

/// 本次体检的网络环境。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSummary {
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_mac: Option<String>,
    pub subnet: Option<String>,
    pub gateway_ip: Option<IpAddr>,
    pub gateway_mac: Option<String>,
    pub dns_servers: Vec<IpAddr>,
    pub has_global_ipv6: bool,
    pub wan_ip: Option<IpAddr>,
    pub cgnat: Option<bool>,
}

/// 本软件自身的一次对外联网记录（“本软件联网记录”页面）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetLogEntry {
    pub time: String,
    pub destination: String,
    pub purpose: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// 完整体检报告。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool_version: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_secs: f64,
    pub deep_scan: bool,
    pub score: u8,
    pub network: NetworkSummary,
    pub devices: Vec<Device>,
    pub findings: Vec<Finding>,
    pub netlog: Vec<NetLogEntry>,
    /// 本产品明确检测不了的范围（固定写进报告，防止虚假安全感）。
    pub out_of_scope: Vec<String>,
}

impl Report {
    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }
}

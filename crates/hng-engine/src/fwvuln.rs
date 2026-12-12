//! 路由器/光猫固件已知漏洞离线查询（规则 GW-CVE）。
//!
//! 数据来自 CVE List V5 与 CISA KEV（在野利用漏洞目录），由 scripts/build_fwvuln.py 筛选出家用路由器、
//! 光猫品牌的记录，压缩后内置在程序里（data/fwvuln.json.gz，来源与许可见 data/fwvuln.SOURCES.md）。
//! 扫描时完全离线，不联网。
//!
//! 匹配原则（宁可漏报也不误报）：
//! - 必须品牌一致且型号归一化后完全相同才算命中；只有厂商、没有具体型号的记录一律不报。
//! - 不知道固件版本时只给出 `ModelOnly`（该型号存在已知漏洞，是否受影响取决于固件版本）。
//! - 只有版本表达式明确包含当前版本时才给出 `Exact`；版本格式无法比较时给出 `Possible`。

use crate::model::{Device, Finding, Module, Severity, Strength};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Read;

static DB_GZ: &[u8] = include_bytes!("../data/fwvuln.json.gz");

/// 数据截止日期（与 data/fwvuln.SOURCES.md 一致；实际值以数据文件中的 as_of 为准）。
pub fn data_as_of() -> &'static str {
    DB.as_of.as_str()
}

#[derive(Deserialize)]
struct RawDoc {
    #[serde(default)]
    as_of: String,
    #[serde(default)]
    kev_catalog: String,
    records: Vec<RawRec>,
}

#[derive(Deserialize)]
struct RawRec {
    id: String,
    #[serde(default, rename = "pub")]
    published: String,
    #[serde(default)]
    desc: String,
    aff: Vec<RawAff>,
    cvss: Option<f32>,
    sev: Option<String>,
    kev: Option<String>,
}

#[derive(Deserialize)]
struct RawAff {
    b: String,
    product: String,
    #[serde(default)]
    src: String,
    #[serde(default, rename = "def")]
    default_status: Option<String>,
    #[serde(default)]
    ver: Vec<RawVer>,
}

#[derive(Deserialize, Clone)]
struct RawVer {
    version: Option<String>,
    #[serde(rename = "lessThan")]
    less_than: Option<String>,
    #[serde(rename = "lessThanOrEqual")]
    less_than_or_equal: Option<String>,
    #[serde(rename = "versionType")]
    version_type: Option<String>,
    status: Option<String>,
}

struct Db {
    as_of: String,
    kev_catalog: String,
    records: Vec<RawRec>,
    /// (品牌键, 归一化型号) → [(记录下标, affected 下标)]
    index: HashMap<(String, String), Vec<(usize, usize)>>,
}

static DB: Lazy<Db> = Lazy::new(|| {
    let mut s = String::new();
    let doc: RawDoc = flate2::read::GzDecoder::new(DB_GZ)
        .read_to_string(&mut s)
        .ok()
        .and_then(|_| serde_json::from_str(&s).ok())
        .unwrap_or(RawDoc {
            as_of: String::new(),
            kev_catalog: String::new(),
            records: vec![],
        });
    let mut index: HashMap<(String, String), Vec<(usize, usize)>> = HashMap::new();
    for (ri, r) in doc.records.iter().enumerate() {
        for (ai, a) in r.aff.iter().enumerate() {
            let key = normalize_model(&a.product);
            if usable_key(&key) {
                index.entry((a.b.clone(), key)).or_default().push((ri, ai));
            }
        }
    }
    Db {
        as_of: doc.as_of,
        kev_catalog: doc.kev_catalog,
        records: doc.records,
        index,
    }
});

/// 数据库覆盖的品牌：(品牌键, 中文名, 识别关键词)。
const BRANDS: &[(&str, &str, &[&str])] = &[
    ("mercury", "水星", &["mercury", "水星", "melogin"]),
    ("huawei", "华为", &["huawei", "华为", "echolife"]),
    ("zte", "中兴", &["zte", "中兴", "zxhn"]),
    ("fiberhome", "烽火", &["fiberhome", "fiber home", "烽火"]),
    (
        "tplink",
        "TP-Link",
        &["tp-link", "tplink", "tp link", "tplogin", "普联"],
    ),
    ("xiaomi", "小米", &["xiaomi", "miwifi", "小米", "redmi"]),
    ("tenda", "腾达", &["tenda", "腾达"]),
    ("asus", "华硕", &["asus", "华硕"]),
    ("netgear", "网件", &["netgear", "网件"]),
    ("dlink", "D-Link", &["d-link", "dlink", "友讯"]),
    ("totolink", "TOTOLINK", &["totolink"]),
    ("h3c", "新华三", &["h3c", "新华三", "华三"]),
    ("ruijie", "锐捷", &["ruijie", "锐捷", "reyee"]),
    (
        "nokia_sbell",
        "诺基亚贝尔",
        &["nokia", "shanghai bell", "诺基亚", "贝尔"],
    ),
    ("skyworth", "创维", &["skyworth", "创维"]),
];

/// 从任意文本（品牌名、厂商名、UPnP 描述、网页标题）识别数据库覆盖的品牌，返回品牌键。
/// 也接受品牌键本身（例如 "tplink"）。
pub fn brand_key(text: &str) -> Option<&'static str> {
    let t = text.to_lowercase();
    BRANDS
        .iter()
        .find(|(k, _, kws)| t.trim() == *k || kws.iter().any(|kw| t.contains(kw)))
        .map(|(k, _, _)| *k)
}

fn brand_label(key: &str) -> &'static str {
    BRANDS
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, l, _)| *l)
        .unwrap_or("其他品牌")
}

/// 型号里会被忽略的词：品牌名、系列前缀和通用描述词。
const STOP_TOKENS: &[&str] = &[
    "HUAWEI",
    "ZTE",
    "FIBERHOME",
    "TPLINK",
    "XIAOMI",
    "MI",
    "MIWIFI",
    "REDMI",
    "TENDA",
    "MERCURY",
    "ASUS",
    "NETGEAR",
    "DLINK",
    "TOTOLINK",
    "H3C",
    "RUIJIE",
    "NOKIA",
    "SKYWORTH",
    "ECHOLIFE",
    "ZXHN",
    "ROUTER",
    "WIRELESS",
    "WIFI",
    "GIGABIT",
    "DUALBAND",
    "MESH",
    "SERIES",
    "DEVICE",
    "DEVICES",
];

/// 型号归一化：去掉括号内容（地区/硬件版本）、品牌名与系列前缀、尾部的硬件版本号（v2、V1.0），
/// 大写并只保留字母数字。例如 "TP-Link TL-WDR5620 V2" 与 "WDR5620" 都得到 "WDR5620"，
/// "ZXHN F670L" 与 "F670L" 相同，"HUAWEI EchoLife HG8245H" 与 "HG8245H" 相同。
pub fn normalize_model(s: &str) -> String {
    normalize_parts(s).0
}

/// 返回 (归一化型号, 是否去掉了硬件版本号)。
fn normalize_parts(s: &str) -> (String, bool) {
    // 去掉括号及其中内容
    let mut buf = String::with_capacity(s.len());
    let mut depth = 0u32;
    let mut had_paren = false;
    for c in s.chars() {
        match c {
            '(' | '（' | '[' => {
                depth += 1;
                had_paren = true;
            }
            ')' | '）' | ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => buf.push(c),
            _ => {}
        }
    }
    let mut hwrev = false;
    let mut parts: Vec<String> = vec![];
    for (i, tok) in buf
        .split(|c: char| c.is_whitespace() || c == ',' || c == '/' || c == '，')
        .filter(|t| !t.is_empty())
        .enumerate()
    {
        let alnum: String = tok
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        if alnum.is_empty() || STOP_TOKENS.contains(&alnum.as_str()) {
            continue;
        }
        if i > 0 && !parts.is_empty() && is_hwrev(tok) {
            hwrev = true;
            continue;
        }
        parts.push(alnum);
    }
    let mut key = parts.concat();
    for prefix in ["ECHOLIFE", "ZXHN", "TPLINK", "HUAWEI", "DLINK", "NETGEAR"] {
        if let Some(rest) = key.strip_prefix(prefix) {
            key = rest.to_string();
        }
    }
    // TP-Link 的 "TL-" 前缀：TL-WDR5620 → WDR5620
    if key.len() > 3
        && key.starts_with("TL")
        && key[2..].starts_with(|c: char| c.is_ascii_alphabetic())
    {
        key = key[2..].to_string();
    }
    (
        key,
        hwrev || (had_paren && s.to_ascii_lowercase().contains("(v")),
    )
}

fn is_hwrev(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
    let mut cs = t.chars();
    matches!(cs.next(), Some('v' | 'V'))
        && t.len() >= 2
        && t[1..].chars().all(|c| c.is_ascii_digit() || c == '.')
        && t[1..].starts_with(|c: char| c.is_ascii_digit())
}

fn usable_key(key: &str) -> bool {
    key.len() >= 3
        && key.chars().any(|c| c.is_ascii_digit())
        && key.chars().any(|c| c.is_ascii_alphabetic())
}

// ---------------------------------------------------------------- 版本比较

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Num(u64),
    Alpha(String),
}

fn version_tokens(v: &str) -> Vec<Tok> {
    let v = v.trim();
    let mut s = v.to_ascii_uppercase();
    // "V15.03.05.18" 与 "15.03.05.18" 视为相同；华为 "V100R019C10" 两边同样去掉
    if s.len() > 1 && s.starts_with('V') && s[1..].starts_with(|c: char| c.is_ascii_digit()) {
        s.remove(0);
    }
    let mut out = vec![];
    let mut cur = String::new();
    let mut cur_digit = false;
    let flush = |cur: &mut String, digit: bool, out: &mut Vec<Tok>| {
        if cur.is_empty() {
            return;
        }
        if digit {
            // 超长数字（理论上不会出现）按字符串处理，避免溢出
            match cur.parse::<u64>() {
                Ok(n) => out.push(Tok::Num(n)),
                Err(_) => out.push(Tok::Alpha(cur.clone())),
            }
        } else {
            out.push(Tok::Alpha(cur.clone()));
        }
        cur.clear();
    };
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !cur_digit {
                flush(&mut cur, false, &mut out);
            }
            cur_digit = true;
            cur.push(c);
        } else if c.is_ascii_alphabetic() {
            if cur_digit {
                flush(&mut cur, true, &mut out);
            }
            cur_digit = false;
            cur.push(c);
        } else {
            flush(&mut cur, cur_digit, &mut out);
        }
    }
    flush(&mut cur, cur_digit, &mut out);
    out
}

/// 比较两个固件版本。只在两边格式一致、能明确比较时返回结果，否则返回 None（无法判断）。
/// 支持 "1.0.12 Build 20200101 rel.123"、"V100R019C10SPC100"、"V15.03.05.18" 等写法。
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let ta = version_tokens(a);
    let tb = version_tokens(b);
    // 至少两段数字才当作固件版本比较：单个数字常是硬件版本（"V8"）或日期（"241108"）
    let nums = |t: &[Tok]| t.iter().filter(|x| matches!(x, Tok::Num(_))).count();
    if nums(&ta) < 2 || nums(&tb) < 2 {
        return None;
    }
    let n = ta.len().min(tb.len());
    for i in 0..n {
        match (&ta[i], &tb[i]) {
            (Tok::Num(x), Tok::Num(y)) => {
                if x != y {
                    return Some(x.cmp(y));
                }
            }
            (Tok::Alpha(x), Tok::Alpha(y)) => {
                if x != y {
                    return None;
                }
            }
            _ => return None,
        }
    }
    // TP-Link 的 "1.1.4 Build 20230219 rel.53613" 与 "1.1.4 Build 20230219" 是同一个构建
    let rest = if ta.len() > n { &ta[n..] } else { &tb[n..] };
    if matches!(rest, [Tok::Alpha(r), Tok::Num(_)] if r == "REL") {
        return Some(Ordering::Equal);
    }
    match ta.len().cmp(&tb.len()) {
        Ordering::Equal => Some(Ordering::Equal),
        // 一边是另一边的前缀：剩余部分以数字开头（1.0 vs 1.0.1）才能判断，以字母开头（1.0.12 vs 1.0.12 Build 2020）无法判断
        Ordering::Less => match tb[n] {
            Tok::Num(_) => Some(Ordering::Less),
            Tok::Alpha(_) => None,
        },
        Ordering::Greater => match ta[n] {
            Tok::Num(_) => Some(Ordering::Greater),
            Tok::Alpha(_) => None,
        },
    }
}

fn is_unbounded(v: Option<&str>) -> bool {
    match v {
        None => true,
        Some(s) => matches!(s.trim(), "" | "0" | "*" | "-" | "n/a" | "0.0" | "0.0.0"),
    }
}

/// 三值逻辑：确定是 / 确定不是 / 无法判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Unknown,
}

fn tri_and(a: Tri, b: Tri) -> Tri {
    match (a, b) {
        (Tri::No, _) | (_, Tri::No) => Tri::No,
        (Tri::Yes, Tri::Yes) => Tri::Yes,
        _ => Tri::Unknown,
    }
}

fn from_ord(o: Option<Ordering>, ok: impl Fn(Ordering) -> bool) -> Tri {
    match o {
        Some(x) if ok(x) => Tri::Yes,
        Some(_) => Tri::No,
        None => Tri::Unknown,
    }
}

/// 当前版本是否落在一条版本表达式内。对单一版本，返回 (是否相等, 是否比它新)。
fn in_entry(v: &RawVer, fw: &str) -> (Tri, bool) {
    // 按日期表示的版本（构建日期）与固件版本号无法比较
    if v.version_type.as_deref() == Some("date") {
        return (Tri::Unknown, false);
    }
    let upper = v
        .less_than
        .as_deref()
        .map(|u| (u, false))
        .or(v.less_than_or_equal.as_deref().map(|u| (u, true)));
    if let Some((u, inclusive)) = upper {
        let lower_ok = if is_unbounded(v.version.as_deref()) {
            Tri::Yes
        } else {
            from_ord(
                compare_versions(fw, v.version.as_deref().unwrap_or_default()),
                |o| o != Ordering::Less,
            )
        };
        let upper_ok = if u.trim() == "*" {
            Tri::Yes
        } else {
            from_ord(compare_versions(fw, u), |o| {
                o == Ordering::Less || (inclusive && o == Ordering::Equal)
            })
        };
        return (tri_and(lower_ok, upper_ok), false);
    }
    match v.version.as_deref() {
        Some(single) if single.chars().any(|c| c.is_ascii_digit()) => {
            match compare_versions(fw, single) {
                Some(Ordering::Equal) => (Tri::Yes, false),
                Some(Ordering::Greater) => (Tri::No, true),
                Some(Ordering::Less) => (Tri::Unknown, false),
                None => (Tri::Unknown, false),
            }
        }
        // "customized versions"、"all"、"n/a" 等无法比较
        _ => (Tri::Unknown, false),
    }
}

/// 匹配可信度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Confidence {
    /// 版本格式无法比较，或记录没有给出可比较的版本范围：可能受影响。
    Possible,
    /// 只匹配到型号，不知道固件版本。
    ModelOnly,
    /// 型号一致，且版本表达式明确包含当前固件版本。
    Exact,
}

impl Confidence {
    pub fn label(&self) -> &'static str {
        match self {
            Confidence::Exact => "确认受影响",
            Confidence::ModelOnly => "该型号存在已知漏洞，是否受影响取决于固件版本",
            Confidence::Possible => "可能受影响（版本无法比较）",
        }
    }
}

fn judge(a: &RawAff, fw: Option<&str>, hwrev: bool) -> Option<Confidence> {
    let fw = match fw.map(str::trim).filter(|s| !s.is_empty()) {
        None => return Some(Confidence::ModelOnly),
        Some(f) => f,
    };
    if a.ver.is_empty() {
        return Some(Confidence::Possible);
    }
    let mut exact = false;
    let mut unknown = false;
    let mut unaffected_yes = false;
    let mut unaffected_unknown = false;
    for v in &a.ver {
        let status = v.status.as_deref().unwrap_or("affected");
        let (inside, _newer) = in_entry(v, fw);
        match status {
            "affected" => match inside {
                Tri::Yes => exact = true,
                Tri::Unknown => unknown = true,
                Tri::No => {}
            },
            "unaffected" => match inside {
                Tri::Yes => unaffected_yes = true,
                Tri::Unknown => unaffected_unknown = true,
                Tri::No => {}
            },
            _ => unknown = true,
        }
    }
    if unaffected_yes {
        return None;
    }
    let default_affected = a.default_status.as_deref() == Some("affected");
    let res = if exact {
        Some(Confidence::Exact)
    } else if unknown {
        Some(Confidence::Possible)
    } else if default_affected {
        // 只靠 defaultStatus=affected 推断（没有任何明确包含当前版本的表达式）：最多“可能”
        Some(Confidence::Possible)
    } else {
        None
    };
    // 以下情况即使版本落在范围内也降为“可能”：
    // - 记录里写了硬件版本（如 "Archer C50 V3"），而我们不知道设备的硬件版本；
    // - 型号与版本不是厂商/CNA 填写的结构化字段：取自漏洞描述文字（src=desc），
    //   或 CISA ADP 根据 CPE 补充（src=adp，常把硬件版本当成固件版本）；
    // - 存在无法比较的“不受影响”表达式。
    match res {
        Some(Confidence::Exact) if hwrev || unaffected_unknown || a.src != "cna" => {
            Some(Confidence::Possible)
        }
        r => r,
    }
}

/// 一条命中结果。
#[derive(Debug, Clone, serde::Serialize)]
pub struct Match {
    pub cve: String,
    /// 是否在 CISA KEV（已知被在野利用）目录中。
    pub kev: bool,
    /// KEV 收录日期。
    pub kev_date_added: Option<String>,
    pub cvss: Option<f32>,
    pub severity: Option<String>,
    /// 英文摘要（已截断）。
    pub summary: String,
    pub confidence: Confidence,
    /// 记录中的型号与受影响版本表达式。
    pub affected_desc: String,
    pub published: String,
}

fn describe_aff(a: &RawAff) -> String {
    let mut parts = vec![];
    for v in a.ver.iter().take(4) {
        let status = v.status.as_deref().unwrap_or("affected");
        let ver = v.version.as_deref().unwrap_or("");
        let s = match (&v.less_than, &v.less_than_or_equal) {
            (Some(lt), _) if is_unbounded(Some(ver)) => format!("< {lt}"),
            (Some(lt), _) => format!("{ver} ≤ v < {lt}"),
            (None, Some(le)) if is_unbounded(Some(ver)) => format!("≤ {le}"),
            (None, Some(le)) => format!("{ver} ≤ v ≤ {le}"),
            _ => ver.to_string(),
        };
        parts.push(if status == "affected" {
            s
        } else {
            format!("{s}（{status}）")
        });
    }
    if a.ver.len() > 4 {
        parts.push(format!("等 {} 条", a.ver.len()));
    }
    let vers = if parts.is_empty() {
        "记录未给出版本".to_string()
    } else {
        parts.join("；")
    };
    let src = if a.src == "desc" {
        "，型号取自漏洞描述"
    } else {
        ""
    };
    format!("{}：{}{}", a.product, vers, src)
}

/// 型号文本最多取多少个词。文本里拼了设备所有端口的详情（网页标题、Server 头等，由设备控制），
/// 深度扫描时可以有几万个端口、上百万个词；型号总是出现在前面的 UPnP 型号/页面标题里。
const MAX_MODEL_TOKENS: usize = 4096;

/// 由型号文本生成候选型号键：整串，以及 1–3 个相邻词的组合（用于从 "TP-LINK TL-WDR5620 tplogin.cn" 中取出型号）。
fn candidate_keys(text: &str) -> Vec<String> {
    let mut out = vec![];
    // 用集合去重：以前用 Vec::contains，几万个词时是 O(n²)（3 万个词约 3 秒，30 万个词要几分钟）。
    let mut seen = std::collections::HashSet::new();
    let whole = normalize_model(text);
    if usable_key(&whole) {
        seen.insert(whole.clone());
        out.push(whole);
    }
    let toks: Vec<&str> = text
        .split(|c: char| {
            c.is_whitespace()
                || matches!(c, ',' | '，' | '「' | '」' | '：' | ':' | '|' | '"' | '/')
        })
        .filter(|t| !t.is_empty())
        .take(MAX_MODEL_TOKENS)
        .collect();
    for w in 1..=3usize {
        for win in toks.windows(w) {
            let k = normalize_model(&win.join(" "));
            if usable_key(&k) && seen.insert(k.clone()) {
                out.push(k);
            }
        }
    }
    out
}

/// 查询某品牌某型号的已知漏洞。
///
/// - `brand`：品牌键或任意包含品牌名的文本（"tplink"、"TP-Link"、"华为"）；无法识别的品牌返回空。
/// - `model`：型号，例如 "TL-WDR5620"、"HG8245H"，也可以是包含型号的一段文字。
/// - `firmware_version`：固件版本，未知时传 None（结果最多为 `ModelOnly`）。
///
/// 结果按可信度、是否在野利用、CVSS 从高到低排列；同一 CVE 只出现一次。
pub fn lookup(brand: &str, model: &str, firmware_version: Option<&str>) -> Vec<Match> {
    let Some(b) = brand_key(brand) else {
        return vec![];
    };
    lookup_keys(b, &candidate_keys(model), firmware_version).1
}

/// 返回 (命中的型号键, 结果)。
fn lookup_keys(b: &str, keys: &[String], fw: Option<&str>) -> (Vec<String>, Vec<Match>) {
    let db = &*DB;
    let mut best: HashMap<usize, Match> = HashMap::new();
    let mut hit_keys = vec![];
    for k in keys {
        let Some(hits) = db.index.get(&(b.to_string(), k.clone())) else {
            continue;
        };
        hit_keys.push(k.clone());
        for &(ri, ai) in hits {
            let r = &db.records[ri];
            let a = &r.aff[ai];
            let (_, hwrev) = normalize_parts(&a.product);
            let Some(conf) = judge(a, fw, hwrev) else {
                continue;
            };
            let m = Match {
                cve: r.id.clone(),
                kev: r.kev.is_some(),
                kev_date_added: r.kev.clone(),
                cvss: r.cvss,
                severity: r.sev.clone(),
                summary: r.desc.clone(),
                confidence: conf,
                affected_desc: describe_aff(a),
                published: r.published.clone(),
            };
            match best.get(&ri) {
                Some(old) if old.confidence >= conf => {}
                _ => {
                    best.insert(ri, m);
                }
            }
        }
    }
    let mut v: Vec<Match> = best.into_values().collect();
    v.sort_by(|x, y| {
        y.confidence
            .cmp(&x.confidence)
            .then(y.kev.cmp(&x.kev))
            .then(
                y.cvss
                    .unwrap_or(-1.0)
                    .partial_cmp(&x.cvss.unwrap_or(-1.0))
                    .unwrap_or(Ordering::Equal),
            )
            .then(y.cve.cmp(&x.cve))
    });
    (hit_keys, v)
}

// ---------------------------------------------------------------- 生成 GW-CVE 结论

/// 对一台设备的评估结果。
struct Assessment {
    who: String,
    target: Option<std::net::IpAddr>,
    brand: Option<&'static str>,
    /// 识别到的型号（人能读懂的原文）。
    model: Option<String>,
    model_keys: Vec<String>,
    fw: Option<String>,
    matches: Vec<Match>,
}

fn assess(
    who: String,
    target: Option<std::net::IpAddr>,
    brand_text: &str,
    model_text: &str,
    model_hint: Option<&str>,
    fw: Option<&str>,
) -> Assessment {
    let brand = brand_key(brand_text).or_else(|| brand_key(model_text));
    let (keys, matches) = match brand {
        Some(b) => lookup_keys(b, &candidate_keys(model_text), fw),
        None => (vec![], vec![]),
    };
    Assessment {
        who,
        target,
        brand,
        model: model_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        model_keys: keys,
        fw: fw.map(String::from),
        matches,
    }
}

fn device_assessment(d: &Device, role: &str, extra_model: Option<&str>) -> Assessment {
    let mut text = format!(
        "{} {} {}",
        d.model.clone().unwrap_or_default(),
        extra_model.unwrap_or_default(),
        d.hostnames.join(" ")
    );
    for p in &d.open_ports {
        if let Some(t) = &p.detail {
            text.push(' ');
            text.push_str(t);
        }
    }
    let brand_text = format!(
        "{} {} {}",
        d.vendor.clone().unwrap_or_default(),
        text,
        d.clues.join(" ")
    );
    let hint = d.model.as_deref().or(extra_model);
    assess(
        format!("{role} {}", d.ip),
        Some(d.ip),
        &brand_text,
        &text,
        hint,
        None,
    )
}

fn match_line(m: &Match) -> String {
    let kev = match &m.kev_date_added {
        Some(d) => format!("已知被在野利用（CISA KEV，{d} 收录）"),
        None => "未列入 KEV".into(),
    };
    let cvss = match (m.cvss, &m.severity) {
        (Some(s), Some(sev)) => format!("CVSS {s:.1} {sev}"),
        (Some(s), None) => format!("CVSS {s:.1}"),
        _ => "CVSS 未提供".into(),
    };
    format!(
        "{} · {} · {} · {} · {} · 发布 {} · {}",
        m.cve,
        m.confidence.label(),
        kev,
        cvss,
        m.affected_desc,
        m.published,
        m.summary
    )
}

/// 结论等级（见 docs/ARCHITECTURE.md “固件已知漏洞”）：
/// - 确认受影响且在 KEV 中 → 红；
/// - 确认受影响、CVSS ≥ 7 或未提供 CVSS → 黄；确认受影响但只有中低危 → 绿（提示更新）；
/// - 只匹配到型号/版本无法比较：该型号有 KEV 漏洞 → 黄（可能受影响，不标红）；否则 → 绿（提示信息）；
/// - 型号未识别或品牌不在库中 → 灰。
fn level(a: &Assessment) -> Severity {
    let exact: Vec<&Match> = a
        .matches
        .iter()
        .filter(|m| m.confidence == Confidence::Exact)
        .collect();
    if exact.iter().any(|m| m.kev) {
        Severity::Red
    } else if exact.iter().any(|m| m.cvss.is_none_or(|s| s >= 7.0))
        || a.matches.iter().any(|m| m.kev)
    {
        Severity::Yellow
    } else if !a.matches.is_empty() || a.brand.is_some() && a.model.is_some() {
        Severity::Green
    } else {
        Severity::Gray
    }
}

fn build_finding(items: &[Assessment]) -> Finding {
    let as_of = data_as_of();
    let data_line = format!(
        "数据截至 {}（CVE List V5 + CISA KEV 目录 {}，内置离线数据，共 {} 条路由器/光猫漏洞记录）",
        if as_of.is_empty() { "未知" } else { as_of },
        DB.kev_catalog,
        DB.records.len()
    );
    let worst = items.iter().map(level).max().unwrap_or(Severity::Gray);
    let mut ev = vec![data_line];
    let mut lines_left = 12usize;
    for a in items {
        let brand = a.brand.map(brand_label).unwrap_or("未识别/不在库中的品牌");
        let model = a.model.clone().unwrap_or_else(|| "型号未识别".into());
        let fw =
            a.fw.clone()
                .unwrap_or_else(|| "未知（需登录设备读取）".into());
        let kev_n = a.matches.iter().filter(|m| m.kev).count();
        ev.push(format!(
            "{}：品牌 {}，型号 {}，固件版本 {}，匹配型号键 {}，命中 {} 个 CVE（其中 {} 个在 KEV 中）",
            a.who,
            brand,
            model,
            fw,
            if a.model_keys.is_empty() {
                "无".to_string()
            } else {
                a.model_keys.join("/")
            },
            a.matches.len(),
            kev_n
        ));
        for m in a.matches.iter().take(lines_left) {
            ev.push(match_line(m));
        }
        if a.matches.len() > lines_left {
            ev.push(format!(
                "……另有 {} 个 CVE 未列出",
                a.matches.len() - lines_left
            ));
        }
        lines_left = lines_left.saturating_sub(a.matches.len()).max(3);
    }

    let fix = "1. 登录路由器/光猫管理页面，在“系统升级/固件更新”中检查并安装最新固件，能开自动升级就打开，也可到厂商官网按完整型号下载；\
               2. 关闭“远程管理/外网访问管理页面”和不用的 UPnP；\
               3. 厂商已停止更新（停产/EOL、超过 5 年没有新固件）的型号，建议更换新设备；运营商光猫可打客服电话要求更换。";
    let all: Vec<&Match> = items.iter().flat_map(|a| a.matches.iter()).collect();
    let exact_n = all
        .iter()
        .filter(|m| m.confidence == Confidence::Exact)
        .count();
    let kev_n = all.iter().filter(|m| m.kev).count();
    let known_model = items
        .iter()
        .any(|a| a.model.is_some() || !a.model_keys.is_empty());
    let any_fw = items.iter().any(|a| a.fw.is_some());

    let f = Finding::new("GW-CVE", Module::Gateway, worst, "");
    let f = match worst {
        Severity::Red => f
            .strength(Strength::Strong)
            .with_title(format!(
                "固件存在已被在野利用的已知漏洞（{exact_n} 个确认受影响）"
            ))
            .what("你的设备型号和固件版本落在已公开漏洞的受影响范围内，其中有漏洞已被 CISA 列为“已知被在野利用”，攻击者正在实际使用。")
            .risk("这类漏洞常被僵尸网络（如 Mirai 变种）用来批量入侵家用路由器/光猫，进而劫持上网流量、监控家中设备或把设备变成攻击跳板。")
            .fix(format!("尽快处理：{fix}")),
        Severity::Yellow if exact_n > 0 => f
            .with_title(format!("固件存在已知高危漏洞（{exact_n} 个确认受影响）"))
            .what("你的设备型号和固件版本落在已公开高危漏洞的受影响范围内（目前没有列入在野利用目录）。")
            .risk("漏洞细节已公开，攻击者可能利用它控制设备；多数需要能访问管理页面（局域网内或开启了远程管理时的公网）。")
            .fix(fix),
        Severity::Yellow => f
            .with_title(format!("该型号有被在野利用的已知漏洞（{kev_n} 个），可能受影响"))
            .what(if any_fw {
                "你的设备型号有已被在野利用的已知漏洞，但固件版本与漏洞记录的版本格式无法准确比较，因此只能判断为“可能受影响”。"
            } else {
                "你的设备型号有已被在野利用的已知漏洞。是否受影响取决于固件版本，而固件版本需要登录设备才能读取，所以这里标为“可能受影响”，不标红。"
            })
            .risk("如果固件没有更新到修复版本，攻击者可能利用这些漏洞控制设备。")
            .fix(fix),
        Severity::Green if !all.is_empty() => f
            .with_title(format!(
                "该型号有 {} 个已知漏洞记录，暂不能确认受影响",
                all.len()
            ))
            .what(if exact_n > 0 {
                "当前固件落在部分中低危漏洞的受影响范围内，没有发现高危或在野利用的漏洞。"
            } else {
                "该型号有已公开的漏洞记录（均未列入在野利用目录）。是否受影响取决于固件版本，固件版本需要登录设备读取，因此不作为问题计分。"
            })
            .risk("型号相同不代表一定受影响：厂商通常已在新固件中修复。保持固件最新即可。")
            .fix(fix),
        Severity::Green => f
            .with_title("未发现该型号的已知漏洞记录")
            .what("在内置的漏洞库中没有找到与你的设备型号匹配的记录。")
            .risk("这不等于没有漏洞：库中只收录公开分配了 CVE 编号且写明型号的漏洞，运营商定制光猫的很多问题不会公开。")
            .fix(fix),
        _ => f
            .with_title(if known_model {
                "固件已知漏洞未检测（品牌不在漏洞库覆盖范围）"
            } else {
                "固件已知漏洞未检测（未识别到设备型号）"
            })
            .what(if known_model {
                "识别到了设备型号，但品牌不在内置漏洞库的覆盖范围内，无法判断。"
            } else {
                "没有从 UPnP 描述、管理页面标题中识别出路由器/光猫的具体型号，无法查询已知漏洞。"
            })
            .risk("路由器登录检测功能完成后，可以直接读取型号和固件版本，再做准确比对。")
            .fix(fix),
    };
    let f = f.evidences(ev);
    match items
        .iter()
        .find(|a| level(a) == worst)
        .and_then(|a| a.target)
    {
        Some(ip) if worst > Severity::Green => f.target(ip),
        _ => f,
    }
}

trait WithTitle {
    fn with_title(self, t: impl Into<String>) -> Self;
}
impl WithTitle for Finding {
    fn with_title(mut self, t: impl Into<String>) -> Self {
        self.title = t.into();
        self
    }
}

/// 根据品牌、型号和固件版本给出 GW-CVE 结论。供路由器登录检测读到固件版本后调用。
pub fn evaluate_firmware(brand: &str, model: &str, version: Option<&str>) -> Finding {
    let a = assess(
        "设备".into(),
        None,
        brand,
        model,
        Some(model),
        version.map(str::trim).filter(|s| !s.is_empty()),
    );
    build_finding(&[a])
}

/// 不登录时的 GW-CVE：用网关（及上游光猫）的 UPnP 型号、管理页面标题等识别型号，固件版本未知。
pub fn gateway_finding(
    gw: Option<&Device>,
    upstream: Option<&Device>,
    igd_model: Option<&str>,
) -> Finding {
    let mut items = vec![];
    if let Some(g) = gw {
        items.push(device_assessment(g, "网关", igd_model));
    }
    if let Some(u) = upstream {
        items.push(device_assessment(u, "上游光猫", None));
    }
    build_finding(&items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization() {
        assert_eq!(normalize_model("TL-WDR5620"), "WDR5620");
        assert_eq!(normalize_model("WDR5620"), "WDR5620");
        assert_eq!(normalize_model("TP-LINK TL-WDR5620 V2"), "WDR5620");
        assert_eq!(normalize_model("tl-wdr5620"), "WDR5620");
        assert_eq!(normalize_model("ZXHN F670L"), "F670L");
        assert_eq!(normalize_model("ZXHN-F660T"), "F660T");
        assert_eq!(normalize_model("HUAWEI EchoLife HG8245H"), "HG8245H");
        assert_eq!(normalize_model("Archer C50 (V3)"), "ARCHERC50");
        assert_eq!(normalize_model("Archer C50 v3"), "ARCHERC50");
        assert_eq!(normalize_model("RAX50v2"), "RAX50V2");
        assert_eq!(normalize_model("DIR-645"), "DIR645");
        assert!(normalize_parts("Archer C50 V3").1);
        assert!(!normalize_parts("HG532").1);
        // 只有品牌名不构成型号
        assert!(!usable_key(&normalize_model("TP-LINK Router")));
    }

    #[test]
    fn versions() {
        use Ordering::*;
        assert_eq!(compare_versions("1.0.12", "1.0.13"), Some(Less));
        assert_eq!(compare_versions("1.0.12", "1.0.12"), Some(Equal));
        assert_eq!(compare_versions("V15.03.05.18", "15.03.05.18"), Some(Equal));
        assert_eq!(compare_versions("1.0.10", "1.0.9"), Some(Greater));
        assert_eq!(compare_versions("1.0", "1.0.1"), Some(Less));
        assert_eq!(
            compare_versions(
                "1.0.12 Build 20200101 rel.123",
                "1.0.12 Build 20210101 rel.5"
            ),
            Some(Less)
        );
        assert_eq!(
            compare_versions("1.0.12 Build 20200101 rel.123", "1.0.13"),
            Some(Less)
        );
        assert_eq!(
            compare_versions("1.1.4 Build 20230219 rel.53613", "1.1.4 Build 20230219"),
            Some(Equal)
        );
        // 前缀后接字母：无法判断
        assert_eq!(
            compare_versions("1.0.12", "1.0.12 Build 20200101 rel.123"),
            None
        );
        assert_eq!(
            compare_versions("V100R019C10SPC100", "V100R019C10SPC200"),
            Some(Less)
        );
        assert_eq!(
            compare_versions("V100R019C10SPC300", "V100R019C10SPC200"),
            Some(Greater)
        );
        // 华为版本号段不同（C10 vs SPC）无法比较
        assert_eq!(compare_versions("V100R019C10", "V100R019SPC200"), None);
        assert_eq!(compare_versions("customized versions", "1.0"), None);
        assert_eq!(compare_versions("", "1.0"), None);
        // 单段数字（硬件版本、日期）不比较
        assert_eq!(compare_versions("V8", "V9"), None);
        assert_eq!(compare_versions("1.0.12 Build 20200101", "241108"), None);
    }

    fn aff(ver: Vec<RawVer>, def: Option<&str>) -> RawAff {
        RawAff {
            b: "tplink".into(),
            product: "X".into(),
            src: "cna".into(),
            default_status: def.map(String::from),
            ver,
        }
    }
    fn v(version: &str, lt: Option<&str>, status: &str) -> RawVer {
        RawVer {
            version: Some(version.into()),
            less_than: lt.map(String::from),
            less_than_or_equal: None,
            version_type: None,
            status: Some(status.into()),
        }
    }

    #[test]
    fn judging() {
        let range = aff(vec![v("0", Some("1.1.4 Build 20230219"), "affected")], None);
        assert_eq!(judge(&range, None, false), Some(Confidence::ModelOnly));
        assert_eq!(
            judge(&range, Some("1.1.3 Build 20220101 rel.1"), false),
            Some(Confidence::Exact)
        );
        assert_eq!(judge(&range, Some("1.1.5 Build 20240101"), false), None);
        assert_eq!(
            judge(&range, Some("1.1.4"), false),
            Some(Confidence::Possible)
        );
        // 硬件版本不明：降为“可能”
        assert_eq!(
            judge(&range, Some("1.0.0 Build 20200101"), true),
            Some(Confidence::Possible)
        );
        let single = aff(vec![v("V15.03.05.18", None, "affected")], None);
        assert_eq!(
            judge(&single, Some("15.03.05.18"), false),
            Some(Confidence::Exact)
        );
        assert_eq!(judge(&single, Some("V15.03.05.20"), false), None);
        assert_eq!(
            judge(&single, Some("V15.03.05.10"), false),
            Some(Confidence::Possible)
        );
        let custom = aff(vec![v("customized versions", None, "affected")], None);
        assert_eq!(
            judge(&custom, Some("V100R001C01B020"), false),
            Some(Confidence::Possible)
        );
        let unaff = aff(
            vec![
                v("0", Some("2.0"), "affected"),
                v("2.0", Some("*"), "unaffected"),
            ],
            Some("unaffected"),
        );
        assert_eq!(judge(&unaff, Some("2.1"), false), None);
        assert_eq!(judge(&unaff, Some("1.9"), false), Some(Confidence::Exact));
        // 只有 defaultStatus=affected、没有明确包含当前版本的表达式：最多“可能”
        let dflt = aff(vec![v("3.0", Some("*"), "unaffected")], Some("affected"));
        assert_eq!(judge(&dflt, Some("2.0"), false), Some(Confidence::Possible));
        assert_eq!(judge(&dflt, Some("3.1"), false), None);
        // 取自描述文字的记录：最多“可能”；明确比上界新时不报
        let mut desc = aff(vec![v("0", Some("1.1.4 Build 20230219"), "affected")], None);
        desc.src = "desc".into();
        assert_eq!(
            judge(&desc, Some("1.1.3 Build 20220101"), false),
            Some(Confidence::Possible)
        );
        assert_eq!(judge(&desc, Some("1.1.5 Build 20240101"), false), None);
        let mut adp = aff(vec![v("0", Some("12.0"), "affected")], None);
        adp.src = "adp".into();
        assert_eq!(
            judge(&adp, Some("3.16.9 Build 200409"), false),
            Some(Confidence::Possible)
        );
        let mut date = v("0", Some("241108"), "affected");
        date.version_type = Some("date".into());
        assert_eq!(
            judge(&aff(vec![date], None), Some("1.0.0"), false),
            Some(Confidence::Possible)
        );
        let none = aff(vec![], None);
        assert_eq!(judge(&none, Some("1.0"), false), Some(Confidence::Possible));
    }

    #[test]
    fn candidate_keys_huge_text_is_fast() {
        // 网关所有端口的详情（标题、Server 头，均由设备控制）都会拼进型号文本。
        let text: String = (0..30_000).map(|i| format!("M{i} ")).collect();
        let t = std::time::Instant::now();
        let keys = candidate_keys(&text);
        // 旧实现（Vec::contains 去重）在这里要约 3 秒（release），调试构建更久。
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        assert!(keys.len() <= 3 * MAX_MODEL_TOKENS + 1);
        // 去重后顺序与以前一致：整串在前，然后是单词、双词、三词。
        assert_eq!(keys[0], normalize_model(&text));
        assert_eq!(keys[1], "M10");
    }

    #[test]
    fn brands() {
        assert_eq!(brand_key("TP-LINK TECHNOLOGIES CO.,LTD."), Some("tplink"));
        assert_eq!(brand_key("tplink"), Some("tplink"));
        assert_eq!(brand_key("华为"), Some("huawei"));
        assert_eq!(brand_key("MERCURY MW325R"), Some("mercury"));
        assert_eq!(brand_key("Hikvision"), None);
    }

    #[test]
    fn database_loads() {
        assert!(DB.records.len() > 1000, "records: {}", DB.records.len());
        assert_eq!(data_as_of(), "2026-12-12");
    }

    #[test]
    fn huawei_hg532_cve_2017_17215() {
        let r = lookup("Huawei", "HG532", None);
        let m = r
            .iter()
            .find(|m| m.cve == "CVE-2017-17215")
            .expect("CVE-2017-17215");
        // 已核对：CVE-2017-17215 不在 CISA KEV 目录（2026.12.11 版）中
        assert!(!m.kev);
        assert_eq!(m.confidence, Confidence::ModelOnly);
        assert!(m.affected_desc.contains("customized versions"));
        // 记录写的是 "customized versions"：有版本也只能判断“可能”
        let r = lookup("huawei", "EchoLife HG532", Some("V100R001C01B020"));
        let m = r.iter().find(|m| m.cve == "CVE-2017-17215").unwrap();
        assert_eq!(m.confidence, Confidence::Possible);
        // 型号匹配但都不在 KEV、版本未知：绿色提示，不计为问题
        let f = evaluate_firmware("华为", "HG532", None);
        assert_eq!(f.severity, Severity::Green);
        assert!(f.evidence.iter().any(|e| e.contains("CVE-2017-17215")));
        assert!(f.evidence.iter().any(|e| e.contains("数据截至 2026-12-12")));
    }

    #[test]
    fn kev_model_only_is_yellow_not_red() {
        // CVE-2023-1389：TP-Link Archer AX21 命令注入，CISA KEV 2023-05-01 收录；
        // 记录的 affected 为 n/a，型号和 "before 1.1.4 Build 20230219" 取自描述。
        let r = lookup("TP-Link", "Archer AX21", None);
        let m = r
            .iter()
            .find(|m| m.cve == "CVE-2023-1389")
            .expect("CVE-2023-1389");
        assert!(m.kev);
        assert_eq!(m.kev_date_added.as_deref(), Some("2023-05-01"));
        assert_eq!(m.confidence, Confidence::ModelOnly);
        let f = evaluate_firmware("tplink", "Archer AX21", None);
        assert_eq!(f.severity, Severity::Yellow);
        assert!(f
            .evidence
            .iter()
            .any(|e| e.contains("CVE-2023-1389") && e.contains("KEV")));
        // 旧固件：取自描述文字，最多“可能受影响”（黄，不标红）
        let r = lookup("tplink", "Archer AX21", Some("1.1.3 Build 20220101 rel.1"));
        let m = r.iter().find(|m| m.cve == "CVE-2023-1389").unwrap();
        assert_eq!(m.confidence, Confidence::Possible);
        // 修复后的固件：不再报告
        let r = lookup("tplink", "Archer AX21", Some("1.1.4 Build 20230219 rel.1"));
        assert!(r.iter().all(|m| m.cve != "CVE-2023-1389"));
    }

    #[test]
    fn kev_exact_is_red() {
        // CVE-2015-2051：D-Link DIR-645 HNAP 命令注入，KEV 2022-02-10 收录；
        // 记录 CNA 字段 vendor/product 为 n/a，CISA ADP 给出 "≤ 1.04b12" → 只能“可能受影响”。
        let r = lookup("D-Link", "DIR-645", Some("1.03"));
        let m = r
            .iter()
            .find(|m| m.cve == "CVE-2015-2051")
            .expect("CVE-2015-2051");
        assert!(m.kev);
        assert_eq!(m.confidence, Confidence::Possible);
        // CVE-2023-39780：ASUS RT-AX55，KEV 2025-06-02；CNA 填写了版本 3.0.0.4.386.51598
        let f = evaluate_firmware("ASUS", "RT-AX55", Some("3.0.0.4.386.51598"));
        assert_eq!(f.severity, Severity::Red, "{:?}", f.evidence);
        assert!(f.evidence.iter().any(|e| e.contains("CVE-2023-39780")));
        // 更新的固件：该条不再“确认受影响”，也不标红
        let f = evaluate_firmware("ASUS", "RT-AX55", Some("3.0.0.4.388.24000"));
        assert_ne!(f.severity, Severity::Red);
    }

    #[test]
    fn unrelated_vendor_does_not_match() {
        // 同一型号字符串，换成不相关的品牌不应命中
        assert!(lookup("Hikvision", "HG532", None).is_empty());
        assert!(lookup("tplink", "HG532", None)
            .iter()
            .all(|m| m.cve != "CVE-2017-17215"));
        // 只有品牌没有型号：不报告厂商级记录
        assert!(lookup("huawei", "Huawei Router", None).is_empty());
        assert!(lookup("tplink", "", None).is_empty());
        let f = evaluate_firmware("Hikvision", "DS-2CD2042WD", None);
        assert_eq!(f.severity, Severity::Gray);
    }

    #[test]
    fn gateway_finding_from_upnp_model() {
        use crate::model::DeviceKind;
        let mut g = Device::new("192.168.1.1".parse().unwrap());
        g.is_gateway = true;
        g.kind = DeviceKind::Router;
        g.vendor = Some("TP-LINK TECHNOLOGIES CO.,LTD.".into());
        g.model = Some("TP-LINK TL-WDR5620".into());
        g.hostnames.push("XiaoQiang".into());
        let f = gateway_finding(Some(&g), None, Some("TP-LINK TL-WDR5620"));
        assert_eq!(f.rule_id, "GW-CVE");
        // CVE-2024-46486（TL-WDR5620，未列入 KEV）：版本未知 → 绿色提示，列出 CVE
        assert_eq!(f.severity, Severity::Green, "{:?}", f.evidence);
        assert!(f.evidence.iter().any(|e| e.contains("CVE-2024-46486")));
        assert!(f.evidence.iter().any(|e| e.contains("固件版本 未知")));

        // 识别不出型号：灰色，如实说明
        let mut u = Device::new("192.168.1.1".parse().unwrap());
        u.is_gateway = true;
        let f = gateway_finding(Some(&u), None, None);
        assert_eq!(f.severity, Severity::Gray);
        assert!(f.title.contains("未识别到设备型号"));
        let f = gateway_finding(None, None, None);
        assert_eq!(f.severity, Severity::Gray);
    }
}

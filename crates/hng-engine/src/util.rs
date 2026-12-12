//! 通用工具：时间、MAC 规范化、子进程、文本清洗。

use std::time::Duration;

pub fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// 规范化 MAC 为小写、冒号分隔、两位一组。无效返回 None。
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() == 6 {
        let mut out = Vec::with_capacity(6);
        for p in parts {
            if p.is_empty() || p.len() > 2 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(format!("{:0>2}", p.to_lowercase()));
        }
        return Some(out.join(":"));
    }
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() == 12 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '.') {
        let h = hex.to_lowercase();
        return Some(
            (0..6)
                .map(|i| &h[i * 2..i * 2 + 2])
                .collect::<Vec<_>>()
                .join(":"),
        );
    }
    None
}

/// 本地管理位为 1 的 MAC（手机“私有/随机 MAC”）：第一个字节的第二低位。
pub fn is_locally_administered(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16)
        .map(|b| b & 0x02 != 0)
        .unwrap_or(false)
}

/// 运行系统命令（只用于读取系统信息，如 arp 表、WiFi 信息）。带超时，不弹出控制台窗口。
pub async fn run_cmd(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW：图形界面调用时不闪黑框。
        cmd.creation_flags(0x0800_0000);
    }
    let out = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    Some(decode_console(&out.stdout))
}

/// Windows 中文系统命令行输出可能是 GBK；先按 UTF-8 解，失败则做 GBK 尽力解码（仅保留 ASCII 部分）。
fn decode_console(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b
            .iter()
            .map(|&c| if c.is_ascii() { c as char } else { ' ' })
            .collect(),
    }
}

/// 清洗外部设备返回的文本：去控制字符、截断。外部输入一律视为不可信。
pub fn clean_text(b: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(b);
    let mut out = String::new();
    // 自己计数：每轮都 out.chars().count() 在大量控制字符的输入上是 O(n·max)。
    let mut n = 0usize;
    for c in s.chars() {
        if n >= max {
            out.push('…');
            break;
        }
        if c == '\n' || c == '\r' || c == '\t' {
            out.push(' ');
            n += 1;
        } else if !c.is_control() {
            out.push(c);
            n += 1;
        }
    }
    let collapsed: Vec<&str> = out.split_whitespace().collect();
    collapsed.join(" ")
}

pub fn random_label(len: usize) -> String {
    use rand::Rng;
    const CH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut r = rand::thread_rng();
    (0..len)
        .map(|_| CH[r.gen_range(0..CH.len())] as char)
        .collect()
}

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mac_normalization() {
        assert_eq!(
            normalize_mac("A4-5E-60-0-1-2").unwrap(),
            "a4:5e:60:00:01:02"
        );
        assert_eq!(
            normalize_mac("a45e.6000.1122").unwrap(),
            "a4:5e:60:00:11:22"
        );
        assert!(normalize_mac("zz:00:00:00:00:00").is_none());
        assert!(is_locally_administered("da:a1:19:00:00:01"));
        assert!(!is_locally_administered("a4:5e:60:00:11:22"));
    }
    #[test]
    fn clean() {
        assert_eq!(
            clean_text(b"SSH-2.0-dropbear\r\n\x1b[0m", 100),
            "SSH-2.0-dropbear [0m"
        );
        assert_eq!(clean_text("密码abc".as_bytes(), 2), "密码…");
    }

    /// 旧实现（每轮重新数字符），用作对照。
    fn clean_text_reference(b: &[u8], max: usize) -> String {
        let s = String::from_utf8_lossy(b);
        let mut out = String::new();
        for c in s.chars() {
            if out.chars().count() >= max {
                out.push('…');
                break;
            }
            if c == '\n' || c == '\r' || c == '\t' {
                out.push(' ');
            } else if !c.is_control() {
                out.push(c);
            }
        }
        out.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    proptest::proptest! {
        #[test]
        fn clean_text_same_as_reference(
            b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300),
            max in 0usize..40,
        ) {
            let got = clean_text(&b, max);
            proptest::prop_assert_eq!(&got, &clean_text_reference(&b, max));
            // 输出永远不含控制字符，长度有上限。
            proptest::prop_assert!(!got.chars().any(|c| c.is_control()));
            proptest::prop_assert!(got.chars().count() <= max + 1);
        }
    }
}

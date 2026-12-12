//! 各适配器登录所需的口令编码/哈希。全部照抄公开开源实现，并带已知测试向量。
//! 这些函数只做哈希/编码，不接触磁盘、不打印。

use sha1::Sha1;
use sha2::{Digest, Sha256};

/// 小米路由器口令哈希。
/// 依据：scientifichackers/pymiwifi `pymiwifi/api.py`（v0.0.2）与
/// dmamontov/hass-miwifi `custom_components/miwifi/luci.py`（commit 8442d60）。
/// 公钥常量 "a2ffa5c9be07488bbb04a3a47d3c5f6a" 来自上述两处。
/// hash = sha1(nonce + sha1(password + PUBLIC_KEY))
pub const MIWIFI_PUBLIC_KEY: &str = "a2ffa5c9be07488bbb04a3a47d3c5f6a";

fn sha1_hex(s: &str) -> String {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

pub fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

pub fn miwifi_password_hash(nonce: &str, password: &str) -> String {
    let inner = sha1_hex(&format!("{password}{MIWIFI_PUBLIC_KEY}"));
    sha1_hex(&format!("{nonce}{inner}"))
}

/// 小米登录 nonce：`type_mac_time_rand`（type 固定 0）。服务器只是把它回带进哈希，
/// 任何合法字符串都可用；我们用本机信息 + 随机数构造一个真实设备也会产生的格式。
pub fn miwifi_nonce(mac: &str, unix_time: u64, rand: u32) -> String {
    format!("0_{mac}_{unix_time}_{}", rand % 1000)
}

/// TP-Link 经典 `tplogin.cn` JSON(stok) 登录的口令编码（`securityEncode`）。
/// 依据：tplinkrouterc6u `tplinkrouterc6u/client/xdr.py`（PyPI v5.45.0，`_security_encode`/`_encode_password`）。
/// 两个固定字典常量 KEY1/KEY2 来自该文件。
const TPLINK_KEY1: &str = "RDpbLfCPsJZ7fiv";
const TPLINK_KEY2: &str = concat!(
    "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD",
    "02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLg",
    "MLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ",
    "1xtXcPcf1aT303wAQhv66qzW"
);

fn tplink_security_encode(data1: &str, data2: &str, dict: &str) -> String {
    let d1: Vec<char> = data1.chars().collect();
    let d2: Vec<char> = data2.chars().collect();
    let dc: Vec<char> = dict.chars().collect();
    let dict_len = dc.len() as u32;
    let mut res = String::new();
    for c in 0..d1.len().max(d2.len()) {
        let (mut a, mut b): (u32, u32) = (187, 187);
        if c >= d1.len() {
            a = d2[c] as u32;
        } else if c >= d2.len() {
            b = d1[c] as u32;
        } else {
            b = d1[c] as u32;
            a = d2[c] as u32;
        }
        res.push(dc[((b ^ a) % dict_len) as usize]);
    }
    res
}

pub fn tplink_encode_password(password: &str) -> String {
    tplink_security_encode(password, TPLINK_KEY1, TPLINK_KEY2)
}

/// ZTE ZXHN 光猫 web 登录口令哈希。
/// 依据：vevsvevs/zte-f6600p-exporter `zte_f6600p_export.py`（commit 450d624，`login`）。
/// hashed = sha256(password + nonce)
pub fn zte_password_hash(password: &str, nonce: &str) -> String {
    sha256_hex(&format!("{password}{nonce}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 向量用参考实现（Python）离线算出，锁定我们的实现与公开实现一致。
    #[test]
    fn miwifi_vector() {
        // sha1("password123" + key) 及最终 hash，见参考实现。
        let nonce = "0_00:11:22:33:44:55_1700000000_123";
        assert_eq!(
            miwifi_password_hash(nonce, "password123"),
            "ed448baa3915cf9a748b582fcf8cf668b91ae014"
        );
    }

    #[test]
    fn miwifi_nonce_format() {
        assert_eq!(
            miwifi_nonce("00:11:22:33:44:55", 1700000000, 1123),
            "0_00:11:22:33:44:55_1700000000_123"
        );
    }

    #[test]
    fn tplink_vector() {
        assert_eq!(tplink_encode_password("admin"), "WaQ7xbhc9TefbwK");
    }

    #[test]
    fn zte_vector() {
        assert_eq!(
            zte_password_hash("admin", "abc123"),
            "7822d3855098190d08e72c9961c9c70cfd9af37bb7ab888fddc1d765a7dd71b5"
        );
    }
}

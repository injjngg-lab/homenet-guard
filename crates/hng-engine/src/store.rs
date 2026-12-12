//! 本地加密存储：记住“我的设备”、上次的网关 MAC 等，用于陌生设备提醒和 ARP 变化检测。
//!
//! - 数据只存在本机用户目录，使用 ChaCha20-Poly1305 加密；
//! - 密钥保存在同目录的独立文件中，仅当前用户可读（Unix 0600；Windows 用户目录默认 ACL）。
//!   后续版本会把密钥迁移到系统密钥库（Windows DPAPI / macOS 钥匙串）；
//! - “一键清空”删除密钥文件，历史数据立即不可恢复。

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownDevice {
    pub first_seen: String,
    pub last_seen: String,
    pub last_ip: String,
    /// 用户标注：mine / unknown / 自定义名称
    pub label: Option<String>,
    pub vendor: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkState {
    pub gateway_mac: Option<String>,
    pub devices: BTreeMap<String, KnownDevice>,
    pub scans: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// 按“网关 MAC”区分不同网络（家里/公司），互不混淆。
    pub networks: BTreeMap<String, NetworkState>,
}

pub struct Store {
    dir: PathBuf,
}

const MAGIC: &[u8; 4] = b"HNG1";

impl Store {
    pub fn default_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("HomeNetGuard")
    }

    pub fn open(dir: impl AsRef<Path>) -> anyhow::Result<Store> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        restrict_dir(&dir);
        Ok(Store { dir })
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("state.key")
    }
    fn data_path(&self) -> PathBuf {
        self.dir.join("state.bin")
    }

    fn key(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        let p = self.key_path();
        if let Ok(b) = std::fs::read(&p) {
            if b.len() == 32 {
                let mut k = Zeroizing::new([0u8; 32]);
                k.copy_from_slice(&b);
                return Ok(k);
            }
        }
        let k: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
        write_private(&p, &k[..])?;
        Ok(k)
    }

    pub fn load(&self) -> State {
        let Ok(b) = std::fs::read(self.data_path()) else {
            return State::default();
        };
        let Ok(k) = self.key() else {
            return State::default();
        };
        if b.len() < 4 + 12 + 16 || &b[..4] != MAGIC {
            return State::default();
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k[..]));
        let nonce = Nonce::from_slice(&b[4..16]);
        match cipher.decrypt(nonce, &b[16..]) {
            Ok(plain) => {
                let plain = Zeroizing::new(plain);
                serde_json::from_slice(&plain).unwrap_or_default()
            }
            Err(_) => State::default(),
        }
    }

    pub fn save(&self, s: &State) -> anyhow::Result<()> {
        let k = self.key()?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k[..]));
        let nonce_b: [u8; 12] = rand::random();
        let plain = Zeroizing::new(serde_json::to_vec(s)?);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_b), plain.as_slice())
            .map_err(|_| anyhow::anyhow!("加密失败"))?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&nonce_b);
        out.extend_from_slice(&ct);
        let tmp = self.dir.join("state.bin.tmp");
        write_private(&tmp, &out)?;
        std::fs::rename(tmp, self.data_path())?;
        Ok(())
    }

    /// 一键清空：先删密钥（使数据不可解密），再删数据。
    pub fn wipe(&self) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(self.key_path());
        let _ = std::fs::remove_file(self.data_path());
        Ok(())
    }
}

fn write_private(p: &Path, data: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(p)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(p, data)?;
        Ok(())
    }
}

fn restrict_dir(_d: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(_d, std::fs::Permissions::from_mode(0o700));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_wipe() {
        let dir = std::env::temp_dir().join(format!("hng-test-{}", crate::util::random_label(8)));
        let st = Store::open(&dir).unwrap();
        let mut s = State::default();
        s.networks.entry("aa:bb".into()).or_default().gateway_mac = Some("aa:bb".into());
        st.save(&s).unwrap();
        let raw = std::fs::read(dir.join("state.bin")).unwrap();
        assert!(
            !String::from_utf8_lossy(&raw).contains("aa:bb"),
            "数据必须加密"
        );
        assert_eq!(
            st.load().networks["aa:bb"].gateway_mac.as_deref(),
            Some("aa:bb")
        );
        st.wipe().unwrap();
        assert!(st.load().networks.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}

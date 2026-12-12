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
    /// 本机所在网段（如 192.168.1.0/24），网关 MAC 变化时用来找回同一个网络的记录。
    #[serde(default)]
    pub subnet: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// 按“网关 MAC”区分不同网络（家里/公司），互不混淆。
    pub networks: BTreeMap<String, NetworkState>,
}

impl State {
    /// 取这次体检对应的网络记录。
    ///
    /// 记录按网关 MAC 区分；但“网关 MAC 和上次不同”（换了路由器，或有设备冒充路由器）
    /// 恰恰是 ARP-002 要发现的情况，只按 MAC 查找会把它当成一个从没见过的新网络，
    /// 上次的网关 MAC 永远读不到。所以按 MAC 找不到时，再找“同一网段、且这次看到的
    /// 其他设备里至少一半是它的已知设备”的记录，把它转到新的网关 MAC 下继续使用。
    /// `seen` 是本次发现的设备 MAC（不含本机：同一台电脑会出现在不同网络里）。
    pub fn network_for(
        &mut self,
        gateway_mac: &str,
        subnet: Option<&str>,
        seen: &[String],
    ) -> &mut NetworkState {
        if !self.networks.contains_key(gateway_mac) {
            if let Some(subnet) = subnet {
                let best = self
                    .networks
                    .iter()
                    .filter(|(_, n)| n.subnet.as_deref() == Some(subnet))
                    .filter_map(|(k, n)| {
                        let known: Vec<&String> = n
                            .devices
                            .keys()
                            .filter(|m| Some(m.as_str()) != n.gateway_mac.as_deref())
                            .collect();
                        let overlap = known.iter().filter(|m| seen.contains(m)).count();
                        (overlap >= 1 && overlap * 2 >= known.len()).then(|| (overlap, k.clone()))
                    })
                    .max();
                if let Some((_, old)) = best {
                    if let Some(n) = self.networks.remove(&old) {
                        self.networks.insert(gateway_mac.to_string(), n);
                    }
                }
            }
        }
        let n = self.networks.entry(gateway_mac.to_string()).or_default();
        if subnet.is_some() {
            n.subnet = subnet.map(|s| s.to_string());
        }
        n
    }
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
        match self.load_encrypted(&self.data_path()) {
            Some(plain) => serde_json::from_slice(&plain).unwrap_or_default(),
            None => State::default(),
        }
    }

    pub fn save(&self, s: &State) -> anyhow::Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(s)?);
        self.save_encrypted(&self.data_path(), &plain)
    }

    fn load_encrypted(&self, path: &Path) -> Option<Zeroizing<Vec<u8>>> {
        let b = std::fs::read(path).ok()?;
        let k = self.key().ok()?;
        if b.len() < 4 + 12 + 16 || &b[..4] != MAGIC {
            return None;
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k[..]));
        let nonce = Nonce::from_slice(&b[4..16]);
        cipher.decrypt(nonce, &b[16..]).ok().map(Zeroizing::new)
    }

    fn save_encrypted(&self, path: &Path, plain: &[u8]) -> anyhow::Result<()> {
        let k = self.key()?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k[..]));
        let nonce_b: [u8; 12] = rand::random();
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_b), plain)
            .map_err(|_| anyhow::anyhow!("加密失败"))?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&nonce_b);
        out.extend_from_slice(&ct);
        let mut tmp_name = path.as_os_str().to_owned();
        tmp_name.push(".tmp");
        let tmp = PathBuf::from(tmp_name);
        write_private(&tmp, &out)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    /// 命名的加密数据块（例如一键修复的备份 `fixbackup-<id>`）。名字只允许小写字母、数字和 `-`。
    fn blob_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        if name.is_empty()
            || name.len() > 80
            || !name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            anyhow::bail!("名称不合法");
        }
        Ok(self.dir.join(format!("{name}.bin")))
    }

    /// 加密保存一个命名数据块（与设备清单同一把密钥）。
    pub fn save_blob(&self, name: &str, plain: &[u8]) -> anyhow::Result<()> {
        let p = self.blob_path(name)?;
        self.save_encrypted(&p, plain)
    }

    /// 读取并解密一个命名数据块；不存在、密钥已删或被篡改时返回 `None`。
    pub fn load_blob(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        let p = self.blob_path(name).ok()?;
        self.load_encrypted(&p)
    }

    /// 列出某前缀的命名数据块（按名称排序）。
    pub fn list_blobs(&self, prefix: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter_map(|n| n.strip_suffix(".bin").map(|s| s.to_string()))
                    .filter(|n| n.starts_with(prefix) && self.blob_path(n).is_ok())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    /// 一键清空：先删密钥（使数据不可解密），再删数据。
    pub fn wipe(&self) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(self.key_path());
        let _ = std::fs::remove_file(self.data_path());
        for n in self.list_blobs("") {
            if let Ok(p) = self.blob_path(&n) {
                let _ = std::fs::remove_file(p);
            }
        }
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
    fn known(st: &mut State, gw: &str, subnet: &str, macs: &[&str]) {
        let n = st.network_for(gw, Some(subnet), &[]);
        n.gateway_mac = Some(gw.into());
        n.scans = 1;
        n.devices.insert(gw.into(), KnownDevice::default());
        for m in macs {
            n.devices.insert(m.to_string(), KnownDevice::default());
        }
    }

    #[test]
    fn gateway_mac_change_keeps_history() {
        let mut st = State::default();
        known(&mut st, "gw:old", "192.168.50.0/24", &["cam", "iot"]);
        // 同一网段、其他设备都还在：找回上次的记录（上次网关 MAC 可用于 ARP-002）。
        let seen = vec!["gw:new".to_string(), "cam".into(), "iot".into()];
        let n = st.network_for("gw:new", Some("192.168.50.0/24"), &seen);
        assert_eq!(n.gateway_mac.as_deref(), Some("gw:old"));
        assert_eq!(n.scans, 1);
        assert!(!st.networks.contains_key("gw:old"));
    }

    #[test]
    fn different_network_is_not_merged() {
        let mut st = State::default();
        known(&mut st, "gw:home", "192.168.1.0/24", &["cam", "iot", "tv"]);
        // 同样是 192.168.1.0/24，但设备几乎都不认识（例如公司网络）：当作新网络。
        let seen = vec!["gw:office".to_string(), "printer".into(), "tv".into()];
        let n = st.network_for("gw:office", Some("192.168.1.0/24"), &seen);
        assert_eq!(n.scans, 0);
        // 网段不同也不合并
        let seen = vec!["cam".to_string(), "iot".into(), "tv".into()];
        assert_eq!(st.network_for("gw:x", Some("10.0.0.0/24"), &seen).scans, 0);
        assert!(st.networks.contains_key("gw:home"));
    }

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
        st.save_blob("fixbackup-abc", b"secret-config").unwrap();
        let raw = std::fs::read(dir.join("fixbackup-abc.bin")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("secret-config"));
        assert_eq!(
            &st.load_blob("fixbackup-abc").unwrap()[..],
            b"secret-config"
        );
        assert_eq!(
            st.list_blobs("fixbackup-"),
            vec!["fixbackup-abc".to_string()]
        );
        assert!(st.save_blob("../evil", b"x").is_err());
        assert!(st.save_blob("A", b"x").is_err());
        st.wipe().unwrap();
        assert!(st.load().networks.is_empty());
        assert!(st.load_blob("fixbackup-abc").is_none());
        assert!(st.list_blobs("").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}

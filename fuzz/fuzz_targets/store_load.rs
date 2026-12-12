//! 被篡改的本地加密存储文件（state.bin / 备份块）。
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn dir() -> &'static std::path::Path {
    static D: OnceLock<std::path::PathBuf> = OnceLock::new();
    D.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("hng-fuzz-store-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    })
}

fuzz_target!(|input: (bool, &[u8])| {
    let (as_blob, data) = input;
    let store = hng_engine::store::Store::open(dir()).unwrap();
    if as_blob {
        std::fs::write(dir().join("fixbackup-x.bin"), data).unwrap();
        // 没有密钥就不可能通过 AEAD 校验。
        assert!(store.load_blob("fixbackup-x").is_none() || data.len() >= 32);
    } else {
        std::fs::write(dir().join("state.bin"), data).unwrap();
        let _ = store.load();
    }
    // 解密后的明文同样来自磁盘：直接对 JSON 反序列化做模糊测试。
    if let Ok(mut st) = serde_json::from_slice::<hng_engine::store::State>(data) {
        let _ = st.network_for("aa:bb:cc:dd:ee:ff", Some("192.168.1.0/24"), &[]);
    }
});

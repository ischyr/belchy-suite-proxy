//! The JWT key library file (`jwt-keys.json`, like Burp's JWT Editor Keys). Keys are generated
//! and used in the UI with WebCrypto; the backend only stores them. Recovering an RSA public key
//! from two tokens runs silentsignal's rsa_sign2n (see `sig2n.rs`).

use std::path::Path;

const KEYS_FILE: &str = "jwt-keys.json";

pub fn load_keys(data_dir: &Path) -> Option<String> {
    std::fs::read_to_string(data_dir.join(KEYS_FILE)).ok().filter(|s| !s.trim().is_empty())
}

pub fn save_keys(data_dir: &Path, json: &str) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("Invalid keys: {e}"))?;
    if !v.is_array() {
        return Err("Invalid keys: expected a list".into());
    }
    let tmp = data_dir.join(format!("{KEYS_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_string_pretty(&v).unwrap_or_default()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, data_dir.join(KEYS_FILE)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_library_round_trip() {
        let dir = std::env::temp_dir().join(format!("belchy-jwtkeys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_keys(&dir).is_none());
        assert!(save_keys(&dir, "{}").is_err());
        save_keys(&dir, r#"[{"kid":"k1","type":"oct","jwk":{"kty":"oct","k":"c2VjcmV0"}}]"#).unwrap();
        assert!(load_keys(&dir).unwrap().contains("\"k1\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

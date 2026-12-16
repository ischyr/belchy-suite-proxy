//! JWT secret recovery. Decoding, editing and re-signing (alg:none, key confusion, weak secret)
//! happen in the UI with WebCrypto; this module does the one thing that belongs on the backend:
//! brute-forcing an HS256/384/512 signing secret against a wordlist, streamed from disk so a huge
//! list never loads into memory (reuses payloadfile.rs). Entirely offline — nothing is sent.

use std::path::Path;

use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};

/// Common JWT signing secrets, tried when no wordlist is given.
const COMMON: &[&str] = &[
    "secret", "password", "123456", "changeme", "admin", "jwt", "token", "key", "private", "secretkey", "secret_key", "jwtsecret", "jwt_secret", "supersecret", "super_secret", "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "s3cr3t", "p@ssw0rd", "qwerty", "test", "dev", "development", "prod", "production", "default", "root", "toor", "letmein", "welcome", "password1", "123456789", "0", "1", "null", "none", "hmac", "signature", "mysecret", "my_secret", "sh4r3d-s3cr3t", "secretkeyhere",
];

fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()
}

/// The algorithm, the "header.payload" signing input, and the decoded signature of a token.
fn parts(token: &str) -> Result<(String, String, Vec<u8>), String> {
    let token = token.trim();
    let dot2 = token.rfind('.').ok_or("Not a JWT (no '.' separators)")?;
    let signing_input = &token[..dot2];
    if signing_input.matches('.').count() != 1 {
        return Err("Not a JWT (expected header.payload.signature)".into());
    }
    let sig = decode_b64url(&token[dot2 + 1..]).ok_or("The signature is not valid base64url")?;
    let header_b64 = &token[..token.find('.').unwrap()];
    let header = decode_b64url(header_b64).ok_or("The header is not valid base64url")?;
    let alg = serde_json::from_slice::<serde_json::Value>(&header)
        .ok()
        .and_then(|v| v.get("alg").and_then(|a| a.as_str()).map(|s| s.to_string()))
        .ok_or("Could not read the \"alg\" from the header")?;
    Ok((alg, signing_input.to_string(), sig))
}

fn hs256(key: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let mut m = match Hmac::<Sha256>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    m.update(input);
    m.verify_slice(sig).is_ok()
}
fn hs384(key: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let mut m = match Hmac::<Sha384>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    m.update(input);
    m.verify_slice(sig).is_ok()
}
fn hs512(key: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let mut m = match Hmac::<Sha512>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    m.update(input);
    m.verify_slice(sig).is_ok()
}

fn matches(alg: &str, signing_input: &[u8], sig: &[u8], key: &[u8]) -> bool {
    match alg {
        "HS256" => hs256(key, signing_input, sig),
        "HS384" => hs384(key, signing_input, sig),
        "HS512" => hs512(key, signing_input, sig),
        _ => false,
    }
}

/// Recovers the HMAC secret of a token, or None if no candidate matched.
/// `wordlist` streams candidates from disk; without it the built-in common list is used.
pub fn crack(token: &str, wordlist: Option<&Path>) -> Result<Option<String>, String> {
    let (alg, signing_input, sig) = parts(token)?;
    if !matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
        return Err(format!("Only HS256/384/512 tokens can be brute-forced (this one is {alg}). For RS/ES, try the alg:none and key-confusion attacks instead."));
    }
    let input = signing_input.as_bytes();
    match wordlist {
        Some(path) => {
            let list = crate::payloadfile::FileList::open(path)?;
            for i in 0..list.len {
                let candidate = list.get(i);
                if matches(&alg, input, &sig, candidate.as_bytes()) {
                    return Ok(Some(candidate));
                }
            }
            Ok(None)
        }
        None => Ok(COMMON.iter().find(|s| matches(&alg, input, &sig, s.as_bytes())).map(|s| s.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // HS256("secret") token for {"alg":"HS256","typ":"JWT"} . {"user":"admin"}
    fn make(secret: &str, alg: &str) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}"));
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{\"user\":\"admin\"}");
        let signing_input = format!("{header}.{payload}");
        let sig = match alg {
            "HS256" => {
                let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
                m.update(signing_input.as_bytes());
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
            }
            "HS512" => {
                let mut m = Hmac::<Sha512>::new_from_slice(secret.as_bytes()).unwrap();
                m.update(signing_input.as_bytes());
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
            }
            _ => String::new(),
        };
        format!("{signing_input}.{sig}")
    }

    #[test]
    fn cracks_common_secret() {
        assert_eq!(crack(&make("secret", "HS256"), None).unwrap().as_deref(), Some("secret"));
        assert_eq!(crack(&make("your-256-bit-secret", "HS256"), None).unwrap().as_deref(), Some("your-256-bit-secret"));
        assert_eq!(crack(&make("HS512changeme", "HS512"), None).unwrap(), None); // not in the list
        assert_eq!(crack(&make("changeme", "HS512"), None).unwrap().as_deref(), Some("changeme"));
        assert_eq!(crack(&make("uncommon-xyz-123", "HS256"), None).unwrap(), None);
    }

    #[test]
    fn cracks_from_wordlist() {
        let dir = std::env::temp_dir().join(format!("belchy-jwt-{}.txt", std::process::id()));
        std::fs::write(&dir, "alpha\nbravo\nmy-l33t-secret\ncharlie\n").unwrap();
        assert_eq!(crack(&make("my-l33t-secret", "HS256"), Some(&dir)).unwrap().as_deref(), Some("my-l33t-secret"));
        assert_eq!(crack(&make("not-here", "HS256"), Some(&dir)).unwrap(), None);
        std::fs::remove_file(&dir).ok();
    }

    #[test]
    fn rejects_non_hmac_and_garbage() {
        assert!(crack("not.a.jwt.at.all", None).is_err() || crack("not.a.jwt.at.all", None).unwrap().is_none());
        let rs = {
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{\"alg\":\"RS256\"}");
            let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{}");
            format!("{header}.{payload}.AAAA")
        };
        assert!(crack(&rs, None).unwrap_err().contains("RS/ES"));
        assert!(crack("only-one-part", None).is_err());
    }
}

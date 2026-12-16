//! Belchy's offline licensing token format, shared by the app and the owner's `licensegen` tool.
//!
//! The scheme is deliberately small and verifiable:
//!   * The owner holds one Ed25519 private key (never shipped, never committed).
//!   * The app embeds only the matching 32-byte **public** key, so it can *verify* but never *mint*.
//!   * A **license key** is a signed `License` (who, which edition, when it expires).
//!   * To run on a machine, that machine's **activation request** (license + machine fingerprint)
//!     must be signed by the owner into an **activation response** (`Activation`) bound to that
//!     exact fingerprint. The app checks the signature, the fingerprint and the expiry on launch.
//!
//! What this stops: forged or generator-made keys (no private key = no valid signature) and copying
//! one activation to another machine (the fingerprint won't match). What no purely local check can
//! stop is someone patching the compiled binary itself — that is what the future server mode is for.

use base64::Engine as _;
use ring::signature::{self, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const TOKEN_VERSION: u8 = 1;

/// The owner's Ed25519 public key — the ONLY key whose licences and activations Belchy accepts.
/// The app verifies against it; `belchy-licensegen` refuses to sign with a private key that doesn't
/// match it (so a stray/new issuer.key can't silently mint licences the app will reject).
/// Rotating keys = `belchy-licensegen keygen`, paste its output here, rebuild the app + installer.
pub const ISSUER_PUBLIC_KEY: [u8; 32] = [
    234, 9, 197, 204, 107, 1, 222, 231, 49, 53, 189, 118, 163, 98, 24, 169, 184, 143, 231, 68, 143,
    126, 110, 131, 90, 108, 239, 230, 223, 121, 6, 245,
];
const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A license key: the owner grants an edition to a licensee for a time window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct License {
    pub v: u8,
    /// unique license id (so one person's activations can be told apart from another's)
    pub lid: String,
    pub name: String,
    pub edition: String,
    /// unix seconds
    pub issued: i64,
    /// unix seconds; the activation can never outlast this
    pub expires: i64,
}

/// An activation: this license, bound to one machine fingerprint, until `expires`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Activation {
    pub v: u8,
    pub lid: String,
    pub name: String,
    pub edition: String,
    /// the machine fingerprint this activation is locked to (hex sha-256, computed by the app)
    pub fp: String,
    /// echoes the request nonce, so a response can only satisfy the request that asked for it
    pub nonce: String,
    pub expires: i64,
    /// protected builds: the owner's unlock secret, masked with `fp` (see `wrap_unlock`). Empty in
    /// activations signed before it existed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unlock: String,
}

/// An activation request: produced by the app (no secret), carries the license blob so the owner's
/// tool can read and verify it, plus this machine's fingerprint. Not itself signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationRequest {
    pub v: u8,
    /// the license key blob the user pasted
    pub license: String,
    pub fp: String,
    pub nonce: String,
    /// app version, for the owner's records
    pub app: String,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    /// tag binding a blob to its kind, so a license blob is never accepted where an activation is
    t: String,
    /// base64 of the exact payload bytes that were signed
    p: String,
    /// base64 of the Ed25519 signature over those bytes
    s: String,
}

const TAG_LICENSE: &str = "belchy.license.v1";
const TAG_ACTIVATION: &str = "belchy.activation.v1";

pub type Error = String;

/// Generate a fresh issuer keypair. Returns (pkcs8 private-key document, 32-byte public key).
/// The pkcs8 bytes are the owner's secret; the 32 public bytes get embedded in the app.
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), Error> {
    let rng = ring::rand::SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "key generation failed".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| "key parse failed".to_string())?;
    Ok((doc.as_ref().to_vec(), kp.public_key().as_ref().to_vec()))
}

/// The 32-byte public key matching a pkcs8 private key, for printing when issuing.
pub fn public_key_of(pkcs8: &[u8]) -> Result<Vec<u8>, Error> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| "invalid private key".to_string())?;
    Ok(kp.public_key().as_ref().to_vec())
}

fn sign<T: Serialize>(tag: &str, pkcs8: &[u8], payload: &T) -> Result<String, Error> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| "invalid private key".to_string())?;
    let bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    // sign (tag || payload) so a signature is valid only for its declared kind
    let mut msg = tag.as_bytes().to_vec();
    msg.extend_from_slice(&bytes);
    let sig = kp.sign(&msg);
    let env = Envelope { t: tag.to_string(), p: B64.encode(&bytes), s: B64.encode(sig.as_ref()) };
    Ok(B64.encode(serde_json::to_vec(&env).map_err(|e| e.to_string())?))
}

fn verify<T: DeserializeOwned>(tag: &str, pubkey: &[u8], blob: &str) -> Result<T, Error> {
    // tolerate whitespace / line wrapping the user may have pasted
    let clean: String = blob.chars().filter(|c| !c.is_whitespace()).collect();
    let env_bytes = B64.decode(clean.as_bytes()).map_err(|_| "not a valid Belchy token".to_string())?;
    let env: Envelope = serde_json::from_slice(&env_bytes).map_err(|_| "not a valid Belchy token".to_string())?;
    if env.t != tag {
        return Err("this token is the wrong kind".to_string());
    }
    let payload = B64.decode(env.p.as_bytes()).map_err(|_| "corrupt token".to_string())?;
    let sig = B64.decode(env.s.as_bytes()).map_err(|_| "corrupt token".to_string())?;
    let mut msg = tag.as_bytes().to_vec();
    msg.extend_from_slice(&payload);
    UnparsedPublicKey::new(&signature::ED25519, pubkey)
        .verify(&msg, &sig)
        .map_err(|_| "signature does not match — this key was not issued by Belchy".to_string())?;
    serde_json::from_slice(&payload).map_err(|_| "corrupt token".to_string())
}

pub fn sign_license(pkcs8: &[u8], lic: &License) -> Result<String, Error> {
    sign(TAG_LICENSE, pkcs8, lic)
}
pub fn verify_license(pubkey: &[u8], blob: &str) -> Result<License, Error> {
    verify(TAG_LICENSE, pubkey, blob)
}
pub fn sign_activation(pkcs8: &[u8], act: &Activation) -> Result<String, Error> {
    sign(TAG_ACTIVATION, pkcs8, act)
}
pub fn verify_activation(pubkey: &[u8], blob: &str) -> Result<Activation, Error> {
    verify(TAG_ACTIVATION, pubkey, blob)
}

/// Encode an activation request (not signed; it carries the already-signed license).
pub fn encode_request(req: &ActivationRequest) -> Result<String, Error> {
    let env = Envelope { t: "belchy.request.v1".to_string(), p: B64.encode(serde_json::to_vec(req).map_err(|e| e.to_string())?), s: String::new() };
    Ok(B64.encode(serde_json::to_vec(&env).map_err(|e| e.to_string())?))
}
pub fn decode_request(blob: &str) -> Result<ActivationRequest, Error> {
    let clean: String = blob.chars().filter(|c| !c.is_whitespace()).collect();
    let env_bytes = B64.decode(clean.as_bytes()).map_err(|_| "not a valid activation request".to_string())?;
    let env: Envelope = serde_json::from_slice(&env_bytes).map_err(|_| "not a valid activation request".to_string())?;
    if env.t != "belchy.request.v1" {
        return Err("not an activation request".to_string());
    }
    let payload = B64.decode(env.p.as_bytes()).map_err(|_| "corrupt request".to_string())?;
    serde_json::from_slice(&payload).map_err(|_| "corrupt request".to_string())
}

/// Wrap a long blob to fixed-width lines for display (like a PEM block).
pub fn wrap(blob: &str, width: usize) -> String {
    blob.as_bytes().chunks(width).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("\n")
}

// ---- activation unlock secret ------------------------------------------------------------------
//
// Protected Belchy builds encrypt valuable built-in data with a secret only the owner holds
// (`~/.belchy/unlock.key`). Each activation carries that secret, masked with the machine's
// fingerprint, so only a genuinely activated install can decrypt the data — patching the licence
// check out of the binary does not produce it.

fn unlock_mask(fp: &str) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"belchy.unlock.v1\n");
    ctx.update(fp.as_bytes());
    let d = ctx.finish();
    let mut m = [0u8; 32];
    m.copy_from_slice(d.as_ref());
    m
}

/// The unlock secret, bound to one machine fingerprint (goes into the activation).
pub fn wrap_unlock(secret: &[u8; 32], fp: &str) -> String {
    let m = unlock_mask(fp);
    let x: Vec<u8> = secret.iter().zip(m.iter()).map(|(a, b)| a ^ b).collect();
    B64.encode(x)
}

/// The unlock secret from an activation's `unlock` field, for this machine's fingerprint.
pub fn open_unlock(blob: &str, fp: &str) -> Option<[u8; 32]> {
    let x = B64.decode(blob.trim().as_bytes()).ok()?;
    if x.len() != 32 {
        return None;
    }
    let m = unlock_mask(fp);
    let mut s = [0u8; 32];
    for i in 0..32 {
        s[i] = x[i] ^ m[i];
    }
    Some(s)
}

/// What a protected build embeds to recognise the right secret (not the secret itself).
pub fn unlock_check(secret: &[u8; 32]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"belchy.unlock.check.v1\n");
    ctx.update(secret);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Keystream for the protected-data bundle: SHA-256(tag || secret || block counter).
pub fn bundle_xor(secret: &[u8; 32], data: &mut [u8]) {
    for (n, chunk) in data.chunks_mut(32).enumerate() {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(b"belchy.bundle.v1\n");
        ctx.update(secret);
        ctx.update(&(n as u64).to_le_bytes());
        let ks = ctx.finish();
        for (b, k) in chunk.iter_mut().zip(ks.as_ref()) {
            *b ^= k;
        }
    }
}

// ---- binary seal -------------------------------------------------------------------------------
//
// The release build reserves SEAL_LEN bytes (SEAL_MAGIC + 64 zero bytes) in the executable. After
// linking, the owner's tool hashes the code / data sections (with those 64 bytes zeroed) and
// writes an Ed25519 signature of the hash into them. At runtime Belchy re-hashes its own file and
// verifies the signature with the issuer's public key: a patched binary can't be re-sealed without
// the owner's private key. Only section contents are hashed, so Authenticode signing (which
// changes the headers and appends a certificate) doesn't break the seal.

/// Marks the reserved seal bytes. The app never spells this constant out (it rebuilds it at
/// runtime), so it occurs exactly once in a sealed Belchy binary.
pub const SEAL_MAGIC: [u8; 16] = [0x8f, b'B', b'e', b'l', b'c', b'h', b'y', b'S', b'e', b'a', b'l', 0x01, 0x9c, 0x33, 0x5a, 0xe1];
pub const SEAL_LEN: usize = 16 + 64;
const TAG_SEAL: &[u8] = b"belchy.seal.v1\n";

fn rd16(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn rd32(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}
fn rd64(b: &[u8], o: usize) -> Option<usize> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?) as usize)
}

/// (name, file offset, size) of the sections the seal covers, for a PE or ELF64 executable.
fn sealed_sections(f: &[u8]) -> Result<Vec<(String, usize, usize)>, Error> {
    let bad = || "not a supported executable".to_string();
    if f.starts_with(b"MZ") {
        let pe = rd32(f, 0x3c).ok_or_else(bad)?;
        if f.get(pe..pe + 4) != Some(b"PE\0\0") {
            return Err(bad());
        }
        let nsec = rd16(f, pe + 6).ok_or_else(bad)?;
        let opt = rd16(f, pe + 20).ok_or_else(bad)?;
        let table = pe + 24 + opt;
        let mut out = Vec::new();
        for i in 0..nsec {
            let s = table + i * 40;
            let name_raw = f.get(s..s + 8).ok_or_else(bad)?;
            let name = String::from_utf8_lossy(name_raw).trim_end_matches('\0').to_string();
            let size = rd32(f, s + 16).ok_or_else(bad)?;
            let off = rd32(f, s + 20).ok_or_else(bad)?;
            // resources can be edited (icons, version info) and relocations aren't code
            if name == ".rsrc" || name == ".reloc" || size == 0 {
                continue;
            }
            out.push((name, off, size));
        }
        Ok(out)
    } else if f.starts_with(b"\x7fELF") {
        if f.get(4) != Some(&2) || f.get(5) != Some(&1) {
            return Err("only 64-bit little-endian ELF is supported".into());
        }
        let shoff = rd64(f, 0x28).ok_or_else(bad)?;
        let shentsize = rd16(f, 0x3a).ok_or_else(bad)?;
        let shnum = rd16(f, 0x3c).ok_or_else(bad)?;
        let mut out = Vec::new();
        for i in 0..shnum {
            let s = shoff + i * shentsize;
            let ty = rd32(f, s + 4).ok_or_else(bad)?;
            let flags = rd64(f, s + 8).ok_or_else(bad)?;
            let off = rd64(f, s + 24).ok_or_else(bad)?;
            let size = rd64(f, s + 32).ok_or_else(bad)?;
            // PROGBITS + ALLOC: code, read-only data, initialised data
            if ty == 1 && flags & 2 != 0 && size > 0 {
                out.push((format!("#{i}"), off, size));
            }
        }
        Ok(out)
    } else {
        Err(bad())
    }
}

/// SHA-256 over the sealed sections, with the bytes in `zero` (file offset, length) read as 0.
pub fn code_digest(f: &[u8], zero: (usize, usize)) -> Result<[u8; 32], Error> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let (z0, z1) = (zero.0, zero.0 + zero.1);
    for (name, off, size) in sealed_sections(f)? {
        let end = off.checked_add(size).filter(|e| *e <= f.len()).ok_or("section outside the file")?;
        ctx.update(name.as_bytes());
        ctx.update(&(size as u64).to_le_bytes());
        if z1 <= off || z0 >= end {
            ctx.update(&f[off..end]);
        } else {
            let mut part = f[off..end].to_vec();
            for i in z0.max(off)..z1.min(end) {
                part[i - off] = 0;
            }
            ctx.update(&part);
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Ok(out)
}

/// The single offset of `needle` in `hay` (error when absent or repeated).
pub fn find_unique(hay: &[u8], needle: &[u8]) -> Result<usize, Error> {
    let mut found = None;
    let mut i = 0;
    while let Some(p) = hay[i..].windows(needle.len()).position(|w| w == needle) {
        if found.is_some() {
            return Err("the seal marker occurs more than once".into());
        }
        found = Some(i + p);
        i += p + 1;
    }
    found.ok_or_else(|| "no seal marker in this file (was it built with the release scripts?)".into())
}

/// Owner side: signs the executable's sections and writes the signature into its seal bytes.
/// Returns the digest that was signed.
pub fn seal_file(pkcs8: &[u8], file: &mut [u8]) -> Result<[u8; 32], Error> {
    let at = find_unique(file, &SEAL_MAGIC)?;
    let sig_at = at + 16;
    if sig_at + 64 > file.len() {
        return Err("truncated seal".into());
    }
    let digest = code_digest(file, (sig_at, 64))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| "invalid private key".to_string())?;
    let mut msg = TAG_SEAL.to_vec();
    msg.extend_from_slice(&digest);
    file[sig_at..sig_at + 64].copy_from_slice(kp.sign(&msg).as_ref());
    Ok(digest)
}

/// App side: is this executable sealed by the owner of `pubkey`? `magic` is SEAL_MAGIC (passed in
/// so the caller can keep it out of its own binary).
pub fn seal_valid(pubkey: &[u8], file: &[u8], magic: &[u8]) -> Result<bool, Error> {
    let at = find_unique(file, magic)?;
    let sig_at = at + magic.len();
    let sig = file.get(sig_at..sig_at + 64).ok_or("truncated seal")?;
    if sig.iter().all(|b| *b == 0) {
        return Ok(false); // never sealed
    }
    let digest = code_digest(file, (sig_at, 64))?;
    let mut msg = TAG_SEAL.to_vec();
    msg.extend_from_slice(&digest);
    Ok(UnparsedPublicKey::new(&signature::ED25519, pubkey).verify(&msg, sig).is_ok())
}

#[cfg(test)]
mod protect_tests {
    use super::*;

    /// A minimal PE: MZ header → PE header with one .text section holding the seal bytes.
    fn tiny_pe(code: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 0x200];
        f[0..2].copy_from_slice(b"MZ");
        f[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        f[0x80..0x84].copy_from_slice(b"PE\0\0");
        f[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        f[0x94..0x96].copy_from_slice(&0u16.to_le_bytes()); // no optional header
        let table = 0x80 + 24;
        let mut text = code.to_vec();
        text.extend_from_slice(&SEAL_MAGIC);
        text.extend_from_slice(&[0u8; 64]);
        let off = f.len();
        f[table..table + 5].copy_from_slice(b".text");
        f[table + 16..table + 20].copy_from_slice(&(text.len() as u32).to_le_bytes());
        f[table + 20..table + 24].copy_from_slice(&(off as u32).to_le_bytes());
        f.extend_from_slice(&text);
        // a .rsrc section: not covered by the seal
        let r = table + 40;
        f[r..r + 5].copy_from_slice(b".rsrc");
        let roff = f.len();
        f[r + 16..r + 20].copy_from_slice(&16u32.to_le_bytes());
        f[r + 20..r + 24].copy_from_slice(&(roff as u32).to_le_bytes());
        f.extend_from_slice(&[7u8; 16]);
        f
    }

    #[test]
    fn seal_round_trip_and_tamper() {
        let (sk, pk) = generate_keypair().unwrap();
        let mut f = tiny_pe(b"\x55\x48\x89\xe5 some code bytes");
        assert!(!seal_valid(&pk, &f, &SEAL_MAGIC).unwrap(), "unsealed");
        seal_file(&sk, &mut f).unwrap();
        assert!(seal_valid(&pk, &f, &SEAL_MAGIC).unwrap());
        // resources may change (icon edit, signing tools): still valid
        let n = f.len();
        f[n - 1] ^= 0xff;
        assert!(seal_valid(&pk, &f, &SEAL_MAGIC).unwrap());
        // a patched code byte breaks it
        let mut p = f.clone();
        p[0x200] ^= 0x01;
        assert!(!seal_valid(&pk, &p, &SEAL_MAGIC).unwrap());
        // another key can't vouch for it
        let (_, pk2) = generate_keypair().unwrap();
        assert!(!seal_valid(&pk2, &f, &SEAL_MAGIC).unwrap());
        // appended data (an Authenticode certificate) doesn't matter
        let mut s = f.clone();
        s.extend_from_slice(&[1, 2, 3, 4]);
        assert!(seal_valid(&pk, &s, &SEAL_MAGIC).unwrap());
    }

    #[test]
    fn unlock_round_trip() {
        let s = [42u8; 32];
        let w = wrap_unlock(&s, "fp-a");
        assert_eq!(open_unlock(&w, "fp-a"), Some(s));
        assert_ne!(open_unlock(&w, "fp-b"), Some(s)); // another machine gets garbage
        assert_ne!(unlock_check(&s), s);
        let mut data = b"hello protected world, longer than one block of keystream".to_vec();
        bundle_xor(&s, &mut data);
        assert_ne!(&data[..5], b"hello");
        bundle_xor(&s, &mut data);
        assert_eq!(&data[..5], b"hello");
    }

    #[test]
    fn old_activations_still_verify() {
        // an activation signed before the `unlock` field existed
        let (sk, pk) = generate_keypair().unwrap();
        #[derive(Serialize)]
        struct OldActivation { v: u8, lid: String, name: String, edition: String, fp: String, nonce: String, expires: i64 }
        let old = OldActivation { v: 1, lid: "L".into(), name: "n".into(), edition: "pro".into(), fp: "f".into(), nonce: "x".into(), expires: 9 };
        let blob = sign(TAG_ACTIVATION, &sk, &old).unwrap();
        let a = verify_activation(&pk, &blob).unwrap();
        assert!(a.unlock.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    }

    #[test]
    fn issue_activate_and_verify_round_trip() {
        let (sk, pk) = generate_keypair().unwrap();
        let lic = License { v: 1, lid: "L1".into(), name: "wiener".into(), edition: "pro".into(), issued: now(), expires: now() + 86_400 };
        let key = sign_license(&sk, &lic).unwrap();
        assert_eq!(verify_license(&pk, &key).unwrap().lid, "L1");

        // a license blob must not verify as an activation
        assert!(verify_activation(&pk, &key).is_err());

        let req = ActivationRequest { v: 1, license: key.clone(), fp: "abc123".into(), nonce: "n1".into(), app: "0.1.0".into() };
        let reqs = encode_request(&req).unwrap();
        let back = decode_request(&reqs).unwrap();
        assert_eq!(back.fp, "abc123");

        let act = Activation { v: 1, lid: "L1".into(), name: "wiener".into(), edition: "pro".into(), fp: back.fp, nonce: back.nonce, expires: lic.expires, unlock: String::new() };
        let resp = sign_activation(&sk, &act).unwrap();
        let v = verify_activation(&pk, &resp).unwrap();
        assert_eq!(v.fp, "abc123");

        // a different key must reject it
        let (_sk2, pk2) = generate_keypair().unwrap();
        assert!(verify_activation(&pk2, &resp).is_err());

        // flipping a payload byte breaks the signature
        let mut tampered = resp.clone();
        let mut raw = B64.decode(tampered.as_bytes()).unwrap();
        let i = raw.len() / 2;
        raw[i] ^= 0x01;
        tampered = B64.encode(&raw);
        assert!(verify_activation(&pk, &tampered).is_err());
    }
}

//! belchy-licensegen — the owner's tool. It holds the Ed25519 private key and is the only thing
//! that can mint license keys or sign a machine's activation. Keep `issuer.key` secret and out of
//! git. The app ships only the matching public key, so nothing a user runs can forge either token.
//!
//!   belchy-licensegen keygen --out issuer.key          # once: make the keypair, embed the pubkey
//!   belchy-licensegen issue  --name "Jane" --days 30   # a time-limited license key for a user
//!   belchy-licensegen activate --request-file req.txt  # sign THIS machine's activation request
//!   belchy-licensegen inspect --file token.txt         # decode any token and show its fields

use base64::Engine as _;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "belchy-licensegen", about = "Mint Belchy license keys and sign machine activations (owner only).")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new issuer keypair. Prints the public key to embed in the app.
    Keygen {
        /// where to write the private key (default: ~/.belchy/issuer.key)
        #[arg(long)]
        out: Option<PathBuf>,
        /// overwrite an existing key file (refused by default so you never clobber a live key)
        #[arg(long)]
        force: bool,
    },
    /// Issue a license key for a licensee, valid for a duration or until a date.
    Issue {
        /// the private key (default: ~/.belchy/issuer.key — an absolute path, not the current folder)
        #[arg(long)]
        key: Option<PathBuf>,
        /// sign even though the key doesn't match the public key built into Belchy (only when rotating keys)
        #[arg(long)]
        allow_other_key: bool,
        #[arg(long)]
        name: String,
        /// days from now until expiry (e.g. 5, 7, 30)
        #[arg(long, group = "span")]
        days: Option<i64>,
        /// absolute expiry date, YYYY-MM-DD (UTC), alternative to --days
        #[arg(long, group = "span")]
        until: Option<String>,
        /// what the licence unlocks: trial (core tools only), pro (+ Nuclei, Assistant, Auth matrix,
        /// saved projects), team (+ projects on a shared remote MongoDB)
        #[arg(long, default_value = "pro", value_parser = ["trial", "pro", "team"])]
        edition: String,
        /// license id; a random one is generated when omitted
        #[arg(long)]
        lid: Option<String>,
    },
    /// Sign a machine's activation request, producing the activation response to paste back.
    Activate {
        /// the private key (default: ~/.belchy/issuer.key)
        #[arg(long)]
        key: Option<PathBuf>,
        /// sign even though the key doesn't match the public key built into Belchy
        #[arg(long)]
        allow_other_key: bool,
        /// the request blob on the command line
        #[arg(long, group = "req")]
        request: Option<String>,
        /// the request blob read from a file
        #[arg(long = "request-file", group = "req")]
        request_file: Option<PathBuf>,
        /// cap the activation at N days from now (never beyond the license's own expiry)
        #[arg(long, group = "cap")]
        days: Option<i64>,
        /// cap the activation at this date, YYYY-MM-DD (UTC)
        #[arg(long, group = "cap")]
        until: Option<String>,
    },
    /// Seal a release build of Belchy: sign its code with the issuer key (the release scripts run
    /// this). A sealed Belchy refuses to run protected features if its code is modified.
    Seal {
        /// the private key (default: ~/.belchy/issuer.key)
        #[arg(long)]
        key: Option<PathBuf>,
        /// the executable to seal (belchy.exe / belchy)
        #[arg(long)]
        exe: PathBuf,
    },
    /// Check that a Belchy build carries a valid owner seal (exit code 1 if not).
    VerifySeal {
        #[arg(long)]
        exe: PathBuf,
    },
    /// Make sure ~/.belchy/unlock.key exists (created once) and print where it is.
    UnlockKey,
    /// Decode any Belchy token (license / activation / request) and print its fields.
    Inspect {
        #[arg(group = "src")]
        token: Option<String>,
        #[arg(long, group = "src")]
        file: Option<PathBuf>,
        /// public key (base64) to check signatures against; optional
        #[arg(long)]
        pubkey: Option<String>,
    },
}

use belchy_licensegen::{self as ops, fmt_date, now, B64};

/// Load the private key and make sure it is THE key Belchy trusts — otherwise every licence and
/// activation it signs would be rejected by the app with "signature does not match".
fn load_key(path: &Option<PathBuf>, allow_other: bool) -> Result<Vec<u8>, String> {
    let path = path.clone().unwrap_or_else(ops::default_key_path);
    let (sk, pk) = ops::read_key(&path)?;
    if !ops::is_trusted(&pk) {
        let msg = ops::mismatch_message(&path, &pk);
        if !allow_other {
            return Err(msg);
        }
        eprintln!("warning: {msg}
");
    }
    eprintln!("Signing with {} (public key {}…)", path.display(), &B64.encode(&pk)[..12]);
    Ok(sk)
}

fn read_blob(inline: &Option<String>, file: &Option<PathBuf>) -> Result<String, String> {
    if let Some(s) = inline {
        Ok(s.clone())
    } else if let Some(p) = file {
        fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))
    } else {
        Err("give the token inline or with --file / --request-file".into())
    }
}

fn run() -> Result<(), String> {
    match Cli::parse().cmd {
        Cmd::Keygen { out, force } => {
            let out = out.unwrap_or_else(ops::default_key_path);
            if let Some(dir) = out.parent() {
                let _ = fs::create_dir_all(dir);
            }
            if out.exists() && !force {
                return Err(format!("{} already exists — refusing to overwrite (pass --force if you really mean to)", out.display()));
            }
            let (sk, pk) = license_core::generate_keypair()?;
            fs::write(&out, B64.encode(&sk)).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o600));
            }
            let arr: Vec<String> = pk.iter().map(|b| b.to_string()).collect();
            println!("Private key written to {} — keep it secret, back it up, never commit it.\n", out.display());
            println!("Public key (base64): {}\n", B64.encode(&pk));
            println!("To make Belchy trust this key, replace ISSUER_PUBLIC_KEY in license-core/src/lib.rs with the line below,\nthen rebuild Belchy AND the installer (existing licences/activations from the old key stop working):\n");
            println!("pub const ISSUER_PUBLIC_KEY: [u8; 32] = [{}];", arr.join(", "));
        }
        Cmd::Issue { key, allow_other_key, name, days, until, edition, lid } => {
            let sk = load_key(&key, allow_other_key)?;
            let expires = ops::expiry_from(days, &until)?;
            let lic = ops::issue(&sk, &name, &edition, expires, lid)?;
            ops::log_issued(&lic);
            eprintln!("Issued license {} for {:?}", lic.lid, lic.name);
            eprintln!("Edition {}  ·  expires {}  ·  {} days from now", lic.edition, fmt_date(lic.expires), (lic.expires - now()) / 86_400);
            eprintln!("----- give the licensee everything between the lines -----");
            println!("{}", lic.key);
            eprintln!("----------------------------------------------------------");
        }
        Cmd::Activate { key, allow_other_key, request, request_file, days, until } => {
            let sk = load_key(&key, allow_other_key)?;
            let blob = read_blob(&request, &request_file)?;
            let cap = if days.is_some() || until.is_some() { Some(ops::expiry_from(days, &until)?) } else { None };
            let unlock = ops::load_unlock(true)?;
            let s = ops::activate(&sk, &blob, cap, Some(&unlock))?;
            ops::log_signed(&s);
            eprintln!("Signing activation for license {} ({:?})", s.lid, s.name);
            eprintln!("Machine fingerprint {}…  ·  app {}", &s.fp.chars().take(16).collect::<String>(), s.app);
            eprintln!("Valid until {}  ·  {} days", fmt_date(s.expires), (s.expires - now()) / 86_400);
            eprintln!("----- paste this back into the app's Activation box -----");
            println!("{}", s.response);
            eprintln!("---------------------------------------------------------");
        }
        Cmd::Seal { key, exe } => {
            let sk = load_key(&key, false)?;
            let d = ops::seal_exe(&sk, &exe)?;
            eprintln!("Sealed {} (code digest {d}…)", exe.display());
        }
        Cmd::VerifySeal { exe } => {
            let f = fs::read(&exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
            if license_core::seal_valid(&license_core::ISSUER_PUBLIC_KEY, &f, &license_core::SEAL_MAGIC)? {
                println!("{}: sealed by the trusted issuer key", exe.display());
            } else {
                return Err(format!("{}: NOT sealed by the trusted issuer key (unsealed, modified, or sealed with another key)", exe.display()));
            }
        }
        Cmd::UnlockKey => {
            let existed = ops::unlock_key_path().exists();
            let s = ops::load_unlock(true)?;
            println!("{}", ops::unlock_key_path().display());
            eprintln!("{} unlock key (fingerprint {}). Keep it with issuer.key and back it up: protected builds and activations need it.", if existed { "Existing" } else { "Created a new" }, ops::unlock_fingerprint(&s));
        }
        Cmd::Inspect { token, file, pubkey } => {
            let blob = read_blob(&token, &file)?;
            let pk = pubkey.as_ref().map(|s| B64.decode(s.as_bytes()).map_err(|_| "bad --pubkey base64".to_string())).transpose()?;
            if let Ok(req) = license_core::decode_request(&blob) {
                println!("Kind: activation request");
                println!("  fingerprint: {}", req.fp);
                println!("  nonce:       {}", req.nonce);
                println!("  app:         {}", req.app);
                if let Ok(l) = (|| license_core::verify_license(pk.as_deref().ok_or(())?, &req.license).map_err(|_| ()))() {
                    println!("  embedded license: {} {:?} expires {}", l.lid, l.name, fmt_date(l.expires));
                } else {
                    println!("  embedded license present (pass --pubkey to verify it)");
                }
                return Ok(());
            }
            if let Some(pk) = &pk {
                if let Ok(l) = license_core::verify_license(pk, &blob) {
                    println!("Kind: license key (signature OK)");
                    println!("  id {}  name {:?}  edition {}", l.lid, l.name, l.edition);
                    println!("  issued {}  expires {} ({} days left)", fmt_date(l.issued), fmt_date(l.expires), (l.expires - now()) / 86_400);
                    return Ok(());
                }
                if let Ok(a) = license_core::verify_activation(pk, &blob) {
                    println!("Kind: activation response (signature OK)");
                    println!("  license {}  name {:?}  edition {}", a.lid, a.name, a.edition);
                    println!("  fingerprint {}", a.fp);
                    println!("  expires {} ({} days left)", fmt_date(a.expires), (a.expires - now()) / 86_400);
                    return Ok(());
                }
                return Err("not a recognised token, or the signature does not match that public key".into());
            }
            return Err("looks like a license or activation blob — pass --pubkey <base64> to decode and verify it".into());
        }
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

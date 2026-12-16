//! Runs silentsignal's rsa_sign2n (third_party/rsa_sign2n, GPL-3.0, run as a separate program —
//! never linked) to recover the RSA public key from two RS256/384/512 tokens, for "algorithm
//! confusion with no exposed key".
//!
//! The tool's files are embedded in Belchy and written to `<data>/tools/rsa_sign2n/`. It runs
//! either in a Python virtual environment Belchy creates there (`pip install gmpy2 pycryptodome
//! asn1tools`) or in a Docker image built from the tool's own Dockerfile. Each run gets its own
//! working folder (the script reads `./requirements/*.asn` and writes the PEM files it finds);
//! Belchy reads its output and those files.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Serialize;
use tokio::process::Command;

const FILES: &[(&str, &str)] = &[
    ("jwt_forgery.py", include_str!("../../third_party/rsa_sign2n/jwt_forgery.py")),
    ("requirements/pkcs1.asn", include_str!("../../third_party/rsa_sign2n/requirements/pkcs1.asn")),
    ("requirements/x509.asn", include_str!("../../third_party/rsa_sign2n/requirements/x509.asn")),
    ("pyproject.toml", include_str!("../../third_party/rsa_sign2n/pyproject.toml")),
    ("uv.lock", include_str!("../../third_party/rsa_sign2n/uv.lock")),
    ("Dockerfile", include_str!("../../third_party/rsa_sign2n/Dockerfile")),
    ("README.md", include_str!("../../third_party/rsa_sign2n/README.md")),
    ("LICENSE.md", include_str!("../../third_party/rsa_sign2n/LICENSE.md")),
    ("NOTICE.md", include_str!("../../third_party/rsa_sign2n/NOTICE.md")),
];
const IMAGE: &str = "belchy-rsa-sign2n";
const PIP_PACKAGES: &[&str] = &["gmpy2>=2.2", "pycryptodome>=3.20", "asn1tools>=0.166"];
const RUN_TIMEOUT: Duration = Duration::from_secs(20 * 60);

fn tool_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("tools").join("rsa_sign2n")
}

/// Writes (or refreshes) the tool's files.
fn extract(data_dir: &Path) -> Result<PathBuf, String> {
    let dir = tool_dir(data_dir);
    for (name, body) in FILES {
        let p = dir.join(name);
        if std::fs::read_to_string(&p).ok().as_deref() != Some(*body) {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())?;
        }
    }
    Ok(dir)
}

fn cmd(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new(program);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashing up
    c
}

/// Runs a command and returns (success, stdout, stderr).
async fn exec(mut c: Command, timeout: Duration) -> Result<(bool, String, String), String> {
    let child = c.spawn().map_err(|e| e.to_string())?;
    let out = tokio::time::timeout(timeout, child.wait_with_output()).await.map_err(|_| "timed out".to_string())?.map_err(|e| e.to_string())?;
    Ok((out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned()))
}

fn venv_python(data_dir: &Path) -> PathBuf {
    let v = tool_dir(data_dir).join(".venv");
    if cfg!(windows) { v.join("Scripts").join("python.exe") } else { v.join("bin").join("python") }
}

/// A Python 3.11+ on this machine (to create the environment from).
async fn system_python() -> Option<(String, Vec<String>)> {
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(windows) { vec![("py", vec!["-3"]), ("python", vec![]), ("python3", vec![])] } else { vec![("python3", vec![]), ("python", vec![])] };
    for (p, pre) in candidates {
        let mut c = cmd(p);
        c.args(&pre).args(["-c", "import sys; print(sys.version_info >= (3, 11))"]);
        if let Ok((true, out, _)) = exec(c, Duration::from_secs(15)).await {
            if out.trim() == "True" {
                return Some((p.to_string(), pre.iter().map(|s| s.to_string()).collect()));
            }
        }
    }
    None
}

#[derive(Serialize)]
pub struct Status {
    /// a Python 3.11+ to create the environment with
    pub python: Option<String>,
    /// Belchy's environment exists and imports the tool's modules
    pub venv_ready: bool,
    pub docker: bool,
    pub docker_image: bool,
    pub tool_dir: String,
}

pub async fn status(data_dir: &Path) -> Status {
    let py = system_python().await;
    let vp = venv_python(data_dir);
    let venv_ready = vp.exists() && {
        let mut c = cmd(&vp);
        c.args(["-c", "import gmpy2, Crypto, asn1tools"]);
        matches!(exec(c, Duration::from_secs(20)).await, Ok((true, _, _)))
    };
    let mut d = cmd("docker");
    d.args(["info", "--format", "{{.OSType}}"]);
    let docker = matches!(exec(d, Duration::from_secs(15)).await, Ok((true, _, _)));
    let docker_image = docker && {
        let mut c = cmd("docker");
        c.args(["image", "inspect", IMAGE, "--format", "{{.Id}}"]);
        matches!(exec(c, Duration::from_secs(15)).await, Ok((true, _, _)))
    };
    Status { python: py.map(|(p, pre)| format!("{p} {}", pre.join(" ")).trim().to_string()), venv_ready, docker, docker_image, tool_dir: tool_dir(data_dir).display().to_string() }
}

/// Creates `<data>/tools/rsa_sign2n/.venv` and installs the tool's requirements into it.
pub async fn setup_venv(data_dir: &Path) -> Result<String, String> {
    let dir = extract(data_dir)?;
    let (py, pre) = system_python().await.ok_or("Python 3.11 or newer was not found (python.org, or the Microsoft Store on Windows)")?;
    let mut c = cmd(&py);
    c.args(&pre).args(["-m", "venv"]).arg(dir.join(".venv"));
    let (ok, _, err) = exec(c, Duration::from_secs(180)).await?;
    if !ok {
        let _ = std::fs::remove_dir_all(dir.join(".venv"));
        // Debian / Kali / Ubuntu ship venv's pip bootstrap as a separate package
        let hint = if cfg!(windows) { "" } else { "\nOn Debian / Kali / Ubuntu: sudo apt install python3-venv (or use the Docker runner)." };
        return Err(format!("Creating the Python environment failed: {}{hint}", err.trim()));
    }
    let mut c = cmd(venv_python(data_dir));
    c.args(["-m", "pip", "install", "--disable-pip-version-check", "-q"]).args(PIP_PACKAGES);
    let (ok, out, err) = exec(c, Duration::from_secs(600)).await?;
    if !ok {
        return Err(format!("pip install failed: {}", if err.trim().is_empty() { out } else { err }.trim()));
    }
    Ok(format!("Installed {} into {}", PIP_PACKAGES.join(", "), dir.join(".venv").display()))
}

/// Builds the Docker image from the tool's Dockerfile.
pub async fn build_image(data_dir: &Path) -> Result<String, String> {
    let dir = extract(data_dir)?;
    let mut c = cmd("docker");
    c.args(["build", "-t", IMAGE]).arg(&dir);
    let (ok, out, err) = exec(c, Duration::from_secs(1200)).await?;
    if !ok {
        return Err(format!("docker build failed: {}", err.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")));
    }
    Ok(out.lines().last().unwrap_or("built").to_string())
}

/// One key the tool found, in both PEM forms, with its test tokens.
#[derive(Serialize, Clone, Default, Debug, PartialEq)]
pub struct Candidate {
    pub n: String,
    pub e: u64,
    pub pem_x509: String,
    pub pem_pkcs1: String,
    pub tampered_x509: String,
    pub tampered_pkcs1: String,
}

/// Reads the tool's stdout: "[+] Found n …", then per PEM form "[+] Written to <file>" followed
/// by "[+] Tampered JWT: b'…'" (the token re-signed HS256 with that PEM).
pub fn parse_output(stdout: &str, read_file: impl Fn(&str) -> Option<String>) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    let mut last_form = "";
    let mut lines = stdout.lines().peekable();
    while let Some(line) = lines.next() {
        let l = line.trim();
        if l.starts_with("[+] Found n") {
            let n = lines.peek().map(|x| x.trim().trim_start_matches("0x").to_string()).unwrap_or_default();
            out.push(Candidate { n, ..Default::default() });
        } else if let Some(file) = l.strip_prefix("[+] Written to ") {
            let file = file.trim();
            let Some(c) = out.last_mut() else { continue };
            // <first 16 hex digits of n>_<e>_<form>.pem
            if let Some(e) = file.split('_').nth(1).and_then(|e| e.parse().ok()) {
                c.e = e;
            }
            let pem = read_file(file).unwrap_or_default();
            if file.ends_with("_x509.pem") {
                c.pem_x509 = pem;
                last_form = "x509";
            } else {
                c.pem_pkcs1 = pem;
                last_form = "pkcs1";
            }
        } else if let Some(tok) = l.strip_prefix("[+] Tampered JWT: ") {
            let tok = tok.trim().trim_start_matches("b'").trim_end_matches('\'').to_string();
            if let Some(c) = out.last_mut() {
                if last_form == "x509" {
                    c.tampered_x509 = tok;
                } else {
                    c.tampered_pkcs1 = tok;
                }
            }
        }
    }
    out
}

/// Runs the tool on two tokens with `runner` ("venv" | "docker").
pub async fn run(data_dir: &Path, token1: &str, token2: &str, runner: &str) -> Result<Vec<Candidate>, String> {
    let tok = |t: &str| -> Result<String, String> {
        let t = t.trim();
        if t.split('.').count() != 3 || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
            return Err("Each token must be a JWT (header.payload.signature)".into());
        }
        Ok(t.to_string())
    };
    let (t1, t2) = (tok(token1)?, tok(token2)?);
    if t1 == t2 {
        return Err("Use two different tokens signed with the same key (e.g. log in twice)".into());
    }
    let dir = extract(data_dir)?;
    // a working folder per run: the script needs ./requirements and writes its PEM files here
    let work = std::env::temp_dir().join(format!("belchy-sig2n-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)));
    std::fs::create_dir_all(work.join("requirements")).map_err(|e| e.to_string())?;
    for f in ["jwt_forgery.py", "requirements/pkcs1.asn", "requirements/x509.asn"] {
        std::fs::copy(dir.join(f), work.join(f)).map_err(|e| e.to_string())?;
    }
    let mut c = match runner {
        "docker" => {
            let mut c = cmd("docker");
            c.args(["run", "--rm", "-v"]).arg(format!("{}:/work", work.display())).args(["-w", "/work", "--entrypoint", "python", IMAGE, "jwt_forgery.py", &t1, &t2]);
            c
        }
        _ => {
            let vp = venv_python(data_dir);
            if !vp.exists() {
                return Err("Set up the Python environment first".into());
            }
            let mut c = cmd(vp);
            c.current_dir(&work).args(["jwt_forgery.py", &t1, &t2]);
            c
        }
    };
    c.env("PYTHONUNBUFFERED", "1");
    let res = exec(c, RUN_TIMEOUT).await;
    let result = match res {
        Ok((_, stdout, stderr)) => {
            let found = parse_output(&stdout, |f| std::fs::read_to_string(work.join(f)).ok());
            if found.is_empty() {
                let why = stderr.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("").trim().to_string();
                Err(if why.is_empty() { "rsa_sign2n found no key: the tokens may be signed with different keys".into() } else { format!("rsa_sign2n: {why}") })
            } else {
                Ok(found)
            }
        }
        Err(e) => Err(format!("rsa_sign2n did not finish: {e}")),
    };
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_tool_output() {
        let out = "[*] GCD:  0x1\n[*] GCD:  0xabc\n[+] Found n with multiplier 1  :\n 0xc0ffee\n[+] Written to c0ffee_65537_x509.pem\n[+] Tampered JWT: b'aaa.bbb.ccc'\n[+] Written to c0ffee_65537_pkcs1.pem\n[+] Tampered JWT: b'ddd.eee.fff'\n=====\nHere are your JWT's once again\n=====\naaa.bbb.ccc\nddd.eee.fff\n";
        let c = parse_output(out, |f| Some(format!("PEM of {f}")));
        assert_eq!(c, vec![Candidate {
            n: "c0ffee".into(),
            e: 65537,
            pem_x509: "PEM of c0ffee_65537_x509.pem".into(),
            pem_pkcs1: "PEM of c0ffee_65537_pkcs1.pem".into(),
            tampered_x509: "aaa.bbb.ccc".into(),
            tampered_pkcs1: "ddd.eee.fff".into(),
        }]);
        assert!(parse_output("Traceback ...", |_| None).is_empty());
    }

    #[test]
    fn embedded_files_are_the_tool() {
        assert!(FILES.iter().any(|(n, b)| *n == "jwt_forgery.py" && b.contains("gcd(pow(jwt0_sig, e)-m0")));
        assert!(FILES.iter().any(|(n, b)| *n == "LICENSE.md" && b.contains("GNU GENERAL PUBLIC LICENSE")));
    }
}

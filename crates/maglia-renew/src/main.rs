//! maglia-renew: the node side of maglia certificate renewal
//! (Owner ruling 2026-12-14: renewal of already-enrolled
//! devices is an automated service act).
//!
//! Run by a per-node timer. Reads the node's cert file, its
//! WireGuard private key, the coordination CA's public key, and
//! a small node config; if the cert is inside its renewal
//! window it proves possession of the WireGuard key to the
//! coord's enrol listener (X25519 challenge/proof, see
//! maglia-coord's `renew`) and replaces the cert file with the
//! fresh countersigned one. The returned cert is verified
//! against the CA public key and against this node's identity
//! before anything is written; a refused or unverifiable
//! renewal leaves the cert file untouched.
//!
//! The enrol listener is loopback-only on the coord host; a
//! remote node reaches it through an SSH tunnel (the runbook's
//! preferred route), which the node's timer service opens per
//! run. This client speaks plain HTTP on purpose: its only
//! endpoints are loopback or tunnel-loopback.
#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use maglia_core::{sha256_hex, verify, SignedCertificate};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

/// Node configuration (JSON). Deployed per node; the
/// `renew_before_fraction` value is copied from the git-held
/// policy's `renewal` object at deploy time (the policy is the
/// source of record; the coord enforces TTL and expiry from
/// its own deployed copy, so a drifted fraction here can only
/// renew early or late within the cert's life, never past it).
#[derive(Debug, Deserialize)]
struct Config {
    host_id: String,
    /// Base URL of the enrol listener as this node reaches it
    /// (`http://127.0.0.1:7741` on the coord host itself, or the
    /// local end of the node's SSH tunnel).
    coord_base: String,
    cert_path: String,
    wg_key_path: String,
    ca_pub_path: String,
    renew_before_fraction: f64,
}

/// The enrol-response file shape both nodes keep on disk
/// (`{cert, addr4, addr6}`).
#[derive(Debug, Serialize, Deserialize)]
struct CertFile {
    cert: SignedCertificate,
    addr4: String,
    addr6: String,
}

#[derive(Debug, Deserialize)]
struct ChallengeResponse {
    challenge_id: String,
    ephemeral_pub_b64: String,
    #[allow(dead_code)]
    expires: i64,
}

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The renewal window: a cert is due when its remaining life
/// is at or below `(1 - fraction)` of its issued lifetime —
/// with the policy fraction 0.5, at half-life.
fn renewal_due(issued: i64, expires: i64, now: i64, fraction: f64) -> bool {
    let lifetime = expires - issued;
    if lifetime <= 0 {
        return true;
    }
    expires - now <= ((1.0 - fraction) * lifetime as f64) as i64
}

/// POST a JSON body to `base + path`; returns (status, body).
/// Plain HTTP over one bounded connection, std-only.
fn post_json(base: &str, path: &str, body: &str) -> Result<(u16, String), String> {
    let authority = base.strip_prefix("http://").ok_or(
        "coord_base must be an http:// URL (the enrol listener is loopback/tunnel by design)",
    )?;
    let authority = authority.trim_end_matches('/');
    let mut stream =
        TcpStream::connect(authority).map_err(|e| format!("connect {authority}: {e}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| format!("read: {e}"))?;
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("bad HTTP response")?;
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .ok_or("bad HTTP response: no body")?;
    Ok((status, body))
}

/// Extract the wire refusal name from an error body, if present.
fn wire_error(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| body.chars().take(120).collect())
}

/// Load the coordination CA's public key from an
/// openssl-generated PEM. Ed25519 SPKI DER is a fixed 44 bytes
/// with a 12-byte header; the header is checked byte-for-byte,
/// mirroring maglia-coord's CA key loader, so a different key
/// type fails loudly.
fn load_ca_pub(path: &str) -> Result<VerifyingKey, String> {
    let pem = fs::read_to_string(path).map_err(|e| format!("read ca pub: {e}"))?;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = B64
        .decode(body.as_bytes())
        .map_err(|_| "ca pub: bad base64".to_string())?;
    const SPKI_ED25519_HEADER: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if der.len() != 44 || der[..12] != SPKI_ED25519_HEADER {
        return Err("ca pub: not an openssl Ed25519 SPKI key".to_string());
    }
    let bytes: [u8; 32] = der[12..44]
        .try_into()
        .map_err(|_| "ca pub: key slice".to_string())?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| format!("ca pub: {e}"))
}

/// Load the node's WireGuard private key (base64, the stock
/// `wg genkey` file shape).
fn load_wg_secret(path: &str) -> Result<StaticSecret, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read wg key: {e}"))?;
    let raw = B64
        .decode(text.trim().as_bytes())
        .map_err(|_| "wg key: bad base64".to_string())?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "wg key: not 32 bytes".to_string())?;
    Ok(StaticSecret::from(bytes))
}

/// Replace `path` with `bytes` atomically (sibling temp, then
/// rename), mode 0600: a crash mid-write never leaves a torn
/// cert file.
fn write_atomic(path: &str, bytes: &[u8]) -> Result<(), String> {
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("write cert tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod cert tmp: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename cert: {e}"))?;
    Ok(())
}

fn run() -> Result<String, String> {
    let argv: Vec<String> = env::args().skip(1).collect();
    let usage = "usage: maglia-renew --config PATH [--force]";
    let config_path = argv
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| w[1].clone())
        .ok_or(usage)?;
    let force = argv.iter().any(|a| a == "--force");
    let cfg: Config =
        serde_json::from_slice(&fs::read(&config_path).map_err(|e| format!("read config: {e}"))?)
            .map_err(|e| format!("parse config: {e}"))?;
    if !(0.0..1.0).contains(&cfg.renew_before_fraction) {
        return Err("config renew_before_fraction must be in [0, 1)".to_string());
    }
    let cert_bytes = fs::read(&cfg.cert_path).map_err(|e| format!("read cert: {e}"))?;
    let current: CertFile =
        serde_json::from_slice(&cert_bytes).map_err(|e| format!("parse cert: {e}"))?;
    if current.cert.cert.host_id != cfg.host_id {
        return Err("cert host_id does not match config host_id".to_string());
    }
    let now = now_epoch_s();
    let cert = &current.cert.cert;
    if now >= cert.expires {
        return Err(format!(
            "cert for {} expired at {} (now {now}): renewal of an expired cert is \
             refused by policy; the Owner ceremony (fresh gated enrolment) is the fallback",
            cfg.host_id, cert.expires
        ));
    }
    if !force && !renewal_due(cert.issued, cert.expires, now, cfg.renew_before_fraction) {
        return Ok(format!(
            "not due: {} cert expires {} ({}s remaining); window opens at {}s remaining",
            cfg.host_id,
            cert.expires,
            cert.expires - now,
            ((1.0 - cfg.renew_before_fraction) * (cert.expires - cert.issued) as f64) as i64
        ));
    }
    let secret = load_wg_secret(&cfg.wg_key_path)?;
    if B64.encode(X25519Public::from(&secret).as_bytes()) != cert.wg_pub {
        return Err("wg key on disk does not match the cert's wg_pub".to_string());
    }
    // Challenge: the coord mints an ephemeral keypair and keeps
    // the secret; we get its public half.
    let (status, body) = post_json(
        &cfg.coord_base,
        "/renew-challenge",
        &serde_json::json!({ "host_id": cfg.host_id }).to_string(),
    )?;
    if status != 200 {
        return Err(format!("renew-challenge refused: {}", wire_error(&body)));
    }
    let challenge: ChallengeResponse =
        serde_json::from_str(&body).map_err(|e| format!("parse challenge: {e}"))?;
    let eph_raw = B64
        .decode(&challenge.ephemeral_pub_b64)
        .map_err(|_| "challenge: bad ephemeral pub".to_string())?;
    let eph_bytes: [u8; 32] = eph_raw
        .try_into()
        .map_err(|_| "challenge: ephemeral pub not 32 bytes".to_string())?;
    let shared = secret.diffie_hellman(&X25519Public::from(eph_bytes));
    if shared.as_bytes().iter().all(|b| *b == 0) {
        return Err("challenge: non-contributory ephemeral pub".to_string());
    }
    let mut material = Vec::with_capacity(32 + 64 + 32);
    material.extend_from_slice(shared.as_bytes());
    material.extend_from_slice(challenge.challenge_id.as_bytes());
    material.extend_from_slice(cfg.host_id.as_bytes());
    let proof = sha256_hex(&material);
    // Renew: present the current cert and the proof.
    let renew_body = serde_json::json!({
        "host_id": cfg.host_id,
        "cert": current.cert,
        "challenge_id": challenge.challenge_id,
        "proof": proof,
    })
    .to_string();
    let (status, body) = post_json(&cfg.coord_base, "/renew", &renew_body)?;
    if status != 200 {
        return Err(format!("renew refused: {}", wire_error(&body)));
    }
    let renewed: CertFile =
        serde_json::from_str(&body).map_err(|e| format!("parse renewal: {e}"))?;
    // Verify before writing anything: CA signature, identity,
    // freshness. A bad answer leaves the old cert in place.
    let ca_pub = load_ca_pub(&cfg.ca_pub_path)?;
    verify(&ca_pub, &renewed.cert.cert, &renewed.cert.sig)
        .map_err(|_| "renewed cert does not verify against ca-pub".to_string())?;
    if renewed.cert.cert.host_id != cfg.host_id
        || renewed.cert.cert.wg_pub != cert.wg_pub
        || renewed.cert.cert.rp_pub_sha256 != cert.rp_pub_sha256
        || renewed.cert.cert.expires <= now
    {
        return Err("renewed cert fails identity/freshness checks".to_string());
    }
    let out = serde_json::to_string(&renewed).map_err(|e| format!("serialise cert: {e}"))?;
    write_atomic(&cfg.cert_path, out.as_bytes())?;
    Ok(format!(
        "renewed: {} cert issued {} expires {}",
        cfg.host_id, renewed.cert.cert.issued, renewed.cert.cert.expires
    ))
}

fn main() -> ExitCode {
    match run() {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("maglia-renew: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_opens_at_half_life() {
        // Issued 0, expires 86_400, fraction 0.5: due exactly
        // when remaining life reaches 43_200.
        assert!(!renewal_due(0, 86_400, 43_199, 0.5));
        assert!(renewal_due(0, 86_400, 43_200, 0.5));
        assert!(!renewal_due(0, 86_400, 0, 0.5));
        assert!(renewal_due(0, 86_400, 86_400, 0.5));
    }

    #[test]
    fn degenerate_lifetime_is_due() {
        assert!(renewal_due(100, 100, 50, 0.5));
    }

    #[test]
    fn fraction_moves_the_window() {
        // Fraction 0.25: due when remaining <= 75% of lifetime.
        assert!(!renewal_due(0, 100, 24, 0.25));
        assert!(renewal_due(0, 100, 25, 0.25));
    }
}

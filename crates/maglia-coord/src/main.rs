//! maglia-coord binary: the coordination service's HTTP listeners.
//!
//! Two modes, mirroring the seat: `enrol` (bootstrap listener,
//! `/enrol` plus the renewal pair `/renew-challenge` and
//! `/renew`) and `data` (overlay listener: `/netmap`, `/audit`,
//! `/presence`, `/schedule`, `/audit-alert`). All logic lives in
//! the library; this shell only parses bounded HTTP requests and
//! maps `CoordError` onto the seat's status vocabulary.
//!
//! Scaffold posture: connections are served sequentially on one
//! thread (the seat used a threading server). Concurrency is a
//! follow-on tranche item, recorded in T3-RECORD; the service logic
//! is store-generic and does not change when the shell does.
#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use maglia_coord::{
    parse_audit_alert_request, parse_enrol_request, parse_presence_request,
    parse_renew_challenge_request, parse_renew_request, parse_schedule_request, CoordError,
    CoordService, Policy, ValkeyStore, REQUEST_BYTES_MAX,
};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// Largest request header block accepted (request line + headers).
const HEADER_BYTES_MAX: usize = 16_384;

struct Args {
    mode: String,
    policy: String,
    policy_commit: String,
    ca_key: String,
    valkey: String,
    listen: String,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = env::args().skip(1).collect();
    let usage = "usage: maglia-coord <enrol|data> --policy P --policy-commit SHA \
                 --ca-key K --valkey HOST:PORT --listen ADDR:PORT";
    let mode = argv.first().cloned().ok_or(usage)?;
    if mode != "enrol" && mode != "data" {
        return Err(usage.to_string());
    }
    let get = |flag: &str| -> Result<String, String> {
        argv.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .ok_or_else(|| format!("missing {flag}\n{usage}"))
    };
    Ok(Args {
        mode,
        policy: get("--policy")?,
        policy_commit: get("--policy-commit")?,
        ca_key: get("--ca-key")?,
        valkey: get("--valkey")?,
        listen: get("--listen")?,
    })
}

/// Load the coordination CA signing key from an openssl-generated
/// PEM (`openssl genpkey -algorithm ED25519`, the seat's shape).
/// PKCS#8 for Ed25519 is a fixed 48-byte DER with a 16-byte header;
/// the seed is the last 32 bytes. The header is checked byte-for-byte
/// so a different key type fails loudly instead of signing garbage.
fn load_ca_key(path: &str) -> Result<SigningKey, String> {
    let pem = fs::read_to_string(path).map_err(|e| format!("read ca key: {e}"))?;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = B64
        .decode(body.as_bytes())
        .map_err(|_| "ca key: bad base64".to_string())?;
    const PKCS8_ED25519_HEADER: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    if der.len() != 48 || der[..16] != PKCS8_ED25519_HEADER {
        return Err("ca key: not an openssl Ed25519 PKCS#8 key".to_string());
    }
    let seed: [u8; 32] = der[16..48]
        .try_into()
        .map_err(|_| "ca key: seed slice".to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

/// Read one HTTP request: header block up to `HEADER_BYTES_MAX`,
/// body up to `REQUEST_BYTES_MAX`. Returns `None` on a clean EOF
/// before any byte (a probe connection, not an error).
fn read_request(stream: &mut TcpStream) -> Result<Option<Request>, String> {
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= HEADER_BYTES_MAX {
            return Err("header too large".to_string());
        }
        let n = stream.read(&mut byte).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            if header.is_empty() {
                return Ok(None);
            }
            return Err("connection closed mid-header".to_string());
        }
        header.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&header).into_owned();
    let mut lines = text.lines();
    let first = lines.next().ok_or("empty request")?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("no method")?.to_string();
    let path = parts.next().ok_or("no path")?.to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().map_err(|_| "bad content-length")?;
            }
        }
    }
    if content_length > REQUEST_BYTES_MAX {
        return Err("body too large".to_string());
    }
    let mut body = vec![0u8; content_length];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("read body: {e}"))?;
    Ok(Some(Request { method, path, body }))
}

fn respond_result<T: serde::Serialize>(result: Result<T, CoordError>) -> (u16, String) {
    match result {
        Ok(value) => (
            200,
            serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string()),
        ),
        Err(e) => (
            e.http_status(),
            format!("{{\"error\":\"{}\"}}", e.wire_name()),
        ),
    }
}

fn route(
    svc: &mut CoordService<ValkeyStore>,
    mode: &str,
    req: &Request,
    now: i64,
) -> (u16, String) {
    // Listener separation (seat discipline): enrol verbs only on
    // the bootstrap listener, data verbs only on the overlay one.
    let enrol_verb = matches!(req.path.as_str(), "/enrol" | "/renew-challenge" | "/renew");
    if enrol_verb != (mode == "enrol") {
        return (404, "{\"error\":\"WRONG_LISTENER\"}".to_string());
    }
    let ok = serde_json::json!({"ok": true});
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/enrol") => {
            respond_result(parse_enrol_request(&req.body).and_then(|r| svc.enrol(&r, now)))
        }
        ("POST", "/renew-challenge") => respond_result(
            parse_renew_challenge_request(&req.body).and_then(|r| svc.renew_challenge(&r, now)),
        ),
        ("POST", "/renew") => {
            respond_result(parse_renew_request(&req.body).and_then(|r| svc.renew(&r, now)))
        }
        ("GET", "/netmap") => respond_result(svc.netmap(now)),
        ("GET", "/audit") => respond_result(svc.audit_dump()),
        ("POST", "/presence") => respond_result(
            parse_presence_request(&req.body).and_then(|r| svc.presence(&r, now).map(|_| ok)),
        ),
        ("POST", "/schedule") => respond_result(
            parse_schedule_request(&req.body).and_then(|r| svc.schedule(&r).map(|_| ok)),
        ),
        ("POST", "/audit-alert") => respond_result(
            parse_audit_alert_request(&req.body).and_then(|r| svc.audit_alert(&r, now).map(|_| ok)),
        ),
        _ => (404, "{\"error\":\"NO_SUCH_VERB\"}".to_string()),
    }
}

fn write_response(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body.as_bytes()))
        .map_err(|e| format!("write response: {e}"))
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let policy_bytes = fs::read(&args.policy).map_err(|e| format!("read policy: {e}"))?;
    let (policy, policy_hash) = Policy::load(&policy_bytes).map_err(|e| e.to_string())?;
    let ca = load_ca_key(&args.ca_key)?;
    let store = ValkeyStore::connect(&args.valkey).map_err(|e| e.to_string())?;
    let mut svc = CoordService::new(store, ca, policy, policy_hash, args.policy_commit);
    let listener =
        TcpListener::bind(&args.listen).map_err(|e| format!("bind {}: {e}", args.listen))?;
    println!("maglia-coord {} listening on {}", args.mode, args.listen);
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                let handled = read_request(&mut s).and_then(|req| match req {
                    Some(r) => {
                        let (status, body) = route(&mut svc, &args.mode, &r, now_epoch_s());
                        write_response(&mut s, status, &body)
                    }
                    None => Ok(()),
                });
                if let Err(e) = handled {
                    eprintln!("request error: {e}");
                }
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("maglia-coord: {e}");
            ExitCode::FAILURE
        }
    }
}

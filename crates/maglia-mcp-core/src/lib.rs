//! maglia-mcp-core: the framework-free core of the maglia MCP
//! wrapper.
//!
//! The wrapper fronts maglia-coord's HTTP coordination API for MCP
//! clients. It holds no CA key and never reads one: the coordinator
//! is a standing service, and this core is an HTTP client of it.
//!
//! The one privileged operation is enrolment. `gated_enrol` is a
//! decide()-class gate: an enrolment executes only against an
//! Owner approval artefact naming the exact device identity
//! (host id + SHA-256 of the raw WireGuard public key + SHA-256 of
//! the raw Rosenpass public key). The artefact is single-use: it
//! is claimed by atomic rename into the used directory *before*
//! the one-shot credential is minted, so a failure after the claim
//! still consumes the approval (fail-closed). Every gate outcome —
//! refusal, consumption, mint failure, coordinator refusal — is
//! appended to the wrapper's audit log (`audit.jsonl`).
#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use maglia_core::sha256_hex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default enrol listener (loopback, primo standing deployment).
pub const DEFAULT_ENROL_ADDR: &str = "127.0.0.1:7741";
/// Default data listener (primo's Tailscale address).
pub const DEFAULT_DATA_ADDR: &str = "100.107.128.71:7742";
/// Default dedicated Valkey for the coordinator.
pub const DEFAULT_VALKEY_ADDR: &str = "127.0.0.1:6399";
/// One-shot enrolment credential lifetime (coord SS2.3 bound).
pub const ENROL_CRED_TTL_S: u64 = 3_600;
/// Largest coordinator response the wrapper will read.
pub const RESPONSE_BYTES_MAX: usize = 16 << 20;
/// Largest single Valkey reply line the mint path will read.
pub const RESP_LINE_MAX: usize = 8_192;

/// Wrapper configuration, resolved from the environment with the
/// standing deployment's values as defaults.
#[derive(Clone, Debug)]
pub struct Config {
    pub enrol_addr: String,
    pub data_addr: String,
    pub valkey_addr: String,
    pub state_dir: PathBuf,
}

/// The settings maglia-mcp reads from its XDG config file,
/// `$XDG_CONFIG_HOME/maglia/maglia.toml` (XDG_CONFIG_HOME resolved
/// env-first; `~/.config` when it is unset or empty). Every field
/// is optional; an absent field falls through to the next
/// precedence layer.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Enrol listener address (env `MAGLIA_ENROL_ADDR` outranks).
    pub enrol_addr: Option<String>,
    /// Data listener address (env `MAGLIA_DATA_ADDR` outranks).
    pub data_addr: Option<String>,
    /// Valkey address (env `MAGLIA_VALKEY_ADDR` outranks).
    pub valkey_addr: Option<String>,
    /// Wrapper state dir (env `MAGLIA_MCP_STATE_DIR` outranks).
    pub state_dir: Option<PathBuf>,
}

/// Resolve the config file path: an explicit `--config` path
/// wins; otherwise `$XDG_CONFIG_HOME/maglia/maglia.toml`, with
/// `$HOME/.config` as the XDG fallback. `None` when neither
/// XDG_CONFIG_HOME nor HOME is set (no file layer then).
pub fn config_file_path(explicit: Option<&std::path::Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
    };
    Some(base.join("maglia").join("maglia.toml"))
}

/// Load the XDG config file. A missing file is not an error — the
/// defaults apply, exactly as before this file existed. A file
/// that exists but does not parse is an `Err`: a config the
/// operator wrote and the wrapper silently ignored would be
/// worse than no config at all.
pub fn load_file_config(explicit: Option<&std::path::Path>) -> Result<FileConfig, String> {
    let Some(path) = config_file_path(explicit) else {
        return Ok(FileConfig::default());
    };
    if !path.exists() {
        return Ok(FileConfig::default());
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("maglia-mcp: cannot read config {}: {e}", path.display()))?;
    toml::from_str(&text)
        .map_err(|e| format!("maglia-mcp: invalid config {}: {e}", path.display()))
}

impl Config {
    /// Resolve from the environment only (no config file layer).
    /// Panics on a malformed config file — see
    /// [`Config::from_env_with`].
    pub fn from_env() -> Config {
        Self::from_env_with(None).unwrap_or_else(|message| panic!("{message}"))
    }

    /// Resolve with the XDG config file layer: `MAGLIA_ENROL_ADDR`,
    /// `MAGLIA_DATA_ADDR`, `MAGLIA_VALKEY_ADDR`,
    /// `MAGLIA_MCP_STATE_DIR` outrank the file; the file outranks
    /// the compiled-in defaults; the state dir default is
    /// `~/.local/share/maglia-mcp`.
    pub fn from_env_with(explicit: Option<&std::path::Path>) -> Result<Config, String> {
        let file = load_file_config(explicit)?;
        let get = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let state_dir = get("MAGLIA_MCP_STATE_DIR")
            .map(PathBuf::from)
            .or(file.state_dir)
            .or_else(|| get("HOME").map(|h| PathBuf::from(h).join(".local/share/maglia-mcp")))
            .unwrap_or_else(|| PathBuf::from(".local/share/maglia-mcp"));
        Ok(Config {
            enrol_addr: get("MAGLIA_ENROL_ADDR")
                .or(file.enrol_addr)
                .unwrap_or_else(|| DEFAULT_ENROL_ADDR.to_string()),
            data_addr: get("MAGLIA_DATA_ADDR")
                .or(file.data_addr)
                .unwrap_or_else(|| DEFAULT_DATA_ADDR.to_string()),
            valkey_addr: get("MAGLIA_VALKEY_ADDR")
                .or(file.valkey_addr)
                .unwrap_or_else(|| DEFAULT_VALKEY_ADDR.to_string()),
            state_dir,
        })
    }

    /// The directory holding live approval artefacts.
    pub fn approvals_dir(&self) -> PathBuf {
        self.state_dir.join("approvals")
    }

    /// The directory holding consumed approval artefacts.
    pub fn used_dir(&self) -> PathBuf {
        self.state_dir.join("used")
    }

    /// The wrapper audit log path.
    pub fn audit_log(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }
}

/// Core failures. `wire_name` is the stable vocabulary tool results
/// carry; the Display form adds the detail.
#[derive(Debug)]
pub enum CoreError {
    /// The coordinator could not be reached or its reply could not
    /// be read. Nothing is fabricated in its place.
    CoordUnreachable { addr: String, detail: String },
    /// The coordinator answered with a refusal (its own wire name).
    CoordRefused { status: u16, error: String },
    /// The enrolment gate refused: no live approval artefact for
    /// this exact device identity.
    ApprovalRefused { reason: String },
    /// A public-key field is not valid base64 or the wrong length.
    BadKey(String),
    /// Local I/O (approval store, audit log, Valkey) failed.
    Local(String),
}

impl CoreError {
    /// The stable error name for tool results and logs.
    pub fn wire_name(&self) -> &'static str {
        match self {
            CoreError::CoordUnreachable { .. } => "COORD_UNREACHABLE",
            CoreError::CoordRefused { .. } => "COORD_REFUSED",
            CoreError::ApprovalRefused { .. } => "ENROL_APPROVAL_REFUSED",
            CoreError::BadKey(_) => "PUBKEY_ENCODING_REFUSED",
            CoreError::Local(_) => "LOCAL_ERROR",
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::CoordUnreachable { addr, detail } => {
                write!(f, "{} {addr}: {detail}", self.wire_name())
            }
            CoreError::CoordRefused { status, error } => {
                write!(f, "{} http {status}: {error}", self.wire_name())
            }
            CoreError::ApprovalRefused { reason } => {
                write!(f, "{}: {reason}", self.wire_name())
            }
            CoreError::BadKey(d) => write!(f, "{}: {d}", self.wire_name()),
            CoreError::Local(d) => write!(f, "{}: {d}", self.wire_name()),
        }
    }
}

impl std::error::Error for CoreError {}

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One bounded HTTP/1.1 round trip against a coordinator listener.
/// Returns the parsed JSON body on a 200; a refusal body maps to
/// `CoordRefused` with the coordinator's own error name.
fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, CoreError> {
    let unreachable = |detail: String| CoreError::CoordUnreachable {
        addr: addr.to_string(),
        detail,
    };
    let mut addrs = addr
        .to_socket_addrs()
        .map_err(|e| unreachable(format!("resolve: {e}")))?;
    let sock = addrs
        .next()
        .ok_or_else(|| unreachable("no address".to_string()))?;
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(10))
        .map_err(|e| unreachable(format!("connect: {e}")))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| unreachable(format!("set timeout: {e}")))?;
    let body_text = body.map(|b| b.to_string()).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body_text}",
        body_text.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| unreachable(format!("write: {e}")))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16_384];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| unreachable(format!("read: {e}")))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > RESPONSE_BYTES_MAX {
            return Err(unreachable("response too large".to_string()));
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
        return Err(unreachable("malformed response".to_string()));
    };
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| unreachable("malformed status line".to_string()))?;
    if status == 200 {
        serde_json::from_str(resp_body).map_err(|e| unreachable(format!("response not JSON: {e}")))
    } else {
        let error = serde_json::from_str::<Value>(resp_body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| format!("http {status}"));
        Err(CoreError::CoordRefused { status, error })
    }
}

/// The coordinator's HTTP surface, as the wrapper consumes it.
/// A trait so the gate's tests can substitute a recording double.
pub trait CoordClient {
    /// POST /enrol on the enrol listener.
    fn enrol(&self, body: &Value) -> Result<Value, CoreError>;
    /// GET /netmap on the data listener.
    fn netmap(&self) -> Result<Value, CoreError>;
    /// GET /audit on the data listener.
    fn audit_dump(&self) -> Result<Value, CoreError>;
    /// POST /presence on the data listener.
    fn presence(&self, body: &Value) -> Result<Value, CoreError>;
    /// POST /schedule on the data listener.
    fn schedule(&self, body: &Value) -> Result<Value, CoreError>;
    /// POST /audit-alert on the data listener.
    fn audit_alert(&self, body: &Value) -> Result<Value, CoreError>;
}

/// The production coordinator client (plain HTTP over TCP).
pub struct HttpCoordClient {
    enrol_addr: String,
    data_addr: String,
}

impl HttpCoordClient {
    /// Build from the resolved configuration.
    pub fn new(config: &Config) -> HttpCoordClient {
        HttpCoordClient {
            enrol_addr: config.enrol_addr.clone(),
            data_addr: config.data_addr.clone(),
        }
    }
}

impl CoordClient for HttpCoordClient {
    fn enrol(&self, body: &Value) -> Result<Value, CoreError> {
        http_json(&self.enrol_addr, "POST", "/enrol", Some(body))
    }
    fn netmap(&self) -> Result<Value, CoreError> {
        http_json(&self.data_addr, "GET", "/netmap", None)
    }
    fn audit_dump(&self) -> Result<Value, CoreError> {
        http_json(&self.data_addr, "GET", "/audit", None)
    }
    fn presence(&self, body: &Value) -> Result<Value, CoreError> {
        http_json(&self.data_addr, "POST", "/presence", Some(body))
    }
    fn schedule(&self, body: &Value) -> Result<Value, CoreError> {
        http_json(&self.data_addr, "POST", "/schedule", Some(body))
    }
    fn audit_alert(&self, body: &Value) -> Result<Value, CoreError> {
        http_json(&self.data_addr, "POST", "/audit-alert", Some(body))
    }
}

/// Minting the one-shot enrolment credential into the
/// coordinator's store. A trait for the gate's tests.
pub trait CredMint {
    /// Store `enrol:<sha256(cred)> -> host_id` with the SS2.3 TTL.
    fn mint(&self, cred: &str, host_id: &str, ttl_s: u64) -> Result<(), CoreError>;
}

/// The production mint: a minimal RESP `SET ... EX ...` against
/// the coordinator's dedicated Valkey.
pub struct ValkeyCredMint {
    addr: String,
}

impl ValkeyCredMint {
    /// Build from the resolved configuration.
    pub fn new(config: &Config) -> ValkeyCredMint {
        ValkeyCredMint {
            addr: config.valkey_addr.clone(),
        }
    }
}

impl CredMint for ValkeyCredMint {
    fn mint(&self, cred: &str, host_id: &str, ttl_s: u64) -> Result<(), CoreError> {
        let local = |d: String| CoreError::Local(format!("valkey mint: {d}"));
        let key = format!("enrol:{}", sha256_hex(cred.as_bytes()));
        let ttl = ttl_s.to_string();
        let args: [&str; 5] = ["SET", key.as_str(), host_id, "EX", ttl.as_str()];
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            out.extend_from_slice(arg.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        let mut addrs = self
            .addr
            .to_socket_addrs()
            .map_err(|e| local(format!("resolve: {e}")))?;
        let sock = addrs.next().ok_or_else(|| local("no address".into()))?;
        let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
            .map_err(|e| local(format!("connect: {e}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| local(format!("set timeout: {e}")))?;
        stream
            .write_all(&out)
            .map_err(|e| local(format!("write: {e}")))?;
        // One reply line is enough: +OK or -ERR.
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            if line.len() > RESP_LINE_MAX {
                return Err(local("reply line too long".into()));
            }
            let n = stream
                .read(&mut byte)
                .map_err(|e| local(format!("read: {e}")))?;
            if n == 0 {
                return Err(local("connection closed".into()));
            }
            line.push(byte[0]);
        }
        if line.starts_with(b"+OK") {
            Ok(())
        } else {
            Err(local(format!(
                "refused: {}",
                String::from_utf8_lossy(&line).trim()
            )))
        }
    }
}

/// An Owner approval artefact: one file in the approvals
/// directory, approving exactly one device identity.
#[derive(Clone, Debug, Deserialize)]
pub struct Approval {
    /// Artefact format version (1).
    pub v: u32,
    /// Unique approval id (also the file's stem by convention).
    pub approval_id: String,
    /// The approved device (host id).
    pub host_id: String,
    /// SHA-256 hex of the device's raw WireGuard public key.
    pub wg_pub_sha256: String,
    /// SHA-256 hex of the device's raw Rosenpass public key.
    pub rp_pub_sha256: String,
    /// The one-shot enrolment credential this approval carries.
    pub cred: String,
    /// Issue time, epoch seconds.
    pub issued_epoch: i64,
    /// Expiry, epoch seconds. Enrolment at or after it is refused.
    pub expires_epoch: i64,
}

/// The outcome of an approval claim attempt.
enum Claim {
    Claimed(Approval),
    None { expired_match: bool },
}

/// The filesystem approval store. Claiming is an atomic rename
/// into the used directory: two wrappers racing one artefact
/// cannot both claim it.
pub struct ApprovalStore {
    dir: PathBuf,
    used_dir: PathBuf,
}

impl ApprovalStore {
    /// Open the store from the resolved configuration.
    pub fn new(config: &Config) -> ApprovalStore {
        ApprovalStore {
            dir: config.approvals_dir(),
            used_dir: config.used_dir(),
        }
    }

    fn claim(
        &self,
        host_id: &str,
        wg_sha: &str,
        rp_sha: &str,
        now: i64,
    ) -> Result<Claim, CoreError> {
        let local = |d: String| CoreError::Local(format!("approval store: {d}"));
        let mut names: Vec<PathBuf> = Vec::new();
        match fs::read_dir(&self.dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(|e| local(e.to_string()))?;
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("json") {
                        names.push(path);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(local(e.to_string())),
        }
        names.sort();
        let mut expired_match = false;
        for path in names {
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let Ok(ap) = serde_json::from_str::<Approval>(&text) else {
                continue;
            };
            if ap.host_id != host_id || ap.wg_pub_sha256 != wg_sha || ap.rp_pub_sha256 != rp_sha {
                continue;
            }
            if now >= ap.expires_epoch {
                expired_match = true;
                continue;
            }
            // Identity matches and the approval is live: claim it.
            // The rename is the atomic single-use act.
            fs::create_dir_all(&self.used_dir).map_err(|e| local(e.to_string()))?;
            let file_name = path
                .file_name()
                .ok_or_else(|| local("artefact without a name".into()))?;
            let dest = self.used_dir.join(file_name);
            match fs::rename(&path, &dest) {
                Ok(()) => return Ok(Claim::Claimed(ap)),
                Err(_) => continue, // lost a claim race; keep scanning
            }
        }
        Ok(Claim::None { expired_match })
    }
}

/// Append one entry to the wrapper audit log (JSON lines).
pub fn audit(
    config: &Config,
    event: &str,
    host_id: &str,
    wg_sha: &str,
    detail: &str,
) -> Result<(), CoreError> {
    let local = |d: String| CoreError::Local(format!("audit log: {d}"));
    fs::create_dir_all(&config.state_dir).map_err(|e| local(e.to_string()))?;
    let line = json!({
        "ts": now_epoch_s(),
        "event": event,
        "host_id": host_id,
        "wg_pub_sha256": wg_sha,
        "detail": detail,
    });
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(config.audit_log())
        .map_err(|e| local(e.to_string()))?;
    writeln!(file, "{line}").map_err(|e| local(e.to_string()))?;
    Ok(())
}

/// Enrolment arguments, as the tool receives them.
#[derive(Clone, Debug)]
pub struct EnrolArgs {
    pub host_id: String,
    pub wg_pub: String,
    pub rp_pub_b64: String,
    pub tags: Vec<String>,
}

/// The gated enrolment. See the module docs for the gate law.
pub fn gated_enrol(
    config: &Config,
    coord: &dyn CoordClient,
    mint: &dyn CredMint,
    store: &ApprovalStore,
    args: &EnrolArgs,
    now: i64,
) -> Result<Value, CoreError> {
    let wg_raw = B64
        .decode(&args.wg_pub)
        .map_err(|_| CoreError::BadKey("wg_pub is not valid base64".into()))?;
    if wg_raw.len() != 32 {
        return Err(CoreError::BadKey(format!(
            "wg_pub decodes to {} bytes, expected 32",
            wg_raw.len()
        )));
    }
    let rp_raw = B64
        .decode(&args.rp_pub_b64)
        .map_err(|_| CoreError::BadKey("rp_pub_b64 is not valid base64".into()))?;
    if rp_raw.is_empty() {
        return Err(CoreError::BadKey("rp_pub_b64 is empty".into()));
    }
    let wg_sha = sha256_hex(&wg_raw);
    let rp_sha = sha256_hex(&rp_raw);

    let approval = match store.claim(&args.host_id, &wg_sha, &rp_sha, now)? {
        Claim::Claimed(ap) => ap,
        Claim::None { expired_match } => {
            let reason = if expired_match {
                "the matching approval artefact has expired"
            } else {
                "no approval artefact names this device identity"
            };
            audit(
                config,
                if expired_match {
                    "enrol_refused_expired_approval"
                } else {
                    "enrol_refused_no_approval"
                },
                &args.host_id,
                &wg_sha,
                reason,
            )?;
            return Err(CoreError::ApprovalRefused {
                reason: reason.to_string(),
            });
        }
    };
    audit(
        config,
        "enrol_approval_consumed",
        &args.host_id,
        &wg_sha,
        &format!("approval {}", approval.approval_id),
    )?;
    if let Err(e) = mint.mint(&approval.cred, &args.host_id, ENROL_CRED_TTL_S) {
        let _ = audit(
            config,
            "enrol_mint_failed",
            &args.host_id,
            &wg_sha,
            &e.to_string(),
        );
        return Err(e);
    }
    let body = json!({
        "cred": approval.cred,
        "host_id": args.host_id,
        "wg_pub": args.wg_pub,
        "rp_pub_b64": args.rp_pub_b64,
        "tags": args.tags,
    });
    match coord.enrol(&body) {
        Ok(value) => {
            audit(config, "enrol_ok", &args.host_id, &wg_sha, "")?;
            Ok(value)
        }
        Err(e) => {
            let _ = audit(
                config,
                "enrol_coord_failed",
                &args.host_id,
                &wg_sha,
                &e.to_string(),
            );
            Err(e)
        }
    }
}

/// The tool-facing service: one configured bundle of the core's
/// parts. The MCP surface holds one of these and nothing else.
pub struct Service {
    config: Config,
    coord: HttpCoordClient,
    mint: ValkeyCredMint,
    store: ApprovalStore,
}

impl Service {
    /// Build from the resolved configuration.
    pub fn new(config: Config) -> Service {
        let coord = HttpCoordClient::new(&config);
        let mint = ValkeyCredMint::new(&config);
        let store = ApprovalStore::new(&config);
        Service {
            config,
            coord,
            mint,
            store,
        }
    }

    /// The resolved configuration (the surface logs it at start).
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Gated enrolment (see `gated_enrol`).
    pub fn enrol(&self, args: &EnrolArgs) -> Result<Value, CoreError> {
        gated_enrol(
            &self.config,
            &self.coord,
            &self.mint,
            &self.store,
            args,
            now_epoch_s(),
        )
    }

    /// GET /netmap, returned exactly as the coordinator served it.
    pub fn netmap(&self) -> Result<Value, CoreError> {
        self.coord.netmap()
    }

    /// GET /audit, returned exactly as the coordinator served it.
    pub fn audit_dump(&self) -> Result<Value, CoreError> {
        self.coord.audit_dump()
    }

    /// POST /presence.
    pub fn presence(&self, body: &Value) -> Result<Value, CoreError> {
        self.coord.presence(body)
    }

    /// POST /schedule.
    pub fn schedule(&self, body: &Value) -> Result<Value, CoreError> {
        self.coord.schedule(body)
    }

    /// POST /audit-alert.
    pub fn audit_alert(&self, body: &Value) -> Result<Value, CoreError> {
        self.coord.audit_alert(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::Path;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn file_config_parses_known_keys_and_rejects_unknown() {
        let cfg: FileConfig = toml::from_str(
            "enrol_addr = \"127.0.0.1:7749\"\nstate_dir = \"/srv/maglia-mcp\"\n",
        )
        .expect("valid file parses");
        assert_eq!(cfg.enrol_addr.as_deref(), Some("127.0.0.1:7749"));
        assert_eq!(cfg.state_dir, Some(PathBuf::from("/srv/maglia-mcp")));
        assert!(toml::from_str::<FileConfig>("bogus = 1\n").is_err());
        assert!(FileConfig::default().data_addr.is_none());
    }

    #[derive(Default)]
    struct FakeCoord {
        enrol_calls: RefCell<Vec<Value>>,
        enrol_result: RefCell<Option<Result<Value, CoreError>>>,
        netmap_value: Value,
    }

    impl CoordClient for FakeCoord {
        fn enrol(&self, body: &Value) -> Result<Value, CoreError> {
            self.enrol_calls.borrow_mut().push(body.clone());
            match self.enrol_result.borrow_mut().take() {
                Some(r) => r,
                None => Ok(
                    json!({"cert": {"cert": {"host_id": "x"}}, "addr4": "100.64.250.9", "addr6": "fd42:5d00:1::9"}),
                ),
            }
        }
        fn netmap(&self) -> Result<Value, CoreError> {
            Ok(self.netmap_value.clone())
        }
        fn audit_dump(&self) -> Result<Value, CoreError> {
            Ok(json!([{"event": "enrol", "detail": "a", "digest": "d"}]))
        }
        fn presence(&self, _body: &Value) -> Result<Value, CoreError> {
            Ok(json!({"ok": true}))
        }
        fn schedule(&self, _body: &Value) -> Result<Value, CoreError> {
            Ok(json!({"ok": true}))
        }
        fn audit_alert(&self, _body: &Value) -> Result<Value, CoreError> {
            Ok(json!({"ok": true}))
        }
    }

    #[derive(Default)]
    struct FakeMint {
        minted: RefCell<Vec<(String, String)>>,
        fail: bool,
    }

    impl CredMint for FakeMint {
        fn mint(&self, cred: &str, host_id: &str, _ttl_s: u64) -> Result<(), CoreError> {
            if self.fail {
                return Err(CoreError::Local("valkey mint: refused in test".into()));
            }
            self.minted
                .borrow_mut()
                .push((cred.to_string(), host_id.to_string()));
            Ok(())
        }
    }

    fn wg_pub(seed: u8) -> String {
        B64.encode([seed; 32])
    }

    fn rp_b64(seed: u8) -> String {
        B64.encode([seed; 64])
    }

    fn test_config(root: &Path) -> Config {
        Config {
            enrol_addr: "127.0.0.1:1".into(),
            data_addr: "127.0.0.1:2".into(),
            valkey_addr: "127.0.0.1:3".into(),
            state_dir: root.to_path_buf(),
        }
    }

    fn write_approval(config: &Config, host: &str, wg_seed: u8, rp_seed: u8, expires: i64) {
        let wg_sha = sha256_hex(&[wg_seed; 32]);
        let rp_sha = sha256_hex(&[rp_seed; 64]);
        let ap = json!({
            "v": 1,
            "approval_id": format!("ap-{host}"),
            "host_id": host,
            "wg_pub_sha256": wg_sha,
            "rp_pub_sha256": rp_sha,
            "cred": format!("cred-{host}"),
            "issued_epoch": NOW - 60,
            "expires_epoch": expires,
        });
        let dir = config.approvals_dir();
        fs::create_dir_all(&dir).expect("approvals dir");
        fs::write(dir.join(format!("ap-{host}.json")), ap.to_string()).expect("write approval");
    }

    fn args(host: &str, wg_seed: u8, rp_seed: u8) -> EnrolArgs {
        EnrolArgs {
            host_id: host.to_string(),
            wg_pub: wg_pub(wg_seed),
            rp_pub_b64: rp_b64(rp_seed),
            tags: vec!["fleet".to_string()],
        }
    }

    fn audit_events(config: &Config) -> Vec<String> {
        let text = fs::read_to_string(config.audit_log()).unwrap_or_default();
        text.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v["event"].as_str().map(str::to_string))
            .collect()
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("maglia-mcp-core-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tempdir");
        dir
    }

    #[test]
    fn ok_enrol_with_matching_approval_consumes_and_mints() {
        let root = tempdir("happy");
        let config = test_config(&root);
        write_approval(&config, "dev-a", 1, 2, NOW + 600);
        let coord = FakeCoord::default();
        let mint = FakeMint::default();
        let store = ApprovalStore::new(&config);
        let out = gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 1, 2), NOW)
            .expect("enrol succeeds");
        assert_eq!(out["addr4"], "100.64.250.9");
        // The credential from the artefact is what was minted and sent.
        assert_eq!(mint.minted.borrow().len(), 1);
        assert_eq!(mint.minted.borrow()[0].0, "cred-dev-a");
        let calls = coord.enrol_calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["cred"], "cred-dev-a");
        // The artefact moved to the used directory.
        assert!(!config.approvals_dir().join("ap-dev-a.json").exists());
        assert!(config.used_dir().join("ap-dev-a.json").exists());
        let events = audit_events(&config);
        assert!(events.iter().any(|e| e == "enrol_approval_consumed"));
        assert!(events.iter().any(|e| e == "enrol_ok"));
    }

    #[test]
    fn adv_enrol_without_approval_is_refused_and_logged() {
        let root = tempdir("noapproval");
        let config = test_config(&root);
        let coord = FakeCoord::default();
        let mint = FakeMint::default();
        let store = ApprovalStore::new(&config);
        let err = gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 1, 2), NOW)
            .expect_err("refused");
        assert_eq!(err.wire_name(), "ENROL_APPROVAL_REFUSED");
        assert!(coord.enrol_calls.borrow().is_empty());
        assert!(mint.minted.borrow().is_empty());
        assert_eq!(audit_events(&config), vec!["enrol_refused_no_approval"]);
    }

    #[test]
    fn adv_approval_for_one_device_does_not_cover_another() {
        let root = tempdir("wrongdevice");
        let config = test_config(&root);
        write_approval(&config, "dev-a", 1, 2, NOW + 600);
        let coord = FakeCoord::default();
        let mint = FakeMint::default();
        let store = ApprovalStore::new(&config);
        // Device B presents its own keys under device A's approval.
        let err = gated_enrol(&config, &coord, &mint, &store, &args("dev-b", 3, 4), NOW)
            .expect_err("refused");
        assert_eq!(err.wire_name(), "ENROL_APPROVAL_REFUSED");
        // Same host id, wrong keys: also refused.
        let err = gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 9, 9), NOW)
            .expect_err("refused");
        assert_eq!(err.wire_name(), "ENROL_APPROVAL_REFUSED");
        assert!(coord.enrol_calls.borrow().is_empty());
        // A's artefact is still live afterwards.
        assert!(config.approvals_dir().join("ap-dev-a.json").exists());
    }

    #[test]
    fn adv_approval_cannot_be_reused() {
        let root = tempdir("reuse");
        let config = test_config(&root);
        write_approval(&config, "dev-a", 1, 2, NOW + 600);
        let coord = FakeCoord::default();
        let mint = FakeMint::default();
        let store = ApprovalStore::new(&config);
        gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 1, 2), NOW).expect("first");
        let err = gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 1, 2), NOW)
            .expect_err("second refused");
        assert_eq!(err.wire_name(), "ENROL_APPROVAL_REFUSED");
        assert_eq!(coord.enrol_calls.borrow().len(), 1);
    }

    #[test]
    fn adv_expired_approval_is_refused() {
        let root = tempdir("expired");
        let config = test_config(&root);
        write_approval(&config, "dev-a", 1, 2, NOW - 1);
        let coord = FakeCoord::default();
        let mint = FakeMint::default();
        let store = ApprovalStore::new(&config);
        let err = gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 1, 2), NOW)
            .expect_err("refused");
        assert_eq!(err.wire_name(), "ENROL_APPROVAL_REFUSED");
        assert_eq!(
            audit_events(&config),
            vec!["enrol_refused_expired_approval"]
        );
    }

    #[test]
    fn adv_coordinator_down_is_an_honest_error() {
        let root = tempdir("coorddown");
        let config = test_config(&root);
        write_approval(&config, "dev-a", 1, 2, NOW + 600);
        let coord = FakeCoord::default();
        *coord.enrol_result.borrow_mut() = Some(Err(CoreError::CoordUnreachable {
            addr: "127.0.0.1:7741".into(),
            detail: "connect: refused".into(),
        }));
        let mint = FakeMint::default();
        let store = ApprovalStore::new(&config);
        let err = gated_enrol(&config, &coord, &mint, &store, &args("dev-a", 1, 2), NOW)
            .expect_err("honest failure");
        // The error is the transport failure itself — no fabricated
        // certificate or netmap is returned in its place.
        assert_eq!(err.wire_name(), "COORD_UNREACHABLE");
        // Fail-closed: the approval was still consumed.
        assert!(config.used_dir().join("ap-dev-a.json").exists());
        let events = audit_events(&config);
        assert!(events.iter().any(|e| e == "enrol_coord_failed"));
    }

    #[test]
    fn ok_netmap_and_audit_pass_through_verbatim() {
        let _root = tempdir("passthrough");
        let coord = FakeCoord {
            netmap_value: json!({"netmap": {"peers": [{"host_id": "primo"}]}, "sig": "s"}),
            ..Default::default()
        };
        let value = coord.netmap().expect("netmap");
        assert_eq!(value["netmap"]["peers"][0]["host_id"], "primo");
        let dump = coord.audit_dump().expect("audit");
        assert_eq!(dump[0]["event"], "enrol");
    }
}

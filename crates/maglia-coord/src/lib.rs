//! maglia-coord: the coordination service (STUDY.md SS2.3, SS2.7).
//!
//! The service distributes -- peer public keys, endpoints, policy,
//! DNS configuration -- and never proxies or reads traffic. Its
//! state lives in Valkey under the never-list discipline: registry,
//! schedule, presence, and audit digests only; no key material of
//! any kind, at any TTL. Every store write carries a TTL by
//! construction: the `StateStore::set` signature has no TTL-less
//! form (PLAN T2's TTL lint, made structural).
//!
//! This crate is the service logic plus two store implementations
//! (in-memory for tests, a minimal Valkey RESP client for the real
//! state store). The HTTP listener lives in `main.rs` and is a thin
//! shell over `CoordService`.
#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use maglia_core::{
    sha256_hex, sign, verify, Certificate, Netmap, PeerEntry, SignedCertificate, SignedNetmap,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

/// Enrolment certificate lifetime: 24 h (STUDY.md SS2.3). This
/// const is now only the default: the deployed policy's
/// `renewal.cert_ttl_s` is the authority at enrol and renewal
/// (Owner ruling 2026-12-14, automated renewal).
pub const CERT_TTL_S: i64 = 86_400;
/// Renewal challenge lifetime: a 5-minute window in which the
/// device proves possession of its WireGuard key (see `renew`).
pub const CHALLENGE_TTL_S: i64 = 300;
/// Bound on simultaneously outstanding renewal challenges. The
/// challenge table is coord process memory, and bounded work
/// is the house rule.
pub const CHALLENGES_MAX: usize = 1_024;
/// One-shot enrolment credential lifetime: at most 1 h (SS2.3).
pub const ENROL_CRED_TTL_S: u64 = 3_600;
/// Presence entries: at most 5 min (SS2.7 TTL table).
pub const PRESENCE_TTL_S: u64 = 300;
/// Schedule entries: 2x the measured rotation cadence of record
/// (130.10 s, T1-RECORD), as in the seat server.
pub const SCHEDULE_TTL_S: u64 = 260;
/// Audit digest chain entries: 7 d, the loosest class bound.
pub const AUDIT_TTL_S: u64 = 604_800;
/// Netmap document lifetime served to peers.
pub const NETMAP_TTL_S: i64 = 3_600;
/// Largest request body the service will parse (the bound is
/// checked before deserialisation). The largest legitimate request
/// is an enrolment carrying a Classic McEliece 460896 Rosenpass
/// public key: 524,160 raw bytes, ~700 KB in base64, plus the JSON
/// envelope. The bound therefore matches `VALUE_BYTES_MAX`; the
/// seat server (Python) accepted such enrolments, and the earlier
/// 64 KiB bound made a real Rosenpass host unenrollable through
/// this port (found at the founding deployment, 2026-12-14).
pub const REQUEST_BYTES_MAX: usize = 1 << 20;
/// Largest single value the Valkey client will read or write.
pub const VALUE_BYTES_MAX: usize = 1 << 20;
/// Largest key count a `KEYS` reply may carry.
pub const KEYS_COUNT_MAX: usize = 4_096;

/// Service errors. Each maps to the seat server's wire refusal
/// vocabulary (`wire_name`) and an HTTP status (`http_status`).
#[derive(Debug)]
pub enum CoordError {
    /// Request JSON does not match the verb's closed schema.
    SchemaRefused,
    /// Host id fails the identifier shape.
    HostIdRefused,
    /// One-shot credential unknown, mismatched, or already used.
    CredentialRefused,
    /// Host is not in the git-held policy.
    HostNotInPolicy,
    /// A public-key field is not valid base64.
    PubkeyEncodingRefused,
    /// Presented public keys do not equal the policy-pinned values.
    PubkeyMismatch,
    /// A tag is outside the policy vocabulary.
    TagRefused,
    /// Verb requires an enrolled host.
    NotEnrolled,
    /// Renewal challenge unknown, expired, bound to another
    /// host, or already spent (challenges die on any attempt).
    ChallengeRefused,
    /// Renewal proof does not match the policy-pinned key.
    ProofRefused,
    /// Presented certificate's signature does not verify
    /// against the CA, or its binding differs from policy.
    CertInvalid,
    /// Presented certificate is expired; renewal of an expired
    /// cert is refused by policy (Owner ceremony is the
    /// fallback).
    CertExpired,
    /// The git-held policy itself failed to load.
    Policy(String),
    /// The state store failed.
    Store(String),
}

impl CoordError {
    /// The refusal name on the wire (seat vocabulary).
    pub fn wire_name(&self) -> &'static str {
        match self {
            CoordError::SchemaRefused => "SCHEMA_REFUSED",
            CoordError::HostIdRefused => "HOST_ID_REFUSED",
            CoordError::CredentialRefused => "CREDENTIAL_REFUSED",
            CoordError::HostNotInPolicy => "HOST_NOT_IN_POLICY",
            CoordError::PubkeyEncodingRefused => "PUBKEY_ENCODING_REFUSED",
            CoordError::PubkeyMismatch => "ENROL_PUBKEY_MISMATCH",
            CoordError::TagRefused => "TAG_REFUSED",
            CoordError::NotEnrolled => "NOT_ENROLLED",
            CoordError::ChallengeRefused => "CHALLENGE_REFUSED",
            CoordError::ProofRefused => "RENEWAL_PROOF_REFUSED",
            CoordError::CertInvalid => "CERT_INVALID",
            CoordError::CertExpired => "CERT_EXPIRED",
            CoordError::Policy(_) | CoordError::Store(_) => "INTERNAL",
        }
    }

    /// HTTP status for the refusal (the seat server's mapping).
    pub fn http_status(&self) -> u16 {
        match self {
            CoordError::SchemaRefused
            | CoordError::HostIdRefused
            | CoordError::PubkeyEncodingRefused
            | CoordError::PubkeyMismatch
            | CoordError::TagRefused => 400,
            CoordError::CredentialRefused
            | CoordError::HostNotInPolicy
            | CoordError::NotEnrolled
            | CoordError::ChallengeRefused
            | CoordError::ProofRefused
            | CoordError::CertInvalid
            | CoordError::CertExpired => 403,
            CoordError::Policy(_) | CoordError::Store(_) => 500,
        }
    }
}

impl fmt::Display for CoordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoordError::Policy(d) | CoordError::Store(d) => {
                write!(f, "{}: {d}", self.wire_name())
            }
            other => write!(f, "{}", other.wire_name()),
        }
    }
}

impl std::error::Error for CoordError {}

/// Coordination state storage. The one write verb takes a TTL as a
/// required argument: a key spec without a TTL is inexpressible,
/// which is the T2 TTL lint enforced by construction.
pub trait StateStore {
    /// Read a key, if present.
    fn get(&mut self, key: &str) -> Result<Option<String>, CoordError>;
    /// Write a key with a mandatory time-to-live, in seconds.
    fn set(&mut self, key: &str, value: &str, ttl_s: u64) -> Result<(), CoordError>;
    /// Delete a key.
    fn del(&mut self, key: &str) -> Result<(), CoordError>;
    /// All keys carrying `prefix` (bounded by `KEYS_COUNT_MAX`).
    fn keys_with_prefix(&mut self, prefix: &str) -> Result<Vec<String>, CoordError>;
    /// Atomic increment; the key is (re)given `ttl_s` on every call,
    /// matching the seat's INCR + EXPIRE audit-sequence discipline.
    fn incr(&mut self, key: &str, ttl_s: u64) -> Result<i64, CoordError>;
}

/// In-memory store: the test double, and the TTL-lint surface. It
/// records every write's TTL so `ttl_lint` can check the class
/// bounds the design sets (SS2.7) -- the census-lint's role, kept.
#[derive(Default)]
pub struct InMemoryStore {
    values: BTreeMap<String, (String, u64)>,
}

impl InMemoryStore {
    /// Check every stored key against its class TTL bound; returns
    /// one description per violation (empty means disciplined).
    pub fn ttl_lint(&self) -> Vec<String> {
        let mut violations = Vec::new();
        for (key, (_, ttl)) in &self.values {
            let bound = if key.starts_with("peer:") {
                CERT_TTL_S as u64
            } else if key.starts_with("presence:") {
                PRESENCE_TTL_S
            } else if key.starts_with("sched:") {
                SCHEDULE_TTL_S
            } else if key.starts_with("enrol:") {
                ENROL_CRED_TTL_S
            } else if key.starts_with("audit:") {
                AUDIT_TTL_S
            } else {
                violations.push(format!("unclassed key: {key}"));
                continue;
            };
            if *ttl == 0 || *ttl > bound {
                violations.push(format!("{key}: ttl {ttl}s exceeds class bound {bound}s"));
            }
        }
        violations
    }
}

impl StateStore for InMemoryStore {
    fn get(&mut self, key: &str) -> Result<Option<String>, CoordError> {
        Ok(self.values.get(key).map(|(v, _)| v.clone()))
    }
    fn set(&mut self, key: &str, value: &str, ttl_s: u64) -> Result<(), CoordError> {
        self.values
            .insert(key.to_string(), (value.to_string(), ttl_s));
        Ok(())
    }
    fn del(&mut self, key: &str) -> Result<(), CoordError> {
        self.values.remove(key);
        Ok(())
    }
    fn keys_with_prefix(&mut self, prefix: &str) -> Result<Vec<String>, CoordError> {
        Ok(self
            .values
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
    fn incr(&mut self, key: &str, ttl_s: u64) -> Result<i64, CoordError> {
        let next = match self.values.get(key) {
            Some((v, _)) => {
                v.parse::<i64>()
                    .map_err(|_| CoordError::Store(format!("incr on non-integer {key}")))?
                    + 1
            }
            None => 1,
        };
        self.values
            .insert(key.to_string(), (next.to_string(), ttl_s));
        Ok(next)
    }
}

/// A parsed RESP reply from Valkey.
#[derive(Debug, PartialEq)]
enum RespValue {
    Simple(String),
    Integer(i64),
    Bulk(Option<String>),
    Array(Vec<RespValue>),
}

/// Minimal Valkey client over one TCP stream (RESP protocol). Only
/// the verbs the `StateStore` contract needs; every read is bounded
/// (`VALUE_BYTES_MAX`, `KEYS_COUNT_MAX`, a 5 s socket deadline).
pub struct ValkeyStore {
    reader: BufReader<TcpStream>,
}

impl ValkeyStore {
    /// Connect to a Valkey instance at `addr` (`host:port`).
    pub fn connect(addr: &str) -> Result<Self, CoordError> {
        let stream = TcpStream::connect(addr)
            .map_err(|e| CoordError::Store(format!("connect {addr}: {e}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| CoordError::Store(format!("set timeout: {e}")))?;
        Ok(ValkeyStore {
            reader: BufReader::new(stream),
        })
    }

    fn command(&mut self, args: &[&str]) -> Result<RespValue, CoordError> {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            out.extend_from_slice(arg.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        self.reader
            .get_mut()
            .write_all(&out)
            .map_err(|e| CoordError::Store(format!("write: {e}")))?;
        parse_resp(&mut self.reader, 0)
    }
}

fn read_line_bounded<R: BufRead>(r: &mut R) -> Result<String, CoordError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() <= 8192 {
        let n = r
            .read(&mut byte)
            .map_err(|e| CoordError::Store(format!("read: {e}")))?;
        if n == 0 {
            return Err(CoordError::Store("connection closed".to_string()));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf)
                .map_err(|_| CoordError::Store("non-utf8 reply line".to_string()));
        }
    }
    Err(CoordError::Store("reply line too long".to_string()))
}

fn parse_resp<R: BufRead>(r: &mut R, depth: usize) -> Result<RespValue, CoordError> {
    if depth > 4 {
        return Err(CoordError::Store("reply nesting too deep".to_string()));
    }
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag)
        .map_err(|e| CoordError::Store(format!("read: {e}")))?;
    match tag[0] {
        b'+' => Ok(RespValue::Simple(read_line_bounded(r)?)),
        b'-' => Err(CoordError::Store(format!(
            "valkey error: {}",
            read_line_bounded(r)?
        ))),
        b':' => read_line_bounded(r)?
            .parse::<i64>()
            .map(RespValue::Integer)
            .map_err(|_| CoordError::Store("bad integer reply".to_string())),
        b'$' => {
            let len: i64 = read_line_bounded(r)?
                .parse()
                .map_err(|_| CoordError::Store("bad bulk length".to_string()))?;
            if len < 0 {
                return Ok(RespValue::Bulk(None));
            }
            if len as usize > VALUE_BYTES_MAX {
                return Err(CoordError::Store("bulk reply too large".to_string()));
            }
            let mut buf = vec![0u8; len as usize + 2];
            r.read_exact(&mut buf)
                .map_err(|e| CoordError::Store(format!("read: {e}")))?;
            buf.truncate(len as usize);
            String::from_utf8(buf)
                .map(|s| RespValue::Bulk(Some(s)))
                .map_err(|_| CoordError::Store("non-utf8 bulk reply".to_string()))
        }
        b'*' => {
            let count: i64 = read_line_bounded(r)?
                .parse()
                .map_err(|_| CoordError::Store("bad array length".to_string()))?;
            if count < 0 {
                return Ok(RespValue::Array(Vec::new()));
            }
            if count as usize > KEYS_COUNT_MAX {
                return Err(CoordError::Store("array reply too large".to_string()));
            }
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                items.push(parse_resp(r, depth + 1)?);
            }
            Ok(RespValue::Array(items))
        }
        other => Err(CoordError::Store(format!("unknown reply tag {other}"))),
    }
}

impl StateStore for ValkeyStore {
    fn get(&mut self, key: &str) -> Result<Option<String>, CoordError> {
        match self.command(&["GET", key])? {
            RespValue::Bulk(v) => Ok(v),
            _ => Err(CoordError::Store("unexpected GET reply".to_string())),
        }
    }
    fn set(&mut self, key: &str, value: &str, ttl_s: u64) -> Result<(), CoordError> {
        if value.len() > VALUE_BYTES_MAX {
            return Err(CoordError::Store("value too large".to_string()));
        }
        match self.command(&["SET", key, value, "EX", &ttl_s.to_string()])? {
            RespValue::Simple(s) if s == "OK" => Ok(()),
            _ => Err(CoordError::Store("unexpected SET reply".to_string())),
        }
    }
    fn del(&mut self, key: &str) -> Result<(), CoordError> {
        match self.command(&["DEL", key])? {
            RespValue::Integer(_) => Ok(()),
            _ => Err(CoordError::Store("unexpected DEL reply".to_string())),
        }
    }
    fn keys_with_prefix(&mut self, prefix: &str) -> Result<Vec<String>, CoordError> {
        let pattern = format!("{prefix}*");
        match self.command(&["KEYS", &pattern])? {
            RespValue::Array(items) => {
                let mut keys = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        RespValue::Bulk(Some(k)) => keys.push(k),
                        _ => return Err(CoordError::Store("bad KEYS entry".to_string())),
                    }
                }
                Ok(keys)
            }
            _ => Err(CoordError::Store("unexpected KEYS reply".to_string())),
        }
    }
    fn incr(&mut self, key: &str, ttl_s: u64) -> Result<i64, CoordError> {
        let next = match self.command(&["INCR", key])? {
            RespValue::Integer(n) => n,
            _ => return Err(CoordError::Store("unexpected INCR reply".to_string())),
        };
        self.command(&["EXPIRE", key, &ttl_s.to_string()])?;
        Ok(next)
    }
}

/// The git-held policy: the fleet's enrolment ground truth. Public
/// keys are pinned here; enrolment accepts exactly these values.
#[derive(Clone, Debug, Deserialize)]
pub struct Policy {
    pub hosts: BTreeMap<String, PolicyHost>,
    pub tag_vocabulary: Vec<String>,
    /// Renewal policy (absent in pre-renewal policies; the
    /// defaults then apply, byte-for-byte the founding values).
    #[serde(default)]
    pub renewal: RenewalPolicy,
}

/// The renewal policy (policy-as-code, Owner ruling 2026-12-14:
/// renewal of already-enrolled devices is an automated service
/// act). The coord enforces `cert_ttl_s` and
/// `expired_cert_renewal`; `renew_before_fraction` is scheduling
/// policy consumed by each node's renewal client (the coord
/// does not refuse an early renewal by an authenticated
/// identity holder — it audits it).
#[derive(Clone, Debug, Deserialize)]
pub struct RenewalPolicy {
    /// Certificate lifetime issued at enrol and at renewal.
    #[serde(default = "default_cert_ttl_s")]
    pub cert_ttl_s: i64,
    /// Renew at or before this fraction of the cert's life has
    /// elapsed (0.5 = at half-life).
    #[serde(default = "default_renew_before_fraction")]
    pub renew_before_fraction: f64,
    /// What an expired cert gets at renewal. Only `"refuse"` is
    /// implemented; any other value is a policy load error
    /// (fail-closed), never a silent reinterpretation.
    #[serde(default = "default_expired_cert_renewal")]
    pub expired_cert_renewal: String,
}

fn default_cert_ttl_s() -> i64 {
    CERT_TTL_S
}

fn default_renew_before_fraction() -> f64 {
    0.5
}

fn default_expired_cert_renewal() -> String {
    "refuse".to_string()
}

impl Default for RenewalPolicy {
    fn default() -> Self {
        RenewalPolicy {
            cert_ttl_s: default_cert_ttl_s(),
            renew_before_fraction: default_renew_before_fraction(),
            expired_cert_renewal: default_expired_cert_renewal(),
        }
    }
}

/// One host's policy-pinned registry values.
#[derive(Clone, Debug, Deserialize)]
pub struct PolicyHost {
    pub wg_pub: String,
    pub rp_pub_sha256: String,
    pub addr4: String,
    pub addr6: String,
}

impl Policy {
    /// Parse policy bytes; also returns the SHA-256 of the raw bytes
    /// (the `policy_hash` netmaps carry -- over bytes, not a
    /// re-serialisation, matching the seat).
    pub fn load(bytes: &[u8]) -> Result<(Policy, String), CoordError> {
        let policy: Policy =
            serde_json::from_slice(bytes).map_err(|e| CoordError::Policy(format!("parse: {e}")))?;
        if policy.renewal.cert_ttl_s <= 0 {
            return Err(CoordError::Policy(
                "renewal.cert_ttl_s must be positive".to_string(),
            ));
        }
        if !(0.0..1.0).contains(&policy.renewal.renew_before_fraction) {
            return Err(CoordError::Policy(
                "renewal.renew_before_fraction must be in [0, 1)".to_string(),
            ));
        }
        if policy.renewal.expired_cert_renewal != "refuse" {
            return Err(CoordError::Policy(format!(
                "renewal.expired_cert_renewal {:?} is not implemented (only \"refuse\")",
                policy.renewal.expired_cert_renewal
            )));
        }
        Ok((policy, sha256_hex(bytes)))
    }
}

/// Enrolment request. The schema is closed (`deny_unknown_fields`):
/// the API has no field that accepts key material (SS2.7 never-list)
/// -- an extra field, including a smuggled private key, is a
/// refusal, not an ignored input.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolRequest {
    pub cred: String,
    pub host_id: String,
    pub wg_pub: String,
    pub rp_pub_b64: String,
    pub tags: Vec<String>,
}

/// Renewal challenge request (closed schema): the host_id only.
/// The reply carries the coord's ephemeral X25519 public key;
/// the matching secret never leaves the coord process.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewChallengeRequest {
    pub host_id: String,
}

/// Renewal request (closed schema): the host's current CA-signed
/// certificate, the challenge id, and the proof of possession --
/// `sha256_hex(shared ‖ challenge_id ‖ host_id)` where `shared`
/// is the X25519 output of the host's WireGuard private key and
/// the challenge's ephemeral public key. No key material travels:
/// the proof is a digest, and the certificate is a public
/// document the netmap already distributes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub host_id: String,
    pub cert: SignedCertificate,
    pub challenge_id: String,
    pub proof: String,
}

/// What a renewal challenge returns.
#[derive(Debug, Serialize)]
pub struct RenewChallengeResponse {
    pub challenge_id: String,
    pub ephemeral_pub_b64: String,
    pub expires: i64,
}

/// Presence report (data listener).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceRequest {
    pub host_id: String,
    pub endpoints: Vec<String>,
}

/// Rotation-schedule report (data listener): timestamps and
/// counters only -- the schedule, never the keys (SS2.7).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRequest {
    pub pair: String,
    pub next_rotation_epoch: i64,
    pub counter: i64,
}

/// Peer audit alert (data listener).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditAlertRequest {
    pub host_id: String,
    pub alert: String,
    pub detail: String,
}

fn parse_request<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, CoordError> {
    if bytes.len() > REQUEST_BYTES_MAX {
        return Err(CoordError::SchemaRefused);
    }
    serde_json::from_slice(bytes).map_err(|_| CoordError::SchemaRefused)
}

/// Parse an enrolment request body (closed schema).
pub fn parse_enrol_request(bytes: &[u8]) -> Result<EnrolRequest, CoordError> {
    parse_request(bytes)
}

/// Parse a renewal challenge request body (closed schema).
pub fn parse_renew_challenge_request(bytes: &[u8]) -> Result<RenewChallengeRequest, CoordError> {
    parse_request(bytes)
}

/// Parse a renewal request body (closed schema).
pub fn parse_renew_request(bytes: &[u8]) -> Result<RenewRequest, CoordError> {
    parse_request(bytes)
}

/// Parse a presence request body (closed schema).
pub fn parse_presence_request(bytes: &[u8]) -> Result<PresenceRequest, CoordError> {
    parse_request(bytes)
}

/// Parse a schedule request body (closed schema).
pub fn parse_schedule_request(bytes: &[u8]) -> Result<ScheduleRequest, CoordError> {
    parse_request(bytes)
}

/// Parse an audit-alert request body (closed schema).
pub fn parse_audit_alert_request(bytes: &[u8]) -> Result<AuditAlertRequest, CoordError> {
    parse_request(bytes)
}

/// What enrolment returns: the countersigned certificate and the
/// host's assigned overlay addresses.
#[derive(Debug, Serialize)]
pub struct EnrolResponse {
    pub cert: SignedCertificate,
    pub addr4: String,
    pub addr6: String,
}

/// One audit-chain entry: a digest over the previous entry, the
/// event, and its detail (SS2.7: hashed digests, no payloads).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub event: String,
    pub detail: String,
    pub digest: String,
}

#[derive(Serialize, Deserialize)]
struct PeerRecord {
    host_id: String,
    wg_pub: String,
    rp_pub_sha256: String,
    addr4: String,
    addr6: String,
    tags: Vec<String>,
    cert: SignedCertificate,
    enrolled: i64,
}

fn valid_host_id(host_id: &str) -> bool {
    // The seat's ^[a-z0-9][a-z0-9-]{0,31}$ shape.
    let b = host_id.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// One outstanding renewal challenge. The ephemeral secret is
/// held in coord process memory only: the state store's
/// never-list forbids key material of any kind at any TTL, so
/// challenges are never written to the store. A coord restart
/// drops outstanding challenges and the device simply asks
/// again.
struct RenewChallenge {
    host_id: String,
    secret: [u8; 32],
    expires: i64,
}

/// The coordination service over a state store.
pub struct CoordService<S: StateStore> {
    store: S,
    ca: SigningKey,
    policy: Policy,
    policy_hash: String,
    policy_commit: String,
    challenges: BTreeMap<String, RenewChallenge>,
}

impl<S: StateStore> CoordService<S> {
    /// Build the service. `policy_commit` is the git HEAD the policy
    /// was loaded from; netmaps carry it for peer-side checking.
    pub fn new(
        store: S,
        ca: SigningKey,
        policy: Policy,
        policy_hash: String,
        policy_commit: String,
    ) -> Self {
        CoordService {
            store,
            ca,
            policy,
            policy_hash,
            policy_commit,
            challenges: BTreeMap::new(),
        }
    }

    /// Access the store (tests, census tooling).
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Enrol a host: verify the one-shot credential and the
    /// policy-pinned public keys, issue a 24 h countersigned
    /// certificate, register the peer. The credential dies on use.
    pub fn enrol(&mut self, req: &EnrolRequest, now: i64) -> Result<EnrolResponse, CoordError> {
        if !valid_host_id(&req.host_id) {
            return Err(CoordError::HostIdRefused);
        }
        let cred_key = format!("enrol:{}", sha256_hex(req.cred.as_bytes()));
        if self.store.get(&cred_key)? != Some(req.host_id.clone()) {
            return Err(CoordError::CredentialRefused);
        }
        let host = self
            .policy
            .hosts
            .get(&req.host_id)
            .ok_or(CoordError::HostNotInPolicy)?
            .clone();
        let wg_raw = B64
            .decode(&req.wg_pub)
            .map_err(|_| CoordError::PubkeyEncodingRefused)?;
        let rp_raw = B64
            .decode(&req.rp_pub_b64)
            .map_err(|_| CoordError::PubkeyEncodingRefused)?;
        let rp_sha = sha256_hex(&rp_raw);
        if wg_raw.len() != 32 || req.wg_pub != host.wg_pub || rp_sha != host.rp_pub_sha256 {
            return Err(CoordError::PubkeyMismatch);
        }
        if req
            .tags
            .iter()
            .any(|t| !self.policy.tag_vocabulary.contains(t))
        {
            return Err(CoordError::TagRefused);
        }
        let mut tags = req.tags.clone();
        tags.sort();
        let cert = Certificate {
            v: 1,
            host_id: req.host_id.clone(),
            wg_pub: req.wg_pub.clone(),
            rp_pub_sha256: rp_sha.clone(),
            addr4: host.addr4.clone(),
            addr6: host.addr6.clone(),
            tags: tags.clone(),
            issued: now,
            expires: now + self.policy.renewal.cert_ttl_s,
        };
        let sig = sign(&self.ca, &cert).map_err(|e| CoordError::Store(e.to_string()))?;
        let certdoc = SignedCertificate { cert, sig };
        let record = PeerRecord {
            host_id: req.host_id.clone(),
            wg_pub: req.wg_pub.clone(),
            rp_pub_sha256: rp_sha,
            addr4: host.addr4.clone(),
            addr6: host.addr6.clone(),
            tags,
            cert: certdoc.clone(),
            enrolled: now,
        };
        let value = serde_json::to_string(&record)
            .map_err(|e| CoordError::Store(format!("serialise record: {e}")))?;
        self.store.set(
            &format!("peer:{}", req.host_id),
            &value,
            self.policy.renewal.cert_ttl_s as u64,
        )?;
        self.store.del(&cred_key)?;
        self.audit("enrol", &req.host_id, now)?;
        Ok(EnrolResponse {
            cert: certdoc,
            addr4: host.addr4,
            addr6: host.addr6,
        })
    }

    /// Begin a renewal: mint an ephemeral X25519 challenge for a
    /// policy member. The secret is drawn from the OS entropy
    /// source and kept in process memory only (see
    /// `RenewChallenge`); the reply carries only its public half.
    pub fn renew_challenge(
        &mut self,
        req: &RenewChallengeRequest,
        now: i64,
    ) -> Result<RenewChallengeResponse, CoordError> {
        if !valid_host_id(&req.host_id) {
            return Err(CoordError::HostIdRefused);
        }
        if !self.policy.hosts.contains_key(&req.host_id) {
            return Err(CoordError::HostNotInPolicy);
        }
        self.challenges.retain(|_, c| c.expires > now);
        if self.challenges.len() >= CHALLENGES_MAX {
            return Err(CoordError::Store("challenge table full".to_string()));
        }
        let mut secret = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut secret))
            .map_err(|e| CoordError::Store(format!("entropy: {e}")))?;
        let ephemeral_pub = X25519Public::from(&StaticSecret::from(secret));
        let mut id_material = Vec::with_capacity(32 + 32 + 8);
        id_material.extend_from_slice(&secret);
        id_material.extend_from_slice(req.host_id.as_bytes());
        id_material.extend_from_slice(&now.to_be_bytes());
        let challenge_id = sha256_hex(&id_material);
        let expires = now + CHALLENGE_TTL_S;
        self.challenges.insert(
            challenge_id.clone(),
            RenewChallenge {
                host_id: req.host_id.clone(),
                secret,
                expires,
            },
        );
        Ok(RenewChallengeResponse {
            challenge_id,
            ephemeral_pub_b64: B64.encode(ephemeral_pub.as_bytes()),
            expires,
        })
    }

    /// Renew an enrolled host's certificate (Owner ruling
    /// 2026-12-14: automated for already-enrolled devices; new
    /// devices still enter only through the gated `enrol`).
    ///
    /// The presented certificate establishes which enrolled
    /// identity is being renewed; the challenge proof
    /// authenticates it — possession of the policy-pinned
    /// WireGuard private key. Every identity field of the fresh
    /// cert comes from policy, so renewal cannot alter identity,
    /// addresses, or membership; tags carry over from the old
    /// cert, re-validated against the vocabulary. Any CA-valid,
    /// policy-bound, unexpired cert is accepted, not only the
    /// registry's current one: if a renewal succeeds here but
    /// the response is lost, the device still holds its older
    /// cert and must be able to retry with it.
    pub fn renew(&mut self, req: &RenewRequest, now: i64) -> Result<EnrolResponse, CoordError> {
        if !valid_host_id(&req.host_id) {
            return Err(CoordError::HostIdRefused);
        }
        // The challenge dies on any attempt: no proof-guessing
        // retries against a spent or expired challenge.
        let challenge = match self.challenges.remove(&req.challenge_id) {
            Some(c) if c.host_id == req.host_id && now <= c.expires => c,
            _ => return self.renew_refused(&req.host_id, CoordError::ChallengeRefused, now),
        };
        let host = match self.policy.hosts.get(&req.host_id) {
            Some(h) => h.clone(),
            None => return self.renew_refused(&req.host_id, CoordError::HostNotInPolicy, now),
        };
        let cert = &req.cert.cert;
        if verify(&self.ca.verifying_key(), cert, &req.cert.sig).is_err()
            || cert.host_id != req.host_id
            || cert.wg_pub != host.wg_pub
            || cert.rp_pub_sha256 != host.rp_pub_sha256
            || cert.addr4 != host.addr4
            || cert.addr6 != host.addr6
        {
            return self.renew_refused(&req.host_id, CoordError::CertInvalid, now);
        }
        if now >= cert.expires {
            // The policy's expired-cert handling is "refuse"
            // (validated at load): an expired cert is dead
            // identity, and the Owner ceremony is the fallback.
            return self.renew_refused(&req.host_id, CoordError::CertExpired, now);
        }
        let raw_record = match self.store.get(&format!("peer:{}", req.host_id))? {
            Some(r) => r,
            None => return self.renew_refused(&req.host_id, CoordError::NotEnrolled, now),
        };
        let record: PeerRecord = serde_json::from_str(&raw_record)
            .map_err(|e| CoordError::Store(format!("corrupt registry entry: {e}")))?;
        // Proof of possession of the policy-pinned WireGuard key.
        let wg_raw = B64
            .decode(&host.wg_pub)
            .map_err(|_| CoordError::PubkeyEncodingRefused)?;
        let wg_bytes: [u8; 32] = match wg_raw.try_into() {
            Ok(b) => b,
            Err(_) => return self.renew_refused(&req.host_id, CoordError::CertInvalid, now),
        };
        let shared =
            StaticSecret::from(challenge.secret).diffie_hellman(&X25519Public::from(wg_bytes));
        let mut proof_material = Vec::with_capacity(32 + 64 + 32);
        proof_material.extend_from_slice(shared.as_bytes());
        proof_material.extend_from_slice(req.challenge_id.as_bytes());
        proof_material.extend_from_slice(req.host_id.as_bytes());
        if shared.as_bytes().iter().all(|b| *b == 0) || sha256_hex(&proof_material) != req.proof {
            return self.renew_refused(&req.host_id, CoordError::ProofRefused, now);
        }
        if cert
            .tags
            .iter()
            .any(|t| !self.policy.tag_vocabulary.contains(t))
        {
            return self.renew_refused(&req.host_id, CoordError::TagRefused, now);
        }
        let mut tags = cert.tags.clone();
        tags.sort();
        let ttl = self.policy.renewal.cert_ttl_s;
        let new_cert = Certificate {
            v: 1,
            host_id: req.host_id.clone(),
            wg_pub: host.wg_pub.clone(),
            rp_pub_sha256: host.rp_pub_sha256.clone(),
            addr4: host.addr4.clone(),
            addr6: host.addr6.clone(),
            tags: tags.clone(),
            issued: now,
            expires: now + ttl,
        };
        let sig = sign(&self.ca, &new_cert).map_err(|e| CoordError::Store(e.to_string()))?;
        let certdoc = SignedCertificate {
            cert: new_cert,
            sig,
        };
        let record = PeerRecord {
            host_id: req.host_id.clone(),
            wg_pub: host.wg_pub.clone(),
            rp_pub_sha256: host.rp_pub_sha256.clone(),
            addr4: host.addr4.clone(),
            addr6: host.addr6.clone(),
            tags,
            cert: certdoc.clone(),
            enrolled: record.enrolled,
        };
        let value = serde_json::to_string(&record)
            .map_err(|e| CoordError::Store(format!("serialise record: {e}")))?;
        self.store
            .set(&format!("peer:{}", req.host_id), &value, ttl as u64)?;
        self.audit("renew", &req.host_id, now)?;
        Ok(EnrolResponse {
            cert: certdoc,
            addr4: host.addr4,
            addr6: host.addr6,
        })
    }

    /// Refuse a renewal, audit-chained in the enrol style
    /// (`renew_refused`, detail `<host>:<WIRE_NAME>`). The audit
    /// write is best-effort here: a store fault must not mask
    /// the refusal's own wire name.
    fn renew_refused<T>(
        &mut self,
        host_id: &str,
        err: CoordError,
        now: i64,
    ) -> Result<T, CoordError> {
        let _ = self.audit(
            "renew_refused",
            &format!("{host_id}:{}", err.wire_name()),
            now,
        );
        Err(err)
    }

    /// Build and sign the current netmap. An empty registry still
    /// produces a signed netmap (the server cannot distinguish
    /// genesis from a wipe) -- but serving one is audited, loudly:
    /// the load-bearing refusal lives peer-side (maglia-agent's
    /// empty-netmap law); this is defence in depth, so an operator
    /// sees the event even if every peer refuses.
    pub fn netmap(&mut self, now: i64) -> Result<SignedNetmap, CoordError> {
        let mut peers = Vec::new();
        for key in self.store.keys_with_prefix("peer:")? {
            let raw = self
                .store
                .get(&key)?
                .ok_or_else(|| CoordError::Store(format!("registry key vanished: {key}")))?;
            let record: PeerRecord = serde_json::from_str(&raw)
                .map_err(|e| CoordError::Store(format!("corrupt registry entry {key}: {e}")))?;
            peers.push(PeerEntry {
                host_id: record.host_id,
                wg_pub: record.wg_pub,
                rp_pub_sha256: record.rp_pub_sha256,
                addr4: record.addr4,
                addr6: record.addr6,
                tags: record.tags,
                cert: record.cert,
            });
        }
        peers.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        if peers.is_empty() {
            self.audit("netmap_empty_served", "registry empty", now)?;
        }
        let doc = Netmap {
            v: 1,
            generated_from_commit: self.policy_commit.clone(),
            policy_hash: self.policy_hash.clone(),
            peers,
            issued: now,
            expires: now + NETMAP_TTL_S,
        };
        let sig = sign(&self.ca, &doc).map_err(|e| CoordError::Store(e.to_string()))?;
        Ok(SignedNetmap { netmap: doc, sig })
    }

    /// Record a peer's presence (endpoint candidates), 5 min TTL.
    pub fn presence(&mut self, req: &PresenceRequest, now: i64) -> Result<(), CoordError> {
        if !valid_host_id(&req.host_id) {
            return Err(CoordError::HostIdRefused);
        }
        if self.store.get(&format!("peer:{}", req.host_id))?.is_none() {
            return Err(CoordError::NotEnrolled);
        }
        let value = serde_json::json!({"endpoints": req.endpoints, "ts": now}).to_string();
        self.store
            .set(&format!("presence:{}", req.host_id), &value, PRESENCE_TTL_S)
    }

    /// Record rotation-schedule state for a pair, 260 s TTL.
    pub fn schedule(&mut self, req: &ScheduleRequest) -> Result<(), CoordError> {
        let value = serde_json::json!({"next": req.next_rotation_epoch, "counter": req.counter})
            .to_string();
        self.store
            .set(&format!("sched:{}", req.pair), &value, SCHEDULE_TTL_S)
    }

    /// Record a peer's audit alert in the digest chain.
    pub fn audit_alert(&mut self, req: &AuditAlertRequest, now: i64) -> Result<(), CoordError> {
        self.audit(
            &format!("alert:{}", req.alert),
            &format!("{}:{}", req.host_id, req.detail),
            now,
        )
    }

    /// Append one entry to the audit digest chain.
    pub fn audit(&mut self, event: &str, detail: &str, now: i64) -> Result<(), CoordError> {
        let seq = self.store.incr("audit:seq", AUDIT_TTL_S)?;
        let prev = if seq > 1 {
            match self.store.get(&format!("audit:{}", seq - 1))? {
                Some(raw) => serde_json::from_str::<AuditEntry>(&raw)
                    .map(|e| e.digest)
                    .unwrap_or_else(|_| "genesis".to_string()),
                None => "genesis".to_string(),
            }
        } else {
            "genesis".to_string()
        };
        let digest = sha256_hex(format!("{prev}|{event}|{detail}|{now}").as_bytes());
        let entry = AuditEntry {
            event: event.to_string(),
            detail: detail.to_string(),
            digest,
        };
        let value = serde_json::to_string(&entry)
            .map_err(|e| CoordError::Store(format!("serialise audit: {e}")))?;
        self.store.set(&format!("audit:{seq}"), &value, AUDIT_TTL_S)
    }

    /// Read back the audit chain (diagnostics; the seat's /audit).
    pub fn audit_dump(&mut self) -> Result<Vec<AuditEntry>, CoordError> {
        let seq: i64 = self
            .store
            .get("audit:seq")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut entries = Vec::new();
        for i in 1..=seq {
            if let Some(raw) = self.store.get(&format!("audit:{i}"))? {
                if let Ok(entry) = serde_json::from_str(&raw) {
                    entries.push(entry);
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maglia_core::verify;

    const NOW: i64 = 1_700_000_000;
    const COMMIT: &str = "c384113002daf9ad881b71cf6e79c9486c7aad9d";

    fn wg_pub(seed: u8) -> String {
        B64.encode([seed; 32])
    }

    fn policy() -> (Policy, String) {
        let mut hosts = BTreeMap::new();
        for (host, seed) in [("a", 1u8), ("b", 2u8)] {
            hosts.insert(
                host.to_string(),
                PolicyHost {
                    wg_pub: wg_pub(seed),
                    rp_pub_sha256: sha256_hex(&[seed + 10; 32]),
                    addr4: "100.64.250.1".to_string(),
                    addr6: "fd42:5d00:1::1".to_string(),
                },
            );
        }
        let p = Policy {
            hosts,
            tag_vocabulary: vec!["fleet".into(), "egress".into(), "coordination".into()],
            renewal: RenewalPolicy::default(),
        };
        (p, "policyhash".to_string())
    }

    fn service() -> CoordService<InMemoryStore> {
        let (p, h) = policy();
        CoordService::new(
            InMemoryStore::default(),
            SigningKey::from_bytes(&[7u8; 32]),
            p,
            h,
            COMMIT.to_string(),
        )
    }

    fn mint(svc: &mut CoordService<InMemoryStore>, host: &str, cred: &str) {
        let key = format!("enrol:{}", sha256_hex(cred.as_bytes()));
        svc.store_mut()
            .set(&key, host, ENROL_CRED_TTL_S)
            .expect("mint");
    }

    fn enrol_req(host: &str, seed: u8, cred: &str) -> EnrolRequest {
        EnrolRequest {
            cred: cred.to_string(),
            host_id: host.to_string(),
            wg_pub: wg_pub(seed),
            rp_pub_b64: B64.encode([seed + 10; 32]),
            tags: vec!["fleet".to_string()],
        }
    }

    #[test]
    fn enrol_happy_path_and_one_shot_credential() {
        let mut svc = service();
        mint(&mut svc, "a", "cred-a");
        let resp = svc.enrol(&enrol_req("a", 1, "cred-a"), NOW).expect("enrol");
        let ca_pub = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        verify(&ca_pub, &resp.cert.cert, &resp.cert.sig).expect("cert verifies");
        assert_eq!(resp.cert.cert.expires, NOW + CERT_TTL_S);
        // The credential died on use.
        mintless_enrol_fails(&mut svc);
        assert!(svc.store_mut().ttl_lint().is_empty());
    }

    fn mintless_enrol_fails(svc: &mut CoordService<InMemoryStore>) {
        let r = svc.enrol(&enrol_req("a", 1, "cred-a"), NOW);
        assert!(matches!(r, Err(CoordError::CredentialRefused)));
    }

    #[test]
    fn closed_schema_refuses_smuggled_key_material() {
        // A private key riding in an extra field: the never-list is
        // enforced by the schema, before any field is read.
        let body = serde_json::json!({
            "cred": "x", "host_id": "a", "wg_pub": wg_pub(1),
            "rp_pub_b64": B64.encode([11u8; 32]), "tags": ["fleet"],
            "wg_priv": B64.encode([9u8; 32]),
        });
        assert!(matches!(
            parse_enrol_request(body.to_string().as_bytes()),
            Err(CoordError::SchemaRefused)
        ));
        // And a private key in the wg_pub field itself fails the
        // policy pin mechanically (it cannot equal the pinned public).
        let mut svc = service();
        mint(&mut svc, "a", "cred-a");
        let mut req = enrol_req("a", 1, "cred-a");
        req.wg_pub = B64.encode([9u8; 32]);
        assert!(matches!(
            svc.enrol(&req, NOW),
            Err(CoordError::PubkeyMismatch)
        ));
    }

    #[test]
    fn presence_requires_enrolment_and_ttl_lint_trips() {
        let mut svc = service();
        let req = PresenceRequest {
            host_id: "a".into(),
            endpoints: vec!["10.99.1.1".into()],
        };
        assert!(matches!(
            svc.presence(&req, NOW),
            Err(CoordError::NotEnrolled)
        ));
        mint(&mut svc, "a", "cred-a");
        svc.enrol(&enrol_req("a", 1, "cred-a"), NOW).expect("enrol");
        svc.presence(&req, NOW).expect("presence");
        svc.schedule(&ScheduleRequest {
            pair: "AB".into(),
            next_rotation_epoch: NOW,
            counter: 1,
        })
        .expect("schedule");
        assert!(svc.store_mut().ttl_lint().is_empty());
        // Planted control: an over-TTL write is caught by the lint.
        svc.store_mut()
            .set("presence:a", "{}", 99_999)
            .expect("plant");
        assert_eq!(svc.store_mut().ttl_lint().len(), 1);
    }

    #[test]
    fn empty_netmap_is_served_signed_and_audited() {
        let mut svc = service();
        let signed = svc.netmap(NOW).expect("netmap");
        assert!(signed.netmap.peers.is_empty());
        let ca_pub = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        verify(&ca_pub, &signed.netmap, &signed.sig).expect("empty netmap verifies");
        let dump = svc.audit_dump().expect("dump");
        assert!(dump.iter().any(|e| e.event == "netmap_empty_served"));
    }

    #[test]
    fn netmap_after_enrol_carries_the_peer() {
        let mut svc = service();
        mint(&mut svc, "a", "cred-a");
        svc.enrol(&enrol_req("a", 1, "cred-a"), NOW).expect("enrol");
        let signed = svc.netmap(NOW).expect("netmap");
        assert_eq!(signed.netmap.peers.len(), 1);
        assert_eq!(signed.netmap.peers[0].host_id, "a");
        assert_eq!(signed.netmap.generated_from_commit, COMMIT);
    }

    #[test]
    fn resp_parser_reads_seat_shapes() {
        let mut cur = std::io::Cursor::new(
            b"+OK\r\n:42\r\n$3\r\nfoo\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n".to_vec(),
        );
        assert_eq!(
            parse_resp(&mut cur, 0).expect("simple"),
            RespValue::Simple("OK".into())
        );
        assert_eq!(
            parse_resp(&mut cur, 0).expect("int"),
            RespValue::Integer(42)
        );
        assert_eq!(
            parse_resp(&mut cur, 0).expect("bulk"),
            RespValue::Bulk(Some("foo".into()))
        );
        assert_eq!(
            parse_resp(&mut cur, 0).expect("array"),
            RespValue::Array(vec![
                RespValue::Bulk(Some("a".into())),
                RespValue::Bulk(Some("b".into()))
            ])
        );
    }
    #[test]
    fn enrol_request_with_mceliece_sized_key_parses() {
        // A real Rosenpass host presents its Classic McEliece 460896
        // public key (524,160 raw bytes) in rp_pub_b64; the request
        // must fit the body bound and parse (deployment cure,
        // 2026-12-14).
        let rp_b64 = B64.encode(vec![3u8; 524_160]);
        let body = serde_json::json!({
            "cred": "c", "host_id": "a", "wg_pub": wg_pub(1),
            "rp_pub_b64": rp_b64, "tags": ["fleet"],
        });
        let bytes = body.to_string().into_bytes();
        assert!(bytes.len() > 65_536);
        assert!(bytes.len() <= REQUEST_BYTES_MAX);
        parse_enrol_request(&bytes).expect("mceliece-sized enrol parses");
    }

    // --- Renewal (Owner ruling 2026-12-14) ---

    fn device_secret() -> [u8; 32] {
        [42u8; 32]
    }

    fn device_wg_pub() -> String {
        let secret = StaticSecret::from(device_secret());
        B64.encode(X25519Public::from(&secret).as_bytes())
    }

    fn renew_policy() -> (Policy, String) {
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "dev".to_string(),
            PolicyHost {
                wg_pub: device_wg_pub(),
                rp_pub_sha256: sha256_hex(&[11u8; 32]),
                addr4: "100.64.250.9".to_string(),
                addr6: "fd42:5d00:1::9".to_string(),
            },
        );
        let p = Policy {
            hosts,
            tag_vocabulary: vec!["fleet".into(), "egress".into(), "coordination".into()],
            renewal: RenewalPolicy::default(),
        };
        (p, "policyhash".to_string())
    }

    fn renew_service() -> CoordService<InMemoryStore> {
        let (p, h) = renew_policy();
        CoordService::new(
            InMemoryStore::default(),
            SigningKey::from_bytes(&[7u8; 32]),
            p,
            h,
            COMMIT.to_string(),
        )
    }

    fn enrol_dev(svc: &mut CoordService<InMemoryStore>, now: i64) -> SignedCertificate {
        let key = format!("enrol:{}", sha256_hex(b"cred-dev"));
        svc.store_mut()
            .set(&key, "dev", ENROL_CRED_TTL_S)
            .expect("mint");
        let req = EnrolRequest {
            cred: "cred-dev".to_string(),
            host_id: "dev".to_string(),
            wg_pub: device_wg_pub(),
            rp_pub_b64: B64.encode([11u8; 32]),
            tags: vec!["fleet".to_string()],
        };
        svc.enrol(&req, now).expect("enrol dev").cert
    }

    fn challenge_for(svc: &mut CoordService<InMemoryStore>, now: i64) -> RenewChallengeResponse {
        svc.renew_challenge(
            &RenewChallengeRequest {
                host_id: "dev".into(),
            },
            now,
        )
        .expect("challenge")
    }

    fn proof_for(
        secret_bytes: &[u8; 32],
        challenge: &RenewChallengeResponse,
        host_id: &str,
    ) -> String {
        let secret = StaticSecret::from(*secret_bytes);
        let eph_raw = B64.decode(&challenge.ephemeral_pub_b64).expect("eph b64");
        let eph_bytes: [u8; 32] = eph_raw.try_into().expect("eph len");
        let shared = secret.diffie_hellman(&X25519Public::from(eph_bytes));
        let mut material = Vec::new();
        material.extend_from_slice(shared.as_bytes());
        material.extend_from_slice(challenge.challenge_id.as_bytes());
        material.extend_from_slice(host_id.as_bytes());
        sha256_hex(&material)
    }

    fn renew_req(
        cert: SignedCertificate,
        challenge: &RenewChallengeResponse,
        proof: String,
    ) -> RenewRequest {
        RenewRequest {
            host_id: "dev".to_string(),
            cert,
            challenge_id: challenge.challenge_id.clone(),
            proof,
        }
    }

    #[test]
    fn renew_happy_path_extends_and_preserves_identity() {
        let mut svc = renew_service();
        let cert = enrol_dev(&mut svc, NOW);
        let ch = challenge_for(&mut svc, NOW + 100);
        let proof = proof_for(&device_secret(), &ch, "dev");
        let resp = svc
            .renew(&renew_req(cert.clone(), &ch, proof), NOW + 100)
            .expect("renew");
        let ca_pub = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        verify(&ca_pub, &resp.cert.cert, &resp.cert.sig).expect("renewed cert verifies");
        assert_eq!(resp.cert.cert.issued, NOW + 100);
        assert_eq!(resp.cert.cert.expires, NOW + 100 + CERT_TTL_S);
        assert_eq!(resp.cert.cert.wg_pub, cert.cert.wg_pub);
        assert_eq!(resp.cert.cert.rp_pub_sha256, cert.cert.rp_pub_sha256);
        assert_eq!(resp.cert.cert.addr4, "100.64.250.9");
        assert_eq!(resp.cert.cert.tags, vec!["fleet".to_string()]);
        // The registry now carries the fresh cert.
        let signed = svc.netmap(NOW + 100).expect("netmap");
        assert_eq!(signed.netmap.peers.len(), 1);
        assert_eq!(
            signed.netmap.peers[0].cert.cert.expires,
            NOW + 100 + CERT_TTL_S
        );
        let dump = svc.audit_dump().expect("dump");
        assert!(dump.iter().any(|e| e.event == "renew" && e.detail == "dev"));
        assert!(svc.store_mut().ttl_lint().is_empty());
    }

    #[test]
    fn renew_wrong_key_proof_refused_and_challenge_burned() {
        let mut svc = renew_service();
        let cert = enrol_dev(&mut svc, NOW);
        let ch = challenge_for(&mut svc, NOW);
        let bad = proof_for(&[9u8; 32], &ch, "dev");
        let r = svc.renew(&renew_req(cert.clone(), &ch, bad), NOW);
        assert!(matches!(r, Err(CoordError::ProofRefused)));
        // The spent challenge cannot be retried with the right proof.
        let good = proof_for(&device_secret(), &ch, "dev");
        let r = svc.renew(&renew_req(cert, &ch, good), NOW);
        assert!(matches!(r, Err(CoordError::ChallengeRefused)));
        let dump = svc.audit_dump().expect("dump");
        assert!(dump
            .iter()
            .any(|e| { e.event == "renew_refused" && e.detail.contains("RENEWAL_PROOF_REFUSED") }));
    }

    #[test]
    fn renew_tampered_and_expired_certs_refused() {
        let mut svc = renew_service();
        let cert = enrol_dev(&mut svc, NOW);
        // Tampered: an address changed after signing.
        let mut tampered = cert.clone();
        tampered.cert.addr4 = "100.64.250.99".to_string();
        let ch = challenge_for(&mut svc, NOW);
        let proof = proof_for(&device_secret(), &ch, "dev");
        let r = svc.renew(&renew_req(tampered, &ch, proof), NOW);
        assert!(matches!(r, Err(CoordError::CertInvalid)));
        // Expired: a fresh challenge after the cert's expiry does
        // not revive it (policy: refuse; Owner ceremony instead).
        let later = NOW + CERT_TTL_S + 10;
        let ch = challenge_for(&mut svc, later);
        let proof = proof_for(&device_secret(), &ch, "dev");
        let r = svc.renew(&renew_req(cert, &ch, proof), later);
        assert!(matches!(r, Err(CoordError::CertExpired)));
        let dump = svc.audit_dump().expect("dump");
        assert!(dump
            .iter()
            .any(|e| e.event == "renew_refused" && e.detail.contains("CERT_EXPIRED")));
    }

    #[test]
    fn renew_unenrolled_and_removed_hosts_refused() {
        // In policy, CA-valid cert, correct proof — never enrolled.
        let mut svc = renew_service();
        let ca = SigningKey::from_bytes(&[7u8; 32]);
        let cert = Certificate {
            v: 1,
            host_id: "dev".to_string(),
            wg_pub: device_wg_pub(),
            rp_pub_sha256: sha256_hex(&[11u8; 32]),
            addr4: "100.64.250.9".to_string(),
            addr6: "fd42:5d00:1::9".to_string(),
            tags: vec!["fleet".to_string()],
            issued: NOW,
            expires: NOW + CERT_TTL_S,
        };
        let sig = sign(&ca, &cert).expect("sign");
        let signed = SignedCertificate { cert, sig };
        let ch = challenge_for(&mut svc, NOW);
        let proof = proof_for(&device_secret(), &ch, "dev");
        let r = svc.renew(&renew_req(signed, &ch, proof), NOW);
        assert!(matches!(r, Err(CoordError::NotEnrolled)));
        // Removed from policy (or never in it): no challenge is
        // issued in the first place.
        let r = svc.renew_challenge(
            &RenewChallengeRequest {
                host_id: "ghost".into(),
            },
            NOW,
        );
        assert!(matches!(r, Err(CoordError::HostNotInPolicy)));
    }

    #[test]
    fn enrol_uses_policy_cert_ttl() {
        let (mut p, h) = renew_policy();
        p.renewal.cert_ttl_s = 1_000;
        let mut svc = CoordService::new(
            InMemoryStore::default(),
            SigningKey::from_bytes(&[7u8; 32]),
            p,
            h,
            COMMIT.to_string(),
        );
        let cert = enrol_dev(&mut svc, NOW);
        assert_eq!(cert.cert.expires, NOW + 1_000);
    }

    #[test]
    fn renewal_policy_load_validation() {
        // The founding policy shape (no renewal object) loads
        // with the founding values as defaults.
        let (p, _) = Policy::load(br#"{"hosts":{},"tag_vocabulary":[]}"#).expect("load");
        assert_eq!(p.renewal.cert_ttl_s, CERT_TTL_S);
        assert_eq!(p.renewal.expired_cert_renewal, "refuse");
        // An unimplemented expired-cert behaviour fails closed.
        let bad = br#"{"hosts":{},"tag_vocabulary":[],"renewal":{"expired_cert_renewal":"grace"}}"#;
        assert!(matches!(Policy::load(bad), Err(CoordError::Policy(_))));
    }
}

//! maglia-core: wire types, canonical form, and Ed25519 signing for
//! the maglia coordination plane (STUDY.md SS2.3).
//!
//! The coordination server distributes public keys, endpoints, and
//! policy; it never holds key material for the data plane (STUDY.md
//! SS2.7 never-list). This crate is the shared vocabulary of the
//! server (`maglia-coord`) and the peer agent (`maglia-agent`):
//! enrolment certificates, netmaps, and the canonical byte form both
//! sides sign and verify.
//!
//! Signing discipline (RC-3, T2-RECORD): Ed25519 is one-shot. The
//! seat's Python proof fed `openssl pkeyutl` from a pipe, which stats
//! as 0 bytes, and every enrolment failed. The API here therefore
//! takes an owned, sized byte slice (`&[u8]`) only -- there is no
//! stream-shaped path to get wrong.
#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Maximum byte length of a canonical document this crate will sign
/// or verify. Certificates and netmaps are small registry documents;
/// the bound keeps a corrupt or hostile input from making a verifier
/// allocate without limit.
pub const DOCUMENT_BYTES_MAX: usize = 1 << 20;

/// Errors returned by signing, verification, and serialisation.
#[derive(Debug)]
pub enum CoreError {
    /// The value could not be serialised to its canonical form.
    Serialise(serde_json::Error),
    /// The canonical form exceeds `DOCUMENT_BYTES_MAX`.
    DocumentTooLarge(usize),
    /// The signature is not valid base64 or not 64 bytes.
    SignatureEncoding,
    /// The signature does not verify over the canonical form.
    SignatureInvalid,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Serialise(e) => write!(f, "serialise: {e}"),
            CoreError::DocumentTooLarge(n) => {
                write!(
                    f,
                    "document too large: {n} bytes (max {DOCUMENT_BYTES_MAX})"
                )
            }
            CoreError::SignatureEncoding => write!(f, "signature encoding invalid"),
            CoreError::SignatureInvalid => write!(f, "signature does not verify"),
        }
    }
}

impl std::error::Error for CoreError {}

/// An enrolment certificate: the coordination CA's countersignature
/// over a host's key-to-tags binding (STUDY.md SS2.3, Nebula's
/// correction in reduced form). Short-lived (24 h) so peers can
/// verify authorisations offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub v: u32,
    pub host_id: String,
    pub wg_pub: String,
    pub rp_pub_sha256: String,
    pub addr4: String,
    pub addr6: String,
    pub tags: Vec<String>,
    pub issued: i64,
    pub expires: i64,
}

/// A certificate together with the CA's signature (base64) over its
/// canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCertificate {
    pub cert: Certificate,
    pub sig: String,
}

/// One peer's entry in a netmap: its public registry values plus its
/// enrolment certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub host_id: String,
    pub wg_pub: String,
    pub rp_pub_sha256: String,
    pub addr4: String,
    pub addr6: String,
    pub tags: Vec<String>,
    pub cert: SignedCertificate,
}

/// A netmap: the coordination server's signed distribution of the
/// peer registry at a git-held policy commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Netmap {
    pub v: u32,
    pub generated_from_commit: String,
    pub policy_hash: String,
    pub peers: Vec<PeerEntry>,
    pub issued: i64,
    pub expires: i64,
}

/// A netmap together with the server's signature (base64) over its
/// canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetmap {
    pub netmap: Netmap,
    pub sig: String,
}

/// The canonical byte form of a document: JSON with sorted keys and
/// tight separators. Byte-matches the T2 seat's Python `canon()`
/// (`json.dumps(sort_keys=True, separators=(",", ":"))`) for the
/// string/integer/array/object values these documents carry --
/// `serde_json::Value`'s map is key-sorted in this workspace (the
/// `preserve_order` feature is off).
pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CoreError> {
    let v = serde_json::to_value(value).map_err(CoreError::Serialise)?;
    let s = serde_json::to_string(&v).map_err(CoreError::Serialise)?;
    if s.len() > DOCUMENT_BYTES_MAX {
        return Err(CoreError::DocumentTooLarge(s.len()));
    }
    Ok(s.into_bytes())
}

/// Sign a document's canonical form; returns the base64 signature.
pub fn sign<T: Serialize>(key: &SigningKey, value: &T) -> Result<String, CoreError> {
    let bytes = canonical_bytes(value)?;
    Ok(B64.encode(key.sign(&bytes).to_bytes()))
}

/// Verify a base64 signature over a document's canonical form.
pub fn verify<T: Serialize>(key: &VerifyingKey, value: &T, sig_b64: &str) -> Result<(), CoreError> {
    let bytes = canonical_bytes(value)?;
    let raw = B64
        .decode(sig_b64)
        .map_err(|_| CoreError::SignatureEncoding)?;
    let sig = Signature::from_slice(&raw).map_err(|_| CoreError::SignatureEncoding)?;
    key.verify(&bytes, &sig)
        .map_err(|_| CoreError::SignatureInvalid)
}

/// Lowercase hex SHA-256 of `bytes` (policy hashes, key digests).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cert() -> Certificate {
        Certificate {
            v: 1,
            host_id: "a".to_string(),
            wg_pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            rp_pub_sha256: "0".repeat(64),
            addr4: "100.64.250.1".to_string(),
            addr6: "fd42:5d00:1::1".to_string(),
            tags: vec!["fleet".to_string()],
            issued: 100,
            expires: 86_500,
        }
    }

    #[test]
    fn canonical_form_is_sorted_and_tight() {
        // The exact byte string the seat's Python canon() produces
        // for this document; the Rust form must agree byte-for-byte
        // or seat/Rust cross-verification breaks.
        let bytes = canonical_bytes(&sample_cert()).expect("canonical");
        let text = String::from_utf8(bytes).expect("utf8");
        assert_eq!(
            text,
            "{\"addr4\":\"100.64.250.1\",\"addr6\":\"fd42:5d00:1::1\",\
             \"expires\":86500,\"host_id\":\"a\",\"issued\":100,\
             \"rp_pub_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\
             \"tags\":[\"fleet\"],\"v\":1,\
             \"wg_pub\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}"
        );
    }

    #[test]
    fn sign_verify_round_trip_and_tamper() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let cert = sample_cert();
        let sig = sign(&key, &cert).expect("sign");
        verify(&key.verifying_key(), &cert, &sig).expect("verify");
        let mut tampered = cert.clone();
        tampered.host_id = "b".to_string();
        assert!(matches!(
            verify(&key.verifying_key(), &tampered, &sig),
            Err(CoreError::SignatureInvalid)
        ));
        assert!(matches!(
            verify(&key.verifying_key(), &cert, "not-base64!!"),
            Err(CoreError::SignatureEncoding)
        ));
    }
}

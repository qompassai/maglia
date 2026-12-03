//! maglia-agent: the peer side of the coordination plane -- netmap
//! verification and the apply law (STUDY.md SS2.3).
//!
//! A peer applies a netmap only when every check passes: the
//! server's signature, the policy commit and hash against the
//! git-held policy, and every peer's countersigned, unexpired
//! certificate bound to its registry entry. Any refusal keeps the
//! previously applied netmap untouched.
//!
//! The empty-netmap law (T3, closing the hole banked at T2): a
//! verified netmap with zero peers is refused like any other
//! failure. After a coordination-store wipe the genuine server
//! signs exactly such a netmap, and the seat's T2 verification
//! passed it vacuously -- the certificate loop iterates zero times.
//! Reproduced against the unpatched seat agent at T3, then refused
//! here and there. Decommissioning the fleet is an operator act by
//! hand, never a netmap push.
#![forbid(unsafe_code)]

use ed25519_dalek::VerifyingKey;
use maglia_core::{verify, Netmap, SignedNetmap};
use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;

/// Why a netmap was refused. `alert_name` gives the audit-alert name
/// the seat agent logs, kept identical across both implementations
/// so alerts mean the same thing fleet-wide.
#[derive(Debug)]
pub enum Refusal {
    /// Server signature does not verify.
    SignatureInvalid,
    /// Netmap's policy commit differs from the git-held HEAD.
    PolicyCommitMismatch,
    /// Netmap's policy hash differs from the git-held policy bytes.
    PolicyHashMismatch,
    /// Verified netmap carries zero peers (the T3 law).
    EmptyNetmap,
    /// A peer's certificate signature does not verify.
    PeerCertInvalid { host_id: String },
    /// A peer's certificate is expired.
    PeerCertExpired { host_id: String },
    /// A peer's certificate does not bind its registry entry.
    PeerCertBindingMismatch { host_id: String },
    /// The applied-netmap store failed.
    StoreIo(io::Error),
}

impl Refusal {
    /// The audit-alert name for this refusal (seat vocabulary).
    pub fn alert_name(&self) -> &'static str {
        match self {
            Refusal::SignatureInvalid => "NETMAP_SIG_INVALID",
            Refusal::PolicyCommitMismatch => "POLICY_COMMIT_MISMATCH",
            Refusal::PolicyHashMismatch => "POLICY_HASH_MISMATCH",
            Refusal::EmptyNetmap => "NETMAP_EMPTY_REFUSED",
            Refusal::PeerCertInvalid { .. } => "PEER_CERT_INVALID",
            Refusal::PeerCertExpired { .. } => "PEER_CERT_EXPIRED",
            Refusal::PeerCertBindingMismatch { .. } => "PEER_CERT_BINDING_MISMATCH",
            Refusal::StoreIo(_) => "NETMAP_STORE_IO",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::StoreIo(e) => write!(f, "{}: {e}", self.alert_name()),
            other => write!(f, "{}", other.alert_name()),
        }
    }
}

impl std::error::Error for Refusal {}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Self {
        Refusal::StoreIo(e)
    }
}

/// Storage for the applied netmap, one file per host. A trait so
/// the apply law is testable without a filesystem.
pub trait AppliedStore {
    /// The currently applied netmap for `host_id`, if any.
    fn read_applied(&self, host_id: &str) -> Result<Option<Netmap>, Refusal>;
    /// Replace the applied netmap for `host_id`.
    fn write_applied(&self, host_id: &str, netmap: &Netmap) -> Result<(), Refusal>;
}

/// File-backed applied-netmap store (the seat's
/// `run/coord-state/applied-netmap-<host>.json` shape). Writes are
/// atomic: serialise to a sibling temp file, then rename, so a crash
/// mid-write never leaves a torn applied netmap.
pub struct FileStore {
    state_dir: PathBuf,
}

impl FileStore {
    /// A store rooted at `state_dir` (created on first write).
    pub fn new(state_dir: PathBuf) -> Self {
        FileStore { state_dir }
    }

    fn path_for(&self, host_id: &str) -> PathBuf {
        self.state_dir
            .join(format!("applied-netmap-{host_id}.json"))
    }
}

impl AppliedStore for FileStore {
    fn read_applied(&self, host_id: &str) -> Result<Option<Netmap>, Refusal> {
        let path = self.path_for(host_id);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let netmap: Netmap = serde_json::from_slice(&bytes)
            .map_err(|e| Refusal::StoreIo(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        Ok(Some(netmap))
    }

    fn write_applied(&self, host_id: &str, netmap: &Netmap) -> Result<(), Refusal> {
        fs::create_dir_all(&self.state_dir)?;
        let tmp = self
            .state_dir
            .join(format!(".applied-netmap-{host_id}.tmp"));
        let bytes = serde_json::to_string_pretty(netmap)
            .map_err(|e| Refusal::StoreIo(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, self.path_for(host_id))?;
        Ok(())
    }
}

/// Verify a signed netmap against the git-held policy and, only if
/// every check passes, apply it. Returns the applied peer count.
/// On any refusal the previously applied netmap is untouched --
/// validation completes before any state changes (validate, then
/// commit).
///
/// Check order mirrors the seat agent, with the empty-netmap law
/// placed before the certificate loop, which is vacuous over zero
/// peers.
pub fn verify_and_apply(
    store: &dyn AppliedStore,
    ca: &VerifyingKey,
    host_id: &str,
    signed: &SignedNetmap,
    policy_commit: &str,
    policy_hash_hex: &str,
    now_epoch_s: i64,
) -> Result<usize, Refusal> {
    let doc = &signed.netmap;
    verify(ca, doc, &signed.sig).map_err(|_| Refusal::SignatureInvalid)?;
    if doc.generated_from_commit != policy_commit {
        return Err(Refusal::PolicyCommitMismatch);
    }
    if doc.policy_hash != policy_hash_hex {
        return Err(Refusal::PolicyHashMismatch);
    }
    if doc.peers.is_empty() {
        return Err(Refusal::EmptyNetmap);
    }
    for peer in &doc.peers {
        let cert = &peer.cert.cert;
        verify(ca, cert, &peer.cert.sig).map_err(|_| Refusal::PeerCertInvalid {
            host_id: peer.host_id.clone(),
        })?;
        if cert.expires < now_epoch_s {
            return Err(Refusal::PeerCertExpired {
                host_id: peer.host_id.clone(),
            });
        }
        if cert.wg_pub != peer.wg_pub || cert.host_id != peer.host_id {
            return Err(Refusal::PeerCertBindingMismatch {
                host_id: peer.host_id.clone(),
            });
        }
    }
    store.write_applied(host_id, doc)?;
    Ok(doc.peers.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use maglia_core::{sign, Certificate, PeerEntry, SignedCertificate};

    const NOW: i64 = 1_700_000_000;
    const COMMIT: &str = "c384113002daf9ad881b71cf6e79c9486c7aad9d";
    const HASH: &str = "policyhash";

    struct MemStore {
        applied: std::cell::RefCell<Option<Netmap>>,
    }

    impl AppliedStore for MemStore {
        fn read_applied(&self, _host_id: &str) -> Result<Option<Netmap>, Refusal> {
            Ok(self.applied.borrow().clone())
        }
        fn write_applied(&self, _host_id: &str, netmap: &Netmap) -> Result<(), Refusal> {
            *self.applied.borrow_mut() = Some(netmap.clone());
            Ok(())
        }
    }

    fn ca() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn peer(ca: &SigningKey, host_id: &str, expires: i64) -> PeerEntry {
        let cert = Certificate {
            v: 1,
            host_id: host_id.to_string(),
            wg_pub: format!("pub-{host_id}"),
            rp_pub_sha256: "0".repeat(64),
            addr4: "100.64.250.1".to_string(),
            addr6: "fd42:5d00:1::1".to_string(),
            tags: vec!["fleet".to_string()],
            issued: NOW,
            expires,
        };
        let sig = sign(ca, &cert).expect("sign cert");
        PeerEntry {
            host_id: host_id.to_string(),
            wg_pub: format!("pub-{host_id}"),
            rp_pub_sha256: "0".repeat(64),
            addr4: "100.64.250.1".to_string(),
            addr6: "fd42:5d00:1::1".to_string(),
            tags: vec!["fleet".to_string()],
            cert: SignedCertificate { cert, sig },
        }
    }

    fn netmap(ca: &SigningKey, peers: Vec<PeerEntry>) -> SignedNetmap {
        let doc = Netmap {
            v: 1,
            generated_from_commit: COMMIT.to_string(),
            policy_hash: HASH.to_string(),
            peers,
            issued: NOW,
            expires: NOW + 3600,
        };
        let sig = sign(ca, &doc).expect("sign netmap");
        SignedNetmap { netmap: doc, sig }
    }

    fn apply(store: &MemStore, signed: &SignedNetmap) -> Result<usize, Refusal> {
        verify_and_apply(store, &ca().verifying_key(), "a", signed, COMMIT, HASH, NOW)
    }

    #[test]
    fn valid_netmap_applies() {
        let store = MemStore {
            applied: Default::default(),
        };
        let doc = netmap(
            &ca(),
            vec![peer(&ca(), "a", NOW + 100), peer(&ca(), "b", NOW + 100)],
        );
        assert_eq!(apply(&store, &doc).expect("apply"), 2);
        assert_eq!(
            store
                .read_applied("a")
                .expect("read")
                .map(|n| n.peers.len()),
            Some(2)
        );
    }

    #[test]
    fn empty_netmap_refused_at_genesis_and_over_applied() {
        let store = MemStore {
            applied: Default::default(),
        };
        let empty = netmap(&ca(), vec![]);
        // Genesis: nothing applied, empty still refused, nothing written.
        assert!(matches!(apply(&store, &empty), Err(Refusal::EmptyNetmap)));
        assert_eq!(store.read_applied("a").expect("read"), None);
        // Over a live netmap: refused, applied state byte-identical.
        let live = netmap(&ca(), vec![peer(&ca(), "a", NOW + 100)]);
        apply(&store, &live).expect("apply live");
        assert!(matches!(apply(&store, &empty), Err(Refusal::EmptyNetmap)));
        assert_eq!(store.read_applied("a").expect("read"), Some(live.netmap));
    }

    #[test]
    fn bad_signature_and_policy_mismatch_refused() {
        let store = MemStore {
            applied: Default::default(),
        };
        let mut doc = netmap(&ca(), vec![peer(&ca(), "a", NOW + 100)]);
        doc.sig = sign(&SigningKey::from_bytes(&[9u8; 32]), &doc.netmap).expect("sign");
        assert!(matches!(
            apply(&store, &doc),
            Err(Refusal::SignatureInvalid)
        ));
        let doc = netmap(&ca(), vec![peer(&ca(), "a", NOW + 100)]);
        let r = verify_and_apply(
            &store,
            &ca().verifying_key(),
            "a",
            &doc,
            "deadbeef",
            HASH,
            NOW,
        );
        assert!(matches!(r, Err(Refusal::PolicyCommitMismatch)));
        let r = verify_and_apply(
            &store,
            &ca().verifying_key(),
            "a",
            &doc,
            COMMIT,
            "other",
            NOW,
        );
        assert!(matches!(r, Err(Refusal::PolicyHashMismatch)));
    }

    #[test]
    fn expired_and_misbound_certs_refused() {
        let store = MemStore {
            applied: Default::default(),
        };
        let doc = netmap(&ca(), vec![peer(&ca(), "a", NOW - 1)]);
        assert!(matches!(
            apply(&store, &doc),
            Err(Refusal::PeerCertExpired { .. })
        ));
        let mut p = peer(&ca(), "a", NOW + 100);
        p.wg_pub = "pub-someone-else".to_string();
        let doc = netmap(&ca(), vec![p]);
        assert!(matches!(
            apply(&store, &doc),
            Err(Refusal::PeerCertBindingMismatch { .. })
        ));
    }
}

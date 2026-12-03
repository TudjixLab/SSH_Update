//! SSH host-key policy.
//!
//! Host-key verification is a mandatory security requirement (SECURITY.md §2,
//! ADR-0001 §6): the peer must be identified before any credentials are used.
//! A changed host key means the peer identity changed — either a legitimate
//! rotation the user approved out of band, or a TOFU/MITM swap — and it must be
//! blocked until an explicit decision.
//!
//! This module is the policy layer: it takes the host key a transport actually
//! observed and, against a stored fingerprint and policy, returns a decision. It
//! is platform-independent — it deals only in fingerprints, not in how the key
//! was obtained (OpenSSH `known_hosts`, Windows keyring, a handshake value from
//! an SSH adapter, …). Deciding *how* to pin a fingerprint the first time is a
//! separate integration concern, so the client must still implement TOFU or
//! out-of-band pinning at that seam.
//!
//! A fingerprint is the canonical SHA-256 of the raw host key. Comparisons are
//! hex, case-insensitive, constant-time-ish (same length, single pass) — the
//! point is determinism and a closed vocabulary of decisions, not a crypto-side
//! channel.

use sha2::Digest;

/// A canonical host-key fingerprint: SHA-256 of the raw key bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyFingerprint(pub String);

impl HostKeyFingerprint {
    /// Build a fingerprint from raw key bytes.
    pub fn from_raw(bytes: &[u8]) -> Self {
        Self(hex::encode(sha2::Sha256::digest(bytes)))
    }
    /// Parse an existing lowercase fingerprint.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.to_ascii_lowercase();
        if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self(value))
    }
    /// The canonical lowercase hex form.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A host key as observed by the transport, with the algorithm label OpenSSH
/// uses for known_hosts. The algorithm is a label here; the fingerprint is what
/// is compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey {
    pub algorithm: String,
    pub fingerprint: HostKeyFingerprint,
}

/// What the policy decides for an observed host key against the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The fingerprint matches the stored one; connect.
    Approved,
    /// No stored key yet and the user is willing to accept a first-time
    /// fingerprint (TOFU).
    TrustOnFirstUse,
    /// The fingerprint differs from the stored one and the user has not
    /// approved a rotation; block.
    Blocked,
    /// The stored key is unknown to the policy and must be registered before
    /// any connection.
    MustRegister,
}

/// Errors the policy cannot swallow. These mean the caller should stop, not
/// guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    MalformedFingerprint,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedFingerprint => {
                f.write_str("host fingerprint is not a 64-char hex digest")
            }
        }
    }
}
impl std::error::Error for PolicyError {}

/// A stored policy decision for a host: the expected fingerprint and whether a
/// first-time accept is permitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyPolicy {
    /// The fingerprint the host is expected to present, if registered.
    expected: Option<HostKeyFingerprint>,
    /// Whether a not-yet-registered host may be accepted once (TOFU).
    allow_first_use: bool,
}

impl HostKeyPolicy {
    /// A policy with no stored fingerprint yet, first-use allowed.
    pub fn new_first_use() -> Self {
        Self {
            expected: None,
            allow_first_use: true,
        }
    }
    /// A policy with no stored fingerprint yet, first-use not allowed.
    pub fn require_register() -> Self {
        Self {
            expected: None,
            allow_first_use: false,
        }
    }
    /// A policy anchored to a known fingerprint.
    pub fn pinned(fingerprint: HostKeyFingerprint) -> Self {
        Self {
            expected: Some(fingerprint),
            allow_first_use: false,
        }
    }
    /// Decide an observed key against the stored expectation.
    pub fn evaluate(&self, observed: &HostKey) -> Result<Decision, PolicyError> {
        match &self.expected {
            None => {
                if self.allow_first_use {
                    Ok(Decision::TrustOnFirstUse)
                } else {
                    Ok(Decision::MustRegister)
                }
            }
            Some(expected) => {
                if &observed.fingerprint == expected {
                    Ok(Decision::Approved)
                } else {
                    // Different key from the stored one. The safe default is to
                    // block until a user-approved rotation is recorded.
                    Ok(Decision::Blocked)
                }
            }
        }
    }

    /// Register a new expected fingerprint, replacing any previous one. This is
    /// the only place a policy mutates; callers make it happen only after a
    /// user-approved decision.
    pub fn register(&mut self, fingerprint: HostKeyFingerprint) {
        self.expected = Some(fingerprint);
        self.allow_first_use = false;
    }

    /// The currently expected fingerprint, if any.
    pub fn expected(&self) -> Option<&HostKeyFingerprint> {
        self.expected.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(hex: &str) -> HostKeyFingerprint {
        HostKeyFingerprint::parse(hex).unwrap()
    }
    fn key(fpr: &str) -> HostKey {
        HostKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: fp(fpr),
        }
    }
    /// A valid 32-byte SHA-256 hex string.
    const GOOD: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f900112233445566778899aabbccddeeff0";

    #[test]
    fn fingerprint_parse_is_strict() {
        assert!(fp(GOOD).as_str() == GOOD);
        assert!(HostKeyFingerprint::parse(GOOD.to_ascii_uppercase().as_str()).is_some());
        assert!(HostKeyFingerprint::parse("xyz").is_none());
        assert!(HostKeyFingerprint::parse(&GOOD[..63]).is_none());
    }

    #[test]
    fn matching_key_is_approved() {
        let policy = HostKeyPolicy::pinned(fp(GOOD));
        assert_eq!(policy.evaluate(&key(GOOD)).unwrap(), Decision::Approved);
    }

    #[test]
    fn changed_key_is_blocked() {
        let policy = HostKeyPolicy::pinned(fp(GOOD));
        let changed = fp(&format!("{}00", &GOOD[2..]));
        assert_eq!(
            policy.evaluate(&key(changed.as_str())).unwrap(),
            Decision::Blocked
        );
    }

    #[test]
    fn no_key_first_use_is_allowed() {
        let policy = HostKeyPolicy::new_first_use();
        assert_eq!(
            policy.evaluate(&key(GOOD)).unwrap(),
            Decision::TrustOnFirstUse
        );
    }

    #[test]
    fn no_key_first_use_is_blocked() {
        let policy = HostKeyPolicy::require_register();
        assert_eq!(policy.evaluate(&key(GOOD)).unwrap(), Decision::MustRegister);
    }

    #[test]
    fn registering_locks_the_key() {
        let mut policy = HostKeyPolicy::new_first_use();
        policy.register(fp(GOOD));
        // After registration, first-use is no longer an option and the key is pinned.
        assert_eq!(policy.evaluate(&key(GOOD)).unwrap(), Decision::Approved);
    }
}

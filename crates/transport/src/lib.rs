//! Cross-platform transport core for Stage 2 of SSH Update / SSH Update Agent.
//!
//! This crate implements the transport-shaped surface of Stage 2: message
//! framing, chunk transfer with durable-offset resume, streaming SHA-256 for
//! verify-on-resume, SSH host-key policy, and an SSH transport. It is
//! platform-independent: the `framing` and `upload` modules speak an accepted
//! BEGIN/CHUNK/DONE protocol over *any* ordered byte pipe (`UploadClient`/
//! `UploadServer`), and the `ssh` module is one concrete pipe that tunnels those
//! frames through a real SSH channel with mandatory host-key verification
//! wired to the host-key policy. The SSH integration is claimed to work only
//! for the local loopback tests, and the data plane there is proven with an
//! isolated test server — no real credentials, VPS, or system services.
//!
//! The crate never touches the local `Store` state: its `UploadSink` trait is
//! the seam where a real agent persists durable offsets and resume prefixes,
//! and that seam is what transport must agree with the server's `Store` on.
#[cfg(test)]
mod tests;

mod framing;
pub use framing::{FrameReader, FrameWriter, MAX_FRAME_BYTES};

mod hash;
pub use hash::{Commit, ResumeHasher};

mod upload;
pub use upload::{CHUNK_LIMIT_BYTES, ProtocolError, UploadClient, UploadServer, UploadSink};

mod hostpolicy;
pub use hostpolicy::{Decision, HostKey, HostKeyFingerprint, HostKeyPolicy, PolicyError};

mod ssh;
pub use ssh::{SshClient, SshError, SshServer, TestUploadSink, connect_client, framing_client};
// Store-backed SSH server types are Linux-only (they depend on the SQLite `Store`).
#[cfg(target_os = "linux")]
pub use ssh::{StoreError, StoreSshServer, StoreUploadServer};

mod registered;
pub use registered::{RegisteredUpload, serve_registered_upload};

pub use ssh::{RestrictedAuth, RestrictedMode, RestrictedSession, connect_restricted};

pub fn validate_private_key(pem: &str, passphrase: Option<&str>) -> Result<(), SshError> {
    russh::keys::decode_secret_key(pem, passphrase)
        .map(|_| ())
        .map_err(|_| SshError::AuthFailed)
}

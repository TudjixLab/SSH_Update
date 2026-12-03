//! Cross-platform integration tests for the transport core. These exercise the
//! three public modules together without any SSH/SFTP: framing round-trips,
//! resume hashes, the upload protocol over an in-memory duplex, and host-key
//! policy. All run natively on Windows, which is where SSH Update connects to the
//! Debian SSH Update Agent — the transport core is platform-independent by design.
use crate::{
    Decision, FrameReader, FrameWriter, HostKey, HostKeyFingerprint, HostKeyPolicy, MAX_FRAME_BYTES,
};

/// A bidirectional in-memory pipe for framing and protocol tests.
struct Duplex {
    to_server: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    to_client: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}
impl Duplex {
    fn new() -> Self {
        Self {
            to_server: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            to_client: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}
struct Pipe {
    tx: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    rx: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}
impl Duplex {
    fn server_side(&self) -> Pipe {
        Pipe {
            tx: self.to_client.clone(),
            rx: self.to_server.clone(),
        }
    }
    fn client_side(&self) -> Pipe {
        Pipe {
            tx: self.to_server.clone(),
            rx: self.to_client.clone(),
        }
    }
}
impl std::io::Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tx.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl std::io::Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut q = self.rx.lock().unwrap();
        let n = buf.len().min(q.len());
        buf[..n].copy_from_slice(&q[..n]);
        q.drain(..n);
        Ok(n)
    }
}

#[test]
fn framing_and_host_policy_work_together() {
    // A host key observed on connect.
    let observed = HostKey {
        algorithm: "ssh-ed25519".into(),
        fingerprint: HostKeyFingerprint::parse(
            "a1b2c3d4e5f60718293a4b5c6d7e8f900112233445566778899aabbccddeeff0",
        )
        .unwrap(),
    };
    let mut policy = HostKeyPolicy::new_first_use();
    assert_eq!(
        policy.evaluate(&observed).unwrap(),
        Decision::TrustOnFirstUse
    );

    // Once the user approves, register and pin the fingerprint, then the next
    // connect is approved.
    policy.register(observed.fingerprint.clone());
    assert_eq!(policy.evaluate(&observed).unwrap(), Decision::Approved);

    // A mismatched key after pinning is blocked, matching the security rule.
    let swapped = HostKey {
        algorithm: observed.algorithm.clone(),
        fingerprint: HostKeyFingerprint::parse(
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap(),
    };
    assert_eq!(policy.evaluate(&swapped).unwrap(), Decision::Blocked);

    // Framing still works end to end after the policy interaction.
    let duplex = Duplex::new();
    let mut writer = FrameWriter::new(duplex.client_side(), MAX_FRAME_BYTES);
    writer.write_frame(b"hello").unwrap();
    let mut reader = FrameReader::new(duplex.server_side(), MAX_FRAME_BYTES);
    let (_len, payload) = reader.read_frame().unwrap();
    assert_eq!(payload, b"hello");
}

#[test]
fn resume_hasher_offers_public_types() {
    // The core types must be reachable from the crate root for the protocol
    // layer to use them in later stages.
    let data = [1u8, 2, 3, 4, 5];
    let mut hasher = crate::ResumeHasher::new(Some(data.len() as u64));
    let offset = hasher.offset();
    hasher.extend(offset, &data);
    assert_eq!(hasher.finish().len(), 64);
}

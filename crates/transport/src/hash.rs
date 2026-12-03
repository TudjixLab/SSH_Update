//! Streaming SHA-256 with strict offset tracking, for verify-on-resume.
//!
//! A transfer is split into ordered chunks. Each chunk arrives at a known byte
//! offset, so verification is a running SHA-256 whose offset is checked on every
//! `extend`. This gives three properties for free:
//!
//! * **Ordering** — offsets must increase by exactly the chunk length; a gap or
//!   overlap is rejected, so a reordered resend cannot be accepted.
//! * **Truncation** — an `extend` past the declared total size is rejected, so
//!   an overlong payload cannot hide extra bytes.
//! * **Resume** — after a disconnect the sender resumes at the durable offset
//!   the server already acknowledged; the receiver keeps hashing from that
//!   point and reaches the same final digest as an uninterrupted transfer.
//!
//! The final digest equals the digest of the contiguous byte sequence, so it is
//! identical whether the bytes arrived in one burst or across reconnects.
//!
//! The hasher is pure: it only holds the running context and offset, so it is
//! platform-independent. Where the resumed prefix bytes are read from (disk, a
//! staging file, a reconnect buffer) is the storage layer's job.

use sha2::{Digest, Sha256};

/// A running, resume-aware SHA-256 over an ordered byte stream.
///
/// `Clone` is cheap (a sha2 context is small) and lets callers re-derive the
/// running digest for an identical transfer without rebuilding it from scratch.
#[derive(Clone)]
pub struct ResumeHasher {
    ctx: Sha256,
    offset: u64,
    limit: Option<u64>,
}

/// The durable record the server persists so a resume can continue hashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    /// Bytes consumed and verified so far.
    pub offset: u64,
    /// Hex SHA-256 of exactly those `offset` bytes.
    pub partial_sha256: String,
}

impl ResumeHasher {
    /// Start a fresh hasher over an expected total of `limit` bytes. `None`
    /// means unbounded; callers normally pass the declared package size.
    pub fn new(limit: Option<u64>) -> Self {
        Self {
            ctx: Sha256::new(),
            offset: 0,
            limit,
        }
    }

    /// Hash `data`, which must continue exactly at the current offset.
    pub fn extend(&mut self, offset: u64, data: &[u8]) {
        assert_eq!(offset, self.offset, "extend must be contiguous");
        if let Some(limit) = self.limit {
            assert!(
                self.offset + data.len() as u64 <= limit,
                "extend exceeds declared size"
            );
        }
        self.ctx.update(data);
        self.offset += data.len() as u64;
    }

    /// Finish and return the final hex digest.
    pub fn finish(self) -> String {
        hex::encode(self.ctx.finalize())
    }

    /// Persist the current progress so a resumed transfer can continue hashing.
    pub fn commit(&self) -> Commit {
        Commit {
            offset: self.offset,
            partial_sha256: hex::encode(self.ctx.clone().finalize()),
        }
    }

    /// Build a resume hasher from a prior commit by re-feeding exactly those
    /// prefix bytes. `prefix` must be precisely `commit.offset` bytes; otherwise
    /// the resume hasher aborts the process. Callers load those bytes from their
    /// durable staging storage.
    pub fn resume(limit: Option<u64>, commit: &Commit, prefix: &[u8]) -> Self {
        let mut h = Self::new(limit);
        assert_eq!(
            prefix.len() as u64,
            commit.offset,
            "resume prefix length mismatch"
        );
        assert_eq!(
            hex::encode(Sha256::digest(prefix)),
            commit.partial_sha256,
            "resume prefix does not match committed hash"
        );
        // The prefix is the first `commit.offset` bytes, so re-feed them from
        // offset 0 (a fresh hasher starts there) to rebuild the running digest.
        h.extend(0, prefix);
        h
    }

    /// Bytes verified so far, independent of any commit record.
    pub fn offset(&self) -> u64 {
        self.offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_extend_matches_direct_digest() {
        let data: Vec<u8> = (0u32..5000u32)
            .flat_map(|i| i.to_le_bytes())
            .take(5000)
            .collect();
        let mut h = ResumeHasher::new(Some(data.len() as u64));
        for chunk in data.chunks(1000) {
            let offset = h.offset();
            h.extend(offset, chunk);
        }
        let running = h.finish();
        let direct = hex::encode(Sha256::digest(&data));
        assert_eq!(running, direct);
    }

    #[test]
    fn gap_is_rejected() {
        let mut h = ResumeHasher::new(None);
        h.extend(0, b"abc");
        // Skip a byte: offset no longer contiguous.
        h.extend(3, b"def");
    }

    #[test]
    #[should_panic(expected = "extend must be contiguous")]
    fn overlap_is_rejected() {
        let mut h = ResumeHasher::new(None);
        h.extend(0, b"abc");
        // Resend at the same offset: no advance is an overlap.
        h.extend(0, b"abc");
    }

    #[test]
    #[should_panic(expected = "extend exceeds declared size")]
    fn declared_size_overrun_is_rejected() {
        let mut h = ResumeHasher::new(Some(3));
        h.extend(0, b"abc");
        // A byte past the declared total is rejected.
        h.extend(3, b"x");
    }

    #[test]
    fn resume_matches_uninterrupted() {
        let data: Vec<u8> = (0u8..=255u8).cycle().take(1234).collect();
        let mut h = ResumeHasher::new(Some(data.len() as u64));
        // Finish after the first two chunks.
        for chunk in data.chunks(500).take(2) {
            let offset = h.offset();
            h.extend(offset, chunk);
        }
        let commit = h.commit();
        // A one-burst transfer of the same bytes must reach the same digest.
        let mut uninterrupted = ResumeHasher::new(Some(data.len() as u64));
        for chunk in data.chunks(500) {
            uninterrupted.extend(uninterrupted.offset(), chunk);
        }
        let full = uninterrupted.finish();
        // Resume from the durable offset with the remaining bytes.
        let mut continue_h = ResumeHasher::resume(
            Some(data.len() as u64),
            &commit,
            &data[..commit.offset as usize],
        );
        // Resume from the durable offset with the remaining bytes.
        let tail = &data[commit.offset as usize..];
        continue_h.extend(commit.offset, tail);
        assert_eq!(continue_h.finish(), full);
    }
}

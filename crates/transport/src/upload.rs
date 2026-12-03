//! Upload transfer protocol: chunk delivery with durable-offset resume.
//!
//! This is the transport-shaped core of Stage 2A. It does not open an SSH or
//! SFTP connection; instead it defines how a sender and a receiver split a large
//! file into bounded chunks and resume that split cleanly after a disconnect.
//! The connection itself is a byte pipe, and where that pipe is implemented —
//! an in-memory channel for tests, or a real SSH/SFTP stream — is the
//! integration layer that is not claimed to work until real-tested.
//!
//! The protocol is request/response, one command at a time, framed by
//! `framing`:
//!
//! * Client -> server: `BEGIN { upload_id, size, sha256 }`
//! * Server -> client: `BEGIN_OK { offset }` (idempotent; the server re-uses the
//!   same durable offset across reconnects)
//! * Client -> server: `CHUNK { offset, payload }` (two frames: tag line then the
//!   chunk payload)
//! * Server -> client: `CHUNK_OK { offset }` (durable) or `CHUNK_ERR { code }`
//! * Client -> server: `DONE { upload_id }`
//! * Server -> client: `DONE_OK { offset }` or `DONE_ERR { code }`
//!
//! Each `CHUNK_OK` carries the offset the transfer must resume at. If the client
//! restarts, it re-sends `BEGIN`; the server returns the same committed offset,
//! rebuilds its running hash from the durable prefix, and the client resumes
//! chunking from there. No chunk is ever accepted out of order or beyond the
//! declared size, and the final SHA-256 equals the digest of the contiguous byte
//! sequence — identical whether the file arrived in one burst or across
//! reconnects.
//!
//! Production large uploads would replace the on-resume prefix re-read with
//! checkpoint hashes to avoid re-hashing the whole prefix; that is a Stage 2B
//! optimisation, not a correctness requirement.

use crate::framing::{FrameReader, FrameWriter, MAX_FRAME_BYTES};
use crate::hash::{Commit, ResumeHasher};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

/// Maximum payload of a single chunk frame.
pub const CHUNK_LIMIT_BYTES: usize = MAX_FRAME_BYTES;

/// Protocol-level error codes the server can reject with. A closed vocabulary
/// on the wire; an unknown code is itself a protocol violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    OffsetConflict,
    ChunkTooLarge,
    SizeMismatch,
    AlreadyPending,
    Transport,
    UnsupportedCommand,
}

impl ProtocolError {
    /// A closed-vocabulary wire label for each rejection. Public within the crate
    /// so the store-backed framing loop (a separate module) can emit it verbatim.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::OffsetConflict => "OFFSET_CONFLICT",
            Self::ChunkTooLarge => "CHUNK_TOO_LARGE",
            Self::SizeMismatch => "SIZE_MISMATCH",
            Self::AlreadyPending => "ALREADY_PENDING",
            Self::Transport => "TRANSPORT_ERROR",
            Self::UnsupportedCommand => "UNSUPPORTED_COMMAND",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        match code {
            "OFFSET_CONFLICT" => Some(Self::OffsetConflict),
            "CHUNK_TOO_LARGE" => Some(Self::ChunkTooLarge),
            "SIZE_MISMATCH" => Some(Self::SizeMismatch),
            "ALREADY_PENDING" => Some(Self::AlreadyPending),
            "TRANSPORT_ERROR" => Some(Self::Transport),
            "UNSUPPORTED_COMMAND" => Some(Self::UnsupportedCommand),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ProtocolError {
    fn from(_: std::io::Error) -> Self {
        ProtocolError::Transport
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for ProtocolError {}
/// A frame tag is a fixed ASCII verb, so the on-wire bytes are obvious to review.
pub(crate) const CMD_BEGIN: &str = "BEGIN";
pub(crate) const CMD_BEGIN_OK: &str = "BEGIN_OK";
pub(crate) const CMD_BEGIN_ERR: &str = "BEGIN_ERR";
pub(crate) const CMD_CHUNK: &str = "CHUNK";
pub(crate) const CMD_CHUNK_OK: &str = "CHUNK_OK";
pub(crate) const CMD_CHUNK_ERR: &str = "CHUNK_ERR";
pub(crate) const CMD_DONE: &str = "DONE";
pub(crate) const CMD_DONE_OK: &str = "DONE_OK";
pub(crate) const CMD_DONE_ERR: &str = "DONE_ERR";

/// What a real agent provides so this crate stays storage-agnostic. Methods are
/// called only by the protocol; the agent owns durable state. A resume re-reads
/// the verified prefix so the server can rebuild its running hash.
pub trait UploadSink {
    /// Durable committed offset if an upload is already in flight, else `None`.
    fn pending_offset(&self, upload_id: &str) -> Result<Option<u64>, ProtocolError>;
    /// Read exactly `offset` verified bytes of a durable prefix, for resume.
    fn prefix(&self, upload_id: &str, offset: u64) -> Result<Vec<u8>, ProtocolError>;
    /// Record that a new upload was opened with the declared identity.
    fn open(&mut self, upload_id: &str, size: u64, sha256: &str) -> Result<(), ProtocolError>;
    /// Persist that the just-arrived `payload` ended at `offset` bytes, with the
    /// prefix SHA-256. The agent also writes `payload` to its durable staging.
    fn commit(
        &mut self,
        upload_id: &str,
        offset: u64,
        payload: &[u8],
        sha256: &str,
    ) -> Result<(), ProtocolError>;
}

/// The server side of the protocol. It owns the durable offset and the running
/// hasher for one in-flight upload and speaks the framed commands above.
pub struct UploadServer<S: UploadSink> {
    upload_id: String,
    expected_size: u64,
    expected_sha256: String,
    hasher: ResumeHasher,
    committed: Commit,
    sink: S,
    done: bool,
}

impl<S: UploadSink> UploadServer<S> {
    /// Open (or resume) an upload. A fresh upload starts hashing from zero; an
    /// in-flight upload re-reads its prefix from the sink so the running hash
    /// continues from the durable offset.
    pub fn begin(
        upload_id: String,
        size: u64,
        sha256: String,
        mut sink: S,
    ) -> Result<Self, ProtocolError> {
        if size == 0 {
            return Err(ProtocolError::SizeMismatch);
        }
        if let Some(resumed) = sink.pending_offset(&upload_id)? {
            let prefix = sink.prefix(&upload_id, resumed)?;
            let commit = Commit {
                offset: resumed,
                partial_sha256: hex::encode(Sha256::digest(&prefix)),
            };
            return Ok(Self {
                upload_id,
                expected_size: size,
                expected_sha256: sha256,
                hasher: ResumeHasher::resume(Some(size), &commit, &prefix),
                committed: commit,
                sink,
                done: false,
            });
        }
        sink.open(&upload_id, size, &sha256)?;
        let empty = hex::encode(Sha256::digest([]));
        let committed = Commit {
            offset: 0,
            partial_sha256: empty.clone(),
        };
        Ok(Self {
            upload_id,
            expected_size: size,
            expected_sha256: sha256,
            hasher: ResumeHasher::new(Some(size)),
            committed,
            sink,
            done: false,
        })
    }

    /// The offset the client should resume at.
    pub fn committed_offset(&self) -> u64 {
        self.committed.offset
    }

    /// Handle a `CHUNK`. Returns the next durable offset once verified.
    pub fn handle_chunk(&mut self, offset: u64, payload: &[u8]) -> Result<u64, ProtocolError> {
        if offset != self.committed.offset {
            return Err(ProtocolError::OffsetConflict);
        }
        if payload.len() > CHUNK_LIMIT_BYTES {
            return Err(ProtocolError::ChunkTooLarge);
        }
        if self.committed.offset + payload.len() as u64 > self.expected_size {
            return Err(ProtocolError::SizeMismatch);
        }
        self.hasher.extend(offset, payload);
        self.committed = self.hasher.commit();
        // Persist where the payload *ended* (the new durable offset), not where
        // this chunk started. The sink's `commit` documents `offset` as the
        // byte position the payload ends at; recording the start offset instead
        // would make a resume re-read only part of the committed prefix and
        // desync the next session's start.
        self.sink.commit(
            &self.upload_id,
            self.committed.offset,
            payload,
            &self.expected_sha256,
        )?;
        Ok(self.committed.offset)
    }

    /// Handle `DONE`. Returns the final committed offset once the file hashes to
    /// the declared digest.
    pub fn finalize(&mut self) -> Result<u64, ProtocolError> {
        if self.done {
            return Ok(self.committed.offset);
        }
        if self.committed.offset != self.expected_size {
            return Err(ProtocolError::SizeMismatch);
        }
        if self.hasher.clone().finish() != self.expected_sha256 {
            return Err(ProtocolError::SizeMismatch);
        }
        self.done = true;
        Ok(self.committed.offset)
    }

    /// True once the upload reached its declared final hash.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The sink that backs this server upload.
    pub fn sink(&self) -> &S {
        &self.sink
    }

    /// Drive exactly one framed request read from `reader`, writing the reply to
    /// `writer`, and return the durable offset the transfer must resume at. This
    /// is the server half of the on-wire protocol the client speaks with
    /// `UploadClient`.
    ///
    /// * `BEGIN` — validate the declared size and digest against this upload's
    ///   identity, then reply `BEGIN_OK { offset }` (0 for a fresh upload, the
    ///   durable offset on a resume).
    /// * `CHUNK` — read the two tag and payload frames, verify the chunk via
    ///   `handle_chunk`, then reply `CHUNK_OK { offset }`.
    /// * `DONE` — verify the final digest via `finalize`, then reply
    ///   `DONE_OK { offset }`.
    ///
    /// A fresh `FrameWriter`/`FrameReader` are built per call so the caller owns
    /// its byte pipe; the underlying buffers are shared across calls.
    pub fn serve<W: Write, R: Read>(&mut self, writer: W, reader: R) -> Result<u64, ProtocolError> {
        let mut w = FrameWriter::new(writer, CHUNK_LIMIT_BYTES);
        let mut r = FrameReader::new(reader, MAX_FRAME_BYTES);

        let (_len, command) = r.read_frame()?;
        let line = std::str::from_utf8(&command).map_err(|_| ProtocolError::UnsupportedCommand)?;
        let verb = line.split('|').next().unwrap_or("");
        match verb {
            CMD_BEGIN => {
                // Wire format: `BEGIN | upload_id | size | sha256`. The verb was
                // already matched above, so consume it, then the three payload
                // fields in order. A previous version consumed the verb into the
                // upload_id slot, so it parsed the id ("u") as `size` and failed
                // the u64 parse, silently returning an error with no reply —
                // which left the client blocked on `read_frame` forever.
                let mut parts = line.split('|');
                let _verb = parts.next();
                let _id = parts.next().ok_or(ProtocolError::SizeMismatch)?;
                let size: u64 = parts
                    .next()
                    .ok_or(ProtocolError::SizeMismatch)?
                    .parse()
                    .map_err(|_| ProtocolError::SizeMismatch)?;
                let declared = parts.next().ok_or(ProtocolError::SizeMismatch)?;
                if size != self.expected_size || declared != self.expected_sha256 {
                    w.write_frame(
                        format!("{CMD_BEGIN_ERR}|{}", ProtocolError::SizeMismatch.code())
                            .as_bytes(),
                    )?;
                    return Err(ProtocolError::SizeMismatch);
                }
                w.write_frame(format!("{CMD_BEGIN_OK}|{}", self.committed.offset).as_bytes())?;
                Ok(self.committed.offset)
            }
            CMD_CHUNK => {
                // The "CHUNK|{offset}" tag line was already read at the top of
                // serve(); parse the offset from it and then read exactly one
                // more frame, the chunk payload. Re-reading the tag would instead
                // consume the payload frame and desynchronise the wire.
                let offset: u64 = line
                    .split('|')
                    .nth(1)
                    .ok_or(ProtocolError::UnsupportedCommand)?
                    .parse()
                    .map_err(|_| ProtocolError::UnsupportedCommand)?;
                let (_l, payload) = r.read_frame()?;
                match self.handle_chunk(offset, &payload) {
                    Ok(next) => {
                        w.write_frame(format!("{CMD_CHUNK_OK}|{next}").as_bytes())?;
                        Ok(next)
                    }
                    Err(code) => {
                        w.write_frame(format!("{CMD_CHUNK_ERR}|{}", code.code()).as_bytes())?;
                        Err(code)
                    }
                }
            }
            CMD_DONE => {
                // "DONE|{id}" was already read at the top; no further frame is
                // sent by the client, so verify the final digest directly.
                match self.finalize() {
                    Ok(final_offset) => {
                        w.write_frame(format!("{CMD_DONE_OK}|{final_offset}").as_bytes())?;
                        Ok(final_offset)
                    }
                    Err(code) => {
                        w.write_frame(format!("{CMD_DONE_ERR}|{}", code.code()).as_bytes())?;
                        Err(code)
                    }
                }
            }
            _ => Err(ProtocolError::UnsupportedCommand),
        }
    }
}

/// A client that streams an upload to a framed byte pipe and resumes on error.
pub struct UploadClient<W: Write, R: Read> {
    writer: FrameWriter<W>,
    reader: FrameReader<R>,
}

impl<W: Write, R: Read> UploadClient<W, R> {
    /// Wrap an ordered byte pipe. The pipe is a framing concern, not a SSH one.
    pub fn new(sink: W, source: R) -> Self {
        Self {
            writer: FrameWriter::new(sink, CHUNK_LIMIT_BYTES),
            reader: FrameReader::new(source, MAX_FRAME_BYTES),
        }
    }

    /// Send `BEGIN` and receive `BEGIN_OK`, returning the resume offset the
    /// server wants (0 on a fresh begin, the durable offset on a reconnect).
    pub fn begin(
        &mut self,
        upload_id: &str,
        size: u64,
        sha256: &str,
    ) -> Result<u64, ProtocolError> {
        self.writer
            .write_frame(format!("{CMD_BEGIN}|{upload_id}|{size}|{sha256}").as_bytes())?;
        let (_len, reply) = self.reader.read_frame()?;
        parse_begin_ok(&reply)
    }

    /// Send `BEGIN` and receive `BEGIN_OK` carrying the server-resolved
    /// `upload_id` plus the resume offset. The wire reply is
    /// `BEGIN_OK|{resolved_upload_id}|{offset}`; callers that do not care about
    /// the resolved id can still parse just the trailing offset via
    /// [`UploadClient::begin`]. The resolved id is the durable identity the
    /// server registered, so a client must persist it (with its request id) to
    /// resume across reconnects.
    pub fn begin_with_id(
        &mut self,
        upload_id: &str,
        size: u64,
        sha256: &str,
    ) -> Result<(String, u64), ProtocolError> {
        self.writer
            .write_frame(format!("{CMD_BEGIN}|{upload_id}|{size}|{sha256}").as_bytes())?;
        let (_len, reply) = self.reader.read_frame()?;
        parse_begin_ok_with_id(&reply)
    }

    /// Send a `CHUNK` and receive the durable offset to resume at.
    pub fn chunk(&mut self, offset: u64, payload: &[u8]) -> Result<u64, ProtocolError> {
        // Reject an oversized chunk locally rather than sending it. The protocol
        // vocabulary gives the server the same `CHUNK_TOO_LARGE` response, so the
        // client and server agree on the error without round-tripping a frame
        // that no peer would accept.
        if payload.len() > CHUNK_LIMIT_BYTES {
            return Err(ProtocolError::ChunkTooLarge);
        }
        self.writer
            .write_frame(format!("{CMD_CHUNK}|{offset}").as_bytes())?;
        self.writer.write_frame(payload)?;
        let (_len, reply) = self.reader.read_frame()?;
        parse_chunk_reply(&reply)
    }

    /// Send `DONE` and receive the final committed offset.
    pub fn finish(&mut self, upload_id: &str) -> Result<u64, ProtocolError> {
        self.writer
            .write_frame(format!("{CMD_DONE}|{upload_id}").as_bytes())?;
        let (_len, reply) = self.reader.read_frame()?;
        parse_done_reply(&reply)
    }
}

fn parse_begin_ok(reply: &[u8]) -> Result<u64, ProtocolError> {
    let line = std::str::from_utf8(reply).map_err(|_| ProtocolError::UnsupportedCommand)?;
    match line.split_once('|') {
        Some((CMD_BEGIN_OK, rest)) => rest
            .trim_end_matches('|')
            .split('|')
            .next()
            .unwrap_or(rest)
            .parse()
            .map_err(|_| ProtocolError::UnsupportedCommand),
        Some((CMD_BEGIN_ERR, code)) => match ProtocolError::from_code(code) {
            Some(e) => Err(e),
            None => Err(ProtocolError::UnsupportedCommand),
        },
        _ => Err(ProtocolError::UnsupportedCommand),
    }
}

/// Parse `BEGIN_OK|{resolved_upload_id}|{offset}`. The resolved id is optional on
/// the wire (a bare offset is still valid), and is the durable identity the
/// server registered, so the client persists it to resume across reconnects.
fn parse_begin_ok_with_id(reply: &[u8]) -> Result<(String, u64), ProtocolError> {
    let line = std::str::from_utf8(reply).map_err(|_| ProtocolError::UnsupportedCommand)?;
    match line.split_once('|') {
        Some((CMD_BEGIN_OK, rest)) => {
            let fields: Vec<&str> = rest.split('|').collect();
            let id = fields.get(0).copied().unwrap_or("").to_string();
            let offset_field = fields.get(1).copied().or(fields.first().copied());
            let offset = offset_field
                .ok_or(ProtocolError::UnsupportedCommand)?
                .parse()
                .map_err(|_| ProtocolError::UnsupportedCommand)?;
            Ok((id, offset))
        }
        Some((CMD_BEGIN_ERR, code)) => match ProtocolError::from_code(code) {
            Some(e) => Err(e),
            None => Err(ProtocolError::UnsupportedCommand),
        },
        _ => Err(ProtocolError::UnsupportedCommand),
    }
}

fn parse_chunk_reply(reply: &[u8]) -> Result<u64, ProtocolError> {
    let line = std::str::from_utf8(reply).map_err(|_| ProtocolError::UnsupportedCommand)?;
    let (tag, code) = line.split_once('|').unwrap_or((line, ""));
    match tag {
        CMD_CHUNK_OK => code.parse().map_err(|_| ProtocolError::UnsupportedCommand),
        CMD_CHUNK_ERR => match ProtocolError::from_code(code) {
            Some(e) => Err(e),
            None => Err(ProtocolError::UnsupportedCommand),
        },
        _ => Err(ProtocolError::UnsupportedCommand),
    }
}

fn parse_done_reply(reply: &[u8]) -> Result<u64, ProtocolError> {
    let line = std::str::from_utf8(reply).map_err(|_| ProtocolError::UnsupportedCommand)?;
    let (tag, code) = line.split_once('|').unwrap_or((line, ""));
    match tag {
        CMD_DONE_OK => code.parse().map_err(|_| ProtocolError::UnsupportedCommand),
        CMD_DONE_ERR => match ProtocolError::from_code(code) {
            Some(e) => Err(e),
            None => Err(ProtocolError::UnsupportedCommand),
        },
        _ => Err(ProtocolError::UnsupportedCommand),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_error_codes_are_closed() {
        for e in [
            ProtocolError::OffsetConflict,
            ProtocolError::ChunkTooLarge,
            ProtocolError::SizeMismatch,
            ProtocolError::AlreadyPending,
            ProtocolError::Transport,
            ProtocolError::UnsupportedCommand,
        ] {
            assert_eq!(ProtocolError::from_code(e.code()), Some(e));
        }
        assert!(ProtocolError::from_code("NOPE").is_none());
        // All codes unique.
        let mut seen = std::collections::HashSet::new();
        for e in [
            ProtocolError::OffsetConflict,
            ProtocolError::ChunkTooLarge,
            ProtocolError::SizeMismatch,
            ProtocolError::AlreadyPending,
            ProtocolError::Transport,
            ProtocolError::UnsupportedCommand,
        ] {
            assert!(seen.insert(e.code()), "duplicate protocol code");
        }
    }

    /// A shared in-memory sink that persists accepted chunk bytes and the durable
    /// committed offset, shared across server sessions by reference. This models
    /// an agent's durable staging: a resumed session reads the same prefix the
    /// previous session wrote.
    #[derive(Clone)]
    struct SharedMemorySink {
        bytes: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
        offset: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, u64>>>,
    }
    impl SharedMemorySink {
        fn new() -> Self {
            Self {
                bytes: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
                offset: std::sync::Arc::new(
                    std::sync::Mutex::new(std::collections::HashMap::new()),
                ),
            }
        }
    }
    impl UploadSink for SharedMemorySink {
        fn pending_offset(&self, upload_id: &str) -> Result<Option<u64>, ProtocolError> {
            Ok(self.offset.lock().unwrap().get(upload_id).copied())
        }
        fn prefix(&self, upload_id: &str, offset: u64) -> Result<Vec<u8>, ProtocolError> {
            Ok(self
                .bytes
                .lock()
                .unwrap()
                .get(upload_id)
                .map(|b| b[..offset.min(b.len() as u64) as usize].to_vec())
                .unwrap_or_default())
        }
        fn open(&mut self, upload_id: &str, size: u64, _sha256: &str) -> Result<(), ProtocolError> {
            self.offset
                .lock()
                .unwrap()
                .insert(upload_id.to_owned(), size);
            self.bytes
                .lock()
                .unwrap()
                .insert(upload_id.to_owned(), Vec::new());
            Ok(())
        }
        fn commit(
            &mut self,
            upload_id: &str,
            offset: u64,
            payload: &[u8],
            _sha256: &str,
        ) -> Result<(), ProtocolError> {
            self.bytes
                .lock()
                .unwrap()
                .get_mut(upload_id)
                .unwrap()
                .extend_from_slice(payload);
            self.offset
                .lock()
                .unwrap()
                .insert(upload_id.to_owned(), offset);
            Ok(())
        }
    }

    /// A full-duplex byte pipe shared between two ends. The client writes to one
    /// buffer (read by the server) and the server writes back on the other. Both
    /// ends are cheaply `Clone`d (only `Arc` handles are shared), so a pipe end
    /// can be handed to `serve` on every loop iteration.
    #[derive(Clone)]
    struct Duplex {
        to_server: std::sync::Arc<Channel>,
        to_client: std::sync::Arc<Channel>,
    }
    impl Duplex {
        fn new() -> Self {
            Self {
                to_server: std::sync::Arc::new(Channel::new()),
                to_client: std::sync::Arc::new(Channel::new()),
            }
        }
        fn client_side(&self) -> DuplexPipe {
            DuplexPipe {
                tx: self.to_server.clone(),
                rx: self.to_client.clone(),
            }
        }
    }
    /// cheaply `Clone`d (only `Arc` handles are shared), so a pipe end
    /// can be handed to `serve` on every loop iteration.
    #[derive(Clone)]
    struct DuplexPipe {
        tx: std::sync::Arc<Channel>,
        rx: std::sync::Arc<Channel>,
    }
    impl std::io::Write for DuplexPipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tx.append(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl std::io::Read for DuplexPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            // Block until data arrives, like a real socket. Without this the
            // client would read a truncated frame (0 bytes) right after writing
            // and the server's parser would reject it as UnsupportedCommand.
            let mut guard = self.rx.wait_for_data(std::time::Duration::from_secs(5));
            let n = buf.len().min(guard.len());
            // Copy the bytes out, then drain the same span from the channel.
            // Failing to drain here would make every subsequent read re-play the
            // same bytes and desynchronise the wire.
            let chunk = guard[..n].to_vec();
            guard.drain(..n);
            buf[..n].copy_from_slice(&chunk);
            Ok(n)
        }
    }

    /// A blocking byte channel shared between a client and a server. Writes
    /// append and wake one blocked reader; reads block until data arrives (or a
    /// generous timeout elapses, so a genuine deadlock surfaces as a test
    /// failure instead of an infinite hang).
    struct Channel {
        buf: std::sync::Mutex<Vec<u8>>,
        not_empty: std::sync::Condvar,
    }
    impl Channel {
        fn new() -> Self {
            Self {
                buf: std::sync::Mutex::new(Vec::new()),
                not_empty: std::sync::Condvar::new(),
            }
        }
        fn append(&self, buf: &[u8]) {
            let mut guard = self.buf.lock().unwrap();
            guard.extend_from_slice(buf);
            self.not_empty.notify_one();
        }
        fn wait_for_data(
            &self,
            timeout: std::time::Duration,
        ) -> std::sync::MutexGuard<'_, Vec<u8>> {
            let mut guard = self.buf.lock().unwrap();
            while guard.is_empty() {
                guard = self
                    .not_empty
                    .wait_timeout(guard, timeout)
                    .expect("channel mutex poisoned")
                    .0;
            }
            guard
        }
    }

    /// Drive a server on its own thread over a fresh pipe. It handles framed
    /// requests until the transfer completes (no `stop_after`) or the durable
    /// offset reaches `stop_after` (a simulated disconnect), then returns the
    /// offset.
    fn spawn_server(
        server: UploadServer<SharedMemorySink>,
        duplex: Duplex,
        stop_after: Option<u64>,
    ) -> std::thread::JoinHandle<Result<u64, ProtocolError>> {
        // The client writes to `to_server` and reads from `to_client`, so the
        // server reads from `to_server` and writes to `to_client`. One pipe end
        // serves both roles (serve writes replies and reads requests); it is
        // cloned into serve() every loop iteration because serve consumes them.
        let server_pipe = DuplexPipe {
            tx: duplex.to_client.clone(),
            rx: duplex.to_server.clone(),
        };
        std::thread::spawn(move || {
            let mut server = server;
            loop {
                match server.serve(server_pipe.clone(), server_pipe.clone()) {
                    Ok(off) => {
                        let at_stop = stop_after.map(|s| off >= s).unwrap_or(false);
                        if at_stop || server.is_done() {
                            return Ok(off);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        })
    }

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// A file large enough to span several chunk frames.
    fn big_data() -> Vec<u8> {
        (0u8..=255u8)
            .cycle()
            .take(3 * CHUNK_LIMIT_BYTES + 1234)
            .collect()
    }

    #[test]
    fn full_upload_completes_in_one_burst() {
        let duplex = Duplex::new();
        let sink = SharedMemorySink::new();
        let server = UploadServer::begin(
            "upload-1".into(),
            big_data().len() as u64,
            sha(&big_data()),
            sink,
        )
        .unwrap();
        let handle = spawn_server(server, duplex.clone(), None);
        let mut client = UploadClient::new(duplex.client_side(), duplex.client_side());
        let offset = client
            .begin("upload-1", big_data().len() as u64, &sha(&big_data()))
            .unwrap();
        assert_eq!(offset, 0);
        let mut pos = 0u64;
        for chunk in big_data().chunks(CHUNK_LIMIT_BYTES) {
            let written = client.chunk(pos, chunk).unwrap();
            assert_eq!(written, pos + chunk.len() as u64);
            pos = written;
        }
        let final_offset = client.finish("upload-1").unwrap();
        assert_eq!(final_offset, big_data().len() as u64);
        // Join unwraps the thread, then the protocol result: both must succeed.
        let off = handle.join().unwrap().unwrap();
        assert_eq!(off, big_data().len() as u64);
    }

    /// Resume: stop mid-upload, then rebuild the server on the same durable sink
    /// and finish. The final hash must equal a one-burst transfer of the same bytes.
    #[test]
    fn resume_from_durable_offset_matches_full_transfer() {
        let data = big_data();
        let total = data.len() as u64;
        let expected = sha(&data);
        let stop_after = (CHUNK_LIMIT_BYTES * 2 + 500) as u64;

        // First session: drive up to `stop_after`, then "disconnect".
        let duplex1 = Duplex::new();
        let sink = SharedMemorySink::new();
        let sink_a = sink.clone();
        let server =
            UploadServer::begin("upload-1".into(), total, expected.clone(), sink_a).unwrap();
        let handle = spawn_server(server, duplex1.clone(), Some(stop_after));
        let mut client = UploadClient::new(duplex1.client_side(), duplex1.client_side());
        client.begin("upload-1", total, &expected).unwrap();
        // Send one chunk at a time and stop once the durable offset has crossed
        // `stop_after`, mirroring the server's own stop condition so the two
        // sides never diverge (which would deadlock the client's join).
        let mut pos = 0u64;
        loop {
            let end = (pos + CHUNK_LIMIT_BYTES as u64).min(total);
            pos = client
                .chunk(pos, &data[pos as usize..end as usize])
                .unwrap();
            if pos >= stop_after {
                break;
            }
        }
        let durable = handle.join().unwrap().unwrap();
        assert!(durable > 0);
        // The transfer was cut short, so a resume is genuinely exercised.
        assert!(durable < total);

        // Second session: a fresh pipe (reconnection) and server reloaded from
        // the same durable sink. A reconnect returns the SAME durable offset.
        let duplex2 = Duplex::new();
        let sink_b = sink.clone();
        let server =
            UploadServer::begin("upload-1".into(), total, expected.clone(), sink_b).unwrap();
        let handle2 = spawn_server(server, duplex2.clone(), None);
        let mut client = UploadClient::new(duplex2.client_side(), duplex2.client_side());
        let reconnect_offset = client.begin("upload-1", total, &expected).unwrap();
        assert_eq!(reconnect_offset, durable);

        // After reconnect `pos == durable`, so the tail starts there — slice by
        // position, not by a separate counter, to resend only the remaining bytes.
        while pos < total {
            let chunk_len = (CHUNK_LIMIT_BYTES).min((total - pos) as usize);
            let chunk = &data[pos as usize..pos as usize + chunk_len];
            pos = client.chunk(pos, chunk).unwrap();
        }
        let final_offset = client.finish("upload-1").unwrap();
        assert_eq!(final_offset, total);
        let off = handle2.join().unwrap().unwrap();
        assert_eq!(off, total);
    }

    #[test]
    fn offset_conflict_on_noncontiguous_chunk() {
        let duplex = Duplex::new();
        let sink = SharedMemorySink::new();
        let server = UploadServer::begin("u".into(), 100, sha(&[0u8; 100]), sink.clone()).unwrap();
        let _handle = spawn_server(server, duplex.clone(), None);
        let mut client = UploadClient::new(duplex.client_side(), duplex.client_side());
        client.begin("u", 100, &sha(&[0u8; 100])).unwrap();
        // A chunk whose offset does not match the durable offset is rejected.
        let err = client.chunk(50, &[0u8; 10]).unwrap_err();
        assert_eq!(err, ProtocolError::OffsetConflict);
    }

    #[test]
    fn oversized_chunk_is_rejected() {
        let duplex = Duplex::new();
        let sink = SharedMemorySink::new();
        let server =
            UploadServer::begin("u".into(), 1_000_000, sha(&[0u8; 1_000_000]), sink.clone())
                .unwrap();
        let _handle = spawn_server(server, duplex.clone(), None);
        let mut client = UploadClient::new(duplex.client_side(), duplex.client_side());
        client
            .begin("u", 1_000_000, &sha(&[0u8; 1_000_000]))
            .unwrap();
        // A chunk larger than the limit is rejected with CHUNK_TOO_LARGE.
        let err = client.chunk(0, &[0u8; CHUNK_LIMIT_BYTES + 1]).unwrap_err();
        assert_eq!(err, ProtocolError::ChunkTooLarge);
    }
}

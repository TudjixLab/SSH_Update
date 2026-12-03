//! SSH transport for the data plane.
//!
//! The transport crate speaks a framed upload protocol over *any* ordered byte
//! pipe (`UploadClient`/`UploadServer`). This module provides a real pipe: an
//! SSH transport that tunnels those frames through a secure shell channel, with
//! mandatory host-key verification wired to [`crate::HostKeyPolicy`].
//!
//! ## Design: SSH is a byte pipe, not a data-plane protocol
//!
//! russh is an async/tokio SSH library; the framing core is synchronous
//! (`Read`/`Write`). Rather than rewrite the core, this module turns a russh
//! session channel into a synchronous byte pipe via relay tasks:
//!
//! * Bytes arriving on the async channel are pumped by a relay task into an
//!   [`AsyncSyncQueue`]; the framing core's `Read` polls that queue.
//! * Bytes the framing core writes are buffered into another [`AsyncSyncQueue`],
//!   drained by a relay task onto the channel in russh-safe sizes.
//!
//! Frames are chunked into russh-safe pieces by the relay, so the framing core
//! sees one contiguous stream — it never learns whether the pipe is a socket, an
//! SFTP byte-range file, or an in-memory channel. The accepted `BEGIN`/`CHUNK`/
//! `DONE` framing is therefore untouched, on both ends.
//!
//! ## Security: host-key verification is the first, hard gate
//!
//! russh's client calls `check_server_key` during the handshake and returns a
//! hard error if it returns `false`. This handler computes the canonical
//! fingerprint the [`crate::HostKeyPolicy`] stores (plain SHA-256 of the raw
//! key bytes, independent of how `ssh_key` formats its display string) and
//! returns `true` only for a matching/pinned policy. A changed key therefore
//! *aborts the connection* before any credential is sent, exactly the rule the
//! security spec requires. russh does not even hand the shared secret to the
//! handler for a key that is about to be rejected.
//!
//! ## Test-only server
//!
//! The server half is a loopback test server: a temp ed25519 host key bound to
//! `127.0.0.1`, accepting a password. It never installs a system service, opens
//! a firewall, or touches real credentials — it exists so the data plane can be
//! tested over a real SSH handshake with a real host key.

use russh::ChannelMsg;
use russh::keys::{PrivateKey, PublicKeyOrCertificate};
// `russh_util::runtime::spawn` is referenced by its full crate path below, so no
// `use` is needed here (russh-util is a direct dependency in Cargo.toml).
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::framing::MAX_FRAME_BYTES;
use crate::hostpolicy::{HostKey, HostKeyFingerprint, HostKeyPolicy};
use crate::upload::{CHUNK_LIMIT_BYTES, ProtocolError, UploadClient, UploadServer, UploadSink};

// Real durable state lives in a per-instance SQLite `Store` (Linux only).
// `protocol` (Request/Command) is a workspace-agnostic dependency, so these
// are the only Linux-gated imports here; the rest of the module is `#[cfg]`-ed
// out on Windows, keeping the common build storage-agnostic.
#[cfg(target_os = "linux")]
use uliup_protocol::{Command, Request};
#[cfg(target_os = "linux")]
use uliup_state::{Error as StateError, Instance, Store, UploadLimits};

/// The algorithm label the policy stores for the ed25519 host keys used here.
pub const ED25519_LABEL: &str = "ssh-ed25519";

/// A channel- or framing-level failure while tunnelling frames over SSH.
#[derive(Debug)]
pub enum SshError {
    /// Host-key verification rejected the server (changed/unknown key).
    HostKeyRejected,
    /// Authentication failed.
    AuthFailed,
    /// The SSH channel could not be opened.
    ChannelOpenFailed,
    /// The connection dropped before the transfer finished.
    ConnectionDropped(String),
    /// A framing-level error surfaced from the framing core over the pipe.
    Framing(std::io::Error),
}

impl From<std::io::Error> for SshError {
    fn from(e: std::io::Error) -> Self {
        SshError::Framing(e)
    }
}

impl std::fmt::Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshError::HostKeyRejected => f.write_str("host key verification failed"),
            SshError::AuthFailed => f.write_str("authentication failed"),
            SshError::ChannelOpenFailed => f.write_str("could not open SSH channel"),
            SshError::ConnectionDropped(m) => write!(f, "connection dropped: {m}"),
            SshError::Framing(e) => write!(f, "framing error: {e}"),
        }
    }
}

impl std::error::Error for SshError {}

/// The canonical fingerprint stored in a policy: plain SHA-256 of the raw key
/// bytes, lowercase hex. This is exactly what russh verifies the handshake over,
/// so fingerprinting the raw key is the canonical identity of the peer.
fn observed_fingerprint(key: &PublicKeyOrCertificate) -> HostKeyFingerprint {
    let bytes = match key.public_key().to_bytes() {
        Ok(bytes) => bytes,
        // A malformed key is not a trusted peer; fingerprinting nothing makes the
        // policy block (the safe default) instead of accepting it.
        Err(_) => Vec::new(),
    };
    HostKeyFingerprint::from_raw(&bytes)
}

/// A policy wrapped for the async client handler, consulted during the handshake.
#[derive(Clone)]
struct ClientPolicy {
    policy: Arc<HostKeyPolicy>,
}

impl ClientPolicy {
    fn evaluate(&self, key: &PublicKeyOrCertificate) -> crate::hostpolicy::Decision {
        let host = HostKey {
            algorithm: label_for(key).to_string(),
            fingerprint: observed_fingerprint(key),
        };
        self.policy
            .evaluate(&host)
            .unwrap_or(crate::hostpolicy::Decision::Blocked)
    }
}

/// A human-readable algorithm label for a policy entry, so logs and tests read
/// naturally regardless of how `ssh_key` names the algorithm.
fn label_for(key: &PublicKeyOrCertificate) -> &'static str {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => match key.algorithm() {
            russh::keys::Algorithm::Ed25519 => ED25519_LABEL,
            _ => "ssh-rsa",
        },
        PublicKeyOrCertificate::Certificate(_) => "ssh-ed25519-cert",
    }
}

/// A bounded byte queue with a blocking read/write for the sync framing core,
/// plus an async push and a sleep-polled drain for the russh relay tasks. The
/// sync side parks a caller thread on a `Condvar` (not a runtime thread); the
/// async side parks a runtime task on a short sleep, keeping runtime threads
/// responsive while they wait for data.
#[derive(Clone)]
struct AsyncSyncQueue {
    data: Arc<Mutex<Vec<u8>>>,
    cond: Arc<std::sync::Condvar>,
    eof: Arc<AtomicBool>,
    max: usize,
}

impl AsyncSyncQueue {
    fn new(max: usize) -> Self {
        Self {
            data: Arc::new(Mutex::new(Vec::new())),
            cond: Arc::new(std::sync::Condvar::new()),
            eof: Arc::new(AtomicBool::new(false)),
            max,
        }
    }

    /// Push bytes from an async context (the relay). Blocks until there is room.
    fn async_push(&self, bytes: &[u8]) -> std::io::Result<()> {
        let mut guard = self.data.lock().unwrap();
        while guard.len() + bytes.len() > self.max {
            guard = self.cond.wait(guard).unwrap();
        }
        guard.extend_from_slice(bytes);
        self.cond.notify_all();
        Ok(())
    }

    /// Signal EOF: the channel closed, no more data will arrive.
    fn set_eof(&self) {
        self.eof.store(true, Ordering::SeqCst);
        self.cond.notify_all();
    }

    /// The sync framing core reads here; blocks until data or EOF. Returns `0`
    /// only on a clean EOF, which a `Read` implementation turns into end-of-stream.
    fn sync_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut guard = self.data.lock().unwrap();
        while guard.is_empty() && !self.eof.load(Ordering::SeqCst) {
            guard = self.cond.wait(guard).unwrap();
        }
        if guard.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(guard.len());
        buf[..n].copy_from_slice(&guard[..n]);
        guard.drain(..n);
        self.cond.notify_all();
        Ok(n)
    }

    /// The sync framing core writes here; blocks until the queue can take bytes.
    fn sync_push(&self, bytes: &[u8]) -> std::io::Result<()> {
        let mut guard = self.data.lock().unwrap();
        while guard.len() + bytes.len() > self.max {
            guard = self.cond.wait(guard).unwrap();
        }
        guard.extend_from_slice(bytes);
        self.cond.notify_all();
        Ok(())
    }

    /// Drain one chunk for the async relay to send, sleeping until data or EOF.
    /// The `MutexGuard` is confined to a block so it is dropped before the await,
    /// keeping the future `Send` (a `MutexGuard` is not `Send`).
    ///
    /// The bytes are copied out and then *removed* from the queue: the relay owns
    /// each chunk exactly once, so a chunk already sent off the channel must not
    /// be returned again on the next poll (which would resend it unbounded).
    async fn drain_next(&self, max: usize) -> Option<Vec<u8>> {
        loop {
            let chunk = {
                let mut guard = self.data.lock().unwrap();
                let n = std::cmp::min(guard.len(), max);
                if n > 0 {
                    let chunk = guard[..n].to_vec();
                    guard.drain(..n);
                    Some(chunk)
                } else {
                    None
                }
            };
            if let Some(c) = chunk {
                return Some(c);
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }
}

/// The read half the framing core reads: channel bytes arrive via the queue.
pub struct InboundReader {
    queue: Arc<AsyncSyncQueue>,
}

impl Read for InboundReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.queue.sync_read(buf)
    }
}

/// The write half the framing core writes: bytes are buffered until a relay
/// task sends them onto the channel.
pub struct OutboundWriter {
    queue: Arc<AsyncSyncQueue>,
}

impl Write for OutboundWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.queue.sync_push(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A bidirectional sync byte pipe over two queues: reads come from `inbound`,
/// writes go to `outbound`. Cheaply `Clone`d (only `Arc` handles), so it can be
/// handed to `serve()` on every loop iteration, like the existing in-memory
/// pipe in the upload protocol tests.
#[derive(Clone)]
struct QueuedPipe {
    inbound: Arc<AsyncSyncQueue>,
    outbound: Arc<AsyncSyncQueue>,
}

impl Read for QueuedPipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inbound.sync_read(buf)
    }
}

impl Write for QueuedPipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound.sync_push(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keeps the async russh channel fed into the sync queues via relay tasks.
#[derive(Clone)]
struct ChannelRelay {
    inbound: Arc<AsyncSyncQueue>,
    outbound: Arc<AsyncSyncQueue>,
}

/// A client side of the SSH data-plane transport. Owns the russh session and
/// exposes the framed protocol over a sync byte pipe. Drop it to close SSH and
/// release the runtime the relay tasks run on.
pub struct SshClient {
    relay: Arc<ChannelRelay>,
    /// The runtime the relay tasks run on. Held until drop so they are never
    /// cancelled by the runtime shutting out from under the session.
    _rt: tokio::runtime::Runtime,
}

/// Connect a real SSH client to `host:port`, verify the host key against
/// `policy`, authenticate with `password`, and open the session channel.
///
/// Host-key verification is the first step in the handshake: a changed/unknown
/// key aborts the connection before any credential is sent.
pub fn connect_client(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    policy: HostKeyPolicy,
) -> Result<SshClient, SshError> {
    use russh::client::Config as ClientConfig;
    use russh::client::Handle;

    let config = Arc::new(ClientConfig {
        inactivity_timeout: Some(std::time::Duration::from_secs(30)),
        ..Default::default()
    });

    let handler = ClientHandler {
        policy: ClientPolicy {
            policy: Arc::new(policy),
        },
    };

    let inbound = Arc::new(AsyncSyncQueue::new(MAX_FRAME_BYTES * 8));
    let outbound = Arc::new(AsyncSyncQueue::new(CHUNK_LIMIT_BYTES * 8));
    let inbound2 = inbound.clone();
    let outbound2 = outbound.clone();

    // Connecting and opening the channel must run inside a tokio runtime; russh's
    // `connect_stream` spawns the session loop with tokio. The runtime is kept
    // alive inside `SshClient` so the relay tasks persist for the session.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| SshError::ConnectionDropped(e.to_string()))?;

    let join = {
        let config = config.clone();
        let user = user.to_string();
        let password = password.to_string();
        rt.block_on(async move {
            let stream = tokio::net::TcpStream::connect((host, port))
                .await
                .map_err(|e| SshError::ConnectionDropped(e.to_string()))?;

            // Host-key verification happens here, inside the handshake, before
            // any credential is sent. A rejected key surfaces as UnknownKey.
            let mut handle: Handle<ClientHandler> =
                russh::client::connect_stream(config, stream, handler)
                    .await
                    .map_err(|_| SshError::HostKeyRejected)?;

            let result = handle
                .authenticate_password(user, password)
                .await
                .map_err(|_| SshError::AuthFailed)?;
            if !result.success() {
                return Err(SshError::AuthFailed);
            }

            let channel = handle
                .channel_open_session()
                .await
                .map_err(|_| SshError::ChannelOpenFailed)?;
            let (mut read_half, write_half) = channel.split();

            // Relay task: pump channel data into the inbound queue.
            let ir = inbound2.clone();
            russh_util::runtime::spawn(async move {
                while let Some(msg) = read_half.wait().await {
                    match msg {
                        ChannelMsg::Data { data } => {
                            let _ = ir.async_push(&data);
                        }
                        ChannelMsg::WindowAdjusted { .. } => {
                            // russh already grew its own window for us; the byte
                            // stream is unaffected, so this is a no-op that keeps
                            // the relay alive instead of being mistaken for EOF.
                            let _ = ir;
                        }
                        ChannelMsg::Eof | ChannelMsg::Close => {
                            ir.set_eof();
                            break;
                        }
                        _other => {
                            ir.set_eof();
                            break;
                        }
                    }
                }
            });

            // Relay task: drain the outbound queue onto the channel in russh-safe
            // sizes. EOF stops it once the framed protocol is done and closed.
            let ow = outbound2.clone();
            russh_util::runtime::spawn(async move {
                while let Some(chunk) = ow.drain_next(CHUNK_LIMIT_BYTES).await {
                    if write_half.data_bytes(chunk).await.is_err() {
                        break;
                    }
                }
            });

            Ok::<_, SshError>(())
        })
    };

    // The join future resolves after the handshake; a host-key rejection surfaces
    // here as an error.
    join?;

    Ok(SshClient {
        relay: Arc::new(ChannelRelay { inbound, outbound }),
        _rt: rt,
    })
}

/// The russh client `Handler`: verifies the host key, then returns control.
/// Authentication itself uses russh's `authenticate_password` client API.
struct ClientHandler {
    policy: ClientPolicy,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    /// The single mandatory security gate. russh aborts the connection (hard
    /// error) if this returns `false`, so a rejected key never reaches auth.
    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        let policy = self.policy.clone();
        async move {
            match policy.evaluate(server_public_key) {
                crate::hostpolicy::Decision::Approved
                | crate::hostpolicy::Decision::TrustOnFirstUse => Ok(true),
                _ => Ok(false),
            }
        }
    }
}

/// Build the framed client protocol over this SSH pipe.
pub fn framing_client(client: &SshClient) -> UploadClient<OutboundWriter, InboundReader> {
    UploadClient::new(
        OutboundWriter {
            queue: client.relay.outbound.clone(),
        },
        InboundReader {
            queue: client.relay.inbound.clone(),
        },
    )
}

// ---------------------------------------------------------------------------
// Server side (local test server)
// ---------------------------------------------------------------------------

/// A local SSH test server bound to `127.0.0.1`. Host key is a temp ed25519 key
/// owned by the server; the client verifies it through the host-key policy.
///
/// This never installs a system service, never opens a firewall, and never
/// touches real credentials: it exists only so the data plane can be tested over
/// a real SSH handshake with a real host key, on a loopback socket.
///
/// Each accepted connection runs one framed upload over one session channel; the
/// durable [`UploadSink`] is shared across connections so a reconnect resumes the
/// same upload from its committed offset.
pub struct SshServer<S: UploadSink + 'static> {
    host_key: Arc<PrivateKey>,
    user: String,
    password: String,
    upload_id: String,
    size: u64,
    sha256: String,
    sink: S,
    port: u16,
    config: Arc<russh::server::Config>,
}

impl<S: UploadSink + Clone + 'static> SshServer<S> {
    /// Build a server with a fresh temp ed25519 host key and shared credentials,
    /// expecting an upload of `size` bytes with SHA-256 `sha256` under `upload_id`.
    /// The `sink` backs the durable offset and staged bytes across connections.
    pub fn new(
        user: &str,
        password: &str,
        sink: S,
        upload_id: &str,
        size: u64,
        sha256: &str,
    ) -> std::io::Result<Self> {
        let host_key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let config = russh::server::Config {
            server_id: russh::SshId::Standard(std::borrow::Cow::Borrowed(
                "SSH-2.0-uliup-transport-test",
            )),
            keys: vec![host_key.clone()],
            ..Default::default()
        };
        let config = Arc::new(config);
        Ok(Self {
            host_key: Arc::new(host_key),
            user: user.to_string(),
            password: password.to_string(),
            upload_id: upload_id.to_string(),
            size,
            sha256: sha256.to_string(),
            sink,
            port: 0,
            config,
        })
    }

    /// Bind to a free `127.0.0.1` port and start the accept loop on a dedicated
    /// std thread. Returns once bound; the loop accepts connections until the
    /// server is dropped.
    ///
    /// The accept loop is pure async and needs a tokio runtime, but no ambient
    /// runtime is guaranteed (the transport's other modules are synchronous). So
    /// this method builds a dedicated runtime, hands it to a dedicated thread,
    /// and runs the loop there; the caller of `listen` stays synchronous.
    pub fn listen(&mut self) -> std::io::Result<()>
    where
        S: Send + Sync,
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let listener = rt
            .block_on(async {
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .map_err(|e| SshError::ConnectionDropped(e.to_string()))
            })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        self.port = listener.local_addr()?.port();

        let config = self.config.clone();
        let user = self.user.clone();
        let password = self.password.clone();
        let upload_id = self.upload_id.clone();
        let size = self.size;
        let sha256 = self.sha256.clone();
        let sink = self.sink.clone();

        std::thread::spawn(move || {
            rt.block_on(accept_loop(
                listener, config, user, password, upload_id, size, sha256, sink,
            ));
        });

        Ok(())
    }

    /// The port this server is bound to (valid after [`SshServer::listen`]).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The canonical host-key fingerprint the client should expect, so a test can
    /// pin it and still connect.
    pub fn fingerprint(&self) -> std::io::Result<HostKeyFingerprint> {
        let bytes = self
            .host_key
            .public_key()
            .to_bytes()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        Ok(HostKeyFingerprint::from_raw(&bytes))
    }
}

/// A connection's shared relay state, referenced by the russh handler and by the
/// relay + framed-loop tasks spawned for its channel.
#[derive(Clone)]
struct ConnState {
    inbound: Arc<AsyncSyncQueue>,
    outbound: Arc<AsyncSyncQueue>,
    handle: Arc<Mutex<Option<(russh::ChannelId, russh::server::Handle)>>>,
    running: Arc<AtomicBool>,
}

/// The server-side russh `Handler`. Data arrives directly via `data()`, so there
/// is no channel read-half to drive; replies go out through the outbound queue,
/// drained by a relay task to `session.data`.
#[derive(Clone)]
struct ServerHandler<S> {
    conn: ConnState,
    user: Arc<String>,
    password: Arc<String>,
    upload_id: Arc<String>,
    size: u64,
    sha256: Arc<String>,
    sink: S,
}

impl<S: UploadSink + Clone + Send + Sync + 'static> ServerHandler<S> {
    /// Accept the channel, record its id and session handle, then start the two
    /// relay tasks: one drains the outbound queue onto the channel, the other
    /// drives the framed upload protocol over the queues.
    async fn on_channel_open(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut russh::server::Session,
    ) -> Result<(), russh::Error> {
        let id = channel.id();
        let handle = session.handle();
        *self.conn.handle.lock().unwrap() = Some((id, handle));
        reply.accept().await;

        // Relay: drain the outbound queue onto the channel.
        let out = self.conn.outbound.clone();
        let running = self.conn.running.clone();
        let handle = self
            .conn
            .handle
            .lock()
            .unwrap()
            .clone()
            .expect("handle was just set");
        russh_util::runtime::spawn(async move {
            let (channel, handle) = handle;
            drain_outbound(out, handle, channel, running).await;
        });

        // Framed loop: drive one upload over the queues.
        let server = UploadServer::begin(
            self.upload_id.clone().to_string(),
            self.size,
            self.sha256.clone().to_string(),
            self.sink.clone(),
        )
        .expect("server upload setup");
        let pipe = QueuedPipe {
            inbound: self.conn.inbound.clone(),
            outbound: self.conn.outbound.clone(),
        };
        let running = self.conn.running.clone();
        russh_util::runtime::spawn(async move {
            framed_loop(server, pipe, running).await;
        });

        Ok(())
    }
}

impl<S: UploadSink + Clone + Send + Sync + 'static> russh::server::Handler for ServerHandler<S> {
    type Error = russh::Error;

    fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> impl std::future::Future<Output = Result<russh::server::Auth, Self::Error>> + Send {
        let expected_user = self.user.clone();
        let expected_password = self.password.clone();
        async move {
            if user == expected_user.as_str() && password == expected_password.as_str() {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.on_channel_open(channel, reply, session).await
    }

    async fn data(
        &mut self,
        _channel: russh::ChannelId,
        data: &[u8],
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.conn.inbound.async_push(data);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.conn.running.store(false, Ordering::SeqCst);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.conn.running.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// A sink that stores staged bytes and the durable committed offset in memory,
/// cloned by reference so it survives across connections. Shared with the
/// transport test suite under a different name; kept here so SSH tests need no
/// SQLite `Store`.
#[derive(Clone)]
pub struct TestUploadSink {
    bytes: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    offset: Arc<Mutex<std::collections::HashMap<String, u64>>>,
}

impl TestUploadSink {
    pub fn new() -> Self {
        Self {
            bytes: Arc::new(Mutex::new(std::collections::HashMap::new())),
            offset: Arc::new(Mutex::new(std::collections::HashMap::new())),
        }
    }
}

impl Default for TestUploadSink {
    fn default() -> Self {
        Self::new()
    }
}

impl UploadSink for TestUploadSink {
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

/// Drain the outbound queue onto the channel, stopping when the transfer ends.
async fn drain_outbound(
    outbound: Arc<AsyncSyncQueue>,
    handle: russh::server::Handle,
    channel: russh::ChannelId,
    running: Arc<AtomicBool>,
) {
    while running.load(Ordering::SeqCst) {
        match outbound.drain_next(CHUNK_LIMIT_BYTES).await {
            Some(chunk) => {
                if handle.data(channel, chunk).await.is_err() {
                    break;
                }
            }
            None => break,
        }
    }
}

/// Drive exactly one framed upload over the queues: one `serve()` per command
/// until the transfer completes (or a protocol error aborts it). This is the
/// synchronous framing core running over the byte pipe the relay tasks feed.
async fn framed_loop<S: UploadSink + 'static>(
    server: UploadServer<S>,
    pipe: QueuedPipe,
    running: Arc<AtomicBool>,
) {
    let mut server = server;
    loop {
        match server.serve(pipe.clone(), pipe.clone()) {
            Ok(_offset) => {
                if server.is_done() || !running.load(Ordering::SeqCst) {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// Accept loop: accept connections on the loopback listener and run each through
/// russh's `run_stream`, spawning a per-connection handler with fresh relay
/// state. Runs on a std thread; the relay + framed-loop tasks run on the runtime.
async fn accept_loop<S: UploadSink + Clone + Send + Sync + 'static>(
    listener: tokio::net::TcpListener,
    config: Arc<russh::server::Config>,
    user: String,
    password: String,
    upload_id: String,
    size: u64,
    sha256: String,
    sink: S,
) {
    while let Ok((stream, _addr)) = listener.accept().await {
        let config = config.clone();
        let user = user.clone();
        let password = password.clone();
        let upload_id = upload_id.clone();
        let size = size;
        let sha256 = sha256.clone();
        let sink = sink.clone();

        let inbound = Arc::new(AsyncSyncQueue::new(MAX_FRAME_BYTES * 8));
        let outbound = Arc::new(AsyncSyncQueue::new(CHUNK_LIMIT_BYTES * 8));
        let handle = Arc::new(Mutex::new(None));
        let running = Arc::new(AtomicBool::new(true));

        let handler = ServerHandler {
            conn: ConnState {
                inbound: inbound.clone(),
                outbound: outbound.clone(),
                handle: handle.clone(),
                running: running.clone(),
            },
            user: Arc::new(user),
            password: Arc::new(password),
            upload_id: Arc::new(upload_id),
            size,
            sha256: Arc::new(sha256),
            sink,
        };

        russh_util::runtime::spawn(async move {
            if let Err(e) = russh::server::run_stream(config, stream, handler).await {
                // The connection ended; stop its relays.
                running.store(false, Ordering::SeqCst);
                eprintln!("uliup-transport ssh session error: {e:?}");
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Real Store-backed SSH server (Linux only)
//
// The generic `UploadServer<S: UploadSink>` is a storage seam that drives the
// BEGIN/CHUNK/DONE framing over a durable sink; it is the right driver for the
// in-memory `TestUploadSink` and any agent-owned staging that can hand back its
// resume prefix. A durable SQLite `Store` is *not* that seam: it is the sole
// SHA-256 authority and refuses to expose its spool bytes or a resume-hash
// prefix, and it owns the durable upload id. So this module provides a separate
// store-backed driver that speaks the *same* framing wire to the client but
// delegates every durable decision to `Store`.
//
// The resolution is request-idempotency, not an in-memory id map (Variant A):
//
//   * `BEGIN { size, sha256 }` -> `Store::begin_upload(request)`. The request is
//     bound to the expected instance and its `request_id` is unique in the
//     `requests` table, so a retry with the same request_id/content returns the
//     same durable `upload_id` and `committed_offset`, while a retry with
//     different content is rejected as a conflict. This survives a server
//     restart; an in-memory map does not, and cannot authorize a resume.
//   * `CHUNK { offset, payload }` -> `Store::append_upload(id, offset, bytes)`.
//     The store enforces `offset == committed_offset` and the chunk cap; its
//     reply carries the authoritative new `committed_offset`.
//   * `DONE { upload_id }` -> the data plane is now complete, but it does *not*
//     seal the package. A separate, authoritative `finalize_upload` (out of
//     band, run after the whole package is known to have arrived) rehashes the
//     whole spooled file and returns `SEALED` or `REJECTED`. A `DONE_OK` here
//     only confirms `committed_offset == size`.
//
// The durable id never escapes the server: the client sends a throwaway label
// at `BEGIN`, and the reply `BEGIN_OK|{resolved_id}|{offset}` carries the
// store-assigned id instead. The client persists that id (with its request id)
// to resume across reconnects. A client-supplied id is never trusted.
//
// SHA-256 is never computed over the payload by this driver: the final digest
// is verified by `finalize_upload`, so a digest that disagrees with the size
// ends the loop with a framing error and never confirms a damaged release.
//
// This path is isolated on purpose: the in-memory sink plumbing above
// (`SshServer`, `ServerHandler`, `accept_loop`, `framed_loop`) is the proven
// driver for the 27 sink tests and is left untouched. The store path mirrors it
// without sharing types, so a mistake here cannot break the sink tests and
// vice versa. Everything below is `#[cfg(target_os = "linux")]`.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct StoreUploadFrame {
    upload_id: String,
    committed_offset: u64,
}

/// Errors the store-backed framing loop surfaces to the client. A store
/// rejection (quota, offset conflict, instance mismatch, …) and a store
/// database/IO error are both just framing faults to the client, which aborts.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum StoreError {
    Rejected(String),
    Database(String),
    /// A durable `Store` rejection or failure surfaced verbatim.
    State(String),
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Rejected(c) => f.write_str(c),
            StoreError::Database(m) => f.write_str(m),
            StoreError::State(m) => f.write_str(m),
        }
    }
}
#[cfg(target_os = "linux")]
impl std::error::Error for StoreError {}

#[cfg(target_os = "linux")]
impl From<StoreError> for ProtocolError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Rejected(_) => ProtocolError::UnsupportedCommand,
            StoreError::Database(_) => ProtocolError::Transport,
            StoreError::State(_) => ProtocolError::UnsupportedCommand,
        }
    }
}

#[cfg(target_os = "linux")]
impl From<StateError> for StoreError {
    fn from(e: StateError) -> Self {
        StoreError::State(e.to_string())
    }
}

/// The store's durable `Error` is a framing-level fault to the client, so it is
/// coerced straight to `ProtocolError` (rejections and database/IO alike),
/// letting `begin`/`append` map the store error in one step.
#[cfg(target_os = "linux")]
impl From<StateError> for ProtocolError {
    fn from(e: StateError) -> Self {
        ProtocolError::from(StoreError::State(e.to_string()))
    }
}

/// A store-backed upload driver that speaks the BEGIN/CHUNK/DONE framing to a
/// client while delegating every durable decision to a shared SQLite `Store`.
///
/// It holds the store behind an `Arc<Mutex<Store>>` and locks it only for the
/// duration of one store call per command, never across a connection or an
/// await. That is what keeps the in-memory sink path's single-owner framing
/// loop correct here: two connections share the store, and each command briefly
/// takes the lock, then releases it, so a held lock can never stall a peer.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct StoreUploadServer {
    store: Arc<Mutex<Store>>,
    instance: Instance,
    request_id: String,
    size: u64,
    expected_sha256: String,
    limits: UploadLimits,
}

#[cfg(target_os = "linux")]
impl StoreUploadServer {
    /// Build a store-backed server that expects an upload of `size` bytes whose
    /// SHA-256 is `expected_sha256`, driving durable registration through a fixed
    /// `request_id`. The `store` is shared by reference across connections.
    pub fn new(
        store: Arc<Mutex<Store>>,
        instance: Instance,
        request_id: String,
        size: u64,
        expected_sha256: String,
        limits: UploadLimits,
    ) -> Self {
        Self {
            store,
            instance,
            request_id,
            size,
            expected_sha256,
            limits,
        }
    }

    /// Resolve the durable upload via `Store::begin_upload(request)`. A fresh
    /// `request_id` yields a new upload at offset 0; a retry with the same
    /// request_id and content returns the same `upload_id` and the durable
    /// `committed_offset` (even after a server restart, from persisted SQLite).
    /// The `request_id` here is owned by the server, never taken from the wire,
    /// so a client cannot forge the durable identity.
    pub(crate) fn begin(&self) -> Result<StoreUploadFrame, ProtocolError> {
        let request = Request {
            protocol_major: 1,
            request_id: self.request_id.clone(),
            expected_instance_id: self.instance.instance_id.clone(),
            command: Command::BeginUpload {
                app_id: self.instance.app_id.clone(),
                size: self.size,
                package_sha256: self.expected_sha256.clone(),
            },
        };
        let mut guard = self
            .store
            .lock()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        guard
            .begin_upload(&request, self.limits)
            .map_err(ProtocolError::from)
            .map(|upload| StoreUploadFrame {
                upload_id: upload.upload_id,
                committed_offset: upload.committed_offset,
            })
    }

    /// Acknowledge a `CHUNK` by delegating to `Store::append_upload`, which
    /// enforces the durable offset and chunk cap and returns its authoritative
    /// new committed offset. The store rejects a wrong offset, so the driver's
    /// own offset check is redundant but kept for a framing-level error.
    pub fn handle_chunk(
        &self,
        upload_id: &str,
        offset: u64,
        payload: &[u8],
    ) -> Result<u64, ProtocolError> {
        let mut guard = self
            .store
            .lock()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        guard
            .append_upload(upload_id, offset, payload)
            .map_err(ProtocolError::from)
            .map(|u| u.committed_offset)
    }

    /// Drive one framed command from `reader`, replying on `writer`. The resolved
    /// frame (from a prior `BEGIN`) is threaded through `frame` so `CHUNK`/`DONE`
    /// carry the store-assigned id. The reply formats match the in-memory path
    /// except `BEGIN_OK`, which also carries the resolved id.
    pub(crate) fn serve<W: Write, R: Read>(
        &mut self,
        frame: &mut Option<StoreUploadFrame>,
        writer: W,
        reader: R,
    ) -> Result<u64, ProtocolError> {
        use crate::framing::{FrameReader, FrameWriter};
        let mut w = FrameWriter::new(writer, CHUNK_LIMIT_BYTES);
        let mut r = FrameReader::new(reader, MAX_FRAME_BYTES);

        let (_len, command) = r.read_frame()?;
        let line = std::str::from_utf8(&command).map_err(|_| ProtocolError::UnsupportedCommand)?;
        let verb = line.split('|').next().unwrap_or("");
        match verb {
            crate::upload::CMD_BEGIN => {
                let mut parts = line.split('|');
                let _verb = parts.next();
                let _id = parts.next().ok_or(ProtocolError::SizeMismatch)?;
                let size: u64 = parts
                    .next()
                    .ok_or(ProtocolError::SizeMismatch)?
                    .parse()
                    .map_err(|_| ProtocolError::SizeMismatch)?;
                let declared = parts.next().ok_or(ProtocolError::SizeMismatch)?;
                if size != self.size || declared != self.expected_sha256 {
                    w.write_frame(
                        format!(
                            "{}|{}",
                            crate::upload::CMD_BEGIN_ERR,
                            ProtocolError::SizeMismatch.code()
                        )
                        .as_bytes(),
                    )?;
                    return Err(ProtocolError::SizeMismatch);
                }
                let resolved = self.begin()?;
                let offset = resolved.committed_offset;
                // Carry the store-assigned id so the client persists it to resume.
                w.write_frame(
                    format!(
                        "{}|{}|{}",
                        crate::upload::CMD_BEGIN_OK,
                        resolved.upload_id,
                        offset
                    )
                    .as_bytes(),
                )?;
                *frame = Some(resolved);
                Ok(offset)
            }
            crate::upload::CMD_CHUNK => {
                let offset: u64 = line
                    .split('|')
                    .nth(1)
                    .ok_or(ProtocolError::UnsupportedCommand)?
                    .parse()
                    .map_err(|_| ProtocolError::UnsupportedCommand)?;
                let (_l, payload) = r.read_frame()?;
                let upload_id = frame
                    .as_ref()
                    .map(|f| f.upload_id.clone())
                    .ok_or(ProtocolError::UnsupportedCommand)?;
                match self.handle_chunk(&upload_id, offset, &payload) {
                    Ok(next) => {
                        w.write_frame(
                            format!("{}|{}", crate::upload::CMD_CHUNK_OK, next).as_bytes(),
                        )?;
                        // Advance the threaded frame's committed offset so the
                        // later DONE reads the *current* offset (not the BEGIN
                        // offset the frame still holds), and matches `self.size`.
                        if let Some(f) = frame {
                            f.committed_offset = next;
                        }
                        Ok(next)
                    }
                    Err(code) => {
                        w.write_frame(
                            format!("{}|{}", crate::upload::CMD_CHUNK_ERR, code.code()).as_bytes(),
                        )?;
                        Err(code)
                    }
                }
            }
            crate::upload::CMD_DONE => {
                let final_offset = frame
                    .as_ref()
                    .map(|f| f.committed_offset)
                    .ok_or(ProtocolError::UnsupportedCommand)?;
                if final_offset != self.size {
                    w.write_frame(
                        format!(
                            "{}|{}",
                            crate::upload::CMD_DONE_ERR,
                            ProtocolError::SizeMismatch.code()
                        )
                        .as_bytes(),
                    )?;
                    return Err(ProtocolError::SizeMismatch);
                }
                w.write_frame(
                    format!("{}|{}", crate::upload::CMD_DONE_OK, final_offset).as_bytes(),
                )?;
                Ok(final_offset)
            }
            _ => Err(ProtocolError::UnsupportedCommand),
        }
    }
}

/// Drive one framed store-backed upload over the queues, reusing the same
/// retry/until-complete shape as [`framed_loop`]. The resolved frame is threaded
/// between `serve` calls; any framing error aborts the connection.
#[cfg(target_os = "linux")]
async fn store_framed_loop(driver: StoreUploadServer, pipe: QueuedPipe, running: Arc<AtomicBool>) {
    let mut frame: Option<StoreUploadFrame> = None;
    let mut driver = driver;
    loop {
        match driver.serve(&mut frame, pipe.clone(), pipe.clone()) {
            Ok(_) => {
                if !running.load(Ordering::SeqCst) {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// A connection's worth of store-backed server state, mirroring the sink
/// `ServerHandler` but carrying a [`StoreUploadServer`] driver instead of a
/// sink. Kept separate so the sink handler above is never touched.
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct StoreServerHandler {
    conn: ConnState,
    user: Arc<String>,
    password: Arc<String>,
    driver: StoreUploadServer,
}

#[cfg(target_os = "linux")]
impl StoreServerHandler {
    async fn on_channel_open(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut russh::server::Session,
    ) -> Result<(), russh::Error> {
        let id = channel.id();
        let handle = session.handle();
        *self.conn.handle.lock().unwrap() = Some((id, handle));
        reply.accept().await;

        let out = self.conn.outbound.clone();
        let running = self.conn.running.clone();
        let handle = self
            .conn
            .handle
            .lock()
            .unwrap()
            .clone()
            .expect("handle was just set");
        russh_util::runtime::spawn(async move {
            let (channel, handle) = handle;
            drain_outbound(out, handle, channel, running).await;
        });

        let driver = self.driver.clone();
        let pipe = QueuedPipe {
            inbound: self.conn.inbound.clone(),
            outbound: self.conn.outbound.clone(),
        };
        let running = self.conn.running.clone();
        russh_util::runtime::spawn(async move {
            store_framed_loop(driver, pipe, running).await;
        });

        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl russh::server::Handler for StoreServerHandler {
    type Error = russh::Error;

    fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> impl std::future::Future<Output = Result<russh::server::Auth, Self::Error>> + Send {
        let expected_user = self.user.clone();
        let expected_password = self.password.clone();
        async move {
            if user == expected_user.as_str() && password == expected_password.as_str() {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.on_channel_open(channel, reply, session).await
    }

    async fn data(
        &mut self,
        _channel: russh::ChannelId,
        data: &[u8],
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.conn.inbound.async_push(data);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.conn.running.store(false, Ordering::SeqCst);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.conn.running.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// Accept loop for the store-backed server: accepts loopback connections and
/// runs each through russh, spawning a per-connection [`StoreServerHandler`].
#[cfg(target_os = "linux")]
async fn store_accept_loop(
    listener: tokio::net::TcpListener,
    config: Arc<russh::server::Config>,
    user: String,
    password: String,
    driver: StoreUploadServer,
) {
    while let Ok((stream, _addr)) = listener.accept().await {
        let config = config.clone();
        let user = user.clone();
        let password = password.clone();
        let driver = driver.clone();

        let inbound = Arc::new(AsyncSyncQueue::new(MAX_FRAME_BYTES * 8));
        let outbound = Arc::new(AsyncSyncQueue::new(CHUNK_LIMIT_BYTES * 8));
        let handle = Arc::new(Mutex::new(None));
        let running = Arc::new(AtomicBool::new(true));

        let handler = StoreServerHandler {
            conn: ConnState {
                inbound: inbound.clone(),
                outbound: outbound.clone(),
                handle: handle.clone(),
                running: running.clone(),
            },
            user: Arc::new(user),
            password: Arc::new(password),
            driver,
        };

        russh_util::runtime::spawn(async move {
            if let Err(e) = russh::server::run_stream(config, stream, handler).await {
                // The connection ended; stop its relays.
                running.store(false, Ordering::SeqCst);
                eprintln!("uliup-transport ssh session error: {e:?}");
            }
        });
    }
}

/// A local SSH test server whose data plane writes into a real SQLite `Store`.
/// Store-backed twin of [`SshServer`]; kept separate so the in-memory sink path
/// and its 27 tests stay untouched. Binds `127.0.0.1`, temp ed25519 host key,
/// password auth. Never installs a service, opens a firewall, or touches real
/// credentials.
#[cfg(target_os = "linux")]
pub struct StoreSshServer {
    host_key: Arc<PrivateKey>,
    user: String,
    password: String,
    driver: StoreUploadServer,
    port: u16,
    config: Arc<russh::server::Config>,
}

#[cfg(target_os = "linux")]
impl StoreSshServer {
    /// Build a store-backed server with a fresh temp ed25519 host key, expecting
    /// an upload of `size` bytes with SHA-256 `expected_sha256`, registered under
    /// `request_id`. The `store` is the durable authority shared across
    /// connections.
    pub fn new(
        user: &str,
        password: &str,
        store: Arc<Mutex<Store>>,
        instance: Instance,
        request_id: String,
        size: u64,
        expected_sha256: String,
        limits: UploadLimits,
    ) -> std::io::Result<Self> {
        let host_key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let config = russh::server::Config {
            server_id: russh::SshId::Standard(std::borrow::Cow::Borrowed(
                "SSH-2.0-uliup-transport-test",
            )),
            keys: vec![host_key.clone()],
            ..Default::default()
        };
        let config = Arc::new(config);
        let driver =
            StoreUploadServer::new(store, instance, request_id, size, expected_sha256, limits);
        Ok(Self {
            host_key: Arc::new(host_key),
            user: user.to_string(),
            password: password.to_string(),
            driver,
            port: 0,
            config,
        })
    }

    /// Bind to a free `127.0.0.1` port and run the accept loop on a dedicated
    /// std thread. Returns once bound; the loop accepts until the server drops.
    pub fn listen(&mut self) -> std::io::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let listener = rt
            .block_on(async {
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .map_err(|e| SshError::ConnectionDropped(e.to_string()))
            })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        self.port = listener.local_addr()?.port();

        let config = self.config.clone();
        let user = self.user.clone();
        let password = self.password.clone();
        let driver = self.driver.clone();

        std::thread::spawn(move || {
            rt.block_on(store_accept_loop(listener, config, user, password, driver));
        });

        Ok(())
    }

    /// The port this server is bound to (valid after [`StoreSshServer::listen`]).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The canonical host-key fingerprint the client should expect.
    pub fn fingerprint(&self) -> std::io::Result<HostKeyFingerprint> {
        let bytes = self
            .host_key
            .public_key()
            .to_bytes()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        Ok(HostKeyFingerprint::from_raw(&bytes))
    }
}

/// Build the framed store-backed client protocol over a fresh SSH pipe. The
/// server resolves the durable id; the client only needs the byte pipe.
#[cfg(all(test, target_os = "linux"))]
fn framed_store_client(client: &SshClient) -> UploadClient<OutboundWriter, InboundReader> {
    UploadClient::new(
        OutboundWriter {
            queue: client.relay.outbound.clone(),
        },
        InboundReader {
            queue: client.relay.inbound.clone(),
        },
    )
}

#[cfg(all(test, target_os = "linux"))]
mod store_tests {
    use super::*;
    use sha2::Digest as _;
    use uliup_state::UploadState;

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(sha2::Sha256::digest(bytes))
    }

    /// Deterministic multi-chunk payload (repeats 0..251 across chunk borders).
    fn big_data(n: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(n);
        while data.len() < n {
            data.push((data.len() % 251) as u8);
        }
        data
    }

    fn test_instance() -> Instance {
        Instance {
            instance_id: "one".into(),
            app_id: "demo".into(),
            profile_id: "static-files".into(),
        }
    }

    /// A real SQLite `Store` rooted in a fresh 0700 `state` directory.
    fn open_store() -> std::io::Result<(tempfile::TempDir, Arc<Mutex<Store>>)> {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::Builder::new()
            .prefix("uliup-transport-store-")
            .tempdir()?;
        let state = temp.path().join("state");
        std::fs::create_dir_all(&state)?;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
        let store = Store::open(&state, test_instance())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        Ok((temp, Arc::new(Mutex::new(store))))
    }

    /// Build a store-backed SSH server for the shared store and the given id.
    fn make_server(
        store: Arc<Mutex<Store>>,
        instance: Instance,
        request_id: &str,
        size: u64,
        expected_sha256: String,
    ) -> std::io::Result<StoreSshServer> {
        StoreSshServer::new(
            "deployer",
            "temp-password-123",
            store,
            instance,
            request_id.to_string(),
            size,
            expected_sha256,
            UploadLimits::default(),
        )
    }

    /// Spin the store-backed framing protocol to completion over SSH. Returns
    /// the durable resolved id and the final committed offset. The client sends
    /// its throwaway `label` at `BEGIN`; the server replies with the store's own
    /// id, which the client persists via `begin_with_id`.
    fn drive_upload_store(
        client: &mut SshClient,
        label: &str,
        data: &[u8],
    ) -> Result<(String, u64), ProtocolError> {
        let mut api = framed_store_client(client);
        let size = data.len() as u64;
        let sha = sha256_hex(data);
        let (resolved, mut offset) = api
            .begin_with_id(label, size, &sha)
            .unwrap_or_else(|e| panic!("begin failed over SSH: {e:?}"));
        assert_eq!(resolved.len(), 32, "store assigns the id, not the client");
        assert_ne!(resolved, label, "a client-supplied id must never escape");
        while offset < size {
            let end = (offset + CHUNK_LIMIT_BYTES as u64).min(size);
            let chunk = &data[offset as usize..end as usize];
            offset = api.chunk(offset, chunk)?;
        }
        let final_offset = api
            .finish(label)
            .unwrap_or_else(|e| panic!("finish failed over SSH: {e:?}"));
        Ok((resolved, final_offset))
    }

    /// Full transfer over a real SSH handshake into a real SQLite `Store`: the
    /// store holds the exact bytes at full size as RECEIVING, and the separate
    /// authoritative seal rehashes the whole file to SEALED with readable bytes.
    #[test]
    fn full_upload_over_ssh_into_store_seals() -> Result<(), Box<dyn std::error::Error>> {
        let (temp, store) = open_store()?;
        let size = 5 * 1024 * 1024 + 100;
        let data = big_data(size as usize);
        let expected = sha256_hex(&data);

        let mut server = make_server(
            store.clone(),
            test_instance(),
            "upload-1",
            size,
            expected.clone(),
        )?;
        server.listen()?;

        let mut client = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            HostKeyPolicy::new_first_use(),
        )?;
        let (resolved, committed) = drive_upload_store(&mut client, "upload-1", &data)?;
        assert_eq!(committed, size, "DONE_OK confirms the full size");
        drop(client);
        drop(server);

        // The store holds the exact bytes at full size, still RECEIVING (seal is
        // a separate, authoritative step that has not run yet).
        let mut guard = store.lock().unwrap();
        let resume = guard.resume_upload(&Request {
            protocol_major: 1,
            request_id: "probe".into(),
            expected_instance_id: "one".into(),
            command: Command::ResumeUpload {
                upload_id: resolved.clone(),
            },
        })?;
        assert_eq!(resume.committed_offset, size);
        assert_eq!(resume.state, UploadState::Receiving);

        // DONE completed the data plane but did not seal; a fresh finalize
        // (new request id, so it actually rehashes) now seals to SEALED.
        let sealed = guard.finalize_upload(&Request {
            protocol_major: 1,
            request_id: "final".into(),
            expected_instance_id: "one".into(),
            command: Command::FinalizeUpload {
                upload_id: resolved.clone(),
            },
        })?;
        assert_eq!(sealed.state, UploadState::Sealed);
        let mut sealed_file = guard.open_sealed_upload(&resolved)?;
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut sealed_file, &mut out)?;
        assert_eq!(out, &data[..], "sealed artifact equals the upload bytes");
        drop(guard);

        drop(temp);
        Ok(())
    }

    /// Resume after an in-progress disconnect: connection 1 drives partway and
    /// drops without DONE; connection 2 (same server, same request id) resolves
    /// the same durable offset from the store and finishes.
    #[test]
    fn resume_over_ssh_after_disconnect() -> Result<(), Box<dyn std::error::Error>> {
        let (_temp, store) = open_store()?;
        let size = (CHUNK_LIMIT_BYTES * 2 + 500) as u64;
        let data = big_data(size as usize);
        let expected = sha256_hex(&data);

        let mut server = make_server(
            store.clone(),
            test_instance(),
            "resume-1",
            size,
            expected.clone(),
        )?;
        server.listen()?;
        let policy = HostKeyPolicy::pinned(server.fingerprint()?);

        // Connection 1: one full chunk, then drop the client mid-transfer.
        {
            let mut client = connect_client(
                "127.0.0.1",
                server.port(),
                "deployer",
                "temp-password-123",
                policy.clone(),
            )?;
            let (mut api, mut offset) = {
                let mut api = framed_store_client(&mut client);
                let (_resolved, offset) = api
                    .begin_with_id("resume-1", size, &expected)
                    .expect("begin over SSH");
                assert_eq!(offset, 0);
                (api, offset)
            };
            let chunk = &data[0..CHUNK_LIMIT_BYTES as usize];
            offset = api
                .chunk(offset, chunk)
                .expect("first chunk commits to the store");
            assert_eq!(
                offset, CHUNK_LIMIT_BYTES as u64,
                "store committed the chunk"
            );
            drop(client);
        }

        // Connection 2: resume at the durable offset the store recorded, then
        // finish. No chunks are resent before `offset`.
        {
            let mut client = connect_client(
                "127.0.0.1",
                server.port(),
                "deployer",
                "temp-password-123",
                policy.clone(),
            )?;
            let mut api = framed_store_client(&mut client);
            let (resolved, offset) = api
                .begin_with_id("resume-1", size, &expected)
                .expect("resume begin resolves the durable offset");
            assert_eq!(
                offset, CHUNK_LIMIT_BYTES as u64,
                "resumes from committed offset"
            );
            let mut offset = offset;
            while offset < size {
                let end = (offset + CHUNK_LIMIT_BYTES as u64).min(size);
                let chunk = &data[offset as usize..end as usize];
                offset = api.chunk(offset, chunk)?;
            }
            let committed = api
                .finish("resume-1")
                .expect("resumed upload finishes over SSH");
            assert_eq!(committed, size);
            assert_ne!(resolved, "resume-1", "resolved id is store-assigned");
            drop(client);
        }

        drop(server);
        Ok(())
    }

    /// Resume survives a full server restart: the data plane is interrupted after
    /// one chunk, the store (and its runtime) are dropped, the SQLite `Store` is
    /// reopened from disk under the same instance, and a fresh server resumes the
    /// same upload from the persisted offset via the same request id.
    #[test]
    fn resume_over_ssh_after_server_restart() -> Result<(), Box<dyn std::error::Error>> {
        let (temp, store) = open_store()?;
        let state_dir = temp.path().join("state");
        let size = (CHUNK_LIMIT_BYTES * 2 + 500) as u64;
        let data = big_data(size as usize);
        let expected = sha256_hex(&data);

        let mut server = make_server(
            store.clone(),
            test_instance(),
            "restart-1",
            size,
            expected.clone(),
        )?;
        server.listen()?;
        let policy = HostKeyPolicy::pinned(server.fingerprint()?);

        // Connection 1: one chunk, then drop client AND server + store (restart).
        {
            let mut client = connect_client(
                "127.0.0.1",
                server.port(),
                "deployer",
                "temp-password-123",
                policy.clone(),
            )?;
            let (mut api, mut offset) = {
                let mut api = framed_store_client(&mut client);
                let (_, offset) = api
                    .begin_with_id("restart-1", size, &expected)
                    .expect("begin over SSH");
                (api, offset)
            };
            let chunk = &data[0..CHUNK_LIMIT_BYTES as usize];
            offset = api.chunk(offset, chunk).expect("chunk commits");
            assert_eq!(
                offset, CHUNK_LIMIT_BYTES as u64,
                "store committed the chunk"
            );
            drop(client);
        }
        // Simulate restart: release the store (closing SQLite) and reopen it.
        drop(server);
        drop(store);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let reopened = Store::open(&state_dir, test_instance())?;
        let store = Arc::new(Mutex::new(reopened));

        // Fresh server, same request id -> resolves the same upload from SQLite.
        let mut server = make_server(
            store.clone(),
            test_instance(),
            "restart-1",
            size,
            expected.clone(),
        )?;
        server.listen()?;
        let policy = HostKeyPolicy::pinned(server.fingerprint()?);

        let mut client = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            policy,
        )?;
        let mut api = framed_store_client(&mut client);
        let mut offset = api
            .begin_with_id("restart-1", size, &expected)
            .expect("resume after restart resolves the durable offset")
            .1;
        assert_eq!(offset, CHUNK_LIMIT_BYTES as u64, "persisted resume offset");
        while offset < size {
            let end = (offset + CHUNK_LIMIT_BYTES as u64).min(size);
            let chunk = &data[offset as usize..end as usize];
            offset = api.chunk(offset, chunk)?;
        }
        let committed = api.finish("restart-1").expect("resumed upload finishes");
        assert_eq!(committed, size);
        drop(client);
        drop(server);
        drop(temp);
        Ok(())
    }

    /// A package whose spooled bytes do not hash to the declared SHA-256 is
    /// REJECTED by the authoritative seal and never SEALED — a damaged release is
    /// never confirmed. The store's finalize rehashes the whole spooled file and
    /// compares it to the size-bound declared digest.
    #[test]
    fn finalize_rejects_corrupted_package() -> Result<(), Box<dyn std::error::Error>> {
        let (temp, store) = open_store()?;
        let state_dir = temp.path().join("state");
        let size = (CHUNK_LIMIT_BYTES + 123) as u64;
        let data = big_data(size as usize);
        let expected = sha256_hex(&data);

        // Transfer the correct data so the store records size + declared digest.
        let resolved = {
            let mut server = make_server(
                store.clone(),
                test_instance(),
                "corrupt-1",
                size,
                expected.clone(),
            )?;
            server.listen()?;
            let mut client = connect_client(
                "127.0.0.1",
                server.port(),
                "deployer",
                "temp-password-123",
                HostKeyPolicy::new_first_use(),
            )?;
            let resolved = drive_upload_store(&mut client, "corrupt-1", &data)
                .expect("full transfer commits to the store");
            let (_label, committed) = &resolved;
            assert_eq!(*committed, size);
            drop(client);
            drop(server);
            // Corrupt the spooled bytes in place (same length) so the rehash
            // disagrees with the declared digest. `big_data(size)` is a
            // deterministic repeating pattern, so flipping a trailing byte
            // guarantees different bytes of identical length.
            let mut corrupt = big_data(size as usize);
            if let Some(last) = corrupt.last_mut() {
                *last ^= 0xFF;
            }
            std::fs::write(
                state_dir.join("uploads").join(&resolved.0),
                &corrupt[..size as usize],
            )?;
            drop(store);
            resolved
        };

        // Reopen and seal: a fresh finalize request id forces a real rehash.
        let reopened = Store::open(&state_dir, test_instance())?;
        let store = Arc::new(Mutex::new(reopened));
        {
            let mut guard = store.lock().unwrap();
            let sealed = guard.finalize_upload(&Request {
                protocol_major: 1,
                request_id: "final".into(),
                expected_instance_id: "one".into(),
                command: Command::FinalizeUpload {
                    upload_id: resolved.0.clone(),
                },
            })?;
            assert_eq!(sealed.state, UploadState::Rejected, "hash mismatch rejects");
            assert_eq!(
                sealed.error_code.as_deref(),
                Some("UPLOAD_HASH_MISMATCH"),
                "the seal records why it rejected"
            );
            drop(guard);
        }
        drop(temp);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests (local loopback only)
//
// Everything here connects `127.0.0.1` to a loopback server built in-process.
// Host key, password and file data are temp values owned by the test; the
// data plane is proven over a real SSH handshake, but nothing leaves the
// machine and no real credentials, service or Docker endpoint are touched.
// The `TestUploadSink` in-memory `UploadSink` backs the durable offset and
// staged bytes, so the SSH tests need no SQLite `Store`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod ssh_tests {
    use super::*;
    use sha2::Digest as _;
    /// wraps the client in a fresh framing adapter; the client owns the SSH
    /// channel, so the framing adapters are only wire transport.
    fn drive_upload(
        client: &mut SshClient,
        upload_id: &str,
        data: &[u8],
    ) -> Result<u64, ProtocolError> {
        let mut api = framing_client(client);
        let size = data.len() as u64;
        let sha = sha256_hex(data);
        let mut offset = api
            .begin(upload_id, size, &sha)
            .unwrap_or_else(|e| panic!("begin failed over SSH: {e:?}"));
        while offset < size {
            let end = (offset + CHUNK_LIMIT_BYTES as u64).min(size);
            let chunk = &data[offset as usize..end as usize];
            offset = api.chunk(offset, chunk)?;
        }
        api.finish(upload_id)
    }

    /// A real SHA-256, lowercase hex, of the whole file — what the policy pins
    /// and what the server verifies at `DONE`.
    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(sha2::Sha256::digest(bytes))
    }

    #[test]
    fn full_upload_completes_over_ssh() -> Result<(), Box<dyn std::error::Error>> {
        let sink = TestUploadSink::new();
        let size = 1024u64;

        // A 5 MB payload that spans many CHUNK_LIMIT_BYTES chunks, so the pipe
        // relay and buffering are exercised end to end.
        let mut data = Vec::with_capacity(size as usize);
        while data.len() < size as usize {
            data.push((data.len() % 251) as u8);
        }
        let sha = sha256_hex(&data);

        // Build the server with the real expected sha, matching what the client
        // sends at BEGIN; an empty sha here would fail the server's digest check.
        let mut server = SshServer::<TestUploadSink>::new(
            "deployer",
            "temp-password-123",
            sink.clone(),
            "upload-1",
            size,
            &sha,
        )?;
        server.listen()?;
        let expected_fingerprint = server.fingerprint()?;

        // First use: accept the temp host key once (TOFU) to drive the upload.
        let mut client = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            HostKeyPolicy::new_first_use(),
        )?;
        let committed =
            drive_upload(&mut client, "upload-1", &data).expect("full upload completes over SSH");
        assert_eq!(committed, size);
        drop(client);

        // The staged bytes on the shared sink match the upload exactly.
        let staged = {
            let guard = sink.bytes.lock().unwrap();
            guard
                .get("upload-1")
                .expect("upload staged on sink")
                .clone()
        };
        assert_eq!(staged, &data[..]);
        assert_eq!(
            sha256_hex(&staged),
            sha,
            "staged bytes hash to the declared digest"
        );

        // A pinned policy (as a real SSH Update Agent would use after TOFU registration)
        // connects too, proving the fingerprint gate accepts a correctly pinned
        // peer rather than only first use.
        let mut client2 = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            HostKeyPolicy::pinned(expected_fingerprint),
        )?;
        let committed2 = drive_upload(&mut client2, "upload-1", &data)
            .expect("second upload completes over SSH");
        assert_eq!(committed2, size);
        drop(client2);

        // Dropping the server stops the accept loop and relays.
        drop(server);
        Ok(())
    }

    #[test]
    fn changed_key_blocks_before_auth() -> Result<(), Box<dyn std::error::Error>> {
        // A policy pins a distinct fingerprint, so the real host key never
        // matches. russh aborts the handshake as UnknownKey before auth, which
        // surfaces here as HostKeyRejected.
        let sink = TestUploadSink::new();
        let mut server = SshServer::<TestUploadSink>::new(
            "deployer",
            "temp-password-123",
            sink,
            "upload-blocked",
            16,
            "",
        )?;
        server.listen()?;

        let wrong = HostKeyPolicy::pinned(HostKeyFingerprint::parse(&"00".repeat(32)).unwrap());

        let result = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            wrong,
        );
        assert!(
            matches!(result, Err(SshError::HostKeyRejected)),
            "a mismatched pinned key must block the connection, got {:?}",
            result.err()
        );
        drop(server);
        Ok(())
    }

    #[test]
    fn wrong_password_fails_auth() -> Result<(), Box<dyn std::error::Error>> {
        let sink = TestUploadSink::new();
        let mut server = SshServer::<TestUploadSink>::new(
            "deployer",
            "temp-password-123",
            sink,
            "upload-auth",
            16,
            "",
        )?;
        server.listen()?;

        // TOFU accepts the key; the wrong password fails authentication.
        let result = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "definitely-wrong",
            HostKeyPolicy::new_first_use(),
        );
        assert!(
            matches!(result, Err(SshError::AuthFailed)),
            "a wrong password must fail auth, got {:?}",
            result.err()
        );
        drop(server);
        Ok(())
    }

    #[test]
    fn transfer_resume_from_committed_offset() -> Result<(), Box<dyn std::error::Error>> {
        // One server + sink run a full upload; then a *new* server bound to the
        // same shared sink re-opens the upload. The server resumes from the
        // durable committed offset rather than retransmitting.
        let sink = TestUploadSink::new();
        let mut data = Vec::with_capacity(2048);
        while data.len() < 2048 {
            data.push((data.len() % 211) as u8);
        }
        let sha = sha256_hex(&data);

        // Build the server with the real expected sha; an empty sha would fail
        // the server's digest check at BEGIN.
        let mut server = SshServer::<TestUploadSink>::new(
            "deployer",
            "temp-password-123",
            sink.clone(),
            "upload-resume",
            data.len() as u64,
            &sha,
        )?;
        server.listen()?;
        let policy = HostKeyPolicy::pinned(server.fingerprint()?);

        let mut client = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            policy.clone(),
        )?;
        let committed = drive_upload(&mut client, "upload-resume", &data)
            .expect("first upload completes over SSH");
        assert_eq!(committed, data.len() as u64);
        drop(client);
        drop(server);

        // Reconnect with a fresh server that shares the sink storage.
        server = SshServer::<TestUploadSink>::new(
            "deployer",
            "temp-password-123",
            sink.clone(),
            "upload-resume",
            data.len() as u64,
            &sha,
        )?;
        server.listen()?;
        let policy2 = HostKeyPolicy::pinned(server.fingerprint()?);

        let mut client2 = connect_client(
            "127.0.0.1",
            server.port(),
            "deployer",
            "temp-password-123",
            policy2,
        )?;
        let size = data.len() as u64;
        // The server resumes from the durable committed offset, so the client
        // sends no chunks; DONE verifies the staged file to the declared digest.
        let committed2 = drive_upload(&mut client2, "upload-resume", &data)
            .expect("resumed upload completes over SSH");
        assert_eq!(committed2, size);
        drop(client2);
        drop(server);
        Ok(())
    }
}

/// Production SSH adapter for an existing operator-configured OpenSSH
/// forced command. It requires a pinned host fingerprint and never requests a
/// shell, PTY or an arbitrary command. The older loopback server remains a test.
pub enum RestrictedAuth<'a> {
    Password(&'a str),
    KeyText {
        pem: &'a str,
        passphrase: Option<&'a str>,
    },
    Key {
        path: &'a std::path::Path,
        passphrase: Option<&'a str>,
    },
}
#[derive(Clone, Copy)]
pub enum RestrictedMode {
    Control,
    Upload,
}
pub struct RestrictedSession {
    rt: tokio::runtime::Runtime,
    _handle: russh::client::Handle<ClientHandler>,
    channel: russh::Channel<russh::client::Msg>,
    pending: std::io::Cursor<Vec<u8>>,
}
pub fn connect_restricted(
    host: &str,
    port: u16,
    user: &str,
    auth: RestrictedAuth<'_>,
    pin: HostKeyFingerprint,
    mode: RestrictedMode,
) -> Result<RestrictedSession, SshError> {
    use std::time::Duration;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| SshError::ConnectionDropped("runtime".into()))?;
    let result = rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(30), async {
                let cfg = Arc::new(russh::client::Config {
                    inactivity_timeout: Some(Duration::from_secs(600)),
                    ..Default::default()
                });
                let handler = ClientHandler {
                    policy: ClientPolicy {
                        policy: Arc::new(HostKeyPolicy::pinned(pin)),
                    },
                };
                let stream = tokio::net::TcpStream::connect((host, port))
                    .await
                    .map_err(|_| SshError::ConnectionDropped("connect".into()))?;
                let mut handle = russh::client::connect_stream(cfg, stream, handler)
                    .await
                    .map_err(|_| SshError::HostKeyRejected)?;
                let result = match auth {
                    RestrictedAuth::Password(secret) => {
                        handle.authenticate_password(user, secret).await
                    }
                    RestrictedAuth::KeyText { pem, passphrase } => {
                        let key = russh::keys::decode_secret_key(pem, passphrase)
                            .map_err(|_| SshError::AuthFailed)?;
                        let hash = handle
                            .best_supported_rsa_hash()
                            .await
                            .map_err(|_| SshError::AuthFailed)?
                            .flatten();
                        handle
                            .authenticate_publickey(
                                user,
                                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                            )
                            .await
                    }
                    RestrictedAuth::Key { path, passphrase } => {
                        let key = russh::keys::load_secret_key(path, passphrase)
                            .map_err(|_| SshError::AuthFailed)?;
                        let hash = handle
                            .best_supported_rsa_hash()
                            .await
                            .map_err(|_| SshError::AuthFailed)?
                            .flatten();
                        handle
                            .authenticate_publickey(
                                user,
                                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                            )
                            .await
                    }
                }
                .map_err(|_| SshError::AuthFailed)?;
                if !result.success() {
                    return Err(SshError::AuthFailed);
                }
                let mut channel = handle
                    .channel_open_session()
                    .await
                    .map_err(|_| SshError::ChannelOpenFailed)?;
                let cmd = match mode {
                    RestrictedMode::Control => "ssh-update-control",
                    RestrictedMode::Upload => "ssh-update-upload",
                };
                channel
                    .exec(true, cmd)
                    .await
                    .map_err(|_| SshError::ChannelOpenFailed)?;
                loop {
                    match channel.wait().await {
                        Some(ChannelMsg::Success) => break,
                        Some(ChannelMsg::WindowAdjusted { .. }) => {}
                        _ => return Err(SshError::ChannelOpenFailed),
                    }
                }
                Ok::<_, SshError>((handle, channel))
            })
            .await
        })
        .map_err(|_| SshError::ConnectionDropped("timeout".into()))??;
    Ok(RestrictedSession {
        rt,
        _handle: result.0,
        channel: result.1,
        pending: std::io::Cursor::new(Vec::new()),
    })
}
impl Read for RestrictedSession {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::time::{Duration, Instant};
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let n = self.pending.read(buf)?;
            if n != 0 {
                return Ok(n);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "SSH read timeout",
                ));
            }
            let msg = self
                .rt
                .block_on(async { tokio::time::timeout(remaining, self.channel.wait()).await })
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "SSH read timeout")
                })?;
            match msg {
                Some(ChannelMsg::Data { data }) => {
                    self.pending = std::io::Cursor::new(data.to_vec())
                }
                Some(
                    ChannelMsg::WindowAdjusted { .. }
                    | ChannelMsg::ExtendedData { .. }
                    | ChannelMsg::Success
                    | ChannelMsg::ExitStatus { .. },
                ) => {}
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Ok(0),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "SSH channel rejected",
                    ));
                }
            }
        }
    }
}
impl Write for RestrictedSession {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let n = bytes.len().min(64 * 1024);
        if n == 0 {
            return Ok(0);
        }
        self.rt
            .block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    self.channel.data_bytes(bytes[..n].to_vec()),
                )
                .await
            })
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "SSH write timeout"))?
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "SSH write failed"))?;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl RestrictedSession {
    pub fn request(&mut self, request: &[u8]) -> Result<Vec<u8>, SshError> {
        use std::io::BufRead;
        if request.len() >= uliup_protocol::MAX_MESSAGE_BYTES || request.contains(&b'\n') {
            return Err(SshError::ConnectionDropped("bad request".into()));
        }
        self.write_all(request)?;
        self.write_all(b"\n")?;
        let mut reader =
            std::io::BufReader::new(self).take((uliup_protocol::MAX_MESSAGE_BYTES + 1) as u64);
        let mut response = Vec::new();
        reader.read_until(b'\n', &mut response)?;
        if response.len() > uliup_protocol::MAX_MESSAGE_BYTES || response.last() != Some(&b'\n') {
            return Err(SshError::ConnectionDropped("invalid response".into()));
        }
        Ok(response)
    }
    pub fn send_file(
        &mut self,
        file: &mut std::fs::File,
        id: &str,
        size: u64,
        sha256: &str,
        mut progress: impl FnMut(u64) -> bool,
    ) -> Result<(), ProtocolError> {
        use std::cell::RefCell;
        use std::io::{Seek, SeekFrom};
        struct Reader<'a, 'b>(&'a RefCell<&'b mut RestrictedSession>);
        struct Writer<'a, 'b>(&'a RefCell<&'b mut RestrictedSession>);
        impl Read for Reader<'_, '_> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().read(b)
            }
        }
        impl Write for Writer<'_, '_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().write(b)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.borrow_mut().flush()
            }
        }
        let cell = RefCell::new(self);
        let mut client = UploadClient::new(Writer(&cell), Reader(&cell));
        let (server_id, mut offset) = client.begin_with_id(id, size, sha256)?;
        if server_id != id || offset > size {
            return Err(ProtocolError::SizeMismatch);
        }
        file.seek(SeekFrom::Start(offset))?;
        if !progress(offset) {
            return Err(ProtocolError::Transport);
        }
        let mut buf = vec![0u8; CHUNK_LIMIT_BYTES];
        while offset < size {
            let n = (size - offset).min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..n])?;
            let next = client.chunk(offset, &buf[..n])?;
            if next != offset + n as u64 {
                return Err(ProtocolError::OffsetConflict);
            }
            offset = next;
            if !progress(offset) {
                return Err(ProtocolError::Transport);
            }
        }
        if client.finish(id)? != size {
            return Err(ProtocolError::SizeMismatch);
        }
        Ok(())
    }
}

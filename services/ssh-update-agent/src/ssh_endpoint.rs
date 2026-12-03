//! Restricted OpenSSH forced-command endpoint, with no shell dispatch or new
//! network listener. Every data mutation uses the existing Store and barrier.
use crate::{Error, Result, agent::Agent, config::Config, require};
use std::{
    io::{BufRead, Read, Write},
    os::unix::fs::MetadataExt,
};
use uliup_state::UploadState;
use uliup_transport::{ProtocolError, RegisteredUpload};
fn selected(config: &Config) -> Result<()> {
    let prefix = config
        .agent_home
        .parent()
        .ok_or(Error("SSH_LAYOUT_INVALID"))?;
    require(
        config.agent_home.file_name().and_then(|v| v.to_str()) == Some("var"),
        "SSH_INSTALLED_LAYOUT_REQUIRED",
    )?;
    crate::privileged::directory(prefix)?;
    let current = std::fs::symlink_metadata(prefix.join("current"))?;
    require(
        current.file_type().is_symlink() && current.uid() == 0,
        "SSH_SELECTION_UNSAFE",
    )?;
    let target = std::fs::read_link(prefix.join("current"))?;
    let version = target
        .to_str()
        .and_then(|s| s.strip_prefix("versions/"))
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(Error("SSH_SELECTION_UNSAFE"))?;
    let bin = crate::privileged::directory(&prefix.join("versions").join(version).join("bin"))?;
    let expected =
        crate::privileged::open_regular(&bin, "uli-ups", 0, 256 * 1024 * 1024)?.metadata()?;
    let running = std::fs::metadata("/proc/self/exe")?;
    require(
        running.dev() == expected.dev() && running.ino() == expected.ino(),
        "SSH_AGENT_CHANGED_RECONNECT",
    )
}
struct Registered {
    config: Config,
}
impl Registered {
    fn agent(&self) -> Result<Agent> {
        selected(&self.config)?;
        let agent = Agent::open(self.config.clone())?;
        // Acquire the lease before the second identity check: bootstrap cannot
        // move the active binary while this Store mutation is acknowledged.
        selected(&self.config)?;
        crate::maintenance::mutation_allowed(&self.config)?;
        Ok(agent)
    }
}
fn map(error: Error) -> ProtocolError {
    match error.0 {
        "UPLOAD_OFFSET_CONFLICT" => ProtocolError::OffsetConflict,
        "UPLOAD_SIZE_MISMATCH" | "UPLOAD_HASH_MISMATCH" => ProtocolError::SizeMismatch,
        "UPLOAD_CHUNK_INVALID" => ProtocolError::ChunkTooLarge,
        _ => ProtocolError::Transport,
    }
}
impl RegisteredUpload for Registered {
    fn begin(&mut self, id: &str, size: u64, sha: &str) -> std::result::Result<u64, ProtocolError> {
        let agent = self.agent().map_err(map)?;
        let upload = agent
            .store
            .upload(id)
            .map_err(|_| ProtocolError::Transport)?;
        if upload.size != size
            || upload.package_sha256 != sha
            || !matches!(upload.state, UploadState::Receiving | UploadState::Sealed)
        {
            return Err(ProtocolError::SizeMismatch);
        }
        Ok(upload.committed_offset)
    }
    fn chunk(
        &mut self,
        id: &str,
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<u64, ProtocolError> {
        self.agent()
            .map_err(map)?
            .append_upload(id, offset, data)
            .map_err(map)
    }
    fn finish(&mut self, id: &str) -> std::result::Result<u64, ProtocolError> {
        let agent = self.agent().map_err(map)?;
        let upload = agent
            .store
            .upload(id)
            .map_err(|_| ProtocolError::Transport)?;
        if upload.committed_offset != upload.size
            || !matches!(upload.state, UploadState::Receiving | UploadState::Sealed)
        {
            return Err(ProtocolError::SizeMismatch);
        }
        Ok(upload.committed_offset)
    }
}
pub fn serve(config: Config) -> Result<()> {
    selected(&config)?;
    match std::env::var("SSH_ORIGINAL_COMMAND").as_deref() {
        Ok("ssh-update-control") => {
            let mut input = std::io::BufReader::new(std::io::stdin().lock())
                .take((uliup_protocol::MAX_MESSAGE_BYTES + 1) as u64);
            let mut bytes = Vec::new();
            input.read_until(b'\n', &mut bytes)?;
            require(
                bytes.len() <= uliup_protocol::MAX_MESSAGE_BYTES && bytes.last() == Some(&b'\n'),
                "SSH_REQUEST_INVALID",
            )?;
            let response = crate::control::request(&config, &bytes)?;
            let mut stdout = std::io::stdout().lock();
            serde_json::to_writer(&mut stdout, &response)
                .map_err(|_| Error("AGENT_RESPONSE_INVALID"))?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
            Ok(())
        }
        Ok("ssh-update-upload") => {
            let mut backend = Registered { config };
            uliup_transport::serve_registered_upload(
                std::io::stdin().lock(),
                std::io::stdout().lock(),
                &mut backend,
            )
            .map_err(|_| Error("SSH_UPLOAD_REJECTED"))
        }
        _ => Err(Error("SSH_COMMAND_FORBIDDEN")),
    }
}

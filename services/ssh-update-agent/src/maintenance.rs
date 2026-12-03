//! Installer-owned maintenance barrier. Different runtime UIDs cannot alter it.
//! Legacy, non-installed layouts retain their existing behavior.
use crate::{Error, Result, config::Config, privileged, require};
use rustix::fs::{self as fs, FlockOperation, Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub schema_version: u16,
    pub maintenance: bool,
    pub allowed_binary_sha: Option<String>,
    #[serde(default)]
    pub allow_ready: bool,
}
impl Status {
    pub fn idle() -> Self {
        Self {
            schema_version: 1,
            maintenance: false,
            allowed_binary_sha: None,
            allow_ready: true,
        }
    }
    fn validate(&self) -> Result<()> {
        require(self.schema_version == 1, "MAINTENANCE_SCHEMA_UNSUPPORTED")?;
        require(
            !self.maintenance
                || self.allowed_binary_sha.as_ref().is_some_and(|v| {
                    v.len() == 64
                        && v.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }),
            "MAINTENANCE_STATUS_INVALID",
        )
    }
}
fn prefix(config: &Config) -> Result<Option<PathBuf>> {
    if config.agent_home.file_name().and_then(|s| s.to_str()) != Some("var") {
        return Ok(None);
    }
    let root = config
        .agent_home
        .parent()
        .ok_or(Error("MAINTENANCE_LAYOUT_INVALID"))?;
    match std::fs::symlink_metadata(root.join("maintenance.lock")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(Some(root.into())),
    }
}
pub(crate) fn status(root: &Path) -> Result<Status> {
    let bytes = privileged::read_root(&root.join("bootstrap-status.json"), 8192)?;
    let value: Status =
        serde_json::from_slice(&bytes).map_err(|_| Error("MAINTENANCE_STATUS_INVALID"))?;
    value.validate()?;
    Ok(value)
}
fn lock_file(root: &Path, write: bool) -> Result<File> {
    let dir = privileged::directory(root)?;
    let access = if write { OFlags::RDWR } else { OFlags::RDONLY };
    let file: File = fs::openat2(
        &dir,
        "maintenance.lock",
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )?
    .into();
    let m = file.metadata()?;
    require(
        m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o7777 == 0o640,
        "MAINTENANCE_LOCK_UNSAFE",
    )?;
    Ok(file)
}
fn current_sha() -> Result<String> {
    let path = std::env::current_exe()?;
    let file = File::open(path)?;
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.uid() == 0
            && m.nlink() == 1
            && m.mode() & 0o7022 == 0
            && m.len() <= 256 * 1024 * 1024,
        "MAINTENANCE_EXECUTABLE_UNSAFE",
    )?;
    let mut hash = Sha256::new();
    let mut input = file.take(256 * 1024 * 1024 + 1);
    let mut buffer = [0u8; 65536];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}
/// Held for the Store lifetime. During a root-authorized readonly startup the
/// helper owns the exclusive barrier; only its selected executable may start.
pub(crate) fn enter(config: &Config, daemon: bool) -> Result<Option<File>> {
    let Some(root) = prefix(config)? else {
        return Ok(None);
    };
    let before = status(&root)?;
    if before.maintenance {
        require(daemon, "AGENT_MAINTENANCE")?;
        require(
            before.allowed_binary_sha.as_deref() == Some(current_sha()?.as_str()),
            "MAINTENANCE_EXECUTABLE_MISMATCH",
        )?;
        return Ok(None);
    }
    let file = lock_file(&root, false)?;
    fs::flock(&file, FlockOperation::NonBlockingLockShared)
        .map_err(|_| Error("AGENT_MAINTENANCE"))?;
    require(!status(&root)?.maintenance, "AGENT_MAINTENANCE")?;
    Ok(Some(file))
}
pub(crate) fn mutation_allowed(config: &Config) -> Result<()> {
    if let Some(root) = prefix(config)? {
        require(!status(&root)?.maintenance, "AGENT_MAINTENANCE")?;
    }
    Ok(())
}
pub(crate) fn exclusive(root: &Path) -> Result<File> {
    require(
        rustix::process::geteuid().as_raw() == 0,
        "HOST_ROOT_REQUIRED",
    )?;
    let file = lock_file(root, true)?;
    fs::flock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error("MAINTENANCE_BUSY"))?;
    Ok(file)
}
pub(crate) fn publish(root: &Path, value: &Status) -> Result<()> {
    value.validate()?;
    let dir = privileged::directory(root)?;
    let bytes = serde_json::to_vec(value).map_err(|_| Error("MAINTENANCE_STATUS_INVALID"))?;
    privileged::atomic_root(&dir, "bootstrap-status.json", &bytes, 0o644)
}

pub(crate) fn ready_allowed(config: &Config) -> Result<bool> {
    if let Some(root) = prefix(config)? {
        let value = status(&root)?;
        return Ok(!value.maintenance || value.allow_ready);
    }
    Ok(true)
}

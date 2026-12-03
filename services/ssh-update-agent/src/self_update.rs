//! Authorized maintenance request, reusing the existing sealed upload.
//! This does not add an upload receiver or a second release catalog.
use crate::{
    Error, Result,
    agent::Agent,
    agent_image::{self, ImageTrust},
    bootstrap::Request,
    config::{Config, directory},
    identifier, privileged, require,
};
use rustix::fs::{self as fs, FlockOperation, Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPolicy {
    pub policy_version: u16,
    pub instance_id: String,
    pub prefix: PathBuf,
    pub agent_uid: u32,
    pub bootstrap_unit: String,
    pub official_public_key_hex: String,
    pub minimum_sequence: u64,
}
fn path(config: &Config) -> Result<PathBuf> {
    require(
        config.agent_home.file_name().and_then(|s| s.to_str()) == Some("var"),
        "SELF_UPDATE_INSTALL_REQUIRED",
    )?;
    Ok(config
        .agent_home
        .parent()
        .ok_or(Error("SELF_UPDATE_INSTALL_REQUIRED"))?
        .join("policies/self-update.json"))
}
/// The policy is provisioned by the instance installer, never by a package.
pub(crate) fn supported(config: &Config) -> Result<bool> {
    let Ok(p) = path(config) else {
        return Ok(false);
    };
    match std::fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Return the current durable request and the root-authenticated matching
/// result, not a speculative status inferred from an SSH reconnect.
pub(crate) fn status(config: &Config) -> Result<Option<serde_json::Value>> {
    if !supported(config)? {
        return Ok(None);
    }
    let root = directory(&config.agent_home, true)?;
    let request: Request =
        match fs::statat(&root, "self-update.json", fs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => serde_json::from_slice(&privileged::read_at(
                &root,
                "self-update.json",
                rustix::process::geteuid().as_raw(),
                8192,
            )?)
            .map_err(|_| Error("SELF_UPDATE_REQUEST_INVALID"))?,
        };
    require(
        request.instance_id == config.instance_id && identifier(&request.request_id),
        "SELF_UPDATE_REQUEST_INVALID",
    )?;
    let result_path = config
        .agent_home
        .parent()
        .ok_or(Error("SELF_UPDATE_INSTALL_REQUIRED"))?
        .join("bootstrap-result.json");
    let mut value =
        serde_json::json!({"request_id":request.request_id,"phase":"REQUESTED","completed":false});
    match std::fs::symlink_metadata(&result_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
        Ok(_) => {
            let result: serde_json::Value =
                serde_json::from_slice(&privileged::read_root(&result_path, 8192)?)
                    .map_err(|_| Error("SELF_UPDATE_RESULT_INVALID"))?;
            require(
                result["instance_id"] == config.instance_id,
                "SELF_UPDATE_RESULT_INVALID",
            )?;
            if result["request_id"] == request.request_id {
                value = result;
                value["completed"] = serde_json::json!(value["phase"] == "DONE");
            }
        }
    }
    value["package_sha256"] = serde_json::json!(request.package_sha256);
    Ok(Some(value))
}

pub(crate) fn require_project_idle(config: &Config) -> Result<()> {
    if let Some(result) = status(config)? {
        require(
            matches!(
                result["phase"].as_str(),
                Some("DONE" | "ROLLED_BACK" | "REJECTED")
            ),
            "SELF_UPDATE_PENDING",
        )?;
    }
    Ok(())
}
pub fn request(config: Config, upload_id: &str, request_id: &str) -> Result<serde_json::Value> {
    require(
        identifier(upload_id) && identifier(request_id),
        "SELF_UPDATE_REQUEST_INVALID",
    )?;
    crate::maintenance::mutation_allowed(&config)?;
    let control: ControlPolicy =
        serde_json::from_slice(&privileged::read_root(&path(&config)?, 8192)?)
            .map_err(|_| Error("SELF_UPDATE_POLICY_INVALID"))?;
    require(
        control.policy_version == 1
            && control.instance_id == config.instance_id
            && control.prefix.join("var") == config.agent_home
            && control.agent_uid == rustix::process::geteuid().as_raw()
            && control.bootstrap_unit
                == format!("uliups-{}-bootstrap.service", control.instance_id),
        "SELF_UPDATE_POLICY_INVALID",
    )?;
    let root = directory(&config.agent_home, true)?;
    let flags = ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV;
    let lock: File = fs::openat2(
        &root,
        ".self-update.lock",
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        flags,
    )?
    .into();
    let lm = lock.metadata()?;
    require(
        lm.is_file()
            && lm.uid() == control.agent_uid
            && lm.nlink() == 1
            && lm.mode() & 0o7777 == 0o600,
        "SELF_UPDATE_LOCK_UNSAFE",
    )?;
    fs::flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error("SELF_UPDATE_REQUEST_BUSY"))?;
    let agent = Agent::open(config.clone())?;
    require(
        agent.store.pending_job()?.is_none(),
        "SELF_UPDATE_PROJECT_JOB_PENDING",
    )?;
    let mut file = agent.store.open_sealed_upload(upload_id)?;
    let mut sha = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        sha.update(&buffer[..n]);
    }
    let package_sha256 = hex::encode(sha.finalize());
    file.seek(SeekFrom::Start(0))?;
    let image = agent_image::verify(
        file,
        &ImageTrust {
            official_public_key_hex: control.official_public_key_hex.clone(),
            minimum_sequence: control.minimum_sequence,
        },
    )?;
    let request = Request {
        schema_version: 1,
        instance_id: config.instance_id.clone(),
        request_id: request_id.into(),
        upload_id: upload_id.into(),
        package_sha256,
    };
    let mut retry = false;
    match fs::statat(&root, "self-update.json", fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => {
            require(
                fs::FileType::from_raw_mode(s.st_mode) == fs::FileType::RegularFile
                    && s.st_uid == control.agent_uid
                    && s.st_nlink == 1
                    && s.st_mode & 0o7777 == 0o600,
                "SELF_UPDATE_REQUEST_UNSAFE",
            )?;
            let bytes = privileged::read_at(&root, "self-update.json", control.agent_uid, 8192)?;
            let old: Request =
                serde_json::from_slice(&bytes).map_err(|_| Error("SELF_UPDATE_REQUEST_INVALID"))?;
            if old.request_id == request.request_id {
                retry = true;
                require(
                    old.upload_id == request.upload_id
                        && old.package_sha256 == request.package_sha256,
                    "SELF_UPDATE_REQUEST_CONFLICT",
                )?;
                if let Some(result) = status(&config)?
                    && matches!(
                        result["phase"].as_str(),
                        Some("DONE" | "ROLLED_BACK" | "REJECTED" | "NEEDS_OPERATOR")
                    )
                {
                    return Ok(result);
                }
            } else {
                let result: serde_json::Value = serde_json::from_slice(&privileged::read_root(
                    &control.prefix.join("bootstrap-result.json"),
                    8192,
                )?)
                .map_err(|_| Error("SELF_UPDATE_RESULT_INVALID"))?;
                require(
                    result["request_id"] == old.request_id
                        && matches!(
                            result["phase"].as_str(),
                            Some("DONE" | "ROLLED_BACK" | "REJECTED")
                        ),
                    "SELF_UPDATE_PREVIOUS_REQUEST_PENDING",
                )?;
            }
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    // A retry must never interrupt the independent recovery helper. Keep the
    // existing narrow polkit permission for restart; invoke it only when idle.
    let state = privileged::capture(
        std::path::Path::new("/usr/bin/systemctl"),
        &[
            "--system",
            "show",
            "--property=ActiveState",
            "--value",
            &control.bootstrap_unit,
        ],
        Duration::from_secs(5),
        None,
    )?;
    let idle = matches!(
        std::str::from_utf8(&state)
            .map_err(|_| Error("SELF_UPDATE_UNIT_INVALID"))?
            .trim(),
        "inactive" | "failed"
    );
    if !idle {
        require(retry, "SELF_UPDATE_REQUEST_BUSY")?;
        return Ok(
            serde_json::json!({"code":"SELF_UPDATE_REQUESTED","request_id":request_id,"agent_version":image.version(),"completed":false}),
        );
    }
    let bytes = serde_json::to_vec(&request).map_err(|_| Error("SELF_UPDATE_REQUEST_INVALID"))?;
    let name = privileged::random_name(".update-")?;
    let mut temporary: File = fs::openat2(
        &root,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        flags,
    )?
    .into();
    temporary.write_all(&bytes)?;
    temporary.sync_all()?;
    root.sync_all()?;
    fs::renameat(&root, name.as_str(), &root, "self-update.json")?;
    root.sync_all()?;
    // Fixed root-owned policy selects the helper; no package supplies a command.
    privileged::capture(
        std::path::Path::new("/usr/bin/systemctl"),
        &[
            "--system",
            "--no-ask-password",
            "--no-block",
            "restart",
            &control.bootstrap_unit,
        ],
        Duration::from_secs(5),
        None,
    )?;
    Ok(
        serde_json::json!({"code":"SELF_UPDATE_REQUESTED","request_id":request_id,
        "agent_version":image.version(),"completed":false}),
    )
}

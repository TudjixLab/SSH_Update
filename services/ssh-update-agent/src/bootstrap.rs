//! Independent per-project official-agent maintenance and rollback.
//! The helper is a separate root-owned executable copy, never replaced by an app
//! release. It accepts only a retained upload ID and re-verifies an official ULI4.
use crate::{
    Error, Result,
    agent_image::{self, ImageTrust},
    identifier, maintenance, privileged as host, require, state_checkpoint,
};
use rustix::fs::{self as fs, Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_IMAGE: u64 = 256 * 1024 * 1024;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy_version: u16,
    pub instance_id: String,
    pub prefix: PathBuf,
    pub agent_uid: u32,
    pub agent_gid: u32,
    pub application_uid: u32,
    pub builder_uid: u32,
    pub agent_unit: String,
    pub application_unit: String,
    pub build_unit: String,
    pub official_public_key_hex: String,
    pub minimum_sequence: u64,
    pub startup_timeout_ms: u32,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: u16,
    pub instance_id: String,
    pub request_id: String,
    pub upload_id: String,
    pub package_sha256: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Phase {
    Verified,
    Stopping,
    Checkpointed,
    Selecting,
    Starting,
    Accepted,
    Committed,
    Done,
    Recovering,
    Restored,
    RolledBack,
    NeedsOperator,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Decision {
    None,
    New,
    Old,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema_version: u16,
    instance_id: String,
    policy_sha256: String,
    request: Request,
    phase: Phase,
    decision: Decision,
    old_selection: String,
    old_version: String,
    new_sha256: String,
    new_version: String,
    sequence: u64,
    max_seen: u64,
    committed_floor: u64,
    app_was_active: bool,
    checkpoint_name: String,
    checkpoint_sha256: Option<String>,
    error_code: Option<String>,
}
#[derive(Clone, Debug)]
struct Unit {
    state: String,
    pid: u32,
    invocation: String,
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn unit_name(s: &str) -> bool {
    s.len() <= 255
        && s.ends_with(".service")
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.@".contains(&c))
}
impl Policy {
    fn validate(&self) -> Result<()> {
        require(
            self.policy_version == 1
                && identifier(&self.instance_id)
                && self.prefix.is_absolute()
                && self.prefix.file_name().and_then(|p| p.to_str()) == Some("UliUpS")
                && self.agent_uid != 0
                && self.agent_gid != 0
                && self.application_uid != 0
                && self.agent_uid != self.application_uid
                && self.builder_uid != 0
                && self.builder_uid != self.agent_uid
                && self.builder_uid != self.application_uid
                && unit_name(&self.build_unit)
                && self.build_unit != self.agent_unit
                && self.build_unit != self.application_unit
                && unit_name(&self.agent_unit)
                && unit_name(&self.application_unit)
                && self.agent_unit != self.application_unit
                && (500..=60000).contains(&self.startup_timeout_ms)
                && (1..=uli4::MAX_JSON_INTEGER).contains(&self.minimum_sequence),
            "BOOTSTRAP_POLICY_INVALID",
        )?;
        let key = hex::decode(&self.official_public_key_hex)
            .map_err(|_| Error("BOOTSTRAP_KEY_INVALID"))?;
        let bytes: [u8; 32] = key.try_into().map_err(|_| Error("BOOTSTRAP_KEY_INVALID"))?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| Error("BOOTSTRAP_KEY_INVALID"))?;
        require(!key.is_weak(), "BOOTSTRAP_KEY_INVALID")
    }
    fn digest(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(
            serde_json::to_vec(self).map_err(|_| Error("BOOTSTRAP_POLICY_INVALID"))?,
        )))
    }
    fn config(&self) -> PathBuf {
        self.prefix.join("var/agent.json")
    }
    fn version_binary(&self, selection: &str) -> Result<PathBuf> {
        require(
            selection.strip_prefix("versions/").is_some_and(digest),
            "BOOTSTRAP_SELECTION_INVALID",
        )?;
        Ok(self.prefix.join(selection).join("bin/uli-ups"))
    }
    fn load(path: &Path) -> Result<Self> {
        let value: Self = serde_json::from_slice(&host::read_root(path, 8192)?)
            .map_err(|_| Error("BOOTSTRAP_POLICY_INVALID"))?;
        value.validate()?;
        host::directory(&value.prefix)?;
        require(
            path == value.prefix.join("bootstrap/policy.json"),
            "BOOTSTRAP_POLICY_PATH_INVALID",
        )?;
        Ok(value)
    }
}
fn hash(mut file: File, limit: u64) -> Result<String> {
    require(file.metadata()?.len() <= limit, "BOOTSTRAP_FILE_TOO_LARGE")?;
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut bytes = [0u8; 65536];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        require(total <= limit, "BOOTSTRAP_FILE_TOO_LARGE")?;
        h.update(&bytes[..n]);
    }
    Ok(hex::encode(h.finalize()))
}
fn unit(name: &str, expected_uid: u32) -> Result<Unit> {
    let text = String::from_utf8(host::systemctl(&[
        "show",
        name,
        "--property=ActiveState,MainPID,InvocationID,User",
    ])?)
    .map_err(|_| Error("BOOTSTRAP_UNIT_INVALID"))?;
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (k, v) = line
            .split_once('=')
            .ok_or(Error("BOOTSTRAP_UNIT_INVALID"))?;
        require(
            ["ActiveState", "MainPID", "InvocationID", "User"].contains(&k)
                && fields.insert(k, v).is_none(),
            "BOOTSTRAP_UNIT_INVALID",
        )?;
    }
    require(
        fields.len() == 4 && crate::systemd::configured_uid(fields["User"])? == expected_uid,
        "BOOTSTRAP_UNIT_IDENTITY_MISMATCH",
    )?;
    Ok(Unit {
        state: fields["ActiveState"].into(),
        pid: fields["MainPID"]
            .parse()
            .map_err(|_| Error("BOOTSTRAP_UNIT_INVALID"))?,
        invocation: fields["InvocationID"].into(),
    })
}
fn stop(name: &str, uid: u32, timeout: Duration) -> Result<()> {
    unit(name, uid)?;
    host::systemctl(&["--no-block", "stop", name])?;
    let deadline = Instant::now() + timeout;
    loop {
        let v = unit(name, uid)?;
        if matches!(v.state.as_str(), "inactive" | "failed") && v.pid == 0 {
            return Ok(());
        }
        require(Instant::now() < deadline, "BOOTSTRAP_STOP_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn start(name: &str, uid: u32) -> Result<()> {
    let v = unit(name, uid)?;
    require(
        matches!(v.state.as_str(), "inactive" | "failed"),
        "BOOTSTRAP_START_REQUIRES_STOPPED",
    )?;
    host::systemctl(&["--no-block", "restart", name])?;
    Ok(())
}
fn current(root: &File) -> Result<String> {
    let s = fs::statat(root, "current", fs::AtFlags::SYMLINK_NOFOLLOW)?;
    require(
        fs::FileType::from_raw_mode(s.st_mode) == fs::FileType::Symlink && s.st_uid == 0,
        "BOOTSTRAP_SELECTION_UNSAFE",
    )?;
    let value = fs::readlinkat(root, "current", Vec::new())?;
    let value = value
        .to_str()
        .map_err(|_| Error("BOOTSTRAP_SELECTION_INVALID"))?;
    require(
        value.strip_prefix("versions/").is_some_and(digest),
        "BOOTSTRAP_SELECTION_INVALID",
    )?;
    Ok(value.into())
}
fn select(root: &File, value: &str) -> Result<()> {
    require(
        value.strip_prefix("versions/").is_some_and(digest),
        "BOOTSTRAP_SELECTION_INVALID",
    )?;
    // Referenced version and its publication must be durable before the selection.
    let versions = host::child(root, "versions")?;
    host::owned(&versions, 0, 0, 0o755)?;
    let id = value
        .strip_prefix("versions/")
        .ok_or(Error("BOOTSTRAP_SELECTION_INVALID"))?;
    let version = host::child(&versions, id)?;
    host::owned(&version, 0, 0, 0o755)?;
    let bin = host::child(&version, "bin")?;
    host::owned(&bin, 0, 0, 0o755)?;
    require(
        hash(
            host::open_regular(&bin, "uli-ups", 0, MAX_IMAGE)?,
            MAX_IMAGE,
        )? == id,
        "BOOTSTRAP_SLOT_CORRUPT",
    )?;
    bin.sync_all()?;
    version.sync_all()?;
    versions.sync_all()?;
    let previous = fs::statat(root, "current", fs::AtFlags::SYMLINK_NOFOLLOW)?;
    require(
        fs::FileType::from_raw_mode(previous.st_mode) == fs::FileType::Symlink
            && previous.st_uid == 0,
        "BOOTSTRAP_SELECTION_UNSAFE",
    )?;
    let temporary = host::random_name(".current-")?;
    fs::symlinkat(value, root, temporary.as_str())?;
    root.sync_all()?;
    fs::renameat(root, temporary.as_str(), root, "current")?;
    root.sync_all()?;
    Ok(())
}
fn save(state: &File, record: &Record) -> Result<()> {
    require(
        record.schema_version == 1 && identifier(&record.request.request_id),
        "BOOTSTRAP_RECORD_INVALID",
    )?;
    let bytes = serde_json::to_vec(record).map_err(|_| Error("BOOTSTRAP_RECORD_INVALID"))?;
    host::atomic_root(state, "current.json", &bytes, 0o600)
}
fn load_record(state: &File) -> Result<Option<Record>> {
    match fs::statat(state, "current.json", fs::AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => {
            let value: Record =
                serde_json::from_slice(&host::read_at(state, "current.json", 0, 16384)?)
                    .map_err(|_| Error("BOOTSTRAP_RECORD_INVALID"))?;
            require(
                value.schema_version == 1
                    && digest(&value.policy_sha256)
                    && identifier(&value.instance_id)
                    && value.request.instance_id == value.instance_id
                    && value.checkpoint_name == format!("checkpoint-{}", value.request.request_id)
                    && identifier(&value.request.request_id)
                    && digest(&value.new_sha256)
                    && value.sequence > 0
                    && value.max_seen >= value.sequence
                    && value.committed_floor <= value.max_seen
                    && value
                        .old_selection
                        .strip_prefix("versions/")
                        .is_some_and(digest)
                    && value.checkpoint_sha256.as_ref().is_none_or(|v| digest(v)),
                "BOOTSTRAP_RECORD_INVALID",
            )?;
            Ok(Some(value))
        }
    }
}
fn publish_result(policy: &Policy, root: &File, record: &Record) -> Result<serde_json::Value> {
    let active = match record.decision {
        Decision::New => Some(&record.new_version),
        Decision::Old => Some(&record.old_version),
        Decision::None => None,
    };
    let result = serde_json::json!({"schema_version":1,"instance_id":policy.instance_id,
        "request_id":record.request.request_id,"phase":record.phase,"active_agent_version":active,
        "attempted_agent_version":record.new_version,"official_sequence":record.sequence,
        "error_code":record.error_code,"site_deployment_completed":false});
    host::atomic_root(
        root,
        "bootstrap-result.json",
        &serde_json::to_vec(&result).map_err(|_| Error("BOOTSTRAP_RECORD_INVALID"))?,
        0o644,
    )?;
    Ok(result)
}
struct Incoming {
    file: File,
    parent: File,
    name: String,
}
impl Drop for Incoming {
    fn drop(&mut self) {
        if let (Ok(ours), Ok(named)) = (
            self.file.metadata(),
            fs::statat(
                &self.parent,
                self.name.as_str(),
                fs::AtFlags::SYMLINK_NOFOLLOW,
            ),
        ) && ours.ino() == named.st_ino
            && ours.dev() == named.st_dev
            && named.st_uid == 0
            && fs::FileType::from_raw_mode(named.st_mode) == fs::FileType::RegularFile
        {
            let _ = fs::unlinkat(&self.parent, self.name.as_str(), fs::AtFlags::empty());
            let _ = self.parent.sync_all();
        }
    }
}
fn prune_incoming(incoming: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    let mut count = 0usize;
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", incoming.as_raw_fd()))? {
        let name = entry?.file_name();
        let name = name
            .to_str()
            .ok_or(Error("BOOTSTRAP_INCOMING_UNEXPECTED"))?;
        require(
            name.strip_prefix(".image-").is_some_and(|v| {
                v.len() == 32
                    && v.bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            }),
            "BOOTSTRAP_INCOMING_UNEXPECTED",
        )?;
        let stat = fs::statat(incoming, name, fs::AtFlags::SYMLINK_NOFOLLOW)?;
        require(
            fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile
                && stat.st_uid == 0
                && stat.st_nlink == 1
                && stat.st_mode & 0o7777 == 0o600,
            "BOOTSTRAP_INCOMING_UNSAFE",
        )?;
        fs::unlinkat(incoming, name, fs::AtFlags::empty())?;
        count += 1;
        require(count <= 128, "BOOTSTRAP_INCOMING_QUOTA")?;
    }
    incoming.sync_all()?;
    Ok(())
}
fn reject_request(
    policy: &Policy,
    root: &File,
    request: &Request,
    error: Error,
) -> Result<serde_json::Value> {
    let result = serde_json::json!({"schema_version":1,"instance_id":policy.instance_id,
        "request_id":request.request_id,"upload_id":request.upload_id,"package_sha256":request.package_sha256,
        "phase":"REJECTED","error_code":error.0,"site_deployment_completed":false});
    host::atomic_root(
        root,
        "bootstrap-result.json",
        &serde_json::to_vec(&result).map_err(|_| Error("BOOTSTRAP_RECORD_INVALID"))?,
        0o644,
    )?;
    Ok(result)
}

fn stage_input(policy: &Policy, request: &Request, incoming: &File) -> Result<Incoming> {
    let root = host::directory(&policy.prefix)?;
    let var = host::child(&root, "var")?;
    host::owned(&var, policy.agent_uid, policy.agent_gid, 0o700)?;
    let state = host::child(&var, "state")?;
    let artifacts = host::child(&state, "artifacts")?;
    host::owned(&artifacts, policy.agent_uid, policy.agent_gid, 0o700)?;
    let name = format!("{}.uli4", request.upload_id);
    let mut source = host::open_regular(&artifacts, &name, policy.agent_uid, MAX_IMAGE)?;
    let temporary = host::random_name(".image-")?;
    let file: File = fs::openat2(
        incoming,
        temporary.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )?
    .into();
    let mut staged = Incoming {
        file,
        parent: incoming.try_clone()?,
        name: temporary,
    };
    let mut sha = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        let n = source.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        require(total <= MAX_IMAGE, "BOOTSTRAP_FILE_TOO_LARGE")?;
        sha.update(&buf[..n]);
        staged.file.write_all(&buf[..n])?;
    }
    require(
        hex::encode(sha.finalize()) == request.package_sha256,
        "BOOTSTRAP_PACKAGE_MISMATCH",
    )?;
    staged.file.sync_all()?;
    incoming.sync_all()?;
    staged.file.seek(SeekFrom::Start(0))?;
    Ok(staged)
}
fn stage_binary(
    policy: &Policy,
    root: &File,
    image: &mut agent_image::VerifiedAgentImage,
) -> Result<String> {
    let versions = host::child(root, "versions")?;
    host::owned(&versions, 0, 0, 0o755)?;
    let sha = image.binary_sha256().to_owned();
    require(digest(&sha), "BOOTSTRAP_IMAGE_INVALID")?;
    match fs::statat(&versions, sha.as_str(), fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            let directory = host::child(&versions, &sha)?;
            host::owned(&directory, 0, 0, 0o755)?;
            let bin = host::child(&directory, "bin")?;
            require(
                hash(
                    host::open_regular(&bin, "uli-ups", 0, MAX_IMAGE)?,
                    MAX_IMAGE,
                )? == sha,
                "BOOTSTRAP_EXISTING_IMAGE_MISMATCH",
            )?;
            bin.sync_all()?;
            directory.sync_all()?;
            versions.sync_all()?;
        }
        Err(rustix::io::Errno::NOENT) => {
            let temporary = host::random_name(".version-")?;
            let directory = host::ensure_child(&versions, &temporary, 0, 0, 0o755)?;
            let bin = host::ensure_child(&directory, "bin", 0, 0, 0o755)?;
            let mut file: File = fs::openat2(
                &bin,
                "uli-ups",
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
                ResolveFlags::BENEATH
                    | ResolveFlags::NO_SYMLINKS
                    | ResolveFlags::NO_MAGICLINKS
                    | ResolveFlags::NO_XDEV,
            )?
            .into();
            image.copy_binary(&mut file)?;
            file.sync_all()?;
            fs::fchmod(&file, Mode::from_raw_mode(0o755))?;
            file.sync_all()?;
            bin.sync_all()?;
            directory.sync_all()?;
            fs::renameat_with(
                &versions,
                temporary.as_str(),
                &versions,
                sha.as_str(),
                fs::RenameFlags::NOREPLACE,
            )?;
            versions.sync_all()?;
        }
        Err(e) => return Err(e.into()),
    }
    let selection = format!("versions/{sha}");
    policy.version_binary(&selection)?;
    // Do not execute a candidate with Agent credentials before the cold checkpoint.
    Ok(selection)
}
fn probe(policy: &Policy, binary: &Path, version: &str, require_active: bool) -> Result<()> {
    let before = unit(&policy.agent_unit, policy.agent_uid)?;
    require(
        before.pid > 0
            && (before.state == "active" || (!require_active && before.state == "activating"))
            && before.invocation.len() == 32,
        "BOOTSTRAP_AGENT_NOT_READY",
    )?;
    let expected = std::fs::metadata(binary)?;
    let actual = std::fs::metadata(format!("/proc/{}/exe", before.pid))?;
    require(
        expected.dev() == actual.dev() && expected.ino() == actual.ino(),
        "BOOTSTRAP_PROCESS_MISMATCH",
    )?;
    let pid = before.pid.to_string();
    let config = policy.config();
    let output = host::capture(
        &policy.prefix.join("bootstrap/bin/uli-ups-bootstrap"),
        &[
            "probe-agent",
            "--config",
            config.to_str().ok_or(Error("BOOTSTRAP_PATH_INVALID"))?,
            "--pid",
            &pid,
        ],
        Duration::from_secs(5),
        Some((policy.agent_uid, policy.agent_gid)),
    )?;
    let response: serde_json::Value =
        serde_json::from_slice(&output).map_err(|_| Error("BOOTSTRAP_AGENT_NOT_READY"))?;
    require(
        response["instance_id"] == policy.instance_id
            && response["body"]["instance_id"] == policy.instance_id
            && response["body"]["agent_version"] == version
            && response["body"]["pending_job"].is_null()
            && response["body"]["type"] == "instance_info",
        "BOOTSTRAP_AGENT_NOT_READY",
    )?;
    let after = unit(&policy.agent_unit, policy.agent_uid)?;
    require(
        before.pid == after.pid && before.invocation == after.invocation,
        "BOOTSTRAP_AGENT_CHANGED",
    )
}
fn wait_agent(policy: &Policy, binary: &Path, version: &str, active: bool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_millis(policy.startup_timeout_ms.into());
    loop {
        if probe(policy, binary, version, active).is_ok() {
            return Ok(());
        }
        require(Instant::now() < deadline, "BOOTSTRAP_AGENT_START_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn maintenance_exclusive(root: &Path) -> Result<File> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match maintenance::exclusive(root) {
            Ok(file) => return Ok(file),
            Err(Error("MAINTENANCE_BUSY")) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(error) => return Err(error),
        }
    }
}
fn marker(policy: &Policy, sha: &str, ready: bool) -> Result<()> {
    maintenance::publish(
        &policy.prefix,
        &maintenance::Status {
            schema_version: 1,
            maintenance: true,
            allowed_binary_sha: Some(sha.into()),
            allow_ready: ready,
        },
    )
}
fn resume_application(policy: &Policy, was_active: bool) -> Result<()> {
    if !was_active {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_millis(policy.startup_timeout_ms.into());
    let mut requested = false;
    loop {
        let observed = unit(&policy.application_unit, policy.application_uid)?;
        if observed.state == "active" && observed.pid > 0 {
            return Ok(());
        }
        // A previous helper may have submitted the start before it was killed.
        // Wait for that invocation; a second restart would interrupt it.
        if !requested && matches!(observed.state.as_str(), "inactive" | "failed") {
            start(&policy.application_unit, policy.application_uid)?;
            requested = true;
        }
        require(
            Instant::now() < deadline,
            "BOOTSTRAP_APPLICATION_START_FAILED",
        )?;
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn finish_decision(policy: &Policy, root: &File, state: &File, record: &mut Record) -> Result<()> {
    let (selection, version, terminal) = match record.decision {
        Decision::New => (
            format!("versions/{}", record.new_sha256),
            record.new_version.clone(),
            Phase::Done,
        ),
        Decision::Old => (
            record.old_selection.clone(),
            record.old_version.clone(),
            Phase::RolledBack,
        ),
        Decision::None => return Err(Error("BOOTSTRAP_DECISION_MISSING")),
    };
    require(
        current(root)? == selection,
        "BOOTSTRAP_FINALIZATION_SELECTION_CONFLICT",
    )?;
    let binary = policy.version_binary(&selection)?;
    let sha = selection
        .strip_prefix("versions/")
        .ok_or(Error("BOOTSTRAP_SELECTION_INVALID"))?;
    require(
        hash(File::open(&binary)?, MAX_IMAGE)? == sha,
        "BOOTSTRAP_SLOT_CORRUPT",
    )?;
    let status = maintenance::status(&policy.prefix)?;
    if !status.maintenance {
        require(record.phase == terminal, "BOOTSTRAP_FINALIZATION_GATE_LOST")?;
        return Ok(());
    }
    require(
        status.allowed_binary_sha.as_deref() == Some(sha),
        "BOOTSTRAP_FINALIZATION_GATE_CONFLICT",
    )?;
    let observed = unit(&policy.agent_unit, policy.agent_uid)?;
    if matches!(observed.state.as_str(), "inactive" | "failed") {
        start(&policy.agent_unit, policy.agent_uid)?;
    } else if probe(policy, &binary, &version, false).is_err() && observed.state == "active" {
        stop(
            &policy.agent_unit,
            policy.agent_uid,
            Duration::from_secs(20),
        )?;
        start(&policy.agent_unit, policy.agent_uid)?;
    }
    wait_agent(policy, &binary, &version, false)?;
    marker(policy, sha, true)?;
    wait_agent(policy, &binary, &version, true)?;
    // Keep mutations gated until both the durable decision and app resumption
    // have completed. Recovery never reapplies an old checkpoint after a decision.
    resume_application(policy, record.app_was_active)?;
    record.phase = terminal;
    save(state, record)?;
    maintenance::publish(&policy.prefix, &maintenance::Status::idle())?;
    Ok(())
}
fn recover(policy: &Policy, root: &File, state: &File, record: &mut Record) -> Result<()> {
    require(
        record.decision == Decision::None,
        "BOOTSTRAP_RESTORE_AFTER_DECISION_FORBIDDEN",
    )?;
    record.phase = Phase::Recovering;
    save(state, record)?;
    let old_sha = record
        .old_selection
        .strip_prefix("versions/")
        .ok_or(Error("BOOTSTRAP_SELECTION_INVALID"))?;
    marker(policy, old_sha, false)?;
    stop(
        &policy.application_unit,
        policy.application_uid,
        Duration::from_secs(20),
    )?;
    stop(
        &policy.agent_unit,
        policy.agent_uid,
        Duration::from_secs(20),
    )?;
    let _exclusive = maintenance_exclusive(&policy.prefix)?;
    select(root, &record.old_selection)?;
    if let Some(expected) = &record.checkpoint_sha256 {
        let checkpoint = host::child(state, &record.checkpoint_name)?;
        let var = host::child(root, "var")?;
        let quarantine = host::ensure_child(state, "quarantine", 0, 0, 0o700)?;
        state_checkpoint::restore(
            &var,
            &checkpoint,
            expected,
            policy.agent_uid,
            policy.agent_gid,
            &quarantine,
        )?;
    }
    let old_binary = policy.version_binary(&record.old_selection)?;
    start(&policy.agent_unit, policy.agent_uid)?;
    wait_agent(policy, &old_binary, &record.old_version, false)?;
    marker(policy, old_sha, true)?;
    wait_agent(policy, &old_binary, &record.old_version, true)?;
    record.decision = Decision::Old;
    record.phase = Phase::Restored;
    save(state, record)?;
    finish_decision(policy, root, state, record)
}
fn install_image(policy: &Policy, root: &File, state: &File, record: &mut Record) -> Result<()> {
    let old_sha = record
        .old_selection
        .strip_prefix("versions/")
        .ok_or(Error("BOOTSTRAP_SELECTION_INVALID"))?;
    marker(policy, old_sha, false)?;
    record.phase = Phase::Stopping;
    save(state, record)?;
    stop(
        &policy.application_unit,
        policy.application_uid,
        Duration::from_secs(20),
    )?;
    stop(
        &policy.agent_unit,
        policy.agent_uid,
        Duration::from_secs(20),
    )?;
    let exclusive = maintenance_exclusive(&policy.prefix)?;
    let old_binary = policy.version_binary(&record.old_selection)?;
    let config = policy.config();
    host::capture(
        &old_binary,
        &[
            "check-idle",
            "--config",
            config.to_str().ok_or(Error("BOOTSTRAP_PATH_INVALID"))?,
        ],
        Duration::from_secs(5),
        Some((policy.agent_uid, policy.agent_gid)),
    )?;
    let var = host::child(root, "var")?;
    let agent_state = host::child(&var, "state")?;
    let checksum = state_checkpoint::backup(
        &agent_state,
        state,
        &record.checkpoint_name,
        policy.agent_uid,
        policy.agent_gid,
    )?;
    record.checkpoint_sha256 = Some(checksum);
    record.phase = Phase::Checkpointed;
    save(state, record)?;
    record.phase = Phase::Selecting;
    save(state, record)?;
    select(root, &format!("versions/{}", record.new_sha256))?;
    marker(policy, &record.new_sha256, false)?;
    record.phase = Phase::Starting;
    save(state, record)?;
    start(&policy.agent_unit, policy.agent_uid)?;
    let new_binary = policy.version_binary(&format!("versions/{}", record.new_sha256))?;
    wait_agent(policy, &new_binary, &record.new_version, false)?;
    marker(policy, &record.new_sha256, true)?;
    wait_agent(policy, &new_binary, &record.new_version, true)?;
    record.phase = Phase::Accepted;
    save(state, record)?;
    record.decision = Decision::New;
    record.committed_floor = record.sequence;
    record.phase = Phase::Committed;
    save(state, record)?;
    let result = finish_decision(policy, root, state, record);
    drop(exclusive);
    result
}
pub fn run(policy_path: &Path) -> Result<serde_json::Value> {
    require(
        rustix::process::geteuid().as_raw() == 0,
        "HOST_ROOT_REQUIRED",
    )?;
    let policy = Policy::load(policy_path)?;
    let root = host::directory(&policy.prefix)?;
    let _operation = host::lock(&root, "operation.lock")?;
    let bootstrap = host::child(&root, "bootstrap")?;
    let state = host::ensure_child(&bootstrap, "state", 0, 0, 0o700)?;
    let incoming = host::ensure_child(&state, "incoming", 0, 0, 0o700)?;
    prune_incoming(&incoming)?;
    let mut previous = load_record(&state)?;
    if let Some(record) = previous.as_mut() {
        require(
            record.instance_id == policy.instance_id && record.policy_sha256 == policy.digest()?,
            "BOOTSTRAP_WRONG_INSTANCE_OR_POLICY",
        )?;
        if record.decision != Decision::None {
            let gate = maintenance::status(&policy.prefix)?;
            if gate.maintenance {
                let _exclusive = maintenance_exclusive(&policy.prefix)?;
                if let Err(error) = finish_decision(&policy, &root, &state, record) {
                    record.phase = Phase::NeedsOperator;
                    record.error_code = Some(error.0.into());
                    save(&state, record)?;
                }
                return publish_result(&policy, &root, record);
            }
            require(
                matches!(record.phase, Phase::Done | Phase::RolledBack),
                "BOOTSTRAP_FINALIZATION_GATE_LOST",
            )?;
        } else if record.phase == Phase::NeedsOperator {
            return publish_result(&policy, &root, record);
        } else {
            record.error_code = Some("BOOTSTRAP_INTERRUPTED".into());
            if recover(&policy, &root, &state, record).is_err() {
                record.phase = Phase::NeedsOperator;
                record.error_code = Some("BOOTSTRAP_RECOVERY_FAILED".into());
                save(&state, record)?;
            }
            return publish_result(&policy, &root, record);
        }
    }
    let var = host::child(&root, "var")?;
    host::owned(&var, policy.agent_uid, policy.agent_gid, 0o700)?;
    let request: Request = match fs::statat(&var, "self-update.json", fs::AtFlags::SYMLINK_NOFOLLOW)
    {
        Err(rustix::io::Errno::NOENT) => return Ok(serde_json::json!({"code":"BOOTSTRAP_IDLE"})),
        Err(e) => return Err(e.into()),
        Ok(_) => serde_json::from_slice(&host::read_at(
            &var,
            "self-update.json",
            policy.agent_uid,
            8192,
        )?)
        .map_err(|_| Error("BOOTSTRAP_REQUEST_INVALID"))?,
    };
    require(
        request.schema_version == 1
            && request.instance_id == policy.instance_id
            && identifier(&request.request_id)
            && identifier(&request.upload_id)
            && digest(&request.package_sha256),
        "BOOTSTRAP_REQUEST_INVALID",
    )?;
    if let Some(old) = &previous
        && old.request.request_id == request.request_id
    {
        require(
            old.request.upload_id == request.upload_id
                && old.request.package_sha256 == request.package_sha256,
            "BOOTSTRAP_REQUEST_CONFLICT",
        )?;
        return publish_result(&policy, &root, old);
    }
    let max_seen = previous
        .as_ref()
        .map_or(policy.minimum_sequence - 1, |r| r.max_seen);
    let committed = previous
        .as_ref()
        .map_or(policy.minimum_sequence - 1, |r| r.committed_floor);
    let staged = match stage_input(&policy, &request, &incoming) {
        Ok(value) => value,
        Err(error) => return reject_request(&policy, &root, &request, error),
    };
    let floor = max_seen
        .checked_add(1)
        .ok_or(Error("BOOTSTRAP_SEQUENCE_EXHAUSTED"))?
        .max(policy.minimum_sequence);
    let mut image = match agent_image::verify(
        staged.file.try_clone()?,
        &ImageTrust {
            official_public_key_hex: policy.official_public_key_hex.clone(),
            minimum_sequence: floor,
        },
    ) {
        Ok(value) => value,
        Err(error) => return reject_request(&policy, &root, &request, error),
    };
    let old_selection = current(&root)?;
    let old_binary = policy.version_binary(&old_selection)?;
    require(
        hash(File::open(&old_binary)?, MAX_IMAGE)?
            == old_selection.strip_prefix("versions/").unwrap_or(""),
        "BOOTSTRAP_CURRENT_IMAGE_MISMATCH",
    )?;
    let old_version = String::from_utf8_lossy(&host::capture(
        &old_binary,
        &["--version"],
        Duration::from_secs(5),
        Some((policy.agent_uid, policy.agent_gid)),
    )?)
    .trim()
    .strip_prefix("uli-ups ")
    .ok_or(Error("BOOTSTRAP_VERSION_MISMATCH"))?
    .to_owned();
    probe(&policy, &old_binary, &old_version, true)?;
    let build = unit(&policy.build_unit, policy.builder_uid)?;
    require(
        matches!(build.state.as_str(), "inactive" | "failed") && build.pid == 0,
        "BOOTSTRAP_BUILD_IN_PROGRESS",
    )?;
    let app = unit(&policy.application_unit, policy.application_uid)?;
    require(
        matches!(app.state.as_str(), "active" | "inactive" | "failed"),
        "BOOTSTRAP_APPLICATION_BUSY",
    )?;
    if let Err(error) = stage_binary(&policy, &root, &mut image) {
        return reject_request(&policy, &root, &request, error);
    }
    let mut record = Record {
        schema_version: 1,
        instance_id: policy.instance_id.clone(),
        policy_sha256: policy.digest()?,
        request: request.clone(),
        phase: Phase::Verified,
        decision: Decision::None,
        old_selection,
        old_version,
        new_sha256: image.binary_sha256().into(),
        new_version: image.version().into(),
        sequence: image.sequence(),
        max_seen: image.sequence(),
        committed_floor: committed,
        app_was_active: app.state == "active",
        checkpoint_name: format!("checkpoint-{}", request.request_id),
        checkpoint_sha256: None,
        error_code: None,
    };
    save(&state, &record)?;
    // Completed requests/replays also consume systemd's start-rate budget.
    // Reserve a fresh bounded recovery window only for this durably recorded,
    // verified NEW operation. Recovery/replay must never refresh that budget.
    host::systemctl(&[
        "reset-failed",
        &format!("uliups-{}-bootstrap.service", policy.instance_id),
    ])?;
    if let Err(error) = install_image(&policy, &root, &state, &mut record) {
        record.error_code = Some(error.0.into());
        if record.decision != Decision::None {
            record.phase = Phase::NeedsOperator;
            save(&state, &record)?;
        } else if recover(&policy, &root, &state, &mut record).is_err() {
            record.phase = Phase::NeedsOperator;
            record.error_code = Some("BOOTSTRAP_RECOVERY_FAILED".into());
            save(&state, &record)?;
        }
    }
    publish_result(&policy, &root, &record)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            policy_version: 1,
            instance_id: "fixture".into(),
            prefix: "/opt/fixture/UliUpS".into(),
            agent_uid: 1000,
            agent_gid: 1000,
            application_uid: 1001,
            builder_uid: 1002,
            agent_unit: "uliups-fixture.service".into(),
            application_unit: "fixture-app.service".into(),
            build_unit: "uliups-fixture-build.service".into(),
            official_public_key_hex: hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&[59; 32])
                    .verifying_key()
                    .as_bytes(),
            ),
            minimum_sequence: 1,
            startup_timeout_ms: 5000,
        }
    }
    #[test]
    fn bootstrap_rejects_privileged_or_overlapping_builder_identity() {
        policy().validate().unwrap();
        for uid in [0, 1000, 1001] {
            let mut value = policy();
            value.builder_uid = uid;
            assert_eq!(value.validate().unwrap_err().0, "BOOTSTRAP_POLICY_INVALID");
        }
        for unit in [
            "",
            "bad\nUser=root",
            "uliups-fixture.service",
            "fixture-app.service",
        ] {
            let mut value = policy();
            value.build_unit = unit.into();
            assert_eq!(value.validate().unwrap_err().0, "BOOTSTRAP_POLICY_INVALID");
        }
    }
}

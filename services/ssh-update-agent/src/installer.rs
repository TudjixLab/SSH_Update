//! First-install helper. Runs only on an operator-reviewed host plan; never
//! edits the application's unit, data or source tree. No package supplies commands.
use crate::process::{ChildGuard, drain, nonblock};
use crate::{Error, Result, identifier, require};
use ed25519_dalek::VerifyingKey;
use rustix::fs::{self as fs, AtFlags, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const MAX_BINARY: usize = 128 * 1024 * 1024;
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const RUNUSER: &str = "/usr/sbin/runuser";
const POLKIT_DIRECTORY: &str = "/etc/polkit-1/rules.d";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub plan_version: u16,
    pub project_root: PathBuf,
    pub instance_id: String,
    pub app_id: String,
    pub profile_id: String,
    pub target_runtime: String,
    pub health_policy_id: String,
    pub project_public_key_hex: String,
    pub official_public_key_hex: String,
    pub source_binary: PathBuf,
    pub binary_sha256: String,
    pub agent_uid: u32,
    pub agent_gid: u32,
    pub builder_uid: u32,
    pub builder_gid: u32,
    pub application_uid: u32,
    pub application_gid: u32,
    pub application_unit: String,
    pub node_executable: PathBuf,
    pub npm_entrypoint: PathBuf,
    pub node_major: u16,
    pub unit_directory: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_health: Option<crate::health::HttpHealth>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedFile {
    sha256: String,
    uid: u32,
    gid: u32,
    mode: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    receipt_version: u16,
    plan_sha256: String,
    instance_id: String,
    phase: String,
    error_code: Option<String>,
    files: BTreeMap<String, ManagedFile>,
}
struct Context {
    plan: Plan,
    digest: String,
    binary: Vec<u8>,
    agent_name: String,
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn path_ok(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path
            .components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
        && path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._".contains(b))
}
fn unit_ok(s: &str) -> bool {
    s.ends_with(".service")
        && s.len() <= 180
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        && !s.ends_with("@.service")
}
fn key_ok(text: &str) -> Result<()> {
    require(digest(text), "INSTALL_PUBLIC_KEY_INVALID")?;
    let bytes: [u8; 32] = hex::decode(text)
        .map_err(|_| Error("INSTALL_PUBLIC_KEY_INVALID"))?
        .try_into()
        .map_err(|_| Error("INSTALL_PUBLIC_KEY_INVALID"))?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error("INSTALL_PUBLIC_KEY_INVALID"))?;
    require(!key.is_weak(), "INSTALL_PUBLIC_KEY_WEAK")
}
impl Plan {
    pub fn validate(&self) -> Result<()> {
        require(self.plan_version == 1, "INSTALL_PLAN_VERSION")?;
        require(
            self.instance_id.len() <= 40
                && [
                    &self.instance_id,
                    &self.app_id,
                    &self.profile_id,
                    &self.target_runtime,
                    &self.health_policy_id,
                ]
                .iter()
                .all(|s| identifier(s)),
            "INSTALL_ID_INVALID",
        )?;
        require(
            matches!(self.profile_id.as_str(), "static-files" | "nextjs-systemd"),
            "INSTALL_PROFILE_INVALID",
        )?;
        require(
            [
                self.agent_uid,
                self.agent_gid,
                self.builder_uid,
                self.builder_gid,
                self.application_uid,
                self.application_gid,
            ]
            .iter()
            .all(|n| *n != 0)
                && self.agent_uid != self.builder_uid
                && self.agent_uid != self.application_uid
                && self.builder_uid != self.application_uid
                && self.agent_gid != self.builder_gid
                && self.agent_gid != self.application_gid
                && self.builder_gid != self.application_gid,
            "INSTALL_IDENTITY_INVALID",
        )?;
        require(
            [
                &self.project_root,
                &self.source_binary,
                &self.node_executable,
                &self.npm_entrypoint,
                &self.unit_directory,
            ]
            .iter()
            .all(|p| path_ok(p))
                && unit_ok(&self.application_unit),
            "INSTALL_PATH_INVALID",
        )?;
        require(
            matches!(
                self.unit_directory.to_str(),
                Some("/etc/systemd/system" | "/run/systemd/system")
            ) && matches!(self.node_major, 22 | 24)
                && digest(&self.binary_sha256),
            "INSTALL_PLAN_INVALID",
        )?;
        if let Some(health) = &self.deployment_health {
            require(
                self.profile_id == "nextjs-systemd"
                    && self.target_runtime == format!("node{}", self.node_major),
                "INSTALL_DEPLOYMENT_POLICY_INVALID",
            )?;
            health.validate()?;
            crate::privileged::trusted_program(Path::new("/usr/bin/ss"))?;
        }
        key_ok(&self.project_public_key_hex)?;
        key_ok(&self.official_public_key_hex)?;
        require(
            self.project_public_key_hex != self.official_public_key_hex,
            "INSTALL_SEPARATE_TRUST_KEYS_REQUIRED",
        )?;
        require(
            self.prefix()
                .join("var/state/control.sock")
                .as_os_str()
                .len()
                < 104,
            "INSTALL_SOCKET_PATH_TOO_LONG",
        )?;
        require(
            self.application_unit != self.agent_unit()
                && self.application_unit != self.build_unit(),
            "INSTALL_UNIT_COLLISION",
        )?;
        Ok(())
    }
    fn prefix(&self) -> PathBuf {
        self.project_root.join("UliUpS")
    }
    fn agent_unit(&self) -> String {
        format!("uliups-{}.service", self.instance_id)
    }
    fn build_unit(&self) -> String {
        format!("uliups-{}-build.service", self.instance_id)
    }
    fn bootstrap_unit(&self) -> String {
        format!("uliups-{}-bootstrap.service", self.instance_id)
    }
    fn rule(&self) -> PathBuf {
        Path::new(POLKIT_DIRECTORY).join(format!("10-uliups-{}.rules", self.instance_id))
    }
}
fn flags() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV
}
fn directory(path: &Path, allowed: u32) -> Result<File> {
    require(path_ok(path), "INSTALL_PATH_INVALID")?;
    let mut dir = File::open("/")?;
    for part in path.components() {
        if let Component::Normal(name) = part {
            dir = fs::openat2(
                &dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )?
            .into();
            let m = dir.metadata()?;
            require(
                (m.uid() == 0 || m.uid() == allowed)
                    && (m.mode() & 0o022 == 0 || (m.uid() == 0 && m.mode() & 0o1000 != 0)),
                "INSTALL_PARENT_UNSAFE",
            )?;
        }
    }
    Ok(dir)
}
fn file_at(parent: &File, name: &std::ffi::OsStr, uid: u32, max: usize) -> Result<(File, Vec<u8>)> {
    let mut file: File = fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        flags(),
    )?
    .into();
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == uid
            && m.mode() & 0o7022 == 0
            && m.len() <= max as u64,
        "INSTALL_FILE_UNSAFE",
    )?;
    let mut bytes = Vec::new();
    Read::take(&mut file, max as u64 + 1).read_to_end(&mut bytes)?;
    require(bytes.len() <= max, "INSTALL_FILE_TOO_LARGE")?;
    Ok((file, bytes))
}
fn read(path: &Path, uid: u32, max: usize) -> Result<Vec<u8>> {
    let parent = directory(path.parent().ok_or(Error("INSTALL_PATH_INVALID"))?, uid)?;
    Ok(file_at(
        &parent,
        path.file_name().ok_or(Error("INSTALL_PATH_INVALID"))?,
        uid,
        max,
    )?
    .1)
}
fn local_user(uid: u32, gid: u32) -> Result<String> {
    let passwd = String::from_utf8(read(Path::new("/etc/passwd"), 0, 1024 * 1024)?)
        .map_err(|_| Error("INSTALL_ACCOUNTS_INVALID"))?;
    let group = String::from_utf8(read(Path::new("/etc/group"), 0, 1024 * 1024)?)
        .map_err(|_| Error("INSTALL_ACCOUNTS_INVALID"))?;
    let mut matches = passwd.lines().filter_map(|line| {
        let v: Vec<_> = line.split(':').collect();
        if v.len() == 7 && v[2].parse::<u32>().ok() == Some(uid) {
            Some(v)
        } else {
            None
        }
    });
    let fields = matches.next().ok_or(Error("INSTALL_ACCOUNT_MISSING"))?;
    require(
        matches.next().is_none()
            && fields[3].parse::<u32>().ok() == Some(gid)
            && identifier(fields[0]),
        "INSTALL_ACCOUNT_INVALID",
    )?;
    require(
        group
            .lines()
            .any(|l| l.split(':').nth(2).and_then(|v| v.parse::<u32>().ok()) == Some(gid)),
        "INSTALL_GROUP_MISSING",
    )?;
    Ok(fields[0].into())
}
fn trusted_program(path: &Path) -> Result<()> {
    let parent = directory(path.parent().ok_or(Error("INSTALL_PATH_INVALID"))?, 0)?;
    let (file, _) = file_at(
        &parent,
        path.file_name().ok_or(Error("INSTALL_PATH_INVALID"))?,
        0,
        MAX_BINARY,
    )?;
    require(
        file.metadata()?.mode() & 0o111 != 0,
        "INSTALL_PROGRAM_NOT_EXECUTABLE",
    )
}
fn capture(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    trusted_program(program)?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ChildGuard::spawn(&mut command)?;
    if let Some(input) = input {
        require(input.len() <= 1024, "INSTALL_PROBE_TOO_LARGE")?;
        child
            .process()
            .stdin
            .take()
            .ok_or(Error("INSTALL_PIPE_MISSING"))?
            .write_all(input)?;
    }
    let mut out = child
        .process()
        .stdout
        .take()
        .ok_or(Error("INSTALL_PIPE_MISSING"))?;
    let mut err = child
        .process()
        .stderr
        .take()
        .ok_or(Error("INSTALL_PIPE_MISSING"))?;
    nonblock(&out)?;
    nonblock(&err)?;
    let deadline = Instant::now() + timeout;
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        require(Instant::now() < deadline, "INSTALL_COMMAND_DEADLINE")?;
        drain(&mut out, &mut stdout, 65536)?;
        drain(&mut err, &mut stderr, 8192)?;
        if let Some(status) = child.process().try_wait()? {
            child.mark_reaped();
            drain(&mut out, &mut stdout, 65536)?;
            drain(&mut err, &mut stderr, 8192)?;
            require(status.success(), "INSTALL_COMMAND_FAILED")?;
            require(Instant::now() < deadline, "INSTALL_COMMAND_DEADLINE")?;
            return Ok(stdout);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn systemctl(args: &[&str]) -> Result<Vec<u8>> {
    let mut fixed = vec!["--system", "--no-pager", "--no-ask-password"];
    fixed.extend(args);
    capture(Path::new(SYSTEMCTL), &fixed, None, Duration::from_secs(15))
}
fn as_user(user: &str, program: &Path, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
    let exe = program.to_str().ok_or(Error("INSTALL_PATH_INVALID"))?;
    let mut fixed = vec!["--no-new-privs", RUNUSER, "-u", user, "--", exe];
    fixed.extend(args);
    trusted_program(Path::new("/usr/bin/setpriv"))?;
    capture(
        Path::new("/usr/bin/setpriv"),
        &fixed,
        input,
        Duration::from_secs(5),
    )
}
fn application_check(plan: &Plan) -> Result<()> {
    let response = systemctl(&[
        "show",
        &plan.application_unit,
        "--property=User,Group,FragmentPath,DropInPaths,Transient,WorkingDirectory,KillMode,Delegate",
    ])?;
    let text = std::str::from_utf8(&response).map_err(|_| Error("INSTALL_UNIT_INVALID"))?;
    let fields: BTreeMap<_, _> = text.lines().filter_map(|l| l.split_once('=')).collect();
    require(
        fields.get("Transient") == Some(&"no"),
        "INSTALL_APPLICATION_NOT_STATIC",
    )?;
    if plan.deployment_health.is_some() {
        let expected = plan.prefix().join("published/current");
        require(
            fields
                .get("WorkingDirectory")
                .is_some_and(|p| Path::new(p) == expected)
                && fields.get("KillMode") == Some(&"control-group")
                && fields.get("Delegate") == Some(&"no"),
            "INSTALL_APP_PUBLICATION_CONTRACT",
        )?;
    }
    let user = fields.get("User").ok_or(Error("INSTALL_UNIT_INVALID"))?;
    let actual = if user.bytes().all(|b| b.is_ascii_digit()) {
        user.parse::<u32>().ok()
    } else {
        let p = String::from_utf8(read(Path::new("/etc/passwd"), 0, 1024 * 1024)?)
            .map_err(|_| Error("INSTALL_ACCOUNTS_INVALID"))?;
        p.lines().find_map(|l| {
            let v: Vec<_> = l.split(':').collect();
            if v.len() == 7 && v[0] == *user {
                v[2].parse().ok()
            } else {
                None
            }
        })
    };
    require(
        actual == Some(plan.application_uid),
        "INSTALL_APPLICATION_USER_MISMATCH",
    )?;
    let configured_group = fields.get("Group").copied().unwrap_or("");
    let actual_group = if configured_group.is_empty() {
        Some(plan.application_gid)
    } else if configured_group.bytes().all(|b| b.is_ascii_digit()) {
        configured_group.parse::<u32>().ok()
    } else {
        let data = String::from_utf8(read(Path::new("/etc/group"), 0, 1024 * 1024)?)
            .map_err(|_| Error("INSTALL_ACCOUNTS_INVALID"))?;
        data.lines().find_map(|line| {
            let parts: Vec<_> = line.split(':').collect();
            if parts.len() == 4 && parts[0] == configured_group {
                parts[2].parse().ok()
            } else {
                None
            }
        })
    };
    require(
        actual_group == Some(plan.application_gid),
        "INSTALL_APPLICATION_GROUP_MISMATCH",
    )?;
    let fragment = fields
        .get("FragmentPath")
        .ok_or(Error("INSTALL_UNIT_INVALID"))?;
    require(!fragment.is_empty(), "INSTALL_APPLICATION_NOT_STATIC")?;
    read(Path::new(fragment), 0, 1024 * 1024)?;
    if let Some(paths) = fields.get("DropInPaths") {
        for path in paths.split_whitespace() {
            read(Path::new(path), 0, 1024 * 1024)?;
        }
    }
    Ok(())
}
fn preflight(plan: Plan) -> Result<Context> {
    plan.validate()?;
    require(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "INSTALL_LINUX_X64_REQUIRED",
    )?;
    require(
        rustix::process::geteuid().as_raw() == 0,
        "INSTALL_ROOT_REQUIRED",
    )?;
    let project = directory(&plan.project_root, 0)?;
    require(
        project.metadata()?.uid() == 0,
        "INSTALL_PROJECT_ROOT_UNSAFE",
    )?;
    // All three distinct nonroot roles must traverse the protected project root.
    let mut traverse = File::open("/")?;
    for part in plan.project_root.components() {
        if let Component::Normal(name) = part {
            traverse = fs::openat2(
                &traverse,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )?
            .into();
            require(
                traverse.metadata()?.mode() & 0o001 != 0,
                "INSTALL_PROJECT_NOT_TRAVERSABLE",
            )?;
        }
    }
    let magic = fs::fstatfs(&project)?.f_type as u64;
    require(
        matches!(
            magic,
            0xef53 | 0x58465342 | 0x9123683e | 0x01021994 | 0x794c7630
        ),
        "INSTALL_LOCAL_FILESYSTEM_REQUIRED",
    )?;
    require(
        std::fs::read_to_string("/proc/1/comm")?.trim() == "systemd"
            && Path::new("/sys/fs/cgroup/cgroup.controllers").is_file(),
        "INSTALL_SYSTEMD_CGROUP_REQUIRED",
    )?;
    directory(&plan.unit_directory, 0)?;
    directory(Path::new(POLKIT_DIRECTORY), 0)?;
    trusted_program(Path::new(SYSTEMCTL))?;
    trusted_program(Path::new(RUNUSER))?;
    let agent_name = local_user(plan.agent_uid, plan.agent_gid)?;
    let builder_name = local_user(plan.builder_uid, plan.builder_gid)?;
    local_user(plan.application_uid, plan.application_gid)?;
    // The worker rejects implicit supplementary groups, so catch them before install.
    let groups = String::from_utf8(read(Path::new("/etc/group"), 0, 1024 * 1024)?)
        .map_err(|_| Error("INSTALL_ACCOUNTS_INVALID"))?;
    require(
        !groups.lines().any(|line| {
            let v: Vec<_> = line.split(':').collect();
            v.len() == 4
                && v[2].parse::<u32>().ok() != Some(plan.builder_gid)
                && v[3].split(',').any(|n| n == builder_name)
        }),
        "INSTALL_BUILDER_EXTRA_GROUPS",
    )?;
    trusted_program(&plan.node_executable)?;
    read(&plan.npm_entrypoint, 0, 16 * 1024 * 1024)?;
    let version = as_user(&builder_name, &plan.node_executable, &["--version"], None)?;
    require(
        std::str::from_utf8(&version)
            .ok()
            .is_some_and(|s| s.trim().starts_with(&format!("v{}.", plan.node_major))),
        "INSTALL_NODE_VERSION_MISMATCH",
    )?;
    let binary = read(&plan.source_binary, 0, MAX_BINARY)?;
    require(
        sha(&binary) == plan.binary_sha256,
        "INSTALL_BINARY_HASH_MISMATCH",
    )?;
    require(
        binary.len() >= 64 && &binary[..6] == b"\x7fELF\x02\x01" && binary[18..20] == [62, 0],
        "INSTALL_BINARY_TARGET_MISMATCH",
    )?;
    application_check(&plan)?;
    let canonical = serde_json::to_vec(&plan).map_err(|_| Error("INSTALL_PLAN_INVALID"))?;
    Ok(Context {
        plan,
        digest: sha(&canonical),
        binary,
        agent_name,
    })
}
fn random_name(prefix: &str) -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error("INSTALL_RANDOM_UNAVAILABLE"))?;
    Ok(format!("{prefix}{}", hex::encode(bytes)))
}
fn open_child(parent: &File, name: &str) -> Result<File> {
    Ok(fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        flags(),
    )?
    .into())
}
fn ensure_dir(parent: &File, name: &str, uid: u32, gid: u32, mode: u32) -> Result<File> {
    require(identifier(name), "INSTALL_PATH_INVALID")?;
    let created = match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(e) => return Err(e.into()),
    };
    let dir = open_child(parent, name)?;
    if created {
        fs::fchown(
            &dir,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(gid)),
        )?;
        fs::fchmod(&dir, Mode::from_raw_mode(mode))?;
        dir.sync_all()?;
        parent.sync_all()?;
    }
    let m = dir.metadata()?;
    require(
        m.uid() == uid
            && m.gid() == gid
            && m.mode() & 0o7777 == mode
            && m.dev() == parent.metadata()?.dev(),
        "INSTALL_DIRECTORY_CONFLICT",
    )?;
    dir.sync_all()?;
    parent.sync_all()?;
    Ok(dir)
}
fn atomic_file(
    parent: &File,
    name: &std::ffi::OsStr,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    replace: bool,
) -> Result<()> {
    let temporary = random_name(".install-")?;
    let mut file: File = fs::openat2(
        parent,
        temporary.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        flags(),
    )?
    .into();
    file.write_all(bytes)?;
    fs::fchown(
        &file,
        Some(rustix::process::Uid::from_raw(uid)),
        Some(rustix::process::Gid::from_raw(gid)),
    )?;
    fs::fchmod(&file, Mode::from_raw_mode(mode))?;
    file.sync_all()?;
    if replace {
        fs::renameat(parent, temporary.as_str(), parent, name)?;
    } else {
        fs::renameat_with(
            parent,
            temporary.as_str(),
            parent,
            name,
            RenameFlags::NOREPLACE,
        )?;
    }
    parent.sync_all()?;
    Ok(())
}
fn receipt_path(plan: &Plan) -> PathBuf {
    plan.prefix().join("install/receipt.json")
}
fn save_receipt(plan: &Plan, receipt: &Receipt) -> Result<()> {
    let dir = directory(&plan.prefix().join("install"), 0)?;
    let bytes = serde_json::to_vec(receipt).map_err(|_| Error("INSTALL_RECEIPT_INVALID"))?;
    let exists = match fs::statat(&dir, "receipt.json", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            file_at(&dir, std::ffi::OsStr::new("receipt.json"), 0, 512 * 1024)?;
            true
        }
        Err(rustix::io::Errno::NOENT) => false,
        Err(e) => return Err(e.into()),
    };
    atomic_file(
        &dir,
        std::ffi::OsStr::new("receipt.json"),
        &bytes,
        0,
        0,
        0o600,
        exists,
    )
}
fn read_receipt(plan: &Plan, digest: &str) -> Result<Receipt> {
    let prefix = directory(&plan.prefix(), 0)?;
    let pm = prefix.metadata()?;
    require(
        pm.uid() == 0 && pm.gid() == 0 && pm.mode() & 0o7777 == 0o755,
        "INSTALL_PREFIX_UNSAFE",
    )?;
    let receipt: Receipt = serde_json::from_slice(&read(&receipt_path(plan), 0, 512 * 1024)?)
        .map_err(|_| Error("INSTALL_RECEIPT_INVALID"))?;
    require(
        receipt.receipt_version == 1
            && receipt.plan_sha256 == digest
            && receipt.instance_id == plan.instance_id
            && matches!(receipt.phase.as_str(), "INSTALLING" | "READY" | "FAILED"),
        "INSTALL_EXISTING_INSTALLATION_CONFLICT",
    )?;
    Ok(receipt)
}
fn managed_file(
    plan: &Plan,
    receipt: &mut Receipt,
    path: &Path,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<()> {
    let key = path
        .to_str()
        .ok_or(Error("INSTALL_PATH_INVALID"))?
        .to_string();
    let expected = ManagedFile {
        sha256: sha(bytes),
        uid,
        gid,
        mode,
    };
    let prior = receipt.files.get(&key);
    if let Some(prior) = prior {
        require(
            prior.sha256 == expected.sha256
                && prior.uid == uid
                && prior.gid == gid
                && prior.mode == mode,
            "INSTALL_RECEIPT_CONFLICT",
        )?;
    }
    let exists = std::fs::symlink_metadata(path);
    if let Ok(m) = exists {
        require(prior.is_some(), "INSTALL_UNMANAGED_FILE")?;
        require(
            m.is_file()
                && m.uid() == uid
                && m.gid() == gid
                && m.mode() & 0o7777 == mode
                && sha(&read(path, uid, MAX_BINARY)?) == expected.sha256,
            "INSTALL_MANAGED_FILE_CHANGED",
        )?;
        // Retry after rename but before fsync must re-establish the publication fence.
        let parent = directory(path.parent().ok_or(Error("INSTALL_PATH_INVALID"))?, uid)?;
        let (opened, _) = file_at(
            &parent,
            path.file_name().ok_or(Error("INSTALL_PATH_INVALID"))?,
            uid,
            MAX_BINARY,
        )?;
        opened.sync_all()?;
        parent.sync_all()?;
        return Ok(());
    }
    if exists
        .as_ref()
        .err()
        .is_some_and(|e| e.kind() != std::io::ErrorKind::NotFound)
    {
        return Err(Error("INSTALL_FILE_UNAVAILABLE"));
    }
    if let Some(prior) = prior {
        require(
            prior.sha256 == expected.sha256
                && prior.uid == uid
                && prior.gid == gid
                && prior.mode == mode,
            "INSTALL_RECEIPT_CONFLICT",
        )?;
    }
    receipt.files.insert(key, expected);
    save_receipt(plan, receipt)?;
    let parent = directory(path.parent().ok_or(Error("INSTALL_PATH_INVALID"))?, uid)?;
    atomic_file(
        &parent,
        path.file_name().ok_or(Error("INSTALL_PATH_INVALID"))?,
        bytes,
        uid,
        gid,
        mode,
        false,
    )
}
fn current_target(plan: &Plan) -> Result<Option<PathBuf>> {
    let path = plan.prefix().join("current");
    match std::fs::symlink_metadata(&path) {
        Ok(m) => {
            require(
                m.file_type().is_symlink() && m.uid() == 0,
                "INSTALL_SELECTION_UNSAFE",
            )?;
            Ok(Some(std::fs::read_link(path)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn select(plan: &Plan) -> Result<()> {
    let expected = PathBuf::from(format!("versions/{}", plan.binary_sha256));
    if let Some(actual) = current_target(plan)? {
        require(actual == expected, "INSTALL_SELECTION_CONFLICT")?;
        directory(&plan.prefix(), 0)?.sync_all()?;
        return Ok(());
    }
    let prefix = directory(&plan.prefix(), 0)?;
    let name = random_name(".current-")?;
    fs::symlinkat(&expected, &prefix, name.as_str())?;
    prefix.sync_all()?;
    fs::renameat_with(
        &prefix,
        name.as_str(),
        &prefix,
        "current",
        RenameFlags::NOREPLACE,
    )?;
    prefix.sync_all()?;
    Ok(())
}
fn agent_unit(plan: &Plan) -> String {
    let p = plan.prefix().display().to_string();
    let diagnostic_family = if plan.deployment_health.is_some() {
        " AF_NETLINK"
    } else {
        ""
    };
    format!(
        "[Unit]\nDescription=SSH Update Agent {}\nAfter=local-fs.target\nRequiresMountsFor={p}\n\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=30s\nUser={}\nGroup={}\nSupplementaryGroups={}\nWorkingDirectory={p}\nExecStart={p}/current/bin/uli-ups serve --config {p}/var/agent.json\nRestart=on-failure\nRestartSec=3s\nTimeoutStopSec=10s\nKillMode=control-group\nUMask=0077\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\nPrivateTmp=yes\nPrivateDevices=yes\nProtectSystem=strict\nProtectHome=yes\nProtectControlGroups=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n# RestrictSUIDSGID=yes blocks required openat2() with ENOSYS.\n# NNP, empty capabilities and private write paths preserve privilege boundaries.\nRestrictSUIDSGID=no\nRestrictRealtime=yes\nLockPersonality=yes\nReadWritePaths={p}/var {p}/workspaces -{p}/published\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6{diagnostic_family}\nMemoryMax=512M\nTasksMax=64\nStandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=multi-user.target\n",
        plan.instance_id, plan.agent_uid, plan.agent_gid, plan.builder_gid
    )
}
fn build_unit(plan: &Plan) -> String {
    let p = plan.prefix().display().to_string();
    format!(
        "[Unit]\nDescription=SSH Update Agent {} isolated build\nAfter=network-online.target\nWants=network-online.target\nRequiresMountsFor={p}\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nUser={}\nGroup={}\nWorkingDirectory={p}/workspaces/build-current\nExecStart={p}/current/bin/uli-ups build-worker --policy {p}/policies/build.json\nUMask=0007\nTimeoutStartSec=21min\nTimeoutStopSec=10s\nKillMode=control-group\nSendSIGKILL=yes\nRestart=no\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\nPrivateTmp=yes\nPrivateDevices=yes\nProtectSystem=strict\nProtectHome=yes\nProtectControlGroups=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectClock=yes\nProtectHostname=yes\nRestrictSUIDSGID=yes\nRestrictRealtime=yes\nLockPersonality=yes\nDelegate=no\nInaccessiblePaths={p}/var /run/user /run/dbus /run/systemd/private\nReadWritePaths={p}/workspaces/build-current {p}/cache\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nMemoryMax=2G\nTasksMax=128\nCPUQuota=200%\nLimitNOFILE=4096\nStandardOutput=journal\nStandardError=journal\n",
        plan.instance_id, plan.builder_uid, plan.builder_gid
    )
}
fn bootstrap_unit(plan: &Plan) -> String {
    let prefix = plan.prefix().display().to_string();
    format!(
        "[Unit]\nDescription=SSH Update Agent {} independent recovery\nAfter=local-fs.target\nRequiresMountsFor={prefix}\nStartLimitIntervalSec=60s\nStartLimitBurst=5\n\n[Service]\nType=exec\nUser=root\nGroup=root\nExecStart={prefix}/bootstrap/bin/uli-ups-bootstrap bootstrap --policy {prefix}/bootstrap/policy.json\nRestart=on-failure\nRestartSec=1s\nTimeoutStopSec=10s\nKillMode=control-group\nUMask=0077\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_SYS_PTRACE\n# Retain the already-bounded UID drop capability across the sandbox exec.\nAmbientCapabilities=CAP_SETUID\nPrivateTmp=yes\nPrivateDevices=yes\nProtectSystem=strict\nProtectHome=yes\nProtectControlGroups=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n# Trusted helper requires openat2; RestrictSUIDSGID would return ENOSYS.\nRestrictSUIDSGID=no\nLockPersonality=yes\nReadWritePaths={prefix}\nRestrictAddressFamilies=AF_UNIX\nMemoryMax=1G\nTasksMax=64\nLimitNOFILE=1024\nStandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=multi-user.target\n",
        plan.instance_id
    )
}
fn polkit(plan: &Plan, user: &str) -> String {
    format!(
        "// Exact static units only; verb=start is deliberately forbidden.\npolkit.addRule(function(action, subject) {{\n if(subject.user !== \"{user}\") return;\n if(action.id.indexOf(\"org.freedesktop.systemd1.\") !== 0) return;\n if(action.id === \"org.freedesktop.systemd1.manage-units\" &&\n (action.lookup(\"unit\") === \"{}\" || action.lookup(\"unit\") === \"{}\" || action.lookup(\"unit\") === \"{}\") &&\n (action.lookup(\"verb\") === \"stop\" || action.lookup(\"verb\") === \"restart\")) return polkit.Result.YES;\n return polkit.Result.NO;\n}});\n",
        plan.application_unit,
        plan.build_unit(),
        plan.bootstrap_unit()
    )
}
fn owned_paths(plan: &Plan) -> [PathBuf; 4] {
    [
        plan.unit_directory.join(plan.agent_unit()),
        plan.unit_directory.join(plan.build_unit()),
        plan.unit_directory.join(plan.bootstrap_unit()),
        plan.rule(),
    ]
}
fn initialize(context: &Context) -> Result<Receipt> {
    let plan = &context.plan;
    let project = directory(&plan.project_root, 0)?;
    if std::fs::symlink_metadata(plan.prefix()).is_ok() {
        let receipt = read_receipt(plan, &context.digest)?;
        project.sync_all()?;
        return Ok(receipt);
    }
    for p in owned_paths(plan) {
        require(
            std::fs::symlink_metadata(p).is_err(),
            "INSTALL_EXTERNAL_FILE_CONFLICT",
        )?;
    }
    let name = random_name(".uliups-install-")?;
    fs::mkdirat(&project, name.as_str(), Mode::from_raw_mode(0o755))?;
    let stage = open_child(&project, &name)?;
    fs::fchown(
        &stage,
        Some(rustix::process::Uid::from_raw(0)),
        Some(rustix::process::Gid::from_raw(0)),
    )?;
    fs::fchmod(&stage, Mode::from_raw_mode(0o755))?;
    let install = ensure_dir(&stage, "install", 0, 0, 0o700)?;
    let receipt = Receipt {
        receipt_version: 1,
        plan_sha256: context.digest.clone(),
        instance_id: plan.instance_id.clone(),
        phase: "INSTALLING".into(),
        error_code: None,
        files: BTreeMap::new(),
    };
    let bytes = serde_json::to_vec(&receipt).map_err(|_| Error("INSTALL_RECEIPT_INVALID"))?;
    atomic_file(
        &install,
        std::ffi::OsStr::new("receipt.json"),
        &bytes,
        0,
        0,
        0o600,
        false,
    )?;
    stage.sync_all()?;
    fs::renameat_with(
        &project,
        name.as_str(),
        &project,
        "UliUpS",
        RenameFlags::NOREPLACE,
    )?;
    project.sync_all()?;
    Ok(receipt)
}
fn main_pid(plan: &Plan) -> Result<u32> {
    let bytes = systemctl(&["show", &plan.agent_unit(), "--property=MainPID", "--value"])?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .filter(|n| *n > 0)
        .ok_or(Error("INSTALL_AGENT_NOT_RUNNING"))
}
fn ready(context: &Context, binary: &Path) -> Result<Value> {
    let plan = &context.plan;
    let config = plan.prefix().join("var/agent.json");
    let until = Instant::now() + Duration::from_secs(15);
    let expected = std::fs::metadata(binary)?;
    loop {
        let attempt = (|| {
            let pid = main_pid(plan)?;
            let process = std::fs::metadata(format!("/proc/{pid}"))?;
            let exe = std::fs::metadata(format!("/proc/{pid}/exe"))?;
            require(
                process.uid() == plan.agent_uid
                    && exe.ino() == expected.ino()
                    && exe.dev() == expected.dev(),
                "INSTALL_AGENT_IDENTITY_MISMATCH",
            )?;
            let out = as_user(
                &context.agent_name,
                binary,
                &[
                    "probe-agent",
                    "--config",
                    config.to_str().ok_or(Error("INSTALL_PATH_INVALID"))?,
                    "--pid",
                    &pid.to_string(),
                ],
                None,
            )?;
            let value: Value =
                serde_json::from_slice(&out).map_err(|_| Error("INSTALL_PROBE_INVALID"))?;
            require(
                value["instance_id"] == plan.instance_id
                    && value["body"]["instance_id"] == plan.instance_id
                    && value["body"]["type"] == "instance_info"
                    && value["body"]["agent_version"] == crate::VERSION,
                "INSTALL_HEALTH_MISMATCH",
            )?;
            require(main_pid(plan)? == pid, "INSTALL_AGENT_RESTARTED")?;
            Ok(value)
        })();
        match attempt {
            Ok(v) => return Ok(v),
            Err(e) if Instant::now() >= until => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}
fn verify_receipt(plan: &Plan, receipt: &Receipt) -> Result<()> {
    for (path, expected) in &receipt.files {
        let candidate = Path::new(path);
        require(
            path_ok(candidate)
                && (candidate.starts_with(plan.prefix())
                    || owned_paths(plan).iter().any(|p| p == candidate)),
            "INSTALL_RECEIPT_PATH_INVALID",
        )?;
        let m = std::fs::symlink_metadata(path)?;
        require(
            m.is_file()
                && m.uid() == expected.uid
                && m.gid() == expected.gid
                && m.mode() & 0o7777 == expected.mode
                && sha(&read(Path::new(path), expected.uid, MAX_BINARY)?) == expected.sha256,
            "INSTALL_MANAGED_FILE_CHANGED",
        )?;
    }
    Ok(())
}
fn operation_lock(plan: &Plan) -> Result<File> {
    let root = directory(&plan.prefix(), 0)?;
    let lock: File = fs::openat2(
        &root,
        "operation.lock",
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        flags(),
    )?
    .into();
    let lm = lock.metadata()?;
    require(
        lm.uid() == 0 && lm.nlink() == 1 && lm.is_file() && lm.mode() & 0o7777 == 0o600,
        "INSTALL_LOCK_UNSAFE",
    )?;
    fs::flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error("INSTALL_BUSY"))?;
    Ok(lock)
}
fn apply(context: &Context, receipt: &mut Receipt) -> Result<Value> {
    let p = &context.plan;
    let prefix = p.prefix();
    let root = directory(&prefix, 0)?;
    let executable = prefix.join(format!("versions/{}/bin/uli-ups", p.binary_sha256));
    if receipt.phase == "READY" {
        verify_receipt(p, receipt)?;
        select(p)?;
        systemctl(&["--no-block", "start", &p.agent_unit()])?;
        let health = ready(context, &executable)?;
        return Ok(
            json!({"code":"INSTALL_ALREADY_READY","installed":true,"changed":false,"prefix":prefix,"health":health["body"]}),
        );
    }
    receipt.phase = "INSTALLING".into();
    receipt.error_code = None;
    save_receipt(p, receipt)?;
    let versions = ensure_dir(&root, "versions", 0, 0, 0o755)?;
    let version = ensure_dir(&versions, &p.binary_sha256, 0, 0, 0o755)?;
    ensure_dir(&version, "bin", 0, 0, 0o755)?;
    let bootstrap = ensure_dir(&root, "bootstrap", 0, 0, 0o755)?;
    ensure_dir(&bootstrap, "bin", 0, 0, 0o755)?;
    ensure_dir(&bootstrap, "state", 0, 0, 0o700)?;
    let var = ensure_dir(&root, "var", p.agent_uid, p.agent_gid, 0o700)?;
    ensure_dir(&var, "state", p.agent_uid, p.agent_gid, 0o700)?;
    ensure_dir(&var, "sources", p.agent_uid, p.agent_gid, 0o700)?;
    ensure_dir(&root, "workspaces", p.agent_uid, p.builder_gid, 0o750)?;
    ensure_dir(&root, "cache", p.builder_uid, p.builder_gid, 0o700)?;
    ensure_dir(&root, "policies", 0, 0, 0o755)?;
    if p.deployment_health.is_some() {
        ensure_dir(&root, "published", p.agent_uid, p.agent_gid, 0o700)?;
    }
    managed_file(
        p,
        receipt,
        &prefix.join("maintenance.lock"),
        b"",
        0,
        p.agent_gid,
        0o640,
    )?;
    managed_file(
        p,
        receipt,
        &prefix.join("bootstrap-status.json"),
        br#"{"schema_version":1,"maintenance":false,"allowed_binary_sha":null}"#,
        0,
        0,
        0o644,
    )?;
    managed_file(p, receipt, &executable, &context.binary, 0, 0, 0o755)?;
    managed_file(
        p,
        receipt,
        &prefix.join("bootstrap/bin/uli-ups-bootstrap"),
        &context.binary,
        0,
        0,
        0o755,
    )?;
    let version = as_user(&context.agent_name, &executable, &["--version"], None)?;
    require(
        std::str::from_utf8(&version)
            .ok()
            .is_some_and(|s| s.trim() == format!("uli-ups {}", crate::VERSION)),
        "INSTALL_AGENT_VERSION_MISMATCH",
    )?;
    let config = json!({"config_version":1,"instance_id":p.instance_id,"app_id":p.app_id,"profile_id":p.profile_id,"agent_home":prefix.join("var"),
        "trust":{"public_key_hex":p.project_public_key_hex,"target_runtime":p.target_runtime,"health_policy_id":p.health_policy_id,"minimum_sequence":1}});
    let config = serde_json::to_vec_pretty(&config).map_err(|_| Error("INSTALL_CONFIG_INVALID"))?;
    managed_file(
        p,
        receipt,
        &prefix.join("var/agent.json"),
        &config,
        p.agent_uid,
        p.agent_gid,
        0o600,
    )?;
    let build = json!({"policy_version":1,"instance_id":p.instance_id,"agent_uid":p.agent_uid,"runtime_uid":p.builder_uid,"runtime_gid":p.builder_gid,
        "runtime_root":prefix.join("workspaces"),"cache_directory":prefix.join("cache"),"node_executable":p.node_executable,"npm_entrypoint":p.npm_entrypoint,
        "node_major":p.node_major,"build_unit":p.build_unit(),"install_deadline_ms":600000,"build_deadline_ms":600000,
        "max_memory_bytes":2147483648u64,"max_tasks":128,"max_cpu_percent":200});
    let build = serde_json::to_vec_pretty(&build).map_err(|_| Error("INSTALL_CONFIG_INVALID"))?;
    managed_file(
        p,
        receipt,
        &prefix.join("policies/build.json"),
        &build,
        0,
        0,
        0o644,
    )?;
    for (name, unit, uid) in [
        (
            "app-control.json",
            p.application_unit.clone(),
            p.application_uid,
        ),
        ("build-control.json", p.build_unit(), p.builder_uid),
    ] {
        let policy = json!({"policy_version":1,"instance_id":p.instance_id,"agent_uid":p.agent_uid,"runtime_uid":uid,"application_unit":unit,"operation_timeout_ms":3000});
        let data =
            serde_json::to_vec_pretty(&policy).map_err(|_| Error("INSTALL_CONFIG_INVALID"))?;
        managed_file(
            p,
            receipt,
            &prefix.join("policies").join(name),
            &data,
            0,
            0,
            0o644,
        )?;
    }
    select(p)?;
    managed_file(
        p,
        receipt,
        &p.unit_directory.join(p.agent_unit()),
        agent_unit(p).as_bytes(),
        0,
        0,
        0o644,
    )?;
    managed_file(
        p,
        receipt,
        &p.unit_directory.join(p.build_unit()),
        build_unit(p).as_bytes(),
        0,
        0,
        0o644,
    )?;
    if let Some(health) = &p.deployment_health {
        let deployment = crate::deployment_policy::Policy {
            policy_version: 1,
            prefix: prefix.clone(),
            instance_id: p.instance_id.clone(),
            agent_uid: p.agent_uid,
            agent_gid: p.agent_gid,
            builder_uid: p.builder_uid,
            builder_gid: p.builder_gid,
            application_uid: p.application_uid,
            health_policy_id: p.health_policy_id.clone(),
            health: health.clone(),
        };
        managed_file(
            p,
            receipt,
            &deployment.path(),
            &serde_json::to_vec(&deployment).map_err(|_| Error("INSTALL_CONFIG_INVALID"))?,
            0,
            0,
            0o644,
        )?;
    }
    let bootstrap_policy = crate::bootstrap::Policy {
        policy_version: 1,
        instance_id: p.instance_id.clone(),
        prefix: prefix.clone(),
        agent_uid: p.agent_uid,
        agent_gid: p.agent_gid,
        builder_uid: p.builder_uid,
        application_uid: p.application_uid,
        agent_unit: p.agent_unit(),
        build_unit: p.build_unit(),
        application_unit: p.application_unit.clone(),
        official_public_key_hex: p.official_public_key_hex.clone(),
        minimum_sequence: 1,
        startup_timeout_ms: 15000,
    };
    let bootstrap_bytes =
        serde_json::to_vec(&bootstrap_policy).map_err(|_| Error("INSTALL_CONFIG_INVALID"))?;
    managed_file(
        p,
        receipt,
        &prefix.join("bootstrap/policy.json"),
        &bootstrap_bytes,
        0,
        0,
        0o600,
    )?;
    let control = crate::self_update::ControlPolicy {
        policy_version: 1,
        instance_id: p.instance_id.clone(),
        prefix: prefix.clone(),
        agent_uid: p.agent_uid,
        bootstrap_unit: p.bootstrap_unit(),
        official_public_key_hex: p.official_public_key_hex.clone(),
        minimum_sequence: 1,
    };
    managed_file(
        p,
        receipt,
        &prefix.join("policies/self-update.json"),
        &serde_json::to_vec(&control).map_err(|_| Error("INSTALL_CONFIG_INVALID"))?,
        0,
        0,
        0o644,
    )?;
    managed_file(
        p,
        receipt,
        &p.unit_directory.join(p.bootstrap_unit()),
        bootstrap_unit(p).as_bytes(),
        0,
        0,
        0o644,
    )?;

    systemctl(&["daemon-reload"])?;
    application_check(p)?;
    // Both static unit files exist and are verified before granting any authority.
    read(&p.unit_directory.join(p.build_unit()), 0, 65536)?;
    managed_file(
        p,
        receipt,
        &p.rule(),
        polkit(p, &context.agent_name).as_bytes(),
        0,
        0,
        0o644,
    )?;
    let mut enable = vec!["enable"];
    if p.unit_directory == Path::new("/run/systemd/system") {
        enable.push("--runtime");
    }
    let agent = p.agent_unit();
    let recovery = p.bootstrap_unit();
    enable.push(&recovery);
    enable.push(&agent);
    systemctl(&enable)?;
    systemctl(&["--no-block", "start", &agent])?;
    let health = ready(context, &executable)?;
    receipt.phase = "READY".into();
    save_receipt(p, receipt)?;
    Ok(
        json!({"code":"INSTALL_READY","installed":true,"changed":true,"prefix":prefix,"agent_unit":agent,"health":health["body"],
        "deployment_enabled":p.deployment_health.is_some(),"self_update_enabled":true}),
    )
}
fn rollback(plan: &Plan, receipt: &mut Receipt, code: &'static str) -> Result<()> {
    let agent = plan.agent_unit();
    let known_agent = receipt.files.contains_key(
        plan.unit_directory
            .join(&agent)
            .to_str()
            .ok_or(Error("INSTALL_PATH_INVALID"))?,
    ) && plan.unit_directory.join(&agent).is_file();
    let stop = if known_agent {
        systemctl(&["stop", &agent])
    } else {
        Ok(Vec::new())
    };
    if stop.is_err() {
        receipt.phase = "FAILED".into();
        receipt.error_code = Some("INSTALL_STOP_FAILED_NEEDS_OPERATOR".into());
        save_receipt(plan, receipt)?;
        return Err(Error("INSTALL_ROLLBACK_NEEDS_OPERATOR"));
    }
    let mut disable = vec!["disable"];
    if plan.unit_directory == Path::new("/run/systemd/system") {
        disable.push("--runtime");
    }
    disable.push(&agent);
    let recovery = plan.bootstrap_unit();
    let _ = systemctl(&["stop", &recovery]);
    let _ = systemctl(&["disable", &recovery]);
    let _ = systemctl(&disable);
    for path in owned_paths(plan) {
        if let Some(expected) = receipt
            .files
            .get(path.to_str().ok_or(Error("INSTALL_PATH_INVALID"))?)
        {
            match std::fs::symlink_metadata(&path) {
                Ok(_) => {
                    require(
                        sha(&read(&path, 0, 65536)?) == expected.sha256,
                        "INSTALL_ROLLBACK_FILE_CHANGED",
                    )?;
                    let parent = directory(path.parent().ok_or(Error("INSTALL_PATH_INVALID"))?, 0)?;
                    fs::unlinkat(
                        &parent,
                        path.file_name().ok_or(Error("INSTALL_PATH_INVALID"))?,
                        AtFlags::empty(),
                    )?;
                    parent.sync_all()?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    if let Some(target) = current_target(plan)? {
        require(
            target == Path::new(&format!("versions/{}", plan.binary_sha256)),
            "INSTALL_ROLLBACK_SELECTION_CHANGED",
        )?;
        let root = directory(&plan.prefix(), 0)?;
        fs::unlinkat(&root, "current", AtFlags::empty())?;
        root.sync_all()?;
    }
    systemctl(&["daemon-reload"])?;
    receipt.phase = "FAILED".into();
    receipt.error_code = Some(code.into());
    save_receipt(plan, receipt)
}
/// check/apply are explicit operator actions. No production host is contacted.
pub fn run(plan_path: &Path, apply_requested: bool) -> Result<Value> {
    let bytes = crate::systemd::root_policy_bytes(plan_path)?;
    let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| Error("INSTALL_PLAN_INVALID"))?;
    let context = preflight(plan)?;
    let existed = std::fs::symlink_metadata(context.plan.prefix()).is_ok();
    if existed {
        read_receipt(&context.plan, &context.digest)?;
    } else {
        for path in owned_paths(&context.plan) {
            require(
                std::fs::symlink_metadata(path).is_err(),
                "INSTALL_EXTERNAL_FILE_CONFLICT",
            )?;
        }
    }
    if !apply_requested {
        return Ok(
            json!({"code":"INSTALL_PLAN_VALID","changed":false,"prefix":context.plan.prefix(),"agent_unit":context.plan.agent_unit(),
            "build_unit":context.plan.build_unit(),"application_unit":context.plan.application_unit,"existing_installation":existed}),
        );
    }
    let _project_lease = directory(&context.plan.project_root, 0)?;
    fs::flock(&_project_lease, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error("INSTALL_BUSY"))?;
    let mut receipt = initialize(&context)?;
    let _operation_lease = operation_lock(&context.plan)?;
    let was_ready = receipt.phase == "READY";
    match apply(&context, &mut receipt) {
        Ok(value) => Ok(value),
        Err(error) => {
            // An unchanged accepted installation is never dismantled after a probe failure.
            if !was_ready {
                rollback(&context.plan, &mut receipt, error.0)?;
            }
            Err(error)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        let key = ed25519_dalek::SigningKey::from_bytes(&[57; 32]).verifying_key();
        Plan {
            plan_version: 1,
            project_root: "/opt/test".into(),
            instance_id: "demo".into(),
            app_id: "app".into(),
            profile_id: "nextjs-systemd".into(),
            target_runtime: "node22".into(),
            health_policy_id: "http".into(),
            project_public_key_hex: hex::encode(key.as_bytes()),
            official_public_key_hex: hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&[58; 32])
                    .verifying_key()
                    .as_bytes(),
            ),
            source_binary: "/opt/setup/uli-ups".into(),
            binary_sha256: "a".repeat(64),
            agent_uid: 1000,
            agent_gid: 1000,
            builder_uid: 1001,
            builder_gid: 1001,
            application_uid: 1002,
            application_gid: 1002,
            application_unit: "test-app.service".into(),
            node_executable: "/usr/bin/node".into(),
            npm_entrypoint: "/usr/share/npm/npm-cli.js".into(),
            node_major: 22,
            unit_directory: "/run/systemd/system".into(),
            deployment_health: None,
        }
    }
    #[test]
    fn valid_plan_is_closed_and_validated() {
        let p = plan();
        p.validate().unwrap();
        let mut value = serde_json::to_value(p).unwrap();
        value["unknown"] = json!(true);
        assert!(serde_json::from_value::<Plan>(value).is_err());
    }
    #[test]
    fn path_and_unit_injection_are_rejected() {
        for path in [
            "/opt/a b",
            "/opt/../escape",
            "/opt/x%j",
            "/opt/x\ny",
            "relative",
            "/",
        ] {
            let mut p = plan();
            p.project_root = path.into();
            assert!(p.validate().is_err(), "{path}");
        }
        let mut p = plan();
        p.application_unit = "good.service\nUser=root".into();
        assert!(p.validate().is_err());
    }
    #[test]
    fn role_root_and_weak_key_are_rejected() {
        let mut p = plan();
        p.builder_uid = 0;
        assert!(p.validate().is_err());
        let mut p = plan();
        p.builder_uid = p.agent_uid;
        assert!(p.validate().is_err());
        let mut p = plan();
        p.builder_gid = p.application_gid;
        assert!(p.validate().is_err());
        let mut p = plan();
        p.official_public_key_hex = "0".repeat(64);
        assert!(p.validate().is_err());
    }
    #[test]
    fn hashes_and_socket_length_are_bounded() {
        let mut p = plan();
        p.binary_sha256 = "ABC".into();
        assert!(p.validate().is_err());
        let mut p = plan();
        p.project_root = format!("/opt/{}", "a".repeat(100)).into();
        assert_eq!(p.validate().unwrap_err().0, "INSTALL_SOCKET_PATH_TOO_LONG");
    }
    #[test]
    fn templates_separate_roles_and_do_not_grant_transient_start() {
        let p = plan();
        let agent = agent_unit(&p);
        assert!(agent.contains("User=1000"));
        assert!(agent.contains("/var/agent.json"));
        assert!(agent.contains("CapabilityBoundingSet=\n"));
        assert!(agent.contains("RestrictSUIDSGID=no\n"));
        assert!(!agent.contains("\nRestrictSUIDSGID=yes\n"));
        assert!(agent.contains("NoNewPrivileges=yes\n"));
        assert!(agent.contains("ProtectSystem=strict\n"));
        let build = build_unit(&p);
        assert!(build.contains("User=1001"));
        assert!(build.contains("RemainAfterExit=yes"));
        assert!(build.contains(
            "InaccessiblePaths=/opt/test/UliUpS/var /run/user /run/dbus /run/systemd/private"
        ));
        let bootstrap = bootstrap_unit(&p);
        assert!(bootstrap.contains("AmbientCapabilities=CAP_SETUID\n"));
        assert!(bootstrap.contains("NoNewPrivileges=yes\n"));
        assert!(bootstrap.contains("RestrictSUIDSGID=no\n"));
        let rule = polkit(&p, "test-agent");
        assert!(!rule.contains("=== \"start\""));
        assert!(!rule.contains("manage-unit-files"));
        assert!(rule.contains("return polkit.Result.NO"));
        assert!(!rule.contains(&p.agent_unit()));
    }
}

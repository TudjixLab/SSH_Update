//! Narrow filesystem/process primitives for the root installer and independent
//! per-project recovery helper. No shell, package-supplied commands or network.
use crate::{
    Error, Result,
    process::{ChildGuard, drain, nonblock},
    require,
};
use rustix::fs::{self as fs, FlockOperation, Mode, OFlags, ResolveFlags};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
pub(crate) fn filename(name: &str) -> Result<()> {
    require(
        !name.is_empty()
            && name.len() <= 200
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.chars().any(char::is_control),
        "HOST_NAME_INVALID",
    )
}
fn flags() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV
}
pub(crate) fn child(parent: &File, name: &str) -> Result<File> {
    filename(name)?;
    Ok(fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        flags(),
    )?
    .into())
}
pub(crate) fn directory(path: &Path) -> Result<File> {
    require(
        path.is_absolute()
            && path
                .components()
                .all(|v| matches!(v, Component::RootDir | Component::Normal(_))),
        "HOST_PATH_INVALID",
    )?;
    let mut file = File::open("/")?;
    for part in path.components() {
        if let Component::Normal(name) = part {
            file = fs::openat2(
                &file,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )?
            .into();
            let m = file.metadata()?;
            require(
                m.uid() == 0 && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0),
                "HOST_PARENT_UNSAFE",
            )?;
        }
    }
    Ok(file)
}
pub(crate) fn owned(file: &File, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let m = file.metadata()?;
    require(
        m.is_dir() && m.uid() == uid && m.gid() == gid && m.mode() & 0o7777 == mode,
        "HOST_DIRECTORY_UNSAFE",
    )
}
pub(crate) fn ensure_child(
    parent: &File,
    name: &str,
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<File> {
    filename(name)?;
    match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {
            let file = child(parent, name)?;
            fs::fchown(
                &file,
                Some(rustix::process::Uid::from_raw(uid)),
                Some(rustix::process::Gid::from_raw(gid)),
            )?;
            fs::fchmod(&file, Mode::from_raw_mode(mode))?;
            file.sync_all()?;
            parent.sync_all()?;
        }
        Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    let file = child(parent, name)?;
    owned(&file, uid, gid, mode)?;
    require(
        file.metadata()?.dev() == parent.metadata()?.dev(),
        "HOST_CROSS_DEVICE",
    )?;
    Ok(file)
}
pub(crate) fn open_regular(parent: &File, name: &str, uid: u32, limit: u64) -> Result<File> {
    filename(name)?;
    let file: File = fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        flags(),
    )?
    .into();
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.uid() == uid
            && m.nlink() == 1
            && m.mode() & 0o7022 == 0
            && m.len() <= limit
            && m.dev() == parent.metadata()?.dev(),
        "HOST_FILE_UNSAFE",
    )?;
    Ok(file)
}
pub(crate) fn read_at(parent: &File, name: &str, uid: u32, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(parent, name, uid, limit as u64)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    require(bytes.len() <= limit, "HOST_FILE_TOO_LARGE")?;
    Ok(bytes)
}
pub(crate) fn read_root(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let parent = directory(path.parent().ok_or(Error("HOST_PATH_INVALID"))?)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error("HOST_PATH_INVALID"))?;
    read_at(&parent, name, 0, limit)
}
pub(crate) fn random_name(prefix: &str) -> Result<String> {
    let mut value = [0u8; 16];
    getrandom::fill(&mut value).map_err(|_| Error("HOST_RANDOM_UNAVAILABLE"))?;
    Ok(format!("{prefix}{}", hex::encode(value)))
}
pub(crate) fn write_new(
    parent: &File,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<()> {
    filename(name)?;
    let mut file: File = fs::openat2(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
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
    parent.sync_all()?;
    Ok(())
}
pub(crate) fn atomic_root(parent: &File, name: &str, bytes: &[u8], mode: u32) -> Result<()> {
    filename(name)?;
    match fs::statat(parent, name, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(m) => require(
            fs::FileType::from_raw_mode(m.st_mode) == fs::FileType::RegularFile
                && m.st_uid == 0
                && m.st_nlink == 1
                && m.st_mode & 0o7022 == 0,
            "HOST_REPLACE_UNSAFE",
        )?,
        Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let temporary = random_name(".write-")?;
    write_new(parent, &temporary, bytes, 0, 0, mode)?;
    fs::renameat(parent, temporary.as_str(), parent, name)?;
    parent.sync_all()?;
    Ok(())
}
pub(crate) fn lock(parent: &File, name: &str) -> Result<File> {
    filename(name)?;
    let file: File = fs::openat2(
        parent,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        flags(),
    )?
    .into();
    let m = file.metadata()?;
    require(
        m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o7777 == 0o600,
        "HOST_LOCK_UNSAFE",
    )?;
    fs::flock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error("HOST_OPERATION_BUSY"))?;
    Ok(file)
}
pub(crate) fn trusted_program(path: &Path) -> Result<PathBuf> {
    let parent = directory(path.parent().ok_or(Error("HOST_PROGRAM_UNSAFE"))?)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Error("HOST_PROGRAM_UNSAFE"))?;
    let file = open_regular(&parent, name, 0, 256 * 1024 * 1024)?;
    require(file.metadata()?.mode() & 0o111 != 0, "HOST_PROGRAM_UNSAFE")?;
    Ok(path.into())
}
pub(crate) fn capture(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    identity: Option<(u32, u32)>,
) -> Result<Vec<u8>> {
    trusted_program(program)?;
    require(
        timeout >= Duration::from_millis(10) && timeout <= Duration::from_secs(120),
        "HOST_TIMEOUT_INVALID",
    )?;
    let mut command;
    if let Some((uid, gid)) = identity {
        require(uid != 0 && gid != 0, "HOST_NONROOT_REQUIRED")?;
        let launcher = Path::new("/usr/bin/setpriv");
        trusted_program(launcher)?;
        command = Command::new(launcher);
        command.args([
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--clear-groups".into(),
            "--no-new-privs".into(),
            "--inh-caps=-all".into(),
            "--ambient-caps=-all".into(),
            "--".into(),
        ]);
        command.arg(program);
    } else {
        command = Command::new(program);
    }
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/nonexistent")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ChildGuard::spawn(&mut command)?;
    let mut out = child
        .process()
        .stdout
        .take()
        .ok_or(Error("HOST_PIPE_MISSING"))?;
    let mut err = child
        .process()
        .stderr
        .take()
        .ok_or(Error("HOST_PIPE_MISSING"))?;
    nonblock(&out)?;
    nonblock(&err)?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let deadline = Instant::now() + timeout;
    loop {
        require(Instant::now() < deadline, "HOST_PROCESS_TIMEOUT")?;
        drain(&mut out, &mut stdout, 65536)?;
        drain(&mut err, &mut stderr, 8192)?;
        if let Some(status) = child.process().try_wait()? {
            child.mark_reaped();
            drain(&mut out, &mut stdout, 65536)?;
            drain(&mut err, &mut stderr, 8192)?;
            require(Instant::now() < deadline, "HOST_PROCESS_TIMEOUT")?;
            require(status.success(), "HOST_PROCESS_FAILED")?;
            return Ok(stdout);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
pub(crate) fn systemctl(args: &[&str]) -> Result<Vec<u8>> {
    let mut argv = vec!["--system", "--no-pager", "--no-ask-password"];
    argv.extend_from_slice(args);
    capture(
        Path::new("/usr/bin/systemctl"),
        &argv,
        Duration::from_secs(15),
        None,
    )
}

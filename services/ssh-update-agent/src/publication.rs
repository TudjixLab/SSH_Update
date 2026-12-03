//! Immutable application publications created from a stopped, isolated builder.
//! An ACL grants only the application UID read/execute; neither builder nor app
//! may modify earlier publications. The agent never joins the application's group.
use crate::{Error, Result, identifier, require};
use rustix::fs::{
    self as fs, AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, XattrFlags,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};
const MARKER: &str = ".ssh-update-publication.json";
const MAX_ENTRIES: usize = 500_000;
const MAX_BYTES: u64 = 32 * 1024 * 1024 * 1024;
fn flags() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV
}
fn open_dir(fd: &File, name: &str) -> Result<File> {
    Ok(fs::openat2(
        fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        flags(),
    )?
    .into())
}
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
fn gid() -> u32 {
    rustix::process::getegid().as_raw()
}
fn acl(uid: u32, dir: bool, exec: bool) -> Vec<u8> {
    // Linux system.posix_acl_access v2: owner, named user, group, mask, other.
    let owner = if dir || exec { 7u16 } else { 6 };
    let reader = if dir || exec { 5u16 } else { 4 };
    let mut bytes = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (1u16, owner, u32::MAX),
        (2, reader, uid),
        (4, 0, u32::MAX),
        (16, reader, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&permissions.to_le_bytes());
        bytes.extend_from_slice(&id.to_le_bytes());
    }
    bytes
}
fn apply_acl(fd: &File, app: u32, dir: bool, exec: bool) -> Result<()> {
    fs::fsetxattr(
        fd,
        "system.posix_acl_access",
        &acl(app, dir, exec),
        XattrFlags::empty(),
    )?;
    check_acl(fd, app, dir, exec)
}
fn check_acl(fd: &File, app: u32, dir: bool, exec: bool) -> Result<()> {
    let m = fd.metadata()?;
    let expected = acl(app, dir, exec);
    let mut buffer = [0u8; 128];
    let n = fs::fgetxattr(fd, "system.posix_acl_access", &mut buffer)?;
    require(
        m.uid() == uid()
            && m.gid() == gid()
            && m.mode() & 0o7777 == if dir || exec { 0o750 } else { 0o640 }
            && n == expected.len()
            && buffer[..n] == expected,
        "PUBLISH_ACL_UNSAFE",
    )
}
fn make_dir(parent: &File, name: &str) -> Result<File> {
    fs::mkdirat(parent, name, Mode::from_raw_mode(0o700))?;
    open_dir(parent, name)
}
fn child(parent: &File, name: &str, app: Option<u32>) -> Result<File> {
    let (d, created) = match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => (open_dir(parent, name)?, true),
        Err(rustix::io::Errno::EXIST) => (open_dir(parent, name)?, false),
        Err(e) => return Err(e.into()),
    };
    let m = d.metadata()?;
    require(
        m.uid() == uid() && m.gid() == gid() && m.dev() == parent.metadata()?.dev(),
        "PUBLISH_DIRECTORY_UNSAFE",
    )?;
    if let Some(app) = app {
        if created {
            apply_acl(&d, app, true, false)?;
        } else {
            check_acl(&d, app, true, false)?;
        }
    } else {
        require(m.mode() & 0o7777 == 0o700, "PUBLISH_DIRECTORY_UNSAFE")?;
    }
    d.sync_all()?;
    parent.sync_all()?;
    Ok(d)
}
fn names(dir: &File) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::Dir::read_from(dir)? {
        let e = entry?;
        let name = e
            .file_name()
            .to_str()
            .map_err(|_| Error("PUBLISH_NAME_INVALID"))?;
        if name == "." || name == ".." {
            continue;
        }
        require(
            !name.is_empty()
                && name.len() <= 255
                && !name.contains('/')
                && !name.chars().any(char::is_control),
            "PUBLISH_NAME_INVALID",
        )?;
        names.push(name.to_owned());
        require(names.len() <= MAX_ENTRIES, "PUBLISH_QUOTA")?;
    }
    names.sort_unstable();
    Ok(names)
}
fn safe_link(path: &str, target: &str) -> Result<()> {
    require(
        !target.is_empty()
            && !Path::new(target).is_absolute()
            && target.len() <= 4096
            && !target.chars().any(char::is_control),
        "PUBLISH_LINK_UNSAFE",
    )?;
    let mut depth = path.split('/').count() - 1;
    for c in Path::new(target).components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return Err(Error("PUBLISH_LINK_UNSAFE")),
        }
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub release_id: String,
    pub digest: String,
    pub entries: usize,
    pub bytes: u64,
}
struct Walker {
    hash: Sha256,
    entries: usize,
    bytes: u64,
    links: BTreeSet<String>,
    device: u64,
    builder: Option<(u32, u32)>,
    app: u32,
}
impl Walker {
    fn record(&mut self, kind: u8, path: &str, bytes: &[u8]) -> Result<()> {
        self.entries += 1;
        require(
            self.entries <= MAX_ENTRIES && path.len() <= 4096,
            "PUBLISH_QUOTA",
        )?;
        self.hash.update([kind]);
        self.hash.update((path.len() as u64).to_le_bytes());
        self.hash.update(path.as_bytes());
        self.hash.update((bytes.len() as u64).to_le_bytes());
        self.hash.update(bytes);
        Ok(())
    }
    fn walk(
        &mut self,
        source: &File,
        dest: Option<&File>,
        relative: &str,
        depth: usize,
    ) -> Result<()> {
        require(depth <= 64, "PUBLISH_QUOTA")?;
        for name in names(source)? {
            if depth == 0 && name == MARKER {
                require(dest.is_none(), "PUBLISH_RESERVED_PATH")?;
                continue;
            }
            // The existing build-worker logs never become application artifacts.
            if dest.is_some()
                && depth == 0
                && name.starts_with(".uliups-build-")
                && name.ends_with(".log")
            {
                continue;
            }
            let path = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            let st = fs::statat(source, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = FileType::from_raw_mode(st.st_mode);
            require(st.st_dev == self.device, "PUBLISH_CROSS_DEVICE")?;
            if let Some((builder, g)) = self.builder {
                require(
                    (st.st_uid == uid() || st.st_uid == builder) && st.st_gid == g,
                    "PUBLISH_FOREIGN_OWNER",
                )?;
            } else {
                require(
                    st.st_uid == uid() && st.st_gid == gid(),
                    "PUBLISH_FOREIGN_OWNER",
                )?;
            }
            match kind {
                FileType::Directory => {
                    let dir = open_dir(source, &name)?;
                    require(dir.metadata()?.ino() == st.st_ino, "PUBLISH_SOURCE_CHANGED")?;
                    self.record(b'd', &path, b"")?;
                    if let Some(dest) = dest {
                        let output = make_dir(dest, &name)?;
                        self.walk(&dir, Some(&output), &path, depth + 1)?;
                        apply_acl(&output, self.app, true, false)?;
                        output.sync_all()?;
                    } else {
                        check_acl(&dir, self.app, true, false)?;
                        self.walk(&dir, None, &path, depth + 1)?;
                    }
                }
                FileType::RegularFile => {
                    require(
                        st.st_nlink == 1 && st.st_mode & 0o7000 == 0 && st.st_size >= 0,
                        "PUBLISH_FILE_UNSAFE",
                    )?;
                    let size = st.st_size as u64;
                    self.bytes = self.bytes.checked_add(size).ok_or(Error("PUBLISH_QUOTA"))?;
                    require(self.bytes <= MAX_BYTES, "PUBLISH_QUOTA")?;
                    let mut input: File = fs::openat2(
                        source,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                        flags(),
                    )?
                    .into();
                    let before = input.metadata()?;
                    require(
                        before.ino() == st.st_ino
                            && before.dev() == st.st_dev
                            && before.uid() == st.st_uid
                            && before.gid() == st.st_gid
                            && before.mode() == st.st_mode
                            && before.nlink() == 1
                            && before.len() == size,
                        "PUBLISH_SOURCE_CHANGED",
                    )?;
                    let exec = st.st_mode & 0o111 != 0;
                    let mut output = dest
                        .map(|d| {
                            fs::openat2(
                                d,
                                name.as_str(),
                                OFlags::WRONLY
                                    | OFlags::CREATE
                                    | OFlags::EXCL
                                    | OFlags::NOFOLLOW
                                    | OFlags::CLOEXEC,
                                Mode::from_raw_mode(0o600),
                                flags(),
                            )
                            .map(File::from)
                        })
                        .transpose()?;
                    if dest.is_none() {
                        check_acl(&input, self.app, false, exec)?;
                    }
                    let mut hash = Sha256::new();
                    let mut actual = 0u64;
                    let mut buffer = [0u8; 65536];
                    loop {
                        let n = input.read(&mut buffer)?;
                        if n == 0 {
                            break;
                        }
                        actual += n as u64;
                        require(actual <= size, "PUBLISH_SOURCE_CHANGED")?;
                        hash.update(&buffer[..n]);
                        if let Some(out) = output.as_mut() {
                            out.write_all(&buffer[..n])?;
                        }
                    }
                    let after = input.metadata()?;
                    require(
                        actual == size
                            && before.len() == after.len()
                            && before.mtime() == after.mtime()
                            && before.mtime_nsec() == after.mtime_nsec()
                            && before.ctime() == after.ctime()
                            && before.ctime_nsec() == after.ctime_nsec(),
                        "PUBLISH_SOURCE_CHANGED",
                    )?;
                    let result = hash.finalize();
                    let mut detail = size.to_le_bytes().to_vec();
                    detail.push(u8::from(exec));
                    detail.extend_from_slice(&result);
                    self.record(b'f', &path, &detail)?;
                    if let Some(out) = output {
                        apply_acl(&out, self.app, false, exec)?;
                        out.sync_all()?;
                    }
                }
                FileType::Symlink => {
                    let target = fs::readlinkat(source, name.as_str(), Vec::new())?;
                    let target = target.to_str().map_err(|_| Error("PUBLISH_LINK_UNSAFE"))?;
                    safe_link(&path, target)?;
                    if let Some(dest) = dest {
                        fs::symlinkat(target, dest, name.as_str())?;
                    }
                    self.record(b'l', &path, target.as_bytes())?;
                    self.links.insert(path);
                }
                _ => return Err(Error("PUBLISH_SPECIAL_FILE")),
            }
        }
        Ok(())
    }
    fn finish(self, root: &File, id: &str) -> Result<Receipt> {
        for link in &self.links {
            // npm .bin links are permitted only if their resolved targets stay
            // within this same publication. No magic links, mounts or dangling links.
            let target: File = fs::openat2(
                root,
                link.as_str(),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
            )?
            .into();
            require(
                target.metadata()?.is_file() || target.metadata()?.is_dir(),
                "PUBLISH_LINK_UNSAFE",
            )?;
        }
        Ok(Receipt {
            release_id: id.into(),
            digest: hex::encode(self.hash.finalize()),
            entries: self.entries,
            bytes: self.bytes,
        })
    }
}
pub struct Publication {
    root: File,
    releases: File,
    staging: File,
    app_uid: u32,
}
impl Publication {
    pub fn open(prefix: &Path, app_uid: u32) -> Result<Self> {
        require(
            uid() != 0 && app_uid != 0 && uid() != app_uid,
            "PUBLISH_IDENTITY",
        )?;
        let base = crate::privileged::directory(prefix)?;
        let root = crate::config::directory(&prefix.join("published"), false)?;
        let meta = root.metadata()?;
        require(
            meta.uid() == uid() && meta.gid() == gid() && meta.dev() == base.metadata()?.dev(),
            "PUBLISH_DIRECTORY_UNSAFE",
        )?;
        if meta.mode() & 0o7777 == 0o700 {
            apply_acl(&root, app_uid, true, false)?;
        } else {
            check_acl(&root, app_uid, true, false)?;
        }
        root.sync_all()?;
        let releases = child(&root, "releases", Some(app_uid))?;
        let staging = child(&root, "staging", None)?;
        Ok(Self {
            root,
            releases,
            staging,
            app_uid,
        })
    }
    pub fn current(&self) -> Result<Option<String>> {
        match fs::statat(&self.root, "current", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                require(
                    FileType::from_raw_mode(st.st_mode) == FileType::Symlink && st.st_uid == uid(),
                    "PUBLISH_SELECTION_UNSAFE",
                )?;
                let target = fs::readlinkat(&self.root, "current", Vec::new())?;
                let id = target
                    .to_str()
                    .ok()
                    .and_then(|t| t.strip_prefix("releases/"))
                    .filter(|v| identifier(v))
                    .ok_or(Error("PUBLISH_SELECTION_UNSAFE"))?;
                Ok(Some(id.into()))
            }
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    pub fn publish(
        &self,
        workspace: &Path,
        id: &str,
        builder_uid: u32,
        builder_gid: u32,
    ) -> Result<Receipt> {
        require(identifier(id), "PUBLISH_ID_INVALID")?;
        match fs::statat(&self.releases, id, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(_) => return Err(Error("PUBLISH_RELEASE_EXISTS")),
            Err(e) => return Err(e.into()),
        }
        let root = crate::config::directory(workspace, false)?;
        let pool = open_dir(&root, "releases")?;
        let source = open_dir(&pool, id)?;
        let m = source.metadata()?;
        require(
            m.uid() == uid() && m.gid() == builder_gid && m.mode() & 0o7777 == 0o2770,
            "PUBLISH_WORKSPACE_UNSAFE",
        )?;
        let temporary = crate::privileged::random_name(".publish-")?;
        let stage = make_dir(&self.staging, &temporary)?;
        let mut walker = Walker {
            hash: Sha256::new(),
            entries: 0,
            bytes: 0,
            links: BTreeSet::new(),
            device: m.dev(),
            builder: Some((builder_uid, builder_gid)),
            app: self.app_uid,
        };
        walker.walk(&source, Some(&stage), "", 0)?;
        let receipt = walker.finish(&stage, id)?;
        let mut marker: File = fs::openat2(
            &stage,
            MARKER,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            flags(),
        )?
        .into();
        marker.write_all(
            &serde_json::to_vec(&receipt).map_err(|_| Error("PUBLISH_RECEIPT_INVALID"))?,
        )?;
        apply_acl(&marker, self.app_uid, false, false)?;
        marker.sync_all()?;
        apply_acl(&stage, self.app_uid, true, false)?;
        stage.sync_all()?;
        self.staging.sync_all()?;
        fs::renameat_with(
            &self.staging,
            temporary.as_str(),
            &self.releases,
            id,
            RenameFlags::NOREPLACE,
        )?;
        self.releases.sync_all()?;
        self.staging.sync_all()?;
        self.root.sync_all()?;
        Ok(receipt)
    }
    pub fn verify(&self, id: &str) -> Result<Receipt> {
        require(identifier(id), "PUBLISH_ID_INVALID")?;
        let leaf = open_dir(&self.releases, id)?;
        check_acl(&leaf, self.app_uid, true, false)?;
        let mut marker: File = fs::openat2(
            &leaf,
            MARKER,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            flags(),
        )?
        .into();
        check_acl(&marker, self.app_uid, false, false)?;
        let m = marker.metadata()?;
        require(
            m.is_file() && m.nlink() == 1 && m.len() <= 4096,
            "PUBLISH_RECEIPT_INVALID",
        )?;
        let mut bytes = Vec::new();
        marker.read_to_end(&mut bytes)?;
        let receipt: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| Error("PUBLISH_RECEIPT_INVALID"))?;
        let mut walker = Walker {
            hash: Sha256::new(),
            entries: 0,
            bytes: 0,
            links: BTreeSet::new(),
            device: leaf.metadata()?.dev(),
            builder: None,
            app: self.app_uid,
        };
        walker.walk(&leaf, None, "", 0)?;
        let actual = walker.finish(&leaf, id)?;
        require(receipt == actual, "PUBLISH_DIGEST_MISMATCH")?;
        self.releases.sync_all()?;
        self.staging.sync_all()?;
        self.root.sync_all()?;
        Ok(receipt)
    }
    pub fn select(&self, id: &str) -> Result<()> {
        self.verify(id)?;
        self.current()?;
        let temp = crate::privileged::random_name(".current-")?;
        fs::symlinkat(format!("releases/{id}"), &self.root, temp.as_str())?;
        self.root.sync_all()?;
        fs::renameat(&self.root, temp.as_str(), &self.root, "current")?;
        self.root.sync_all()?;
        Ok(())
    }
    pub fn clear(&self, expected: &str) -> Result<()> {
        match self.current()?.as_deref() {
            None => Ok(()),
            Some(id) if id == expected => {
                fs::unlinkat(&self.root, "current", AtFlags::empty())?;
                self.root.sync_all()?;
                Ok(())
            }
            _ => Err(Error("PUBLISH_SELECTION_CONFLICT")),
        }
    }
}
pub fn resolve_current(prefix: &Path) -> Result<(String, PathBuf)> {
    let published = crate::config::directory(&prefix.join("published"), false)?;
    let st = fs::statat(&published, "current", AtFlags::SYMLINK_NOFOLLOW)?;
    require(
        FileType::from_raw_mode(st.st_mode) == FileType::Symlink && st.st_uid == uid(),
        "PUBLISH_SELECTION_UNSAFE",
    )?;
    let t = fs::readlinkat(&published, "current", Vec::new())?;
    let id = t
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("releases/"))
        .filter(|v| identifier(v))
        .ok_or(Error("PUBLISH_SELECTION_UNSAFE"))?;
    let releases = open_dir(&published, "releases")?;
    let leaf = open_dir(&releases, id)?;
    require(leaf.metadata()?.uid() == uid(), "PUBLISH_SELECTION_UNSAFE")?;
    Ok((id.into(), prefix.join("published/releases").join(id)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_links_cannot_escape_publication() {
        assert!(safe_link("node_modules/.bin/next", "../next/dist/bin/next").is_ok());
        assert!(safe_link("x", "/etc/passwd").is_err());
        assert!(safe_link("a/x", "../../outside").is_err());
        assert!(safe_link("x", "").is_err());
    }
    #[test]
    fn publication_walker_rejects_a_foreign_hardlink() {
        let t = tempfile::tempdir().unwrap();
        let source = t.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let output = t.path().join("output");
        std::fs::create_dir(&output).unwrap();
        std::fs::write(source.join("file"), b"test").unwrap();
        std::fs::hard_link(source.join("file"), t.path().join("outside")).unwrap();
        let source = File::open(source).unwrap();
        let output = File::open(output).unwrap();
        let mut walker = Walker {
            hash: Sha256::new(),
            entries: 0,
            bytes: 0,
            links: BTreeSet::new(),
            device: source.metadata().unwrap().dev(),
            builder: Some((uid(), gid())),
            app: 1,
        };
        assert_eq!(
            walker.walk(&source, Some(&output), "", 0).unwrap_err().0,
            "PUBLISH_FILE_UNSAFE"
        );
    }
}

//! Cold checkpoints for the agent's own state only.
//!
//! Caller must stop the agent and hold its exclusive maintenance lease throughout.
//! No SQL, application database, media, symlink traversal or recursive deletion.
//! Failed/partial snapshots and quarantined state are retained for safe recovery.
use crate::{Error, Result, privileged as host, require};
use rustix::fs::{self as fs, AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

const MAX_ENTRIES: usize = 100_000;
const MAX_DEPTH: usize = 32;
const MAX_PATH: usize = 1024;
const MAX_TOTAL: u64 = 32 * 1024 * 1024 * 1024;
const MAX_INVENTORY: usize = 128 * 1024 * 1024;
const RESERVED_FREE: u64 = 16 * 1024 * 1024;
const INVENTORY: &str = "inventory.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    directory: bool,
    size: u64,
    sha256: Option<String>,
    mode: u32,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema_version: u16,
    agent_uid: u32,
    agent_gid: u32,
    total_bytes: u64,
    entries: Vec<Entry>,
}
fn role(uid: u32, gid: u32) -> Result<()> {
    require(
        uid != 0 && uid != u32::MAX && gid != 0 && gid != u32::MAX,
        "CHECKPOINT_ROLE_INVALID",
    )
}
fn root_only(uid: u32, gid: u32) -> Result<()> {
    require(
        rustix::process::geteuid().as_raw() == 0,
        "CHECKPOINT_ROOT_REQUIRED",
    )?;
    role(uid, gid)
}
fn sha(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn path_ok(path: &str) -> Result<()> {
    require(
        !path.is_empty()
            && path.len() <= MAX_PATH
            && !path.starts_with('/')
            && !path.contains('\\')
            && !path.contains(':'),
        "CHECKPOINT_PATH_INVALID",
    )?;
    let mut count = 0usize;
    for part in path.split('/') {
        require(
            !part.is_empty()
                && part.len() <= 200
                && part != "."
                && part != ".."
                && !part.chars().any(char::is_control),
            "CHECKPOINT_PATH_INVALID",
        )?;
        count += 1;
    }
    require(count <= MAX_DEPTH, "CHECKPOINT_DEPTH_LIMIT")
}
impl Inventory {
    fn validate(&self, uid: u32, gid: u32) -> Result<()> {
        role(uid, gid)?;
        require(
            self.schema_version == 1 && self.agent_uid == uid && self.agent_gid == gid,
            "CHECKPOINT_INVENTORY_IDENTITY",
        )?;
        require(
            self.entries.len() <= MAX_ENTRIES && self.total_bytes <= MAX_TOTAL,
            "CHECKPOINT_QUOTA",
        )?;
        let mut previous: Option<&str> = None;
        let mut directories = BTreeSet::new();
        directories.insert("");
        let mut total = 0u64;
        for entry in &self.entries {
            path_ok(&entry.path)?;
            require(
                previous.is_none_or(|p| p < entry.path.as_str()),
                "CHECKPOINT_INVENTORY_ORDER",
            )?;
            previous = Some(&entry.path);
            if entry.directory {
                require(
                    entry.mode == 0o700 && entry.size == 0 && entry.sha256.is_none(),
                    "CHECKPOINT_INVENTORY_ENTRY",
                )?;
                directories.insert(entry.path.as_str());
            } else {
                require(
                    matches!(entry.mode, 0o600 | 0o644) && entry.sha256.as_deref().is_some_and(sha),
                    "CHECKPOINT_INVENTORY_ENTRY",
                )?;
                total = total
                    .checked_add(entry.size)
                    .ok_or(Error("CHECKPOINT_QUOTA"))?;
                require(total <= MAX_TOTAL, "CHECKPOINT_QUOTA")?;
            }
        }
        for entry in &self.entries {
            let parent = entry.path.rsplit_once('/').map_or("", |(parent, _)| parent);
            require(directories.contains(parent), "CHECKPOINT_PARENT_MISSING")?;
        }
        require(total == self.total_bytes, "CHECKPOINT_INVENTORY_TOTAL")
    }
}
fn flags() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV
}
fn unchanged(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.uid() == after.uid()
        && before.gid() == after.gid()
        && before.mode() == after.mode()
        && before.nlink() == after.nlink()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}
fn source_dir(file: &File, uid: u32, gid: u32, device: u64) -> Result<Metadata> {
    let m = file.metadata()?;
    require(
        m.is_dir()
            && m.uid() == uid
            && m.gid() == gid
            && m.mode() & 0o7777 == 0o700
            && m.nlink() > 0
            && m.dev() == device,
        "CHECKPOINT_DIRECTORY_UNSAFE",
    )?;
    Ok(m)
}
fn private_root(file: &File) -> Result<()> {
    host::owned(file, 0, 0, 0o700)
}
fn free_space(directory: &File, required: u64) -> Result<()> {
    let space = fs::fstatvfs(directory)?;
    let free = space.f_bavail.saturating_mul(space.f_frsize);
    require(
        free >= required.saturating_add(RESERVED_FREE)
            && (space.f_files == 0 || space.f_favail > 1),
        "CHECKPOINT_SPACE_REQUIRED",
    )
}
fn mkdir_new(parent: &File, name: &str) -> Result<File> {
    host::filename(name)?;
    match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => return Err(Error("CHECKPOINT_EXISTS")),
        Err(error) => return Err(error.into()),
    }
    let dir = host::child(parent, name)?;
    fs::fchown(
        &dir,
        Some(rustix::process::Uid::from_raw(0)),
        Some(rustix::process::Gid::from_raw(0)),
    )?;
    fs::fchmod(&dir, Mode::from_raw_mode(0o700))?;
    private_root(&dir)?;
    require(
        dir.metadata()?.dev() == parent.metadata()?.dev(),
        "CHECKPOINT_CROSS_DEVICE",
    )?;
    dir.sync_all()?;
    parent.sync_all()?;
    Ok(dir)
}
fn names(directory: &File) -> Result<Vec<String>> {
    // The procfd alias is for enumeration only. All descendants are subsequently
    // opened/stat'ed relative to this pinned descriptor with no-follow/openat2.
    let mut result = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error("CHECKPOINT_PATH_INVALID"))?;
        host::filename(&name)?;
        result.push(name);
        require(result.len() <= MAX_ENTRIES + 1, "CHECKPOINT_QUOTA")?;
    }
    result.sort();
    Ok(result)
}
#[derive(Clone, Copy)]
enum SourceKind {
    Agent,
    Checkpoint,
}
type Expected<'a> = BTreeMap<&'a str, &'a Entry>;
struct Walker<'a> {
    uid: u32,
    gid: u32,
    device: u64,
    kind: SourceKind,
    expected: Option<&'a Expected<'a>>,
    output_owner: (u32, u32),
    seen: BTreeSet<&'a str>,
    entries: Vec<Entry>,
    count: usize,
    bytes: u64,
}
impl<'a> Walker<'a> {
    fn new(
        source: &File,
        uid: u32,
        gid: u32,
        kind: SourceKind,
        expected: Option<&'a Expected<'a>>,
        output_owner: (u32, u32),
    ) -> Result<Self> {
        let device = source.metadata()?.dev();
        source_dir(source, uid, gid, device)?;
        Ok(Self {
            uid,
            gid,
            device,
            kind,
            expected,
            output_owner,
            seen: BTreeSet::new(),
            entries: Vec::new(),
            count: 0,
            bytes: 0,
        })
    }
    fn expected_entry(&self, path: &str) -> Result<Option<&'a Entry>> {
        match self.expected {
            Some(map) => map
                .get(path)
                .copied()
                .map(Some)
                .ok_or(Error("CHECKPOINT_UNKNOWN_ENTRY")),
            None => Ok(None),
        }
    }
    fn claim(&mut self, path: &str, directory: bool, size: u64, actual_mode: u32) -> Result<u32> {
        path_ok(path)?;
        self.count = self.count.checked_add(1).ok_or(Error("CHECKPOINT_QUOTA"))?;
        require(self.count <= MAX_ENTRIES, "CHECKPOINT_QUOTA")?;
        self.bytes = self
            .bytes
            .checked_add(size)
            .ok_or(Error("CHECKPOINT_QUOTA"))?;
        require(self.bytes <= MAX_TOTAL, "CHECKPOINT_QUOTA")?;
        if let Some(expected) = self.expected_entry(path)? {
            require(
                expected.directory == directory && expected.size == size,
                "CHECKPOINT_CONTENT_MISMATCH",
            )?;
            if matches!(self.kind, SourceKind::Agent) {
                require(expected.mode == actual_mode, "CHECKPOINT_CONTENT_MISMATCH")?;
            }
            Ok(expected.mode)
        } else {
            require(
                matches!(self.kind, SourceKind::Agent),
                "CHECKPOINT_INVENTORY_MISSING",
            )?;
            Ok(actual_mode)
        }
    }
    fn record(&mut self, entry: Entry) -> Result<()> {
        if let Some(expected) = self.expected_entry(&entry.path)? {
            require(*expected == entry, "CHECKPOINT_CONTENT_MISMATCH")?;
            self.seen.insert(expected.path.as_str());
        } else {
            self.entries.push(entry);
        }
        Ok(())
    }
    fn finish(mut self) -> Result<(Vec<Entry>, u64)> {
        if let Some(expected) = self.expected {
            require(
                self.seen.len() == expected.len(),
                "CHECKPOINT_ENTRY_MISSING",
            )?;
        } else {
            self.entries.sort_by(|a, b| a.path.cmp(&b.path));
        }
        Ok((self.entries, self.bytes))
    }
    fn visit(
        &mut self,
        source: &File,
        destination: Option<&File>,
        prefix: &str,
        depth: usize,
    ) -> Result<()> {
        require(depth <= MAX_DEPTH, "CHECKPOINT_DEPTH_LIMIT")?;
        let before = source_dir(source, self.uid, self.gid, self.device)?;
        for name in names(source)? {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let status = fs::statat(source, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = FileType::from_raw_mode(status.st_mode);
            if kind == FileType::Socket
                && depth == 0
                && name == "control.sock"
                && matches!(self.kind, SourceKind::Agent)
            {
                require(
                    status.st_uid == self.uid
                        && status.st_gid == self.gid
                        && status.st_mode & 0o7777 == 0o600
                        && status.st_nlink == 1,
                    "CHECKPOINT_SOCKET_UNSAFE",
                )?;
                continue;
            }
            match kind {
                FileType::Directory => {
                    let child = host::child(source, &name)?;
                    source_dir(&child, self.uid, self.gid, self.device)?;
                    self.claim(&path, true, 0, 0o700)?;
                    self.record(Entry {
                        path: path.clone(),
                        directory: true,
                        size: 0,
                        sha256: None,
                        mode: 0o700,
                    })?;
                    let out = destination
                        .map(|parent| mkdir_new(parent, &name))
                        .transpose()?;
                    self.visit(&child, out.as_ref(), &path, depth + 1)?;
                }
                FileType::RegularFile => self.file(source, destination, &name, &path)?,
                _ => return Err(Error("CHECKPOINT_SPECIAL_FILE_REJECTED")),
            }
        }
        require(
            unchanged(&before, &source.metadata()?),
            "CHECKPOINT_SOURCE_CHANGED",
        )?;
        if let Some(destination) = destination {
            let (uid, gid) = self.output_owner;
            fs::fchown(
                destination,
                Some(rustix::process::Uid::from_raw(uid)),
                Some(rustix::process::Gid::from_raw(gid)),
            )?;
            fs::fchmod(destination, Mode::from_raw_mode(0o700))?;
            destination.sync_all()?;
        }
        Ok(())
    }
    fn file(
        &mut self,
        parent: &File,
        destination: Option<&File>,
        name: &str,
        path: &str,
    ) -> Result<()> {
        let mut input = host::open_regular(parent, name, self.uid, MAX_TOTAL)?;
        let before = input.metadata()?;
        let actual_mode = before.mode() & 0o7777;
        let mode_safe = match self.kind {
            SourceKind::Agent => matches!(actual_mode, 0o600 | 0o644),
            SourceKind::Checkpoint => actual_mode == 0o600,
        };
        require(
            before.gid() == self.gid
                && before.dev() == self.device
                && mode_safe
                && before.nlink() == 1,
            "CHECKPOINT_FILE_UNSAFE",
        )?;
        let mode = self.claim(path, false, before.len(), actual_mode)?;
        let mut output: Option<File> = if let Some(destination) = destination {
            free_space(destination, before.len())?;
            Some(
                fs::openat2(
                    destination,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::CLOEXEC
                        | OFlags::NOFOLLOW,
                    Mode::from_raw_mode(0o600),
                    flags(),
                )?
                .into(),
            )
        } else {
            None
        };
        let mut hash = Sha256::new();
        let mut copied = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let n = match input.read(&mut buffer) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if n == 0 {
                break;
            }
            copied = copied
                .checked_add(n as u64)
                .ok_or(Error("CHECKPOINT_QUOTA"))?;
            require(copied <= before.len(), "CHECKPOINT_SOURCE_CHANGED")?;
            hash.update(&buffer[..n]);
            if let Some(output) = output.as_mut() {
                let destination = destination.ok_or(Error("CHECKPOINT_INTERNAL_STATE"))?;
                free_space(destination, n as u64)?;
                output.write_all(&buffer[..n])?;
            }
        }
        require(
            copied == before.len() && unchanged(&before, &input.metadata()?),
            "CHECKPOINT_SOURCE_CHANGED",
        )?;
        let digest = hex::encode(hash.finalize());
        self.record(Entry {
            path: path.into(),
            directory: false,
            size: copied,
            sha256: Some(digest),
            mode,
        })?;
        if let Some(output) = output {
            require(
                output.metadata()?.len() == copied,
                "CHECKPOINT_COPY_INCOMPLETE",
            )?;
            let (uid, gid) = self.output_owner;
            let output_mode = if uid == 0 { 0o600 } else { mode };
            fs::fchown(
                &output,
                Some(rustix::process::Uid::from_raw(uid)),
                Some(rustix::process::Gid::from_raw(gid)),
            )?;
            fs::fchmod(&output, Mode::from_raw_mode(output_mode))?;
            output.sync_all()?;
        }
        Ok(())
    }
}

/// Creates a NEW root-owned checkpoint. Existing names/partial attempts are never
/// overwritten. Only the final inventory hash acknowledges a complete checkpoint.
pub(crate) fn backup(
    source: &File,
    dest_parent: &File,
    name: &str,
    agent_uid: u32,
    agent_gid: u32,
) -> Result<String> {
    root_only(agent_uid, agent_gid)?;
    private_root(dest_parent)?;
    host::filename(name)?;
    source_dir(source, agent_uid, agent_gid, source.metadata()?.dev())?;
    free_space(dest_parent, 0)?;
    let checkpoint = mkdir_new(dest_parent, name)?;
    let data = mkdir_new(&checkpoint, "data")?;
    let mut walk = Walker::new(
        source,
        agent_uid,
        agent_gid,
        SourceKind::Agent,
        None,
        (0, 0),
    )?;
    walk.visit(source, Some(&data), "", 0)?;
    let (entries, total_bytes) = walk.finish()?;
    let inventory = Inventory {
        schema_version: 1,
        agent_uid,
        agent_gid,
        total_bytes,
        entries,
    };
    inventory.validate(agent_uid, agent_gid)?;
    let bytes =
        serde_json::to_vec(&inventory).map_err(|_| Error("CHECKPOINT_INVENTORY_INVALID"))?;
    require(bytes.len() <= MAX_INVENTORY, "CHECKPOINT_INVENTORY_LIMIT")?;
    free_space(&checkpoint, bytes.len() as u64)?;
    let hash = hex::encode(Sha256::digest(&bytes));
    // Data and its descendants have been synced bottom-up before acknowledgement.
    data.sync_all()?;
    host::write_new(&checkpoint, INVENTORY, &bytes, 0, 0, 0o600)?;
    checkpoint.sync_all()?;
    dest_parent.sync_all()?;
    Ok(hash)
}

fn load_inventory(checkpoint: &File, expected_hash: &str, uid: u32, gid: u32) -> Result<Inventory> {
    require(sha(expected_hash), "CHECKPOINT_HASH_INVALID")?;
    private_root(checkpoint)?;
    let mut file = host::open_regular(checkpoint, INVENTORY, 0, MAX_INVENTORY as u64)?;
    let m = file.metadata()?;
    require(
        m.gid() == 0 && m.mode() & 0o7777 == 0o600,
        "CHECKPOINT_INVENTORY_UNSAFE",
    )?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_INVENTORY as u64 + 1)
        .read_to_end(&mut bytes)?;
    require(
        bytes.len() <= MAX_INVENTORY && unchanged(&m, &file.metadata()?),
        "CHECKPOINT_INVENTORY_CHANGED",
    )?;
    require(
        hex::encode(Sha256::digest(&bytes)) == expected_hash,
        "CHECKPOINT_HASH_MISMATCH",
    )?;
    let inventory: Inventory =
        serde_json::from_slice(&bytes).map_err(|_| Error("CHECKPOINT_INVENTORY_INVALID"))?;
    inventory.validate(uid, gid)?;
    Ok(inventory)
}
fn current_state(var: &File, uid: u32, gid: u32) -> Result<Option<File>> {
    match fs::statat(var, "state", AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
        Ok(status) => {
            require(
                FileType::from_raw_mode(status.st_mode) == FileType::Directory,
                "CHECKPOINT_STATE_UNSAFE",
            )?;
            let state = host::child(var, "state")?;
            let m = source_dir(&state, uid, gid, var.metadata()?.dev())?;
            require(
                m.ino() == status.st_ino && m.dev() == status.st_dev,
                "CHECKPOINT_STATE_CHANGED",
            )?;
            Ok(Some(state))
        }
    }
}
/// Root-only cold restore. Original failed state is renamed into a root-private
/// quarantine, never deleted. Replay handles a missing state name after a crash.
pub(crate) fn restore(
    var: &File,
    checkpoint: &File,
    inventory_sha: &str,
    agent_uid: u32,
    agent_gid: u32,
    quarantine_parent: &File,
) -> Result<()> {
    root_only(agent_uid, agent_gid)?;
    source_dir(var, agent_uid, agent_gid, var.metadata()?.dev())?;
    private_root(quarantine_parent)?;
    require(
        var.metadata()?.dev() == quarantine_parent.metadata()?.dev(),
        "CHECKPOINT_CROSS_DEVICE",
    )?;
    let inventory = load_inventory(checkpoint, inventory_sha, agent_uid, agent_gid)?;
    let expected: Expected<'_> = inventory
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let data = host::child(checkpoint, "data")?;
    private_root(&data)?;
    require(
        data.metadata()?.dev() == checkpoint.metadata()?.dev(),
        "CHECKPOINT_CROSS_DEVICE",
    )?;
    // Verify the entire checkpoint (including absence of unknown/missing entries)
    // before making any change to the current state name.
    let mut checked = Walker::new(&data, 0, 0, SourceKind::Checkpoint, Some(&expected), (0, 0))?;
    checked.visit(&data, None, "", 0)?;
    let (_, bytes) = checked.finish()?;
    require(bytes == inventory.total_bytes, "CHECKPOINT_INVENTORY_TOTAL")?;
    let old = current_state(var, agent_uid, agent_gid)?;
    if let Some(state) = old.as_ref() {
        let matches = (|| -> Result<()> {
            let mut walk = Walker::new(
                state,
                agent_uid,
                agent_gid,
                SourceKind::Agent,
                Some(&expected),
                (0, 0),
            )?;
            walk.visit(state, None, "", 0)?;
            let (_, bytes) = walk.finish()?;
            require(bytes == inventory.total_bytes, "CHECKPOINT_INVENTORY_TOTAL")
        })();
        if matches.is_ok() {
            state.sync_all()?;
            var.sync_all()?;
            quarantine_parent.sync_all()?;
            return Ok(());
        }
    }
    free_space(quarantine_parent, inventory.total_bytes)?;
    let temporary = host::random_name(".restore-")?;
    let prepared = mkdir_new(quarantine_parent, &temporary)?;
    let mut copy = Walker::new(
        &data,
        0,
        0,
        SourceKind::Checkpoint,
        Some(&expected),
        (agent_uid, agent_gid),
    )?;
    copy.visit(&data, Some(&prepared), "", 0)?;
    let (_, bytes) = copy.finish()?;
    require(bytes == inventory.total_bytes, "CHECKPOINT_INVENTORY_TOTAL")?;
    prepared.sync_all()?;
    quarantine_parent.sync_all()?;
    if let Some(old) = old {
        let expected = old.metadata()?;
        // Recheck the source name and retain the inode handle across the rename.
        let at_name =
            current_state(var, agent_uid, agent_gid)?.ok_or(Error("CHECKPOINT_STATE_CHANGED"))?;
        require(
            at_name.metadata()?.ino() == expected.ino()
                && at_name.metadata()?.dev() == expected.dev(),
            "CHECKPOINT_STATE_CHANGED",
        )?;
        let failed = host::random_name("failed-state-")?;
        fs::renameat_with(
            var,
            "state",
            quarantine_parent,
            failed.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        let retained = host::child(quarantine_parent, &failed)?;
        require(
            retained.metadata()?.ino() == expected.ino()
                && retained.metadata()?.dev() == expected.dev(),
            "CHECKPOINT_STATE_CHANGED",
        )?;
        // Preserve failed state durably BEFORE publishing the restored selection.
        quarantine_parent.sync_all()?;
        var.sync_all()?;
    }
    fs::renameat_with(
        quarantine_parent,
        temporary.as_str(),
        var,
        "state",
        RenameFlags::NOREPLACE,
    )?;
    var.sync_all()?;
    quarantine_parent.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(path: &str, size: u64) -> Entry {
        Entry {
            path: path.into(),
            directory: false,
            size,
            sha256: Some("a".repeat(64)),
            mode: 0o600,
        }
    }
    fn dir(path: &str) -> Entry {
        Entry {
            path: path.into(),
            directory: true,
            size: 0,
            sha256: None,
            mode: 0o700,
        }
    }
    fn inventory(entries: Vec<Entry>) -> Inventory {
        let total_bytes = entries.iter().map(|e| e.size).sum();
        Inventory {
            schema_version: 1,
            agent_uid: 1000,
            agent_gid: 1000,
            total_bytes,
            entries,
        }
    }
    #[test]
    fn valid_inventory_binds_role_metadata_and_sorted_paths() {
        let data = inventory(vec![
            dir("events"),
            file("events/a.json", 4),
            file("state.sqlite", 32),
        ]);
        data.validate(1000, 1000).unwrap();
        let encoded = serde_json::to_vec(&data).unwrap();
        let decoded: Inventory = serde_json::from_slice(&encoded).unwrap();
        decoded.validate(1000, 1000).unwrap();
        assert!(decoded.validate(1001, 1000).is_err());
        assert!(decoded.validate(1000, 1001).is_err());
        inventory(Vec::new()).validate(1000, 1000).unwrap();
    }
    #[test]
    fn unsafe_paths_and_excessive_depth_are_rejected() {
        for name in [
            "",
            "/absolute",
            "../state",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "a\\b",
            "C:state",
            "a\nb",
        ] {
            assert!(path_ok(name).is_err(), "{name:?}");
        }
        assert!(path_ok(&"x".repeat(MAX_PATH + 1)).is_err());
        assert!(path_ok(&vec!["x"; MAX_DEPTH + 1].join("/")).is_err());
        assert!(path_ok("normal/state.sqlite-wal").is_ok());
        assert!(path_ok("данные/история.json").is_ok());
    }
    #[test]
    fn duplicates_unsorted_names_and_missing_or_file_parents_are_rejected() {
        for entries in [
            vec![file("x", 1), file("x", 1)],
            vec![file("z", 1), file("a", 1)],
            vec![file("missing/child", 1)],
            vec![file("a", 1), file("a/child", 1)],
        ] {
            assert!(inventory(entries).validate(1000, 1000).is_err());
        }
    }
    #[test]
    fn directory_file_mode_hash_and_total_are_strict() {
        let mut entry = dir("directory");
        entry.size = 1;
        assert!(inventory(vec![entry]).validate(1000, 1000).is_err());
        let mut entry = dir("directory");
        entry.sha256 = Some("a".repeat(64));
        assert!(inventory(vec![entry]).validate(1000, 1000).is_err());
        for mode in [0o400, 0o660, 0o777, 0o4600] {
            let mut entry = file("data", 1);
            entry.mode = mode;
            assert!(inventory(vec![entry]).validate(1000, 1000).is_err());
        }
        for digest in ["short".into(), "A".repeat(64), "g".repeat(64)] {
            let mut entry = file("data", 1);
            entry.sha256 = Some(digest);
            assert!(inventory(vec![entry]).validate(1000, 1000).is_err());
        }
        let mut data = inventory(vec![file("data", 1)]);
        data.total_bytes = 2;
        assert!(data.validate(1000, 1000).is_err());
        let mut entry = file("data", 1);
        entry.mode = 0o644;
        inventory(vec![entry]).validate(1000, 1000).unwrap();
    }
    #[test]
    fn quotas_and_reserved_role_ids_are_rejected() {
        assert!(
            inventory(vec![file("big", MAX_TOTAL + 1)])
                .validate(1000, 1000)
                .is_err()
        );
        let mut data = inventory(vec![file("one", 1)]);
        data.entries = vec![file("same", 1); MAX_ENTRIES + 1];
        assert!(data.validate(1000, 1000).is_err());
        for (uid, gid) in [(0, 1000), (1000, 0), (u32::MAX, 1000), (1000, u32::MAX)] {
            assert!(role(uid, gid).is_err());
        }
        let mut data = inventory(Vec::new());
        data.schema_version = 2;
        assert!(data.validate(1000, 1000).is_err());
    }
    #[test]
    fn unknown_fields_duplicate_fields_and_hash_encoding_fail_closed() {
        let data = inventory(vec![file("state.sqlite", 4)]);
        let encoded = serde_json::to_string(&data).unwrap();
        let unknown = encoded.replacen('{', "{\"unknown\":true,", 1);
        assert!(serde_json::from_str::<Inventory>(&unknown).is_err());
        let duplicate = encoded.replacen('{', "{\"schema_version\":1,", 1);
        assert!(serde_json::from_str::<Inventory>(&duplicate).is_err());
        assert!(!sha(&"A".repeat(64)));
        assert!(!sha("short"));
        assert!(sha(&"0".repeat(64)));
    }
    #[test]
    fn nonroot_caller_cannot_create_or_restore_a_checkpoint() {
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let directory = File::open(temp.path()).unwrap();
        assert_eq!(
            backup(&directory, &directory, "must-not-create", 1000, 1000)
                .unwrap_err()
                .0,
            "CHECKPOINT_ROOT_REQUIRED"
        );
        assert_eq!(
            restore(
                &directory,
                &directory,
                &"a".repeat(64),
                1000,
                1000,
                &directory
            )
            .unwrap_err()
            .0,
            "CHECKPOINT_ROOT_REQUIRED"
        );
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }
}

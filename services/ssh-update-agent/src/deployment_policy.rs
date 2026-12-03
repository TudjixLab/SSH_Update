//! Root-owned opt-in policy; the controller itself is nonroot. Health uses
//! kernel socket UID/cgroup data via the fixed, trusted iproute2 ss executable.
use crate::{
    Error, Result, config::Config, health::HttpHealth, identifier, require, systemd::SystemdControl,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy_version: u16,
    pub prefix: PathBuf,
    pub instance_id: String,
    pub agent_uid: u32,
    pub agent_gid: u32,
    pub builder_uid: u32,
    pub builder_gid: u32,
    pub application_uid: u32,
    pub health_policy_id: String,
    pub health: HttpHealth,
}
impl Policy {
    pub fn path(&self) -> PathBuf {
        self.prefix.join("policies/deployment.json")
    }
    pub fn app(&self) -> Result<SystemdControl> {
        SystemdControl::load(
            &self.prefix.join("policies/app-control.json"),
            &self.instance_id,
        )
    }
    pub fn build(&self) -> Result<SystemdControl> {
        SystemdControl::load(
            &self.prefix.join("policies/build-control.json"),
            &self.instance_id,
        )
    }
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::systemd::root_policy_bytes(path)?;
        let p: Self = serde_json::from_slice(&bytes).map_err(|_| Error("DEPLOY_POLICY_INVALID"))?;
        require(
            p.policy_version == 1
                && identifier(&p.instance_id)
                && p.instance_id.len() <= 40
                && identifier(&p.health_policy_id)
                && p.path() == path
                && p.agent_uid != 0
                && p.agent_gid != 0
                && p.builder_uid != 0
                && p.builder_gid != 0
                && p.application_uid != 0
                && p.agent_uid != p.builder_uid
                && p.agent_uid != p.application_uid
                && p.builder_uid != p.application_uid,
            "DEPLOY_POLICY_INVALID",
        )?;
        crate::privileged::directory(&p.prefix)?;
        p.health.validate()?;
        Ok(p)
    }
    pub fn configured(c: &Config) -> Result<Option<Self>> {
        if c.profile_id != "nextjs-systemd"
            || c.agent_home.file_name().and_then(|v| v.to_str()) != Some("var")
        {
            return Ok(None);
        }
        let prefix = c
            .agent_home
            .parent()
            .ok_or(Error("DEPLOY_POLICY_INVALID"))?;
        let path = prefix.join("policies/deployment.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let p = Self::load(&path)?;
        require(
            p.instance_id == c.instance_id
                && p.health_policy_id == c.trust.health_policy_id
                && p.agent_uid == rustix::process::geteuid().as_raw()
                && p.agent_gid == rustix::process::getegid().as_raw(),
            "DEPLOY_POLICY_IDENTITY",
        )?;
        Ok(Some(p))
    }
    pub fn digest(&self) -> Result<String> {
        let mut h = Sha256::new();
        for name in [
            "deployment.json",
            "app-control.json",
            "build-control.json",
            "build.json",
        ] {
            let bytes =
                crate::systemd::root_policy_bytes(&self.prefix.join("policies").join(name))?;
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        }
        Ok(hex::encode(h.finalize()))
    }
    pub fn prove_health(&self, release: &str, cancel: &AtomicBool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            require(!cancel.load(Ordering::Relaxed), "DEPLOY_CANCELLED")?;
            match self.prove_once(release, cancel) {
                Ok(()) => return Ok(()),
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    }
    fn prove_once(&self, release: &str, cancel: &AtomicBool) -> Result<()> {
        let (id, _) = crate::publication::resolve_current(&self.prefix)?;
        require(id == release, "DEPLOY_SELECTION_MISMATCH")?;
        let app = self.app()?;
        let before = app.status(cancel)?;
        require(
            before.is_active()
                && Path::new(&before.working_directory) == self.prefix.join("published/current"),
            "DEPLOY_APP_NOT_ACTIVE",
        )?;
        let owners = listener_owner(
            &before.control_group,
            self.application_uid,
            self.health.port,
        )?;
        self.health.probe(release, cancel)?;
        let after = app.status(cancel)?;
        require(
            before.same_invocation(&after)
                && crate::publication::resolve_current(&self.prefix)?.0 == id,
            "DEPLOY_APP_INVOCATION_CHANGED",
        )?;
        require(
            listener_owner(&after.control_group, self.application_uid, self.health.port)? == owners,
            "DEPLOY_LISTENER_CHANGED",
        )?;
        Ok(())
    }
}
fn small(path: &Path, limit: usize) -> Result<String> {
    let mut data = Vec::new();
    fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut data)?;
    require(data.len() <= limit, "DEPLOY_OBSERVATION_TOO_LARGE")?;
    String::from_utf8(data).map_err(|_| Error("DEPLOY_OBSERVATION_INVALID"))
}
fn cgroup_path(group: &str) -> Result<PathBuf> {
    let path = Path::new(group);
    require(
        path.is_absolute()
            && path != Path::new("/")
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        "DEPLOY_CGROUP_INVALID",
    )?;
    Ok(Path::new("/sys/fs/cgroup").join(
        path.strip_prefix("/")
            .map_err(|_| Error("DEPLOY_CGROUP_INVALID"))?,
    ))
}
pub(crate) fn empty_cgroup(group: &str) -> Result<()> {
    if group.is_empty() {
        return Ok(());
    }
    let path = cgroup_path(group)?.join("cgroup.events");
    match fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => require(
            small(&path, 4096)?
                .lines()
                .any(|line| line == "populated 0"),
            "DEPLOY_CGROUP_BUSY",
        ),
    }
}
fn parse_listener(text: &str, group: &str, uid: u32, port: u16) -> Result<BTreeSet<String>> {
    let mut inodes = BTreeSet::new();
    let uid = uid.to_string();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        require(
            fields.len() >= 8 && fields[0] == "LISTEN",
            "DEPLOY_SOCKET_OBSERVATION_INVALID",
        )?;
        let local = fields[3]
            .rsplit_once(':')
            .ok_or(Error("DEPLOY_SOCKET_OBSERVATION_INVALID"))?;
        require(
            local.1.parse::<u16>().ok() == Some(port),
            "DEPLOY_SOCKET_OBSERVATION_INVALID",
        )?;
        // First cgroup is the listening socket, the peer may have another
        // cgroup field after the <-> marker. Reject every unrelated listener.
        let fields = fields
            .iter()
            .take_while(|v| **v != "<->")
            .copied()
            .collect::<Vec<_>>();
        require(
            fields.iter().find_map(|v| v.strip_prefix("uid:")) == Some(uid.as_str())
                && fields.iter().find_map(|v| v.strip_prefix("cgroup:")) == Some(group),
            "DEPLOY_LISTENER_NOT_OWNED",
        )?;
        let inode = fields
            .iter()
            .find_map(|v| v.strip_prefix("ino:"))
            .filter(|v| v.bytes().all(|b| b.is_ascii_digit()) && *v != "0")
            .ok_or(Error("DEPLOY_SOCKET_OBSERVATION_INVALID"))?;
        inodes.insert(inode.to_owned());
    }
    require(
        !inodes.is_empty() && inodes.len() <= 32,
        "DEPLOY_LISTENER_NOT_READY",
    )?;
    Ok(inodes)
}
fn listener_owner(group: &str, uid: u32, port: u16) -> Result<BTreeSet<String>> {
    cgroup_path(group)?;
    let filter = format!("sport = :{port}");
    let bytes = crate::privileged::capture(
        Path::new("/usr/bin/ss"),
        &["-H", "-ltn", "-e", "--cgroup", filter.as_str()],
        Duration::from_secs(3),
        None,
    )?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| Error("DEPLOY_SOCKET_OBSERVATION_INVALID"))?;
    parse_listener(text, group, uid, port)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_listener_and_uid_are_rejected() {
        let good = "LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* uid:997 ino:123 sk:4 cgroup:/system.slice/site.service <-> cgroup:/x";
        assert_eq!(
            parse_listener(good, "/system.slice/site.service", 997, 3000)
                .unwrap()
                .len(),
            1
        );
        assert!(parse_listener(good, "/system.slice/wrong.service", 997, 3000).is_err());
        assert!(parse_listener(good, "/system.slice/site.service", 998, 3000).is_err());
        assert!(
            parse_listener(
                &format!("{good}\n{}", good.replace("site.service", "wrong.service")),
                "/system.slice/site.service",
                997,
                3000
            )
            .is_err()
        );
    }
}

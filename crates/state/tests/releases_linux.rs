#![cfg(target_os = "linux")]
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use uli4::{BaseRelease, Limits, PackageOptions, TrustedProject, pack, verify};
use uliup_protocol::{Command, Request};
use uliup_state::{Instance, MAX_RELEASE_CHAIN, Store, UploadLimits};
fn instance() -> Instance {
    Instance {
        instance_id: "retained".into(),
        app_id: "sample".into(),
        profile_id: "static-files".into(),
    }
}
fn request(id: &str, command: Command) -> Request {
    Request {
        protocol_major: 1,
        request_id: id.into(),
        expected_instance_id: "retained".into(),
        command,
    }
}
fn trust(key: &SigningKey) -> TrustedProject {
    TrustedProject {
        key: key.verifying_key(),
        app_id: "sample".into(),
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        target_runtime: "none".into(),
        allowed_profiles: vec!["static-files".into()],
        health_policies: vec!["none".into()],
        agent_version: (0, 1, 0),
        minimum_sequence: 1,
    }
}
struct Fixture {
    _t: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
    key: SigningKey,
}
impl Fixture {
    fn new() -> Self {
        let t = tempfile::tempdir().unwrap();
        let source = t.path().join("source");
        let state = t.path().join("state");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(source.join("index.html"), b"one").unwrap();
        Self {
            _t: t,
            source,
            state,
            key: SigningKey::from_bytes(&[98; 32]),
        }
    }
    fn open(&self) -> Store {
        Store::open(&self.state, instance()).unwrap()
    }
    fn package(&self, id: &str, seq: u64, base: Option<&BaseRelease>) -> PathBuf {
        let path = self._t.path().join(format!("{id}.uli4"));
        pack(
            &self.source,
            &path,
            PackageOptions {
                app_id: "sample".into(),
                release_id: id.into(),
                release_sequence: seq,
                display_version: format!("0.1.{seq}"),
                target_os: "linux".into(),
                target_arch: "x86_64".into(),
                target_runtime: "none".into(),
                profile: "static-files".into(),
                health_policy: "none".into(),
            },
            &self.key,
            base,
            &Limits::default(),
        )
        .unwrap();
        path
    }
    fn register(&self, s: &mut Store, path: &Path, id: &str, base: Option<&BaseRelease>) -> String {
        let bytes = fs::read(path).unwrap();
        let hash = hex::encode(Sha256::digest(&bytes));
        let u = s
            .begin_upload(
                &request(
                    &format!("{id}-begin"),
                    Command::BeginUpload {
                        app_id: "sample".into(),
                        size: bytes.len() as u64,
                        package_sha256: hash.clone(),
                    },
                ),
                UploadLimits::default(),
            )
            .unwrap();
        s.append_upload(&u.upload_id, 0, &bytes).unwrap();
        s.finalize_upload(&request(
            &format!("{id}-seal"),
            Command::FinalizeUpload {
                upload_id: u.upload_id.clone(),
            },
        ))
        .unwrap();
        let p = verify(path, &trust(&self.key), base, &Limits::default()).unwrap();
        s.register_verified(&p, &hash).unwrap();
        u.upload_id
    }
}
#[test]
fn full_and_incremental_packages_survive_restart_and_cleanup_without_upload_id() {
    let f = Fixture::new();
    let mut s = f.open();
    let first = f.package("first", 1, None);
    f.register(&mut s, &first, "first", None);
    let base = s
        .verify_release("first", &trust(&f.key), &Limits::default())
        .unwrap()
        .base_release();
    fs::write(f.source.join("index.html"), b"two").unwrap();
    let next = f.package("next", 2, Some(&base));
    f.register(&mut s, &next, "next", Some(&base));
    drop(s);
    fs::remove_file(first).unwrap();
    fs::remove_file(next).unwrap();
    let mut restarted = f.open();
    let cleanup = restarted.cleanup_abandoned().unwrap();
    assert!(!cleanup.failed);
    let verified = restarted
        .verify_release("next", &trust(&f.key), &Limits::default())
        .unwrap();
    assert_eq!(verified.manifest().release_id, "next");
    let p = uli4::scan(&f.source, &Limits::default()).unwrap();
    assert_eq!(verified.base_release().files(), p.files);
    assert_eq!(
        restarted
            .release("next")
            .unwrap()
            .unwrap()
            .manifest
            .base_release_id
            .as_deref(),
        Some("first")
    );
    assert!(restarted.release("unknown").unwrap().is_none());
    assert!(restarted.open_release_package("../outside").is_err());
}
#[test]
fn wrong_signer_and_tampered_retained_artifact_are_rejected() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = f.package("first", 1, None);
    let upload = f.register(&mut s, &p, "first", None);
    assert!(
        s.verify_release(
            "first",
            &trust(&SigningKey::from_bytes(&[99; 32])),
            &Limits::default()
        )
        .is_err()
    );
    let artifact = f.state.join("artifacts").join(format!("{upload}.uli4"));
    let mut bytes = fs::read(&artifact).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(artifact, bytes).unwrap();
    assert_eq!(
        s.open_release_package("first").err().unwrap().to_string(),
        "UPLOAD_HASH_MISMATCH"
    );
}
#[test]
fn metadata_without_retained_upload_never_becomes_verified_package() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = f.package("external", 1, None);
    let v = verify(&p, &trust(&f.key), None, &Limits::default()).unwrap();
    s.register_verified(&v, &hex::encode(Sha256::digest(fs::read(&p).unwrap())))
        .unwrap();
    assert!(s.release("external").unwrap().is_some());
    assert_eq!(
        s.verify_release("external", &trust(&f.key), &Limits::default())
            .err()
            .unwrap()
            .to_string(),
        "STATE_RELEASE_ARTIFACT_MISSING"
    );
}
#[test]
fn long_incremental_chain_stops_before_unbounded_recursion() {
    let f = Fixture::new();
    let mut s = f.open();
    let mut base = None;
    for index in 1..=MAX_RELEASE_CHAIN + 1 {
        fs::write(f.source.join("index.html"), format!("version {index}")).unwrap();
        let id = format!("v{index}");
        let p = f.package(&id, index as u64, base.as_ref());
        f.register(&mut s, &p, &id, base.as_ref());
        base = Some(
            verify(&p, &trust(&f.key), base.as_ref(), &Limits::default())
                .unwrap()
                .base_release(),
        );
    }
    assert!(
        s.verify_release(
            &format!("v{MAX_RELEASE_CHAIN}"),
            &trust(&f.key),
            &Limits::default()
        )
        .is_ok()
    );
    let err = s
        .verify_release(
            &format!("v{}", MAX_RELEASE_CHAIN + 1),
            &trust(&f.key),
            &Limits::default(),
        )
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "STATE_RELEASE_CHAIN_TOO_LONG");
}

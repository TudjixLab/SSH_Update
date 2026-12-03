use ed25519_dalek::SigningKey;
use std::fs;
use uli4::{Limits, OperationKind, PackageOptions, TrustedProject};
use uliup_client::PreparedProject;
fn options(id: &str, seq: u64) -> PackageOptions {
    PackageOptions {
        app_id: "client-test".into(),
        release_id: id.into(),
        release_sequence: seq,
        display_version: "0.1.0".into(),
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        target_runtime: "node22".into(),
        profile: "nextjs-systemd".into(),
        health_policy: "http".into(),
    }
}
fn trust(key: &SigningKey) -> TrustedProject {
    TrustedProject {
        key: key.verifying_key(),
        app_id: "client-test".into(),
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        target_runtime: "node22".into(),
        allowed_profiles: vec!["nextjs-systemd".into()],
        health_policies: vec!["http".into()],
        agent_version: (0, 1, 0),
        minimum_sequence: 1,
    }
}
#[test]
fn preview_full_incremental_verify_and_corruption_rejection() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("package.json"),
        br#"{"scripts":{"build":"exit 99"}}"#,
    )
    .unwrap();
    fs::write(root.join(".env"), b"NEVER_PACKAGE").unwrap();
    fs::write(root.join("old.txt"), b"old").unwrap();
    let key = SigningKey::from_bytes(&[91; 32]);
    let l = Limits::default();
    let preview = PreparedProject::inspect(&root, &l).unwrap();
    assert_eq!(preview.files().len(), 2);
    assert_eq!(preview.excluded(), [".env"]);
    let first = preview
        .create(
            &t.path().join("one.uli4"),
            options("one", 1),
            &key,
            None,
            &l,
        )
        .unwrap();
    let verified = uli4::verify(&first.path, &trust(&key), None, &l).unwrap();
    let base = verified.base_release();
    assert_eq!(first.sha256.len(), 64);
    assert!(first.bytes > 0);
    fs::remove_file(root.join("old.txt")).unwrap();
    fs::write(root.join("new.txt"), b"new").unwrap();
    let next = PreparedProject::inspect(&root, &l).unwrap();
    let delta = next
        .create(
            &t.path().join("two.uli4"),
            options("two", 2),
            &key,
            Some(&base),
            &l,
        )
        .unwrap();
    assert!(
        delta
            .manifest
            .file_operations
            .iter()
            .any(|v| v.kind == OperationKind::Delete)
    );
    let v = uli4::verify(&delta.path, &trust(&key), Some(&base), &l).unwrap();
    assert_eq!(v.base_release().digest(), next.digest());
    drop(v);
    let mut bytes = fs::read(&delta.path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&delta.path, bytes).unwrap();
    assert!(uli4::verify(&delta.path, &trust(&key), Some(&base), &l).is_err());
    assert_eq!(fs::read(root.join(".env")).unwrap(), b"NEVER_PACKAGE");
}
#[test]
fn changed_preview_requires_new_review_and_never_publishes() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().join("source");
    fs::create_dir(&r).unwrap();
    fs::write(r.join("file"), b"before").unwrap();
    let l = Limits::default();
    let p = PreparedProject::inspect(&r, &l).unwrap();
    fs::write(r.join("file"), b"after").unwrap();
    let out = t.path().join("changed.uli4");
    assert!(
        p.create(
            &out,
            options("one", 1),
            &SigningKey::from_bytes(&[92; 32]),
            None,
            &l
        )
        .is_err()
    );
    assert!(!out.exists());
}
#[test]
fn existing_output_and_output_inside_source_are_preserved() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().join("source");
    fs::create_dir(&r).unwrap();
    fs::write(r.join("f"), b"x").unwrap();
    let l = Limits::default();
    let p = PreparedProject::inspect(&r, &l).unwrap();
    let k = SigningKey::from_bytes(&[93; 32]);
    let out = t.path().join("existing.uli4");
    fs::write(&out, b"keep").unwrap();
    assert!(p.create(&out, options("one", 1), &k, None, &l).is_err());
    assert_eq!(fs::read(out).unwrap(), b"keep");
    assert!(
        p.create(&r.join("inside.uli4"), options("one", 1), &k, None, &l)
            .is_err()
    );
}
#[cfg(target_os = "linux")]
#[test]
fn client_release_is_verified_by_actual_agent_and_corrupt_upload_is_refused() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use uli_ups::{
        agent::Agent,
        config::{Config, TrustConfig},
    };
    use uliup_protocol::{Command, Request};
    let t = tempfile::tempdir().unwrap();
    let source = t.path().join("project");
    fs::create_dir(&source).unwrap();
    fs::write(
        source.join("package.json"),
        br#"{"scripts":{"build":"exit 99"}}"#,
    )
    .unwrap();
    let key = SigningKey::from_bytes(&[94; 32]);
    let limits = Limits::default();
    let receipt = PreparedProject::inspect(&source, &limits)
        .unwrap()
        .create(
            &t.path().join("agent.uli4"),
            options("actual-agent", 1),
            &key,
            None,
            &limits,
        )
        .unwrap();
    let home = t.path().join("agent");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let mut agent = Agent::open(Config {
        config_version: 1,
        instance_id: "client-instance".into(),
        app_id: "client-test".into(),
        profile_id: "nextjs-systemd".into(),
        agent_home: home,
        trust: TrustConfig {
            public_key_hex: hex::encode(key.verifying_key().as_bytes()),
            target_runtime: "node22".into(),
            health_policy_id: "http".into(),
            minimum_sequence: 1,
        },
    })
    .unwrap();
    fn upload(agent: &mut Agent, bytes: &[u8], label: &str) -> String {
        let begin = Request {
            protocol_major: 1,
            request_id: format!("{label}-begin"),
            expected_instance_id: "client-instance".into(),
            command: Command::BeginUpload {
                app_id: "client-test".into(),
                size: bytes.len() as u64,
                package_sha256: hex::encode(Sha256::digest(bytes)),
            },
        };
        let u = agent
            .store
            .begin_upload(&begin, uliup_state::UploadLimits::default())
            .unwrap();
        agent.store.append_upload(&u.upload_id, 0, bytes).unwrap();
        agent
            .store
            .finalize_upload(&Request {
                protocol_major: 1,
                request_id: format!("{label}-seal"),
                expected_instance_id: "client-instance".into(),
                command: Command::FinalizeUpload {
                    upload_id: u.upload_id.clone(),
                },
            })
            .unwrap();
        u.upload_id
    }
    let mut bytes = fs::read(receipt.path).unwrap();
    let good = upload(&mut agent, &bytes, "good");
    let result = agent.stage_upload(&good, "prepare").unwrap();
    assert_eq!(result["activated"], false);
    assert_eq!(result["job"]["phase"], "PREPARED");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let bad = upload(&mut agent, &bytes, "bad");
    let error = agent.stage_upload(&bad, "bad-prepare").unwrap_err();
    assert!(error.0.starts_with("ULI4_"), "{}", error.0);
    assert_eq!(
        agent.store.pending_job().unwrap().unwrap().release_id,
        "actual-agent"
    );
}

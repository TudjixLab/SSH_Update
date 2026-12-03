#![cfg(target_os = "linux")]
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt};
use uli_ups::{
    agent::Agent,
    config::{Config, TrustConfig},
};
use uli4::{Limits, PackageOptions};
use uliup_protocol::{Command, Request};

#[test]
fn sealed_ingress_reuses_request_id_and_never_activates() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("agent");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("index.html"), b"first").unwrap();
    let key = SigningKey::from_bytes(&[93; 32]);
    let mut agent = Agent::open(Config {
        config_version: 1,
        instance_id: "instance".into(),
        app_id: "app".into(),
        profile_id: "static-files".into(),
        agent_home: home,
        trust: TrustConfig {
            public_key_hex: hex::encode(key.verifying_key().as_bytes()),
            target_runtime: "none".into(),
            health_policy_id: "files".into(),
            minimum_sequence: 1,
        },
    })
    .unwrap();
    fn req(agent: &mut Agent, id: &str, command: Command) -> Value {
        agent.dispatch(&Request {
            protocol_major: 1,
            request_id: id.into(),
            expected_instance_id: "instance".into(),
            command,
        })["body"]
            .clone()
    }
    for (label, signer, sequence) in [
        ("good", &key, 1),
        ("bad", &SigningKey::from_bytes(&[42; 32]), 2),
    ] {
        let path = tmp.path().join(format!("{label}.uli4"));
        uli4::pack(
            &source,
            &path,
            PackageOptions {
                app_id: "app".into(),
                release_id: label.into(),
                release_sequence: sequence,
                display_version: format!("0.1.{sequence}"),
                target_os: "linux".into(),
                target_arch: "x86_64".into(),
                target_runtime: "none".into(),
                profile: "static-files".into(),
                health_policy: "files".into(),
            },
            signer,
            None,
            &Limits::default(),
        )
        .unwrap();
        let bytes = fs::read(path).unwrap();
        let begin = req(
            &mut agent,
            &format!("{label}-begin"),
            Command::BeginUpload {
                app_id: "app".into(),
                size: bytes.len() as u64,
                package_sha256: hex::encode(Sha256::digest(&bytes)),
            },
        );
        let id = begin["upload_id"].as_str().unwrap().to_string();
        let half = bytes.len() / 2;
        assert_eq!(
            agent.append_upload(&id, 0, &bytes[..half]).unwrap(),
            half as u64
        );
        assert_eq!(
            req(
                &mut agent,
                &format!("{label}-resume"),
                Command::ResumeUpload {
                    upload_id: id.clone()
                }
            )["committed_offset"],
            half as u64
        );
        assert!(agent.append_upload(&id, 0, &bytes[half..]).is_err());
        assert_eq!(
            agent
                .append_upload(&id, half as u64, &bytes[half..])
                .unwrap(),
            bytes.len() as u64
        );
        assert_eq!(
            req(
                &mut agent,
                &format!("{label}-seal"),
                Command::FinalizeUpload {
                    upload_id: id.clone()
                }
            )["state"],
            "SEALED"
        );
        let validate = Command::ValidateRelease {
            upload_id: id.clone(),
        };
        let r = req(&mut agent, &format!("{label}-validate"), validate.clone());
        if label == "good" {
            assert_eq!(r["type"], "release_validated");
            assert_eq!(r["activated"], false);
            assert_eq!(r, req(&mut agent, &format!("{label}-validate"), validate));
            assert_eq!(
                req(
                    &mut agent,
                    &format!("{label}-validate"),
                    Command::ResumeUpload {
                        upload_id: id.clone()
                    }
                )["code"],
                "STATE_REQUEST_CONFLICT"
            );
        } else {
            assert_eq!(r["type"], "error");
            assert!(agent.store.release(label).unwrap().is_none());
        }
        assert!(agent.store.active_release().unwrap().is_none());
        assert!(agent.store.pending_job().unwrap().is_none());
    }
    let list = req(
        &mut agent,
        "list",
        Command::ListReleases {
            after_release_id: None,
            limit: 2,
        },
    );
    assert_eq!(list["releases"].as_array().unwrap().len(), 1);
    assert_eq!(list["releases"][0]["release_id"], "good");
}

//! Local SSH smoke with synthetic key/password and isolated forced command.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};
use uliup_transport::{HostKeyFingerprint, RestrictedAuth, RestrictedMode, connect_restricted};
pub fn main() {
    let a: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        matches!(a.len(), 8 | 9),
        "host port user pin key password-file package instance [deploy]"
    );
    let host = &a[0];
    let port = a[1].parse().unwrap();
    let user = &a[2];
    let pin = HostKeyFingerprint::parse(&a[3]).unwrap();
    let key = Path::new(&a[4]);
    let password = std::fs::read_to_string(&a[5]).unwrap();
    let request = |command: Value, id: &str, pass: bool| -> Value {
        let auth = if pass {
            RestrictedAuth::Password(password.trim())
        } else {
            RestrictedAuth::Key {
                path: key,
                passphrase: None,
            }
        };
        let mut conn =
            connect_restricted(host, port, user, auth, pin.clone(), RestrictedMode::Control)
                .unwrap();
        let input = json!({"protocol_major":1,"request_id":id,"expected_instance_id":a[7],"command":command});
        let response: Value = serde_json::from_slice(
            &conn
                .request(serde_json::to_string(&input).unwrap().as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(response["instance_id"], a[7]);
        assert_eq!(response["request_id"], id);
        response["body"].clone()
    };
    assert!(
        connect_restricted(
            host,
            port,
            user,
            RestrictedAuth::Key {
                path: key,
                passphrase: None
            },
            HostKeyFingerprint::parse(&"00".repeat(32)).unwrap(),
            RestrictedMode::Control
        )
        .is_err()
    );
    println!("PASS changed-host-key blocked");
    let info = request(json!({"type":"instance_info"}), "hello", false);
    assert_eq!(info["app_id"], "next-fixture");
    println!("PASS key authentication and real agent control");
    let info = request(json!({"type":"instance_info"}), "password", true);
    assert_eq!(info["app_id"], "next-fixture");
    println!("PASS password authentication and agent control");
    let mut file = File::open(&a[6]).unwrap();
    let size = file.metadata().unwrap().len();
    assert!(size > 1024 * 1024);
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let hash = hex::encode(hash.finalize());
    file.seek(SeekFrom::Start(0)).unwrap();
    let begin =
        json!({"type":"begin_upload","app_id":"next-fixture","size":size,"package_sha256":hash});
    let upload = request(begin.clone(), "upload", false);
    let id = upload["upload_id"].as_str().unwrap().to_owned();
    let mut first = connect_restricted(
        host,
        port,
        user,
        RestrictedAuth::Key {
            path: key,
            passphrase: None,
        },
        pin.clone(),
        RestrictedMode::Upload,
    )
    .unwrap();
    let mut accepted = 0;
    let result = first.send_file(&mut file, &id, size, &hash, |n| {
        accepted = n;
        n == 0
    });
    assert!(result.is_err() && accepted > 0 && accepted < size);
    drop(first);
    let resumed = request(begin, "upload", false);
    assert_eq!(resumed["upload_id"], id);
    assert_eq!(resumed["committed_offset"], accepted);
    let mut second = connect_restricted(
        host,
        port,
        user,
        RestrictedAuth::Key {
            path: key,
            passphrase: None,
        },
        pin.clone(),
        RestrictedMode::Upload,
    )
    .unwrap();
    let mut initial = None;
    second
        .send_file(&mut file, &id, size, &hash, |n| {
            if initial.is_none() {
                initial = Some(n);
            }
            true
        })
        .unwrap();
    assert_eq!(initial, Some(accepted));
    drop(second);
    println!("PASS real SSH interruption/resume offset={accepted}");
    let sealed = request(
        json!({"type":"finalize_upload","upload_id":id}),
        "seal",
        false,
    );
    assert_eq!(sealed["state"], "SEALED");
    let verified = request(
        json!({"type":"validate_release","upload_id":id}),
        "validate",
        false,
    );
    assert_eq!(verified["type"], "release_validated");
    assert_eq!(verified["release_id"], "ssh-r1");
    assert_eq!(verified["package_sha256"], hash);
    let again = request(
        json!({"type":"validate_release","upload_id":id}),
        "validate",
        false,
    );
    assert_eq!(verified, again);
    println!("PASS sealed hash, Ed25519 registration and idempotent validation");
    if a.get(8).is_some_and(|s| s == "deploy") {
        let job = request(
            json!({"type":"start_deploy","release_id":"ssh-r1"}),
            "deploy",
            false,
        );
        let id = job["job"]["job_id"].as_str().unwrap().to_owned();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
        let mut last = String::new();
        loop {
            let result = std::panic::catch_unwind(|| {
                request(json!({"type":"get_job","job_id":id}), "poll", false)
            });
            if let Ok(body) = result {
                let job = &body["job"];
                let phase = job["phase"].as_str().unwrap_or("");
                if phase != last {
                    println!("PHASE {phase}");
                    last = phase.to_owned();
                }
                if job["terminal"] == true {
                    assert_eq!(phase, "CLEANUP", "{body}");
                    assert_eq!(body["execution"]["step"], "COMMITTED");
                    break;
                }
            }
            assert!(std::time::Instant::now() < deadline, "deployment timed out");
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        let info = request(json!({"type":"instance_info"}), "active", false);
        assert_eq!(info["active_release_id"], "ssh-r1");
        println!("PASS Windows/native SSH through real systemd deployment");
    }
}

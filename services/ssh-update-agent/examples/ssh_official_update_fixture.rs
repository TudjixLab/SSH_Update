//! Real local SSH fixture: official agent update, rejected project key,
//! retained Store, rollback and project installation after agent readiness.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    time::{Duration, Instant},
};
use uliup_transport::{HostKeyFingerprint, RestrictedAuth, RestrictedMode, connect_restricted};
fn main() {
    let a: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(
        a.len(),
        9,
        "host port user pin key instance good bad project"
    );
    let port = a[1].parse().unwrap();
    let pin = HostKeyFingerprint::parse(&a[3]).unwrap();
    let connect = |mode| {
        connect_restricted(
            &a[0],
            port,
            &a[2],
            RestrictedAuth::Key {
                path: Path::new(&a[4]),
                passphrase: None,
            },
            pin.clone(),
            mode,
        )
    };
    let request = |command: Value, id: &str| -> Option<Value> {
        let bytes=serde_json::to_vec(&json!({"protocol_major":1,"request_id":id,"expected_instance_id":a[5],"command":command})).unwrap();
        let response: Value = serde_json::from_slice(
            &connect(RestrictedMode::Control)
                .ok()?
                .request(&bytes)
                .ok()?,
        )
        .ok()?;
        assert_eq!(response["request_id"], id);
        assert_eq!(response["instance_id"], a[5]);
        Some(response["body"].clone())
    };
    let upload = |path: &str| -> (String, String) {
        let mut file = File::open(path).unwrap();
        let size = file.metadata().unwrap().len();
        let mut sha = Sha256::new();
        let mut buf = [0; 65536];
        loop {
            let n = file.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            sha.update(&buf[..n]);
        }
        let hash = hex::encode(sha.finalize());
        file.seek(SeekFrom::Start(0)).unwrap();
        let response=request(json!({"type":"begin_upload","app_id":"next-fixture","size":size,"package_sha256":hash}),&format!("upload-{hash}")).unwrap();
        let id = response["upload_id"].as_str().unwrap().to_owned();
        if response["state"] != "SEALED" {
            connect(RestrictedMode::Upload)
                .unwrap()
                .send_file(&mut file, &id, size, &hash, |_| true)
                .unwrap();
        }
        let sealed = request(
            json!({"type":"finalize_upload","upload_id":id}),
            &format!("seal-{hash}"),
        )
        .unwrap();
        assert_eq!(sealed["state"], "SEALED");
        assert_eq!(sealed["package_sha256"], hash);
        (id, hash)
    };
    let info = request(json!({"type":"instance_info"}), "before").unwrap();
    assert_eq!(info["agent_version"], "0.1.0");
    assert_eq!(info["official_update_supported"], true);
    let (project, project_hash) = upload(&a[8]);
    let wrong = request(
        json!({"type":"request_agent_update","upload_id":project}),
        "wrong-image",
    )
    .unwrap();
    assert_eq!(wrong["type"], "error");
    assert!(
        request(json!({"type":"instance_info"}), "no-update").unwrap()["official_update"].is_null()
    );
    println!("PASS ordinary project package rejected by official update command");
    let validated = request(
        json!({"type":"validate_release","upload_id":project}),
        "validate-project",
    )
    .unwrap();
    assert_eq!(validated["package_sha256"], project_hash);
    let wait = |id: &str, hash: &str, phase: &str, version: &str| {
        let end = Instant::now() + Duration::from_secs(100);
        loop {
            assert!(Instant::now() < end, "official update timeout");
            if let Some(info) = request(json!({"type":"instance_info"}), "poll-agent") {
                let r = &info["official_update"];
                if r["request_id"] == id
                    && matches!(
                        r["phase"].as_str(),
                        Some("DONE" | "ROLLED_BACK" | "NEEDS_OPERATOR" | "REJECTED")
                    )
                {
                    assert_eq!(r["phase"], phase, "{r}");
                    assert_eq!(r["package_sha256"], hash);
                    assert_eq!(r["active_agent_version"], version);
                    assert_eq!(info["agent_version"], version);
                    assert_eq!(r["completed"], phase == "DONE");
                    return;
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    };
    let (good, good_hash) = upload(&a[6]);
    let rid = format!("agent-{good_hash}");
    // A same-ID retry with different upload must fail before touching the helper.
    let conflict = request(
        json!({"type":"request_agent_update","upload_id":good}),
        "wrong-image",
    )
    .unwrap();
    assert_eq!(conflict["type"], "error");
    let first = request(
        json!({"type":"request_agent_update","upload_id":good}),
        &rid,
    );
    if let Some(r) = first {
        assert_eq!(r["type"], "agent_update", "{r}");
    }
    wait(&rid, &good_hash, "DONE", "0.1.1");
    let replay = request(
        json!({"type":"request_agent_update","upload_id":good}),
        &rid,
    )
    .unwrap();
    assert_eq!(replay["result"]["phase"], "DONE");
    assert_eq!(
        request(
            json!({"type":"list_releases","after_release_id":null,"limit":50}),
            "retained"
        )
        .unwrap()["releases"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    println!(
        "PASS actual signed official update 0.1.0 -> 0.1.1, replay and retained project Store"
    );
    let (bad, bad_hash) = upload(&a[7]);
    let rid = format!("agent-{bad_hash}");
    let first = request(json!({"type":"request_agent_update","upload_id":bad}), &rid);
    if let Some(r) = first {
        assert_eq!(r["type"], "agent_update", "{r}");
    }
    wait(&rid, &bad_hash, "ROLLED_BACK", "0.1.1");
    let replay = request(json!({"type":"request_agent_update","upload_id":bad}), &rid).unwrap();
    assert_eq!(replay["result"]["phase"], "ROLLED_BACK");
    println!("PASS failed new agent restored 0.1.1, no fake success or repeat restart");
    let validated = request(
        json!({"type":"validate_release","upload_id":project}),
        "validate-project",
    )
    .unwrap();
    assert_eq!(validated["package_sha256"], project_hash);
    let job = request(
        json!({"type":"start_deploy","release_id":"ssh-r1"}),
        "project-after-agent",
    )
    .unwrap();
    let job_id = job["job"]["job_id"].as_str().unwrap().to_owned();
    let end = Instant::now() + Duration::from_secs(240);
    loop {
        assert!(Instant::now() < end, "project deploy timeout");
        if let Some(r) = request(json!({"type":"get_job","job_id":job_id}), "poll-project")
            && r["job"]["terminal"] == true
        {
            assert_eq!(r["job"]["phase"], "CLEANUP", "{r}");
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    println!("PASS project built, health checked and committed after confirmed agent readiness");
}

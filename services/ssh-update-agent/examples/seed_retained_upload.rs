//! Local test fixture using the EXISTING Store upload path; no new receiver.
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};
use uliup_protocol::{Command, Request};
fn main() {
    let a: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(a.len(), 3, "config package request-prefix");
    let config = uli_ups::config::Config::load(std::path::Path::new(&a[0])).unwrap();
    let mut agent = uli_ups::agent::Agent::open(config.clone()).unwrap();
    let mut input = File::open(&a[1]).unwrap();
    let size = input.metadata().unwrap().len();
    assert!(size <= 256 * 1024 * 1024);
    let mut sha = Sha256::new();
    let mut b = [0u8; 65536];
    loop {
        let n = input.read(&mut b).unwrap();
        if n == 0 {
            break;
        }
        sha.update(&b[..n]);
    }
    let digest = hex::encode(sha.finalize());
    input.seek(SeekFrom::Start(0)).unwrap();
    let begin = Request {
        protocol_major: 1,
        request_id: format!("{}-begin", a[2]),
        expected_instance_id: config.instance_id.clone(),
        command: Command::BeginUpload {
            app_id: config.app_id.clone(),
            size,
            package_sha256: digest.clone(),
        },
    };
    let upload = agent
        .store
        .begin_upload(&begin, uliup_state::UploadLimits::default())
        .unwrap();
    let mut offset = 0u64;
    loop {
        let n = input.read(&mut b).unwrap();
        if n == 0 {
            break;
        }
        agent
            .store
            .append_upload(&upload.upload_id, offset, &b[..n])
            .unwrap();
        offset += n as u64;
    }
    let finalize = Request {
        protocol_major: 1,
        request_id: format!("{}-end", a[2]),
        expected_instance_id: config.instance_id,
        command: Command::FinalizeUpload {
            upload_id: upload.upload_id.clone(),
        },
    };
    let sealed = agent.store.finalize_upload(&finalize).unwrap();
    assert_eq!(sealed.state, uliup_state::UploadState::Sealed);
    println!(
        "{}",
        serde_json::json!({"upload_id":upload.upload_id,"package_sha256":digest})
    );
}

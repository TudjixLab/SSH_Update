//! Synthetic test/release fixture helper; never embeds a signing key.
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use uli_ups::agent_image::{OFFICIAL_APP_ID, OFFICIAL_HEALTH, OFFICIAL_PROFILE, OFFICIAL_RUNTIME};
fn main() {
    let a: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        a.len() == 5 || a.len() == 6,
        "binary output seedfile sequence release-id [version]"
    );
    let version = a.get(5).map(String::as_str).unwrap_or("0.1.0");
    let seed = hex::decode(fs::read_to_string(&a[2]).unwrap().trim()).unwrap();
    let key = SigningKey::from_bytes(&seed.try_into().expect("32byte seed"));
    let source = tempfile::tempdir().unwrap();
    let binary = fs::read(&a[0]).unwrap();
    fs::write(source.path().join("uli-ups"), &binary).unwrap();
    let compatibility = serde_json::json!({"schema_version":1,"agent_version":version,
 "binary_sha256":hex::encode(Sha256::digest(&binary)),"config_schema":1,"state_schema_min":3,
 "state_schema_max":3,"protocol_major":1,"bootstrap_protocol":1});
    fs::write(
        source.path().join("compat.json"),
        serde_json::to_vec(&compatibility).unwrap(),
    )
    .unwrap();
    uli4::pack(
        source.path(),
        Path::new(&a[1]),
        uli4::PackageOptions {
            app_id: OFFICIAL_APP_ID.into(),
            release_id: a[4].clone(),
            release_sequence: a[3].parse().unwrap(),
            display_version: version.into(),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: OFFICIAL_RUNTIME.into(),
            profile: OFFICIAL_PROFILE.into(),
            health_policy: OFFICIAL_HEALTH.into(),
        },
        &key,
        None,
        &uli4::Limits::default(),
    )
    .unwrap();
    println!("image-fixture-created");
}

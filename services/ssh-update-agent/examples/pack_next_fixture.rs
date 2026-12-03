//! Isolated local acceptance fixture. Accepts only test-generated seed material.
use ed25519_dalek::SigningKey;
use std::{fs, path::Path};
use uli4::{Limits, PackageOptions};
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        matches!(args.len(), 5 | 6),
        "source output test-seed release-id sequence [full-base]"
    );
    let seed: [u8; 32] = hex::decode(fs::read_to_string(&args[2]).unwrap().trim())
        .unwrap()
        .try_into()
        .unwrap();
    let sequence: u64 = args[4].parse().unwrap();
    let key = SigningKey::from_bytes(&seed);
    let trust = uli4::TrustedProject {
        key: key.verifying_key(),
        app_id: "next-fixture".into(),
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        target_runtime: "node22".into(),
        allowed_profiles: vec!["nextjs-systemd".into()],
        health_policies: vec!["fixture-http".into()],
        agent_version: (0, 1, 0),
        minimum_sequence: 1,
    };
    let base = args.get(5).map(|path| {
        uli4::verify(Path::new(path), &trust, None, &Limits::default())
            .unwrap()
            .base_release()
    });
    let manifest = uli4::pack(
        Path::new(&args[0]),
        Path::new(&args[1]),
        PackageOptions {
            app_id: "next-fixture".into(),
            release_id: args[3].clone(),
            release_sequence: sequence,
            display_version: format!("0.1.{sequence}"),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: "node22".into(),
            profile: "nextjs-systemd".into(),
            health_policy: "fixture-http".into(),
        },
        &key,
        base.as_ref(),
        &Limits::default(),
    )
    .unwrap();
    println!("{}", manifest.release_id);
}

//! Synthetic SDK metadata ONLY for isolated self-update persistence tests.
//! This does not demonstrate or perform a project deployment.
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};
use uli_ups::{agent::Agent, config::Config};
use uliup_protocol::{Command, Request};
use uliup_state::{FailureCode, Phase};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.len() == 2 || args.len() == 4,
        "config mode [sequence release-id]"
    );
    let config = Config::load(Path::new(&args[0])).unwrap();
    assert_eq!(config.app_id, "uliups-test");
    assert!(config.agent_home.starts_with("/opt/uliups-tests"));
    let mut agent = Agent::open(config.clone()).unwrap();
    if args[1] == "clear-pending" {
        let job = agent.store.pending_job().unwrap().unwrap();
        assert_eq!(job.phase, Phase::Verified);
        let result = agent
            .store
            .fail(&job.job_id, Phase::Verified, FailureCode::MaterializeFailed)
            .unwrap();
        assert!(result.terminal);
        println!(
            "{}",
            serde_json::json!({"synthetic_fixture_only":true,"job_id":result.job_id,"terminal":true})
        );
        return;
    }
    assert_eq!(args.len(), 4);
    assert!(matches!(args[1].as_str(), "history" | "pending"));
    let mut seed = String::new();
    io::stdin().take(129).read_to_string(&mut seed).unwrap();
    let seed = hex::decode(seed.trim()).unwrap();
    let key = SigningKey::from_bytes(&seed.try_into().expect("32-byte synthetic project key"));
    assert_eq!(
        hex::encode(key.verifying_key().as_bytes()),
        config.trust.public_key_hex
    );
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(
        source.join("fixture.txt"),
        b"synthetic metadata; no deployed website",
    )
    .unwrap();
    let package_path = temp.path().join("metadata.uli4");
    let sequence: u64 = args[2].parse().unwrap();
    uli4::pack(
        &source,
        &package_path,
        uli4::PackageOptions {
            app_id: config.app_id.clone(),
            release_id: args[3].clone(),
            release_sequence: sequence,
            display_version: format!("0.0.{sequence}"),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: config.trust.target_runtime.clone(),
            profile: config.profile_id.clone(),
            health_policy: config.trust.health_policy_id.clone(),
        },
        &key,
        None,
        &uli4::Limits::default(),
    )
    .unwrap();
    let package = uli4::verify(
        &package_path,
        &config.trusted_project().unwrap(),
        None,
        &uli4::Limits::default(),
    )
    .unwrap();
    let hash = hex::encode(Sha256::digest(fs::read(&package_path).unwrap()));
    agent.store.register_verified(&package, &hash).unwrap();
    let request = Request {
        protocol_major: 1,
        request_id: format!("synthetic-{}", args[3]),
        expected_instance_id: config.instance_id,
        command: Command::StartDeploy {
            release_id: args[3].clone(),
        },
    };
    let job = agent.store.start_deploy(&request).unwrap();
    if args[1] == "pending" {
        println!(
            "{}",
            serde_json::json!({"synthetic_fixture_only":true,"job_id":job.job_id,"terminal":false})
        );
        return;
    }
    // Explicit synthetic fixture initialization through the existing state API;
    // no filesystem activation, application build or health acceptance is claimed.
    for (from, to) in [
        (Phase::Verified, Phase::Prepared),
        (Phase::Prepared, Phase::StoppingProject),
        (Phase::StoppingProject, Phase::AgentReady),
        (Phase::AgentReady, Phase::MaterializingProject),
        (Phase::MaterializingProject, Phase::ResolvingRuntime),
        (Phase::ResolvingRuntime, Phase::Building),
        (Phase::Building, Phase::StartingProject),
        (Phase::StartingProject, Phase::HealthChecking),
    ] {
        agent.store.advance(&job.job_id, from, to).unwrap();
    }
    agent.store.commit_healthy(&job.job_id).unwrap();
    let job = agent.store.finish_cleanup(&job.job_id).unwrap();
    assert!(job.terminal && agent.store.pending_job().unwrap().is_none());
    println!(
        "{}",
        serde_json::json!({"synthetic_fixture_only":true,"job_id":job.job_id,"release_id":args[3],"terminal":true})
    );
}

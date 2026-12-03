//! Negative fixture ONLY for /opt/uliups-tests and app_id uliups-test.
fn main() {
    let a: Vec<_> = std::env::args().skip(1).collect();
    if a == ["--version"] {
        println!("uli-ups 0.1.0");
        return;
    }
    if a.len() != 3 || a[0] != "serve" || a[1] != "--config" {
        std::process::exit(42)
    }
    let config: serde_json::Value = serde_json::from_slice(&std::fs::read(&a[2]).unwrap()).unwrap();
    let home = std::path::PathBuf::from(config["agent_home"].as_str().unwrap());
    if config["app_id"] != "uliups-test" || !home.starts_with("/opt/uliups-tests") {
        std::process::exit(43)
    }
    let state = home.join("state/state.sqlite");
    std::fs::write(state, b"synthetic broken agent initialization").unwrap();
    std::fs::write(home.join("negative-agent-ran"), b"fixture-only").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(60));
    std::process::exit(44)
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use uli4::{BaseRelease, FileRecord, Limits, PackageOptions, TrustedProject};
use uliup_client::{PreparedProject, ReleaseReceipt};
use zeroize::Zeroizing;

mod remote;
const VAULT_SERVICE: &str = "com.tudjixlab.ssh-update.signing";

#[derive(Default, Clone)]
struct DesktopState {
    preview: Arc<Mutex<Option<PreparedProject>>>,
    vault: Arc<Mutex<()>>,
    transfer_cancel: Arc<std::sync::atomic::AtomicBool>,
    transfer_busy: Arc<Mutex<()>>,
}

#[derive(Serialize)]
struct PreviewResult {
    files: Vec<FileRecord>,
    excluded: Vec<String>,
    digest: String,
    bytes: u64,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseSettings {
    app_id: String,
    release_id: String,
    release_sequence: u64,
    display_version: String,
    target_runtime: String,
    profile: String,
    health_policy: String,
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
}

impl ReleaseSettings {
    fn validate(&self) -> Result<(), String> {
        if !safe_id(&self.app_id)
            || !safe_id(&self.release_id)
            || !safe_id(&self.health_policy)
            || self.release_sequence == 0
            || self.release_sequence > uli4::MAX_JSON_INTEGER
            || !matches!(
                (self.profile.as_str(), self.target_runtime.as_str()),
                ("nextjs-systemd", "node22" | "node24") | ("static-files", "none")
            )
        {
            return Err("INVALID_RELEASE_SETTINGS".into());
        }
        Ok(())
    }
    fn options(&self) -> PackageOptions {
        PackageOptions {
            app_id: self.app_id.clone(),
            release_id: self.release_id.clone(),
            release_sequence: self.release_sequence,
            display_version: self.display_version.clone(),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: self.target_runtime.clone(),
            profile: self.profile.clone(),
            health_policy: self.health_policy.clone(),
        }
    }
    fn trust(&self, key: &SigningKey) -> TrustedProject {
        TrustedProject {
            key: key.verifying_key(),
            app_id: self.app_id.clone(),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: self.target_runtime.clone(),
            allowed_profiles: vec![self.profile.clone()],
            health_policies: vec![self.health_policy.clone()],
            agent_version: (0, 1, 0),
            minimum_sequence: 1,
        }
    }
}

fn entry(app_id: &str) -> Result<keyring::Entry, String> {
    if !safe_id(app_id) {
        return Err("INVALID_APP_ID".into());
    }
    // Windows Credential Manager target names are case-insensitive. Encode the ID to preserve case.
    keyring::Entry::new(VAULT_SERVICE, &hex::encode(app_id.as_bytes()))
        .map_err(|_| "VAULT_UNAVAILABLE".into())
}

fn decode_seed(mut value: String) -> Result<SigningKey, String> {
    use zeroize::Zeroize;
    let decoded = hex::decode(value.trim());
    value.zeroize();
    let bytes = Zeroizing::new(decoded.map_err(|_| "INVALID_SIGNING_KEY")?);
    let seed: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "INVALID_SIGNING_KEY")?;
    Ok(SigningKey::from_bytes(seed))
}

fn read_key(app_id: &str) -> Result<SigningKey, String> {
    let value = entry(app_id)?.get_password().map_err(|error| match error {
        keyring::Error::NoEntry => "SIGNING_KEY_MISSING",
        _ => "VAULT_UNAVAILABLE",
    })?;
    decode_seed(value)
}

#[tauri::command]
fn signing_public_key(
    app_id: String,
    state: tauri::State<'_, DesktopState>,
) -> Result<Option<String>, String> {
    let _guard = state.vault.lock().map_err(|_| "APP_BUSY")?;
    match entry(&app_id)?.get_password() {
        Ok(seed) => Ok(Some(hex::encode(
            decode_seed(seed)?.verifying_key().as_bytes(),
        ))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err("VAULT_UNAVAILABLE".into()),
    }
}

#[tauri::command]
fn create_signing_key(
    app_id: String,
    imported_seed: Option<String>,
    state: tauri::State<'_, DesktopState>,
) -> Result<String, String> {
    use zeroize::Zeroize;
    let _guard = state.vault.lock().map_err(|_| "APP_BUSY")?;
    let credential = entry(&app_id)?;
    let imported = imported_seed.map(decode_seed).transpose()?;
    match credential.get_password() {
        Ok(value) => {
            let old = decode_seed(value)?;
            if imported
                .as_ref()
                .is_some_and(|key| key.verifying_key() != old.verifying_key())
            {
                return Err("SIGNING_KEY_ALREADY_EXISTS".into());
            }
            return Ok(hex::encode(old.verifying_key().as_bytes()));
        }
        Err(keyring::Error::NoEntry) => {}
        Err(_) => return Err("VAULT_UNAVAILABLE".into()),
    }
    let key = if let Some(key) = imported {
        key
    } else {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| "RANDOM_UNAVAILABLE")?;
        SigningKey::from_bytes(&seed)
    };
    let mut secret = hex::encode(key.to_bytes());
    let result = credential.set_password(&secret);
    secret.zeroize();
    result.map_err(|_| "VAULT_UNAVAILABLE")?;
    Ok(hex::encode(key.verifying_key().as_bytes()))
}

#[tauri::command]
async fn inspect_project(
    path: PathBuf,
    state: tauri::State<'_, DesktopState>,
) -> Result<PreviewResult, String> {
    let preview_state = state.preview.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let project = PreparedProject::inspect(&path, &Limits::default()).map_err(client_error)?;
        let result = PreviewResult {
            files: project.files().to_vec(),
            excluded: project.excluded().to_vec(),
            digest: project.digest().into(),
            bytes: project.files().iter().map(|file| file.size).sum(),
        };
        *preview_state.lock().map_err(|_| "APP_BUSY")? = Some(project);
        Ok(result)
    })
    .await
    .map_err(|_| "WORKER_FAILED".to_string())?
}

fn client_error(error: uliup_client::Error) -> String {
    match error {
        uliup_client::Error::Package(error) => error.to_string(),
        uliup_client::Error::SourceChanged => "PROJECT_CHANGED".into(),
        uliup_client::Error::OutputInvalid => "INVALID_OUTPUT_PATH".into(),
        uliup_client::Error::Io(_) => "FILE_IO_ERROR".into(),
    }
}

fn verified_base(
    paths: &[PathBuf],
    trust: &TrustedProject,
    limits: &Limits,
) -> Result<(Option<BaseRelease>, u64), String> {
    if paths.len() > 16 {
        return Err("BASE_CHAIN_TOO_LONG".into());
    }
    let mut base = None;
    let mut sequence = 0;
    for path in paths {
        let package =
            uli4::verify(path, trust, base.as_ref(), limits).map_err(|e| e.to_string())?;
        if package.manifest().release_sequence <= sequence {
            return Err("BASE_SEQUENCE_INVALID".into());
        }
        sequence = package.manifest().release_sequence;
        base = Some(package.base_release());
    }
    Ok((base, sequence))
}

#[tauri::command]
async fn build_release(
    settings: ReleaseSettings,
    expected_digest: String,
    output: PathBuf,
    base_paths: Vec<PathBuf>,
    state: tauri::State<'_, DesktopState>,
) -> Result<ReleaseReceipt, String> {
    settings.validate()?;
    let previews = state.preview.clone();
    let vault = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let key = {
            let _guard = vault.lock().map_err(|_| "APP_BUSY")?;
            read_key(&settings.app_id)?
        };
        let limits = Limits::default();
        let (base, last_sequence) = verified_base(&base_paths, &settings.trust(&key), &limits)?;
        if last_sequence >= settings.release_sequence {
            return Err("RELEASE_SEQUENCE_TOO_LOW".into());
        }
        let guard = previews.lock().map_err(|_| "APP_BUSY")?;
        let project = guard.as_ref().ok_or("PREVIEW_REQUIRED")?;
        if project.digest() != expected_digest {
            return Err("PREVIEW_CHANGED".into());
        }
        project
            .create(&output, settings.options(), &key, base.as_ref(), &limits)
            .map_err(client_error)
    })
    .await
    .map_err(|_| "WORKER_FAILED".to_string())?
}

#[tauri::command]
async fn verify_package(
    settings: ReleaseSettings,
    package: PathBuf,
    base_paths: Vec<PathBuf>,
    state: tauri::State<'_, DesktopState>,
) -> Result<uli4::Manifest, String> {
    settings.validate()?;
    let vault = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let key = {
            let _guard = vault.lock().map_err(|_| "APP_BUSY")?;
            read_key(&settings.app_id)?
        };
        let limits = Limits::default();
        let trust = settings.trust(&key);
        let (base, old_sequence) = verified_base(&base_paths, &trust, &limits)?;
        let verified =
            uli4::verify(&package, &trust, base.as_ref(), &limits).map_err(|e| e.to_string())?;
        if verified.manifest().release_sequence <= old_sequence {
            return Err("BASE_SEQUENCE_INVALID".into());
        }
        Ok(verified.manifest().clone())
    })
    .await
    .map_err(|_| "WORKER_FAILED".to_string())?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            use tauri::Manager;
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(DesktopState::default())
        .invoke_handler(tauri::generate_handler![
            signing_public_key,
            create_signing_key,
            inspect_project,
            build_release,
            verify_package,
            remote::save_server_credentials,
            remote::server_info,
            remote::remote_job,
            remote::remote_rollback,
            remote::remote_events,
            remote::send_release,
            remote::send_agent_update,
            remote::cancel_transfer
        ])
        .run(tauri::generate_context!())
        .expect("SSH Update application startup failed");
}

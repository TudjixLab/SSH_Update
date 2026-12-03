//! Desktop access to the restricted SSH endpoint. Only nonsecret connection
//! profiles are returned to the webview; credentials remain in the OS vault.
use super::{DesktopState, ReleaseSettings, read_key, safe_id, verified_base};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::atomic::Ordering,
};
use tauri::Emitter;
use uliup_protocol::{Command, Request};
use uliup_transport::{
    HostKeyFingerprint, RestrictedAuth, RestrictedMode, SshError, connect_restricted,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    server_id: String,
    host: String,
    port: u16,
    user: String,
    instance_id: String,
    fingerprint: String,
    auth: String,
}
impl Profile {
    fn pin(&self) -> Result<HostKeyFingerprint, String> {
        if let Some(raw) = self.fingerprint.trim().strip_prefix("SHA256:") {
            let bytes = STANDARD_NO_PAD
                .decode(raw.trim_end_matches('='))
                .map_err(|_| "INVALID_HOST_FINGERPRINT")?;
            if bytes.len() != 32 {
                return Err("INVALID_HOST_FINGERPRINT".into());
            }
            return HostKeyFingerprint::parse(&hex::encode(bytes))
                .ok_or("INVALID_HOST_FINGERPRINT".into());
        }
        HostKeyFingerprint::parse(self.fingerprint.trim()).ok_or("INVALID_HOST_FINGERPRINT".into())
    }
    fn validate(&self) -> Result<(), String> {
        if !safe_id(&self.server_id)
            || !safe_id(&self.instance_id)
            || !safe_id(&self.user)
            || self.port == 0
            || self.host.is_empty()
            || self.host.len() > 253
            || !self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b))
            || !matches!(self.auth.as_str(), "password" | "key")
        {
            return Err("INVALID_SERVER_PROFILE".into());
        }
        self.pin()?;
        Ok(())
    }
    fn binding(&self) -> Result<String, String> {
        let data = json!({"host":self.host,"port":self.port,"user":self.user,"instance":self.instance_id,
            "pin":self.pin()?.as_str(),"auth":self.auth});
        let bytes = serde_json::to_vec(&data).map_err(|_| "INVALID_SERVER_PROFILE")?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
    fn entry(&self) -> Result<keyring::Entry, String> {
        self.validate()?;
        keyring::Entry::new(
            "com.tudjixlab.ssh-update.ssh",
            &hex::encode(self.server_id.as_bytes()),
        )
        .map_err(|_| "VAULT_UNAVAILABLE".into())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    binding: String,
    secret: String,
    pem: String,
}
impl Drop for Credential {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.pem.zeroize();
    }
}
impl Credential {
    fn load(profile: &Profile) -> Result<Self, String> {
        let text = Zeroizing::new(
            profile
                .entry()?
                .get_password()
                .map_err(|_| "SSH_CREDENTIAL_MISSING")?,
        );
        let value: Self = serde_json::from_str(&text).map_err(|_| "SSH_CREDENTIAL_INVALID")?;
        if value.binding != profile.binding()? {
            return Err("SSH_PROFILE_CHANGED_SAVE_CREDENTIAL".into());
        }
        Ok(value)
    }
    fn auth(&self, profile: &Profile) -> RestrictedAuth<'_> {
        if profile.auth == "password" {
            RestrictedAuth::Password(&self.secret)
        } else {
            RestrictedAuth::KeyText {
                pem: &self.pem,
                passphrase: (!self.secret.is_empty()).then_some(self.secret.as_str()),
            }
        }
    }
}
fn ssh_error(error: SshError) -> String {
    match error {
        SshError::HostKeyRejected => "SSH_HOST_KEY_REJECTED",
        SshError::AuthFailed => "SSH_AUTH_FAILED",
        SshError::ChannelOpenFailed => "SSH_ENDPOINT_UNAVAILABLE",
        _ => "SSH_CONNECTION_INTERRUPTED",
    }
    .into()
}
fn remote_request(
    profile: &Profile,
    credential: &Credential,
    command: Command,
    id: &str,
) -> Result<Value, String> {
    let request = Request {
        protocol_major: 1,
        request_id: id.into(),
        expected_instance_id: profile.instance_id.clone(),
        command,
    };
    request
        .validate_for_instance(&profile.instance_id)
        .map_err(|_| "SSH_REQUEST_INVALID")?;
    let bytes = serde_json::to_vec(&request).map_err(|_| "SSH_REQUEST_INVALID")?;
    let mut connection = connect_restricted(
        &profile.host,
        profile.port,
        &profile.user,
        credential.auth(profile),
        profile.pin()?,
        RestrictedMode::Control,
    )
    .map_err(ssh_error)?;
    let response: Value = serde_json::from_slice(&connection.request(&bytes).map_err(ssh_error)?)
        .map_err(|_| "SSH_RESPONSE_INVALID")?;
    if response["protocol_major"] != 1
        || response["request_id"] != id
        || response["instance_id"] != profile.instance_id
    {
        return Err("SSH_WRONG_INSTANCE".into());
    }
    let body = response.get("body").ok_or("SSH_RESPONSE_INVALID")?;
    if body["type"] == "error" {
        let code = body["code"]
            .as_str()
            .filter(|c| {
                !c.is_empty()
                    && c.len() <= 128
                    && c.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
            .unwrap_or("SSH_AGENT_REJECTED");
        return Err(code.into());
    }
    Ok(body.clone())
}
fn sha_file(mut file: File) -> Result<(File, u64, String), String> {
    let size = file.metadata().map_err(|_| "FILE_IO_ERROR")?.len();
    if size == 0 || size > uliup_protocol::MAX_UPLOAD_BYTES {
        return Err("INVALID_PACKAGE_SIZE".into());
    }
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|_| "FILE_IO_ERROR")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > size {
            return Err("PROJECT_CHANGED".into());
        }
        hash.update(&buf[..n]);
    }
    if total != size {
        return Err("PROJECT_CHANGED".into());
    }
    file.seek(SeekFrom::Start(0)).map_err(|_| "FILE_IO_ERROR")?;
    Ok((file, size, hex::encode(hash.finalize())))
}

#[tauri::command]
pub async fn save_server_credentials(
    profile: Profile,
    secret: String,
    key_path: Option<PathBuf>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let secret = Zeroizing::new(secret);
        let mut credential = Credential {
            binding: profile.binding()?,
            secret: secret.to_string(),
            pem: String::new(),
        };
        profile.validate()?;
        if profile.auth == "password" {
            if secret.is_empty() || secret.len() > 1024 {
                return Err("SSH_PASSWORD_REQUIRED".into());
            }
        } else {
            let path = key_path.ok_or("SSH_KEY_REQUIRED")?;
            let file = File::open(path).map_err(|_| "SSH_KEY_REQUIRED")?;
            if file.metadata().map_err(|_| "SSH_KEY_REQUIRED")?.len() > 16384 {
                return Err("SSH_KEY_TOO_LARGE".into());
            }
            file.take(16385)
                .read_to_string(&mut credential.pem)
                .map_err(|_| "SSH_KEY_INVALID")?;
            if credential.pem.is_empty() || credential.pem.len() > 16384 {
                return Err("SSH_KEY_INVALID".into());
            }
            uliup_transport::validate_private_key(
                &credential.pem,
                (!credential.secret.is_empty()).then_some(credential.secret.as_str()),
            )
            .map_err(|_| "SSH_KEY_INVALID")?;
        }
        let bytes = Zeroizing::new(
            serde_json::to_string(&credential).map_err(|_| "SSH_CREDENTIAL_INVALID")?,
        );
        profile
            .entry()?
            .set_password(&bytes)
            .map_err(|_| "VAULT_UNAVAILABLE".into())
    })
    .await
    .map_err(|_| "WORKER_FAILED")?
}
#[tauri::command]
pub async fn server_info(profile: Profile) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        profile.validate()?;
        let credential = Credential::load(&profile)?;
        remote_request(
            &profile,
            &credential,
            Command::InstanceInfo {},
            "desktop-info",
        )
    })
    .await
    .map_err(|_| "WORKER_FAILED")?
}
#[tauri::command]
pub async fn remote_job(profile: Profile, job_id: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        profile.validate()?;
        let credential = Credential::load(&profile)?;
        remote_request(
            &profile,
            &credential,
            Command::GetJob { job_id },
            "desktop-job",
        )
    })
    .await
    .map_err(|_| "WORKER_FAILED")?
}
#[tauri::command]
pub async fn remote_events(
    profile: Profile,
    after: u64,
    errors_only: bool,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        profile.validate()?;
        let credential = Credential::load(&profile)?;
        let command = if errors_only {
            Command::ListErrors {
                after_event_id: after,
                limit: 100,
            }
        } else {
            Command::ListEvents {
                after_event_id: after,
                limit: 100,
            }
        };
        remote_request(&profile, &credential, command, "desktop-events")
    })
    .await
    .map_err(|_| "WORKER_FAILED")?
}
#[tauri::command]
pub fn cancel_transfer(state: tauri::State<'_, DesktopState>) {
    state.transfer_cancel.store(true, Ordering::Relaxed);
}
#[tauri::command]
pub async fn send_release(
    profile: Profile,
    settings: ReleaseSettings,
    package: PathBuf,
    base_paths: Vec<PathBuf>,
    activate: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, DesktopState>,
) -> Result<Value, String> {
    settings.validate()?;
    profile.validate()?;
    let cancel = state.transfer_cancel.clone();
    let busy = state.transfer_busy.clone();
    let vault = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move||{
        let _operation=busy.try_lock().map_err(|_|"APP_BUSY")?;
        cancel.store(false,Ordering::Relaxed);
        let credential=Credential::load(&profile)?;
        let key={let _guard=vault.lock().map_err(|_|"APP_BUSY")?;read_key(&settings.app_id)?};
        let limits=uli4::Limits::default();let trust=settings.trust(&key);
        let (base,_)=verified_base(&base_paths,&trust,&limits)?;
        let verified=uli4::verify(&package,&trust,base.as_ref(),&limits).map_err(|e|e.to_string())?;
        let manifest=verified.manifest();
        let release_id=manifest.release_id.clone();
        let info=remote_request(&profile,&credential,Command::InstanceInfo{},"desktop-preflight")?;
        if info["app_id"]!=settings.app_id||info["profile_id"]!=settings.profile{return Err("SSH_PROJECT_MISMATCH".into());}
        if activate&&info["deployment_enabled"]!=true{return Err("SSH_DEPLOYMENT_NOT_CONFIGURED".into());}
        let (mut file,size,hash)=sha_file(verified.artifact_reader().map_err(|_|"FILE_IO_ERROR")?)?;
        if cancel.load(Ordering::Relaxed){return Err("SSH_TRANSFER_CANCELLED".into());}
        let emit=|phase:&str,bytes:u64|{let _=app.emit("ssh-update-transfer",json!({"phase":phase,"bytes":bytes,"total":size}));};
        emit("connecting",0);
        let upload=remote_request(&profile,&credential,Command::BeginUpload{app_id:settings.app_id.clone(),size,package_sha256:hash.clone()},&format!("upload-{hash}"))?;
        let id=upload["upload_id"].as_str().filter(|id|safe_id(id)).ok_or("SSH_RESPONSE_INVALID")?.to_owned();
        if upload["state"]=="REJECTED"{return Err("SSH_UPLOAD_REJECTED".into());}
        if upload["state"]!="SEALED"{
            let mut connection=connect_restricted(&profile.host,profile.port,&profile.user,credential.auth(&profile),profile.pin()?,RestrictedMode::Upload).map_err(ssh_error)?;
            let result=connection.send_file(&mut file,&id,size,&hash,|offset|{emit("uploading",offset);!cancel.load(Ordering::Relaxed)});
            if cancel.load(Ordering::Relaxed){return Err("SSH_TRANSFER_CANCELLED".into());}
            result.map_err(|_|"SSH_TRANSFER_INTERRUPTED")?;
        }
        if cancel.load(Ordering::Relaxed){return Err("SSH_TRANSFER_CANCELLED".into());}
        emit("sealing",size);
        let sealed=remote_request(&profile,&credential,Command::FinalizeUpload{upload_id:id.clone()},&format!("seal-{hash}"))?;
        if sealed["state"]!="SEALED"||sealed["package_sha256"]!=hash{return Err("SSH_UPLOAD_REJECTED".into());}
        emit("validating",size);
        let validated=remote_request(&profile,&credential,Command::ValidateRelease{upload_id:id},&format!("validate-{hash}"))?;
        if validated["type"]!="release_validated"||validated["release_id"]!=release_id||validated["package_sha256"]!=hash||validated["result_tree_digest"]!=manifest.result_tree_digest||validated["release_sequence"]!=manifest.release_sequence||validated["display_version"]!=manifest.display_version{return Err("SSH_RELEASE_REJECTED".into());}
        if !activate{return Ok(json!({"release_id":release_id,"package_sha256":hash,"status":"VERIFIED","job":null}));}
        if cancel.load(Ordering::Relaxed){return Err("SSH_TRANSFER_CANCELLED".into());}
        emit("starting",size);
        let result=remote_request(&profile,&credential,Command::StartDeploy{release_id:release_id.clone()},&format!("deploy-{hash}"))?;
        if !result["job"]["job_id"].as_str().is_some_and(safe_id){return Err("SSH_RESPONSE_INVALID".into());}
        Ok(json!({"release_id":release_id,"package_sha256":hash,"status":"JOB_ACCEPTED","job":result["job"]}))
    }).await.map_err(|_|"WORKER_FAILED")?
}

/// Send an official sealed image; the installed agent verifies the distinct
/// official signature and compatibility before invoking its bootstrap.
#[tauri::command]
pub async fn send_agent_update(
    profile: Profile,
    package: PathBuf,
    app: tauri::AppHandle,
    state: tauri::State<'_, DesktopState>,
) -> Result<Value, String> {
    profile.validate()?;
    let cancel = state.transfer_cancel.clone();
    let busy = state.transfer_busy.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _operation = busy.try_lock().map_err(|_| "APP_BUSY")?;
        cancel.store(false, Ordering::Relaxed);
        let credential = Credential::load(&profile)?;
        let info = remote_request(&profile,&credential,Command::InstanceInfo{},"desktop-agent-preflight")?;
        if info["official_update_supported"] != true {
            return Err("SSH_OFFICIAL_UPDATE_UNSUPPORTED".into());
        }
        let app_id = info["app_id"].as_str().filter(|id|safe_id(id)).ok_or("SSH_RESPONSE_INVALID")?.to_owned();
        let (mut file,size,hash) = sha_file(File::open(package).map_err(|_|"FILE_IO_ERROR")?)?;
        let request_id = format!("agent-{hash}");
        let emit = |phase:&str,bytes:u64| { let _ = app.emit("ssh-update-transfer",json!({"phase":phase,"bytes":bytes,"total":size})); };
        emit("connecting",0);
        if cancel.load(Ordering::Relaxed) { return Err("SSH_TRANSFER_CANCELLED".into()); }
        let upload = remote_request(&profile,&credential,Command::BeginUpload{app_id,size,package_sha256:hash.clone()},&format!("upload-{hash}"))?;
        let id = upload["upload_id"].as_str().filter(|id|safe_id(id)).ok_or("SSH_RESPONSE_INVALID")?.to_owned();
        if upload["state"]=="REJECTED" { return Err("SSH_UPLOAD_REJECTED".into()); }
        if upload["state"]!="SEALED" {
            let mut connection = connect_restricted(&profile.host,profile.port,&profile.user,credential.auth(&profile),profile.pin()?,RestrictedMode::Upload).map_err(ssh_error)?;
            let result = connection.send_file(&mut file,&id,size,&hash,|offset| { emit("uploading",offset); !cancel.load(Ordering::Relaxed) });
            if cancel.load(Ordering::Relaxed) { return Err("SSH_TRANSFER_CANCELLED".into()); }
            result.map_err(|_|"SSH_TRANSFER_INTERRUPTED")?;
        }
        if cancel.load(Ordering::Relaxed) { return Err("SSH_TRANSFER_CANCELLED".into()); }
        emit("sealing",size);
        let sealed = remote_request(&profile,&credential,Command::FinalizeUpload{upload_id:id.clone()},&format!("seal-{hash}"))?;
        if sealed["state"]!="SEALED"||sealed["package_sha256"]!=hash { return Err("SSH_UPLOAD_REJECTED".into()); }
        if cancel.load(Ordering::Relaxed) { return Err("SSH_TRANSFER_CANCELLED".into()); }
        emit("validating",size);
        let response = match remote_request(&profile,&credential,Command::RequestAgentUpdate{upload_id:id},&request_id) {
            Ok(response) => response,
            // The service can stop before its reply reaches the client. Preserve
            // the exact intent to query, but do not claim acceptance or success.
            Err(code) if matches!(code.as_str(),"SSH_CONNECTION_INTERRUPTED"|"SSH_ENDPOINT_UNAVAILABLE") =>
                return Ok(json!({"request_id":request_id,"package_sha256":hash,"result":{"request_id":request_id,"phase":"UNCONFIRMED","completed":false}})),
            Err(code) => return Err(code),
        };
        if response["type"]!="agent_update"||response["request_id"]!=request_id||response["package_sha256"]!=hash {
            return Err("SSH_RESPONSE_INVALID".into());
        }
        Ok(response)
    }).await.map_err(|_|"WORKER_FAILED")?
}

#[tauri::command]
pub async fn remote_rollback(
    profile: Profile,
    release_id: String,
    request_id: String,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        profile.validate()?;
        let credential = Credential::load(&profile)?;
        remote_request(
            &profile,
            &credential,
            Command::RequestRollback { release_id },
            &request_id,
        )
    })
    .await
    .map_err(|_| "WORKER_FAILED")?
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn profile_pin_formats_and_binding_are_strict(){
        let hex="ab".repeat(32);
        let profile=Profile{server_id:"test".into(),host:"localhost".into(),port:22,user:"agent".into(),instance_id:"test".into(),fingerprint:hex.clone(),auth:"password".into()};
        profile.validate().unwrap();
        let expected=profile.binding().unwrap();
        let mut alternative=profile.clone();
        alternative.fingerprint=format!("SHA256:{}",STANDARD_NO_PAD.encode([0xabu8;32]));
        assert_eq!(alternative.pin().unwrap().as_str(),hex);
        assert_eq!(alternative.binding().unwrap(),expected);
        alternative.host="another.invalid".into();
        assert_ne!(alternative.binding().unwrap(),expected);
        alternative.fingerprint="SHA256:broken".into();
        assert!(alternative.validate().is_err());
    }
    #[cfg(windows)]
    #[test]
    fn windows_vault_credential_roundtrip_and_host_binding(){
        let mut nonce=[0u8;16];getrandom::fill(&mut nonce).unwrap();
        let profile=Profile{server_id:format!("fixture-{}",hex::encode(nonce)),host:"localhost".into(),port:22,
        user:"fixture".into(),instance_id:"fixture".into(),fingerprint:"ab".repeat(32),auth:"password".into()};
        let entry=profile.entry().unwrap();
        let credential=Credential{binding:profile.binding().unwrap(),secret:"synthetic-test-only".into(),pem:String::new()};
        let serialized=Zeroizing::new(serde_json::to_string(&credential).unwrap());
        entry.set_password(&serialized).unwrap();
        let loaded=Credential::load(&profile);
        let mut other=profile.clone();other.host="other.invalid".into();
        let mismatch=Credential::load(&other);
        // Delete only this unique generated fixture entry, never a saved user profile.
        entry.delete_credential().unwrap();
        assert_eq!(loaded.unwrap().secret,"synthetic-test-only");
        assert_eq!(mismatch.err().as_deref(),Some("SSH_PROFILE_CHANGED_SAVE_CREDENTIAL"));
    }
}

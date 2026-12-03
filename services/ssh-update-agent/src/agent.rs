use crate::{Error, Result, VERSION, config::Config, identifier, require};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use uli4::{
    Limits, VerifiedPackage,
    linux::{PreparedTree, PrivateRoot},
    verify_opened,
};
use uliup_protocol::{Command, Request};
use uliup_state::{FailureCode, Job, Phase, Store, Upload, UploadLimits};

pub struct Agent {
    pub config: Config,
    pub store: Store,
    _maintenance_lease: Option<std::fs::File>,
}
pub fn job_json(job: &Job) -> Value {
    json!({"job_id":job.job_id,"release_id":job.release_id,"previous_release_id":job.previous_release_id,
        "phase":job.phase,"terminal":job.terminal,"error_code":job.error_code})
}
fn upload_json(upload: &Upload) -> Value {
    let state = match upload.state {
        uliup_state::UploadState::Receiving => "RECEIVING",
        uliup_state::UploadState::Sealing => "SEALING",
        uliup_state::UploadState::Sealed => "SEALED",
        uliup_state::UploadState::Rejected => "REJECTED",
    };
    json!({"type":"upload","upload_id":upload.upload_id,"size":upload.size,
        "package_sha256":upload.package_sha256,"committed_offset":upload.committed_offset,
        "state":state,"error_code":upload.error_code})
}
fn protected(path: &str) -> Result<()> {
    let first = path.split('/').next().ok_or(Error("AGENT_PATH_INVALID"))?;
    let folded = caseless::default_case_fold_str(first);
    require(
        !matches!(folded.as_str(), "uliups" | "uli-ups" | "ssh-update-agent"),
        "AGENT_PROTECTED_PATH",
    )
}
impl Agent {
    pub fn open(config: Config) -> Result<Self> {
        Self::open_with_mode(config, false)
    }
    pub fn open_daemon(config: Config) -> Result<Self> {
        Self::open_with_mode(config, true)
    }
    fn open_with_mode(config: Config, daemon: bool) -> Result<Self> {
        config.validate()?;
        let maintenance_lease = crate::maintenance::enter(&config, daemon)?;
        config.initialize_directories()?;
        let store = Store::open(&config.state_path(), config.instance())?;
        Ok(Self {
            config,
            store,
            _maintenance_lease: maintenance_lease,
        })
    }
    fn check_protected(package: &VerifiedPackage) -> Result<()> {
        for op in &package.manifest().file_operations {
            protected(&op.file.path)?;
        }
        for file in package.base_release().files() {
            protected(&file.path)?;
        }
        Ok(())
    }

    /// Verify sealed bytes against the pinned project key. New incremental
    /// releases must be based on the committed release; a retry of an already
    /// registered package re-verifies the retained, signed chain.
    fn verify_upload(&self, upload_id: &str) -> Result<(VerifiedPackage, String)> {
        require(identifier(upload_id), "AGENT_IDENTIFIER_INVALID")?;
        let mut file = self.store.open_sealed_upload(upload_id)?;
        file.seek(SeekFrom::Start(0))?;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        let hash = hex::encode(hash.finalize());
        file.seek(SeekFrom::Start(0))?;
        let trust = self.config.trusted_project()?;
        let limits = Limits::default();
        let package = if let Some(id) = self.store.release_id_by_package(&hash)? {
            self.store.verify_release(&id, &trust, &limits)?
        } else {
            match verify_opened(file, &trust, None, &limits) {
                Ok(package) => package,
                Err(uli4::Error::Rejected("ULI4_BASE_MISMATCH")) => {
                    let id = self
                        .store
                        .active_release()?
                        .ok_or(Error("AGENT_BASE_NOT_ACTIVE"))?;
                    let base = self
                        .store
                        .verify_release(&id, &trust, &limits)?
                        .base_release();
                    verify_opened(
                        self.store.open_sealed_upload(upload_id)?,
                        &trust,
                        Some(&base),
                        &limits,
                    )?
                }
                Err(error) => return Err(error.into()),
            }
        };
        Self::check_protected(&package)?;
        Ok((package, hash))
    }

    fn validate_upload(&mut self, request: &Request) -> Result<Value> {
        crate::maintenance::mutation_allowed(&self.config)?;
        let upload = self.store.reserve_validation(request)?;
        let (package, hash) = self.verify_upload(&upload.upload_id)?;
        require(hash == upload.package_sha256, "UPLOAD_HASH_MISMATCH")?;
        self.store.register_verified(&package, &hash)?;
        let m = package.manifest();
        Ok(json!({"type":"release_validated","release_id":m.release_id,
            "release_sequence":m.release_sequence,"display_version":m.display_version,
            "package_sha256":hash,"result_tree_digest":m.result_tree_digest,"activated":false}))
    }

    /// Adapter entry point for the existing framed upload protocol. No network
    /// listener is introduced. A real adapter must open Agent with its lease.
    pub fn append_upload(&mut self, id: &str, offset: u64, payload: &[u8]) -> Result<u64> {
        crate::maintenance::mutation_allowed(&self.config)?;
        Ok(self
            .store
            .append_upload(id, offset, payload)?
            .committed_offset)
    }

    pub(crate) fn prepare_release(&self, id: &str) -> Result<PreparedTree> {
        let trust = self.config.trusted_project()?;
        let limits = Limits::default();
        let mut package = self.store.verify_release(id, &trust, &limits)?;
        Self::check_protected(&package)?;
        let release = package.base_release();
        let pool = PrivateRoot::open(&self.config.source_path())?;
        if std::fs::symlink_metadata(self.config.source_path().join(id)).is_ok() {
            return Ok(pool.load_base(id, &release)?);
        }
        let base = if let Some(parent) = package.manifest().base_release_id.as_deref() {
            require(
                self.store.active_release()?.as_deref() == Some(parent),
                "AGENT_BASE_NOT_ACTIVE",
            )?;
            let expected = self
                .store
                .verify_release(parent, &trust, &limits)?
                .base_release();
            Some(pool.load_base(parent, &expected)?)
        } else {
            None
        };
        Ok(pool.prepare(&mut package, base.as_ref())?)
    }

    /// Offline owner command: prepare signed sources, not an activation.
    pub fn stage_upload(&mut self, upload_id: &str, request_id: &str) -> Result<Value> {
        crate::maintenance::mutation_allowed(&self.config)?;
        require(
            crate::deployment_policy::Policy::configured(&self.config)?.is_none(),
            "AGENT_STAGE_DISABLED_USE_DEPLOY",
        )?;
        require(
            identifier(upload_id) && identifier(request_id),
            "AGENT_IDENTIFIER_INVALID",
        )?;
        let (package, hash) = self.verify_upload(upload_id)?;
        let release = package.base_release();
        self.store.register_verified(&package, &hash)?;
        let request = Request {
            protocol_major: 1,
            request_id: request_id.into(),
            expected_instance_id: self.config.instance_id.clone(),
            command: Command::StartDeploy {
                release_id: release.release_id().into(),
            },
        };
        let job = self.store.start_deploy(&request)?;
        require(
            matches!(job.phase, Phase::Verified | Phase::Prepared),
            "AGENT_JOB_PHASE_BLOCKED",
        )?;
        let result = self.prepare_release(release.release_id());
        if let Err(error) = result {
            if job.phase == Phase::Verified {
                self.store
                    .fail(&job.job_id, Phase::Verified, FailureCode::MaterializeFailed)?;
            }
            return Err(error);
        }
        let job = if job.phase == Phase::Verified {
            self.store
                .advance(&job.job_id, Phase::Verified, Phase::Prepared)?
        } else {
            job
        };
        Ok(
            json!({"type":"staged","activated":false,"job":job_json(&job),"code":"STAGED_NOT_ACTIVATED"}),
        )
    }
    pub fn dispatch(&mut self, request: &Request) -> Value {
        if request
            .validate_for_instance(&self.config.instance_id)
            .is_err()
        {
            return self.reply(
                &request.request_id,
                json!({"type":"error","code":"WRONG_INSTANCE"}),
            );
        }
        let body = match self.command(request) {
            Ok(body) => body,
            Err(error) => json!({"type":"error","code":error.0}),
        };
        self.reply(&request.request_id, body)
    }
    fn reply(&self, id: &str, body: Value) -> Value {
        json!({"protocol_major":1,"request_id":id,"instance_id":self.config.instance_id,"body":body})
    }
    fn execution_view(&self, job: &Job) -> Result<Value> {
        let record = crate::journal::inspect(
            &self.config.state_path(),
            &self.config.instance_id,
            &job.job_id,
        )?;
        if let Some(record) = record {
            require(
                record.binding.release_id == job.release_id
                    && record.binding.previous_release_id == job.previous_release_id
                    && record.binding.profile_id == self.config.profile_id,
                "EXEC_BINDING_CONFLICT",
            )?;
            Ok(
                json!({"step":record.step,"generation":record.generation,"failure":record.failure,
                "recovery":record.recovery_decision(),"profile_sha256":record.binding.profile_sha256}),
            )
        } else {
            Ok(Value::Null)
        }
    }
    fn command(&mut self, request: &Request) -> Result<Value> {
        let command = &request.command;
        Ok(match command {
            Command::Hello {} => {
                let enabled = crate::deployment_policy::Policy::configured(&self.config)?.is_some();
                let mut capabilities = vec!["durable_jobs", "job_events"];
                if crate::self_update::supported(&self.config)? {
                    capabilities.push("official_agent_update");
                }
                json!({"type":"hello","agent_version":VERSION,"supported_uli4_major":[1],
                "supported_profiles":if enabled{vec!["nextjs-systemd"]}else{vec![]},"capabilities":capabilities})
            }
            Command::Capabilities {} => {
                let mut capabilities = vec!["durable_jobs", "job_events"];
                if crate::self_update::supported(&self.config)? {
                    capabilities.push("official_agent_update");
                }
                json!({"type":"capabilities","capabilities":capabilities})
            }
            Command::AgentVersion {} => json!({"type":"agent_version","agent_version":VERSION}),
            Command::InstanceInfo {} | Command::Health {} => {
                let pending = self.store.pending_job()?;
                let enabled = crate::deployment_policy::Policy::configured(&self.config)?.is_some();
                let execution = pending
                    .as_ref()
                    .map(|job| self.execution_view(job))
                    .transpose()?;
                json!({"type":"instance_info","agent_version":VERSION,"instance_id":self.config.instance_id,
                    "app_id":self.config.app_id,"profile_id":self.config.profile_id,
                    "active_release_id":self.store.active_release()?,
                    "pending_job":pending.as_ref().map(job_json),"execution":execution,
                    "status":if pending.is_some() {if enabled{"DEPLOYING_OR_RECOVERING"}else{"RECOVERY_BLOCKED_INTERFACE"}}else{"READY"},
                    "deployment_enabled":enabled,
                    "official_update_supported":crate::self_update::supported(&self.config)?,
                    "official_update":crate::self_update::status(&self.config)?})
            }
            Command::GetJob { job_id } => {
                let job = self.store.job(job_id)?;
                let execution = job.as_ref().map(|j| self.execution_view(j)).transpose()?;
                json!({"type":"job","job":job.as_ref().map(job_json),"execution":execution})
            }
            Command::ListEvents {
                after_event_id,
                limit,
            }
            | Command::ListErrors {
                after_event_id,
                limit,
            } => {
                let after =
                    i64::try_from(*after_event_id).map_err(|_| Error("AGENT_CURSOR_INVALID"))?;
                let events = self.store.events(after, *limit)?;
                let errors_only = matches!(command, Command::ListErrors { .. });
                let mut cursor = after;
                let mut used = 0usize;
                let mut page = Vec::new();
                // Reserve the bounded ASCII envelope, identifiers, cursor and newline.
                let budget = uliup_protocol::MAX_MESSAGE_BYTES - 2048;
                for event in events {
                    if errors_only && event.error_code.is_none() {
                        cursor = event.event_id;
                        continue;
                    }
                    let value = json!({"event_id":event.event_id,"job_id":event.job_id,"code":event.code,"error_code":event.error_code});
                    let size = serde_json::to_vec(&value)
                        .map_err(|_| Error("AGENT_RESPONSE_INVALID"))?
                        .len()
                        + 1;
                    if used + size > budget {
                        require(!page.is_empty(), "AGENT_EVENT_TOO_LARGE")?;
                        break;
                    }
                    used += size;
                    cursor = event.event_id;
                    page.push(value);
                }
                let events = page;

                json!({"type":"events","events":events,"next_after_event_id":cursor})
            }
            Command::StartDeploy { .. } => {
                crate::maintenance::mutation_allowed(&self.config)?;
                crate::self_update::require_project_idle(&self.config)?;
                require(
                    crate::deployment_policy::Policy::configured(&self.config)?.is_some(),
                    "AGENT_DEPLOY_API_REQUIRED",
                )?;
                let job = self.store.start_deploy(request)?;
                json!({"type":"job","job":job_json(&job)})
            }
            Command::RequestRollback { .. } => {
                crate::maintenance::mutation_allowed(&self.config)?;
                crate::self_update::require_project_idle(&self.config)?;
                require(
                    crate::deployment_policy::Policy::configured(&self.config)?.is_some(),
                    "AGENT_DEPLOY_API_REQUIRED",
                )?;
                let job = self.store.request_rollback(request)?;
                json!({"type":"job","job":job_json(&job)})
            }
            Command::BeginUpload { .. } => {
                crate::maintenance::mutation_allowed(&self.config)?;
                upload_json(&self.store.begin_upload(request, UploadLimits::default())?)
            }
            Command::ResumeUpload { .. } => {
                crate::maintenance::mutation_allowed(&self.config)?;
                upload_json(&self.store.resume_upload(request)?)
            }
            Command::FinalizeUpload { .. } => {
                crate::maintenance::mutation_allowed(&self.config)?;
                upload_json(&self.store.finalize_upload(request)?)
            }
            Command::ValidateRelease { .. } => self.validate_upload(request)?,
            Command::RequestAgentUpdate { .. } => {
                crate::maintenance::mutation_allowed(&self.config)?;
                require(
                    crate::self_update::supported(&self.config)?,
                    "SELF_UPDATE_INSTALL_REQUIRED",
                )?;
                let upload = self.store.reserve_validation(request)?;
                let result = crate::self_update::request(
                    self.config.clone(),
                    &upload.upload_id,
                    &request.request_id,
                )?;
                json!({"type":"agent_update","request_id":request.request_id,
                      "package_sha256":upload.package_sha256,"result":result})
            }
            Command::ListReleases {
                after_release_id,
                limit,
            } => {
                let releases = self
                    .store
                    .list_releases(after_release_id.as_deref(), *limit)?;
                let mut page = Vec::new();
                let mut used = 0usize;
                let mut cursor = after_release_id.clone();
                for release in releases {
                    let value = serde_json::to_value(&release)
                        .map_err(|_| Error("AGENT_RESPONSE_INVALID"))?;
                    let size = serde_json::to_vec(&value)
                        .map_err(|_| Error("AGENT_RESPONSE_INVALID"))?
                        .len()
                        + 1;
                    if used + size > uliup_protocol::MAX_MESSAGE_BYTES - 2048 {
                        require(!page.is_empty(), "AGENT_RELEASE_TOO_LARGE")?;
                        break;
                    }
                    used += size;
                    cursor = Some(release.release_id);
                    page.push(value);
                }
                json!({"type":"releases","releases":page,"next_after_release_id":cursor})
            }

            // Qwen owns these endpoints. Do not create an independent upload transport.
            _ => return Err(Error("UNSUPPORTED_COMMAND")),
        })
    }
}

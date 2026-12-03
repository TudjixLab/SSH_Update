//! Store-driven Next.js controller. The journal is the durable record of external
//! side effects, SQLite is the API-visible job state. Recovery always reconciles
//! the selected release and the real unit; it never restores the SQLite database.
use crate::{
    Error, Result,
    agent::Agent,
    deployment_policy::{Policy, empty_cgroup},
    journal::{Failure, Journal, Record, Step},
    publication::Publication,
    require,
    runtime::WorkspacePool,
    systemd::{SystemdControl, UnitObservation},
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use uliup_state::{FailureCode, Job, Phase};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Idle,
    Finished,
    Restart,
    Cancelled,
}

fn cancelled(stop: &AtomicBool) -> Result<()> {
    require(!stop.load(Ordering::Relaxed), "DEPLOY_CANCELLED")
}
fn wait_unit(
    unit: &SystemdControl,
    stop: &AtomicBool,
    seconds: u64,
    mut ready: impl FnMut(&UnitObservation) -> Result<bool>,
) -> Result<UnitObservation> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        cancelled(stop)?;
        let state = unit.status(stop)?;
        if ready(&state)? {
            return Ok(state);
        }
        require(Instant::now() < deadline, "DEPLOY_UNIT_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(200));
    }
}
fn stopped(state: &UnitObservation) -> bool {
    matches!(state.active_state.as_str(), "inactive" | "failed") && state.main_pid == 0
}
fn wait_cgroup_empty(group: &str, cancel: &AtomicBool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(35);
    loop {
        cancelled(cancel)?;
        match empty_cgroup(group) {
            Ok(()) => return Ok(()),
            Err(Error("DEPLOY_CGROUP_BUSY")) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e),
        }
    }
}
fn stop_unit(unit: &SystemdControl, cancel: &AtomicBool) -> Result<()> {
    let previous = unit.status(cancel)?;
    if !stopped(&previous) {
        unit.request_stop(cancel)?;
    }
    let actual = wait_unit(unit, cancel, 35, |s| Ok(stopped(s)))?;
    wait_cgroup_empty(&previous.control_group, cancel)?;
    wait_cgroup_empty(&actual.control_group, cancel)?;
    let confirmed = unit.status(cancel)?;
    require(stopped(&confirmed), "DEPLOY_UNIT_RESTARTED")?;
    empty_cgroup(&confirmed.control_group)
}
fn start_app(unit: &SystemdControl, cancel: &AtomicBool) -> Result<()> {
    let before = unit.status(cancel)?;
    if stopped(&before) {
        unit.request_start(cancel)?;
    }
    wait_unit(unit, cancel, 30, |s| Ok(s.is_active()))?;
    Ok(())
}
fn build(unit: &SystemdControl, cancel: &AtomicBool) -> Result<()> {
    let prior = unit.status(cancel)?;
    require(stopped(&prior), "DEPLOY_BUILD_NOT_STOPPED")?;
    empty_cgroup(&prior.control_group)?;
    unit.request_start(cancel)?;
    // --no-block may initially return the old inactive state. A failed unit
    // after a new invocation is a real build failure, not a successful build.
    let mut started = false;
    let state = wait_unit(unit, cancel, 1260, |s| {
        if s.invocation_id != prior.invocation_id || s.active_state == "activating" {
            started = true;
        }
        if started && matches!(s.active_state.as_str(), "failed" | "inactive") {
            return Err(Error("DEPLOY_BUILD_FAILED"));
        }
        Ok(started && s.active_state == "active" && s.sub_state == "exited" && s.main_pid == 0)
    })?;
    stop_unit(unit, cancel)?;
    wait_cgroup_empty(&state.control_group, cancel)
}
fn failure_code(f: Failure) -> FailureCode {
    match f {
        Failure::BuildFailed => FailureCode::BuildFailed,
        Failure::StartFailed | Failure::HealthFailed => FailureCode::HealthFailed,
        Failure::Interrupted => FailureCode::Interrupted,
        Failure::StorageFailure => FailureCode::StorageUnavailable,
        Failure::StateMismatch => FailureCode::RecoveryFailed,
    }
}
struct Run<'a> {
    agent: &'a mut Agent,
    policy: &'a Policy,
    pubtree: Publication,
    journal: Journal,
    job: Job,
    record: Record,
}
impl Run<'_> {
    fn mark(&mut self, next: Step, fail: Option<Failure>) -> Result<()> {
        self.record = self.journal.advance(
            &self.job.job_id,
            self.record.generation,
            self.record.step,
            next,
            fail,
        )?;
        Ok(())
    }
    fn step(&mut self, next: Step) -> Result<()> {
        self.mark(next, None)
    }
    fn phase(&mut self, expected: Phase, next: Phase) -> Result<()> {
        self.job = self.agent.store.advance(&self.job.job_id, expected, next)?;
        Ok(())
    }
    fn reload_job(&mut self) -> Result<()> {
        self.job = self
            .agent
            .store
            .job(&self.job.job_id)?
            .ok_or(Error("DEPLOY_JOB_MISSING"))?;
        Ok(())
    }
    fn verify_binding(&self) -> Result<()> {
        require(
            self.record.binding.release_id == self.job.release_id
                && self.record.binding.previous_release_id == self.job.previous_release_id
                && self.record.binding.profile_sha256 == self.policy.digest()?,
            "DEPLOY_BINDING_MISMATCH",
        )
    }
    fn validate_units(&self, cancel: &AtomicBool) -> Result<(SystemdControl, SystemdControl)> {
        let app = self.policy.app()?;
        let build = self.policy.build()?;
        app.assert_managed(&self.policy.prefix.join("published/current"), cancel)?;
        build.assert_managed(&self.policy.prefix.join("workspaces/build-current"), cancel)?;
        Ok((app, build))
    }
    fn preflight_and_stop(&mut self, cancel: &AtomicBool) -> Result<Outcome> {
        require(self.job.phase == Phase::Prepared, "DEPLOY_PHASE_MISMATCH")?;
        let (app, builder) = self.validate_units(cancel)?;
        require(
            self.agent.store.active_release()? == self.job.previous_release_id
                && self.pubtree.current()? == self.job.previous_release_id,
            "DEPLOY_ACTIVE_MISMATCH",
        )?;
        if let Some(previous) = &self.job.previous_release_id {
            self.pubtree.verify(previous)?;
            self.policy.prove_health(previous, cancel)?;
        } else {
            // Never take over an existing unmanaged live site or invent a rollback baseline.
            require(
                stopped(&app.status(cancel)?),
                "DEPLOY_FIRST_INSTALL_REQUIRES_STOPPED_APP",
            )?;
        }
        let builder_state = builder.status(cancel)?;
        require(stopped(&builder_state), "DEPLOY_BUILD_NOT_STOPPED")?;
        empty_cgroup(&builder_state.control_group)?;
        let prepared = self.agent.prepare_release(&self.job.release_id)?;
        if self.agent.store.release_is_retired(&self.job.release_id)? {
            self.pubtree.verify(&self.job.release_id)?;
        } else {
            let bytes = prepared
                .base_release()
                .files()
                .iter()
                .try_fold(0u64, |n, f| n.checked_add(f.size))
                .ok_or(Error("DEPLOY_SPACE_INVALID"))?;
            let pool = WorkspacePool::open(
                &self.policy.prefix.join("workspaces"),
                self.policy.builder_gid,
            )?;
            pool.require_build_space(bytes)?;
            pool.export(&self.agent.config.source_path(), &prepared, cancel)?;
        }
        drop(prepared);
        cancelled(cancel)?;
        self.step(Step::StopIntent)?;
        self.phase(Phase::Prepared, Phase::StoppingProject)?;
        stop_unit(&app, cancel)?;
        self.step(Step::Stopped)?;
        // daemon exits with a dedicated nonzero status; the existing systemd
        // Restart=on-failure restarts it. Only the next process resumes Stopped.
        Ok(Outcome::Restart)
    }
    fn after_restart(&mut self, cancel: &AtomicBool) -> Result<Outcome> {
        require(
            self.job.phase == Phase::StoppingProject,
            "DEPLOY_PHASE_MISMATCH",
        )?;
        let (app, builder) = self.validate_units(cancel)?;
        let app_state = app.status(cancel)?;
        require(stopped(&app_state), "DEPLOY_APP_NOT_STOPPED")?;
        empty_cgroup(&app_state.control_group)?;
        let build_state = builder.status(cancel)?;
        require(stopped(&build_state), "DEPLOY_BUILD_NOT_STOPPED")?;
        empty_cgroup(&build_state.control_group)?;
        self.step(Step::AgentReady)?;
        self.phase(Phase::StoppingProject, Phase::AgentReady)?;
        self.phase(Phase::AgentReady, Phase::MaterializingProject)?;
        self.step(Step::RuntimeIntent)?;
        let reuse = self.agent.store.release_is_retired(&self.job.release_id)?;
        if reuse {
            self.pubtree.verify(&self.job.release_id)?;
            self.step(Step::RuntimeReady)?;
            self.step(Step::ActivateIntent)?;
        } else {
            let pool = WorkspacePool::open(
                &self.policy.prefix.join("workspaces"),
                self.policy.builder_gid,
            )?;
            pool.select_build(&self.job.release_id)?;
            drop(pool);
            self.step(Step::RuntimeReady)?;
            self.phase(Phase::MaterializingProject, Phase::ResolvingRuntime)?;
            self.step(Step::InstallIntent)?;
            self.phase(Phase::ResolvingRuntime, Phase::Building)?;
            build(&builder, cancel)?;
            self.step(Step::Installed)?;
            self.step(Step::BuildIntent)?;
            self.step(Step::Built)?;
            self.step(Step::ActivateIntent)?;
            self.pubtree.publish(
                &self.policy.prefix.join("workspaces"),
                &self.job.release_id,
                self.policy.builder_uid,
                self.policy.builder_gid,
            )?;
        }
        require(stopped(&app.status(cancel)?), "DEPLOY_APP_NOT_STOPPED")?;
        self.pubtree.select(&self.job.release_id)?;
        self.step(Step::Activated)?;
        if reuse {
            self.job = self
                .agent
                .store
                .advance_reused_publication(&self.job.job_id)?;
        } else {
            self.phase(Phase::Building, Phase::StartingProject)?;
        }
        self.step(Step::StartIntent)?;
        start_app(&app, cancel)?;
        self.step(Step::Started)?;
        self.phase(Phase::StartingProject, Phase::HealthChecking)?;
        self.step(Step::HealthIntent)?;
        self.policy.prove_health(&self.job.release_id, cancel)?;
        self.step(Step::Healthy)?;
        self.step(Step::CommitIntent)?;
        self.commit_after_health()
    }
    fn commit_forward(&mut self, cancel: &AtomicBool) -> Result<Outcome> {
        self.reload_job()?;
        require(
            self.pubtree.current()?.as_deref() == Some(&self.job.release_id),
            "DEPLOY_SELECTION_MISMATCH",
        )?;
        self.pubtree.verify(&self.job.release_id)?;
        self.policy.prove_health(&self.job.release_id, cancel)?;
        self.commit_after_health()
    }
    fn commit_after_health(&mut self) -> Result<Outcome> {
        if self.job.phase == Phase::HealthChecking {
            require(
                self.record.step == Step::CommitIntent,
                "DEPLOY_COMMIT_MISMATCH",
            )?;
            self.job = self.agent.store.commit_healthy(&self.job.job_id)?;
        }
        require(
            self.job.phase == Phase::Committed
                && self.agent.store.active_release()?.as_deref() == Some(&self.job.release_id),
            "DEPLOY_COMMIT_MISMATCH",
        )?;
        if self.record.step == Step::CommitIntent {
            self.step(Step::Committed)?;
        }
        require(
            self.record.step == Step::Committed,
            "DEPLOY_COMMIT_MISMATCH",
        )?;
        // Retain all application publications; safe cleanup only reclaims Store
        // upload ingress known to be abandoned. A failure must not undo a commit.
        let cleanup = self.agent.store.cleanup_abandoned()?;
        require(!cleanup.failed, "DEPLOY_CLEANUP_FAILED")?;
        self.job = self.agent.store.finish_cleanup(&self.job.job_id)?;
        Ok(Outcome::Finished)
    }
    fn fail_before_stop(&mut self, f: Failure) -> Result<Outcome> {
        if self.record.step == Step::Prepared {
            self.mark(Step::FailedBeforeStop, Some(f))?;
        }
        require(
            self.record.step == Step::FailedBeforeStop,
            "DEPLOY_FAILURE_MISMATCH",
        )?;
        self.reload_job()?;
        if !self.job.terminal {
            self.job = self
                .agent
                .store
                .fail(&self.job.job_id, self.job.phase, failure_code(f))?;
        }
        Ok(Outcome::Finished)
    }
    fn begin_recovery(&mut self, f: Failure) -> Result<()> {
        use Step::*;
        self.reload_job()?;
        if self.job.phase == Phase::Prepared {
            // StopIntent was durable before the Store phase write.
            self.phase(Phase::Prepared, Phase::StoppingProject)?;
        }
        require(
            !self.job.terminal && self.job.phase != Phase::Committed,
            "DEPLOY_RECOVERY_MISMATCH",
        )?;
        if !matches!(
            self.record.step,
            RecoveryIntent
                | PreviousSelectionIntent
                | PreviousSelectionRestored
                | PreviousStartIntent
                | PreviousStarted
                | PreviousHealthIntent
                | PreviousHealthy
                | RolledBack
                | NeedsOperator
        ) {
            self.mark(RecoveryIntent, Some(f))?;
        }
        if self.job.phase != Phase::Recovering {
            self.job = self
                .agent
                .store
                .fail(&self.job.job_id, self.job.phase, failure_code(f))?;
        }
        Ok(())
    }
    fn recover(&mut self, cancel: &AtomicBool) -> Result<Outcome> {
        use Step::*;
        let (app, builder) = self.validate_units(cancel)?;
        if self.record.step == RecoveryIntent {
            stop_unit(&builder, cancel)?;
            stop_unit(&app, cancel)?;
            if self.job.previous_release_id.is_none() {
                self.pubtree.clear(&self.job.release_id)?;
                require(
                    self.pubtree.current()?.is_none() && stopped(&app.status(cancel)?),
                    "DEPLOY_EMPTY_RECOVERY_FAILED",
                )?;
                self.step(RolledBack)?;
            } else {
                self.step(PreviousSelectionIntent)?;
            }
        }
        if let Some(previous) = self.job.previous_release_id.clone() {
            if self.record.step == PreviousSelectionIntent {
                stop_unit(&builder, cancel)?;
                stop_unit(&app, cancel)?;
                self.pubtree.select(&previous)?;
                self.step(PreviousSelectionRestored)?;
            }
            if self.record.step == PreviousSelectionRestored {
                self.step(PreviousStartIntent)?;
            }
            if self.record.step == PreviousStartIntent {
                require(
                    self.pubtree.current()?.as_deref() == Some(&previous),
                    "DEPLOY_ROLLBACK_SELECTION",
                )?;
                start_app(&app, cancel)?;
                self.step(PreviousStarted)?;
            }
            if self.record.step == PreviousStarted {
                self.step(PreviousHealthIntent)?;
            }
            if self.record.step == PreviousHealthIntent {
                self.policy.prove_health(&previous, cancel)?;
                self.step(PreviousHealthy)?;
            }
            if self.record.step == PreviousHealthy {
                self.step(RolledBack)?;
            }
            if self.record.step == RolledBack {
                self.pubtree.verify(&previous)?;
                self.policy.prove_health(&previous, cancel)?;
            }
        } else if self.record.step == RolledBack {
            require(
                self.pubtree.current()?.is_none() && stopped(&app.status(cancel)?),
                "DEPLOY_EMPTY_RECOVERY_FAILED",
            )?;
        }
        require(self.record.step == RolledBack, "DEPLOY_RECOVERY_MISMATCH")?;
        self.job = self.agent.store.record_rollback(&self.job.job_id, true)?;
        Ok(Outcome::Finished)
    }
    fn recovery_failure(&mut self, cancel: &AtomicBool) -> Result<Outcome> {
        if cancel.load(Ordering::Relaxed) {
            return Ok(Outcome::Cancelled);
        }
        if !matches!(self.record.step, Step::RolledBack | Step::NeedsOperator) {
            self.mark(Step::NeedsOperator, Some(Failure::StorageFailure))?;
        }
        self.reload_job()?;
        if !self.job.terminal {
            self.job = self.agent.store.record_rollback(&self.job.job_id, false)?;
        }
        Ok(Outcome::Finished)
    }
    fn recover_or_report(&mut self, f: Failure, cancel: &AtomicBool) -> Result<Outcome> {
        if cancel.load(Ordering::Relaxed) {
            return Ok(Outcome::Cancelled);
        }
        self.begin_recovery(f)?;
        match self.recover(cancel) {
            Ok(outcome) => Ok(outcome),
            Err(e) => {
                eprintln!("{{\"code\":\"{}\",\"stage\":\"recovery\"}}", e.0);
                self.recovery_failure(cancel)
            }
        }
    }
    fn handle_error(&mut self, e: Error, cancel: &AtomicBool) -> Result<Outcome> {
        eprintln!("{{\"code\":\"{}\",\"stage\":\"deploy\"}}", e.0);
        if cancel.load(Ordering::Relaxed) {
            return Ok(Outcome::Cancelled);
        }
        self.reload_job()?;
        if self.job.phase == Phase::Committed {
            if self.record.step == Step::CommitIntent {
                self.mark(Step::NeedsOperator, Some(Failure::StateMismatch))?;
            }
            self.job = self.agent.store.fail(
                &self.job.job_id,
                Phase::Committed,
                FailureCode::RecoveryFailed,
            )?;
            return Ok(Outcome::Finished);
        }
        if matches!(self.record.step, Step::Prepared | Step::FailedBeforeStop) {
            return self.fail_before_stop(Failure::StorageFailure);
        }
        let f = match self.record.step {
            Step::InstallIntent | Step::Installed | Step::BuildIntent => Failure::BuildFailed,
            Step::StartIntent | Step::Started => Failure::StartFailed,
            Step::HealthIntent | Step::Healthy | Step::CommitIntent => Failure::HealthFailed,
            _ => Failure::StorageFailure,
        };
        self.recover_or_report(f, cancel)
    }
    fn execute(&mut self, cancel: &AtomicBool) -> Result<Outcome> {
        self.verify_binding()?;
        let operation = match self.record.step {
            Step::Prepared => self.preflight_and_stop(cancel),
            Step::Stopped => self.after_restart(cancel),
            Step::CommitIntent | Step::Committed => self.commit_forward(cancel),
            Step::FailedBeforeStop => {
                self.fail_before_stop(self.record.failure.unwrap_or(Failure::Interrupted))
            }
            Step::NeedsOperator => {
                self.reload_job()?;
                if self.job.phase == Phase::Committed {
                    self.job = self.agent.store.fail(
                        &self.job.job_id,
                        Phase::Committed,
                        FailureCode::RecoveryFailed,
                    )?;
                    Ok(Outcome::Finished)
                } else {
                    self.begin_recovery(Failure::Interrupted)?;
                    self.recovery_failure(cancel)
                }
            }
            _ => {
                self.recover_or_report(self.record.failure.unwrap_or(Failure::Interrupted), cancel)
            }
        };
        match operation {
            Ok(outcome) => Ok(outcome),
            Err(error) => self.handle_error(error, cancel),
        }
    }
}
pub fn run_pending(agent: &mut Agent, policy: &Policy, cancel: &AtomicBool) -> Result<Outcome> {
    cancelled(cancel)?;
    crate::maintenance::mutation_allowed(&agent.config)?;
    let Some(mut job) = agent.store.pending_job()? else {
        return Ok(Outcome::Idle);
    };
    if job.phase == Phase::Verified {
        if let Err(e) = agent.prepare_release(&job.release_id) {
            eprintln!("{{\"code\":\"{}\",\"stage\":\"prepare\"}}", e.0);
            agent
                .store
                .fail(&job.job_id, Phase::Verified, FailureCode::MaterializeFailed)?;
            return Ok(Outcome::Finished);
        }
        job = agent
            .store
            .advance(&job.job_id, Phase::Verified, Phase::Prepared)?;
    }
    let mut journal = Journal::open(&agent.config.state_path(), &agent.config.instance_id)?;
    let record = match journal.get(&job.job_id)? {
        Some(record) => record,
        None => journal.begin(&job, &policy.digest()?)?,
    };
    let published = match Publication::open(&policy.prefix, policy.application_uid) {
        Ok(p) => p,
        Err(e) if record.step == Step::Prepared => {
            eprintln!("{{\"code\":\"{}\",\"stage\":\"publication\"}}", e.0);
            journal.advance(
                &job.job_id,
                record.generation,
                record.step,
                Step::FailedBeforeStop,
                Some(Failure::StorageFailure),
            )?;
            agent.store.fail(
                &job.job_id,
                Phase::Prepared,
                FailureCode::StorageUnavailable,
            )?;
            return Ok(Outcome::Finished);
        }
        Err(e) => return Err(e),
    };
    Run {
        agent,
        policy,
        pubtree: published,
        journal,
        job,
        record,
    }
    .execute(cancel)
}

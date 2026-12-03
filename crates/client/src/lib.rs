//! Native client release preparation, shared by the future Desktop front end.
//! Signing keys are borrowed, never serialized or written to project settings.
use ed25519_dalek::SigningKey;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use uli4::{BaseRelease, FileRecord, Limits, Manifest, PackageOptions, TrustedProject};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Package(uli4::Error),
    SourceChanged,
    OutputInvalid,
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<uli4::Error> for Error {
    fn from(e: uli4::Error) -> Self {
        Self::Package(e)
    }
}

pub struct PreparedProject {
    source: PathBuf,
    files: Vec<FileRecord>,
    excluded: Vec<String>,
    digest: String,
}
#[derive(Serialize)]
pub struct ReleaseReceipt {
    pub path: PathBuf,
    pub manifest: Manifest,
    pub sha256: String,
    pub bytes: u64,
}
impl PreparedProject {
    pub fn inspect(source: &Path, limits: &Limits) -> Result<Self> {
        let source = source.canonicalize()?;
        let preview = uli4::scan(&source, limits)?;
        let digest = uli4::tree_digest(&preview.files)?;
        Ok(Self {
            source,
            files: preview.files,
            excluded: preview.excluded,
            digest,
        })
    }
    pub fn files(&self) -> &[FileRecord] {
        &self.files
    }
    pub fn excluded(&self) -> &[String] {
        &self.excluded
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    fn unchanged(&self, limits: &Limits) -> Result<()> {
        if uli4::tree_digest(&uli4::scan(&self.source, limits)?.files)? != self.digest {
            return Err(Error::SourceChanged);
        }
        Ok(())
    }
    pub fn create(
        &self,
        output: &Path,
        options: PackageOptions,
        key: &SigningKey,
        base: Option<&BaseRelease>,
        limits: &Limits,
    ) -> Result<ReleaseReceipt> {
        let parent = output
            .parent()
            .ok_or(Error::OutputInvalid)?
            .canonicalize()?;
        let name = output.file_name().ok_or(Error::OutputInvalid)?;
        if output.extension().and_then(|v| v.to_str()) != Some("uli4")
            || parent.starts_with(&self.source)
        {
            return Err(Error::OutputInvalid);
        }
        let destination = parent.join(name);
        if destination.try_exists()? {
            return Err(Error::OutputInvalid);
        }
        self.unchanged(limits)?;
        let trust = TrustedProject {
            key: key.verifying_key(),
            app_id: options.app_id.clone(),
            target_os: options.target_os.clone(),
            target_arch: options.target_arch.clone(),
            target_runtime: options.target_runtime.clone(),
            allowed_profiles: vec![options.profile.clone()],
            health_policies: vec![options.health_policy.clone()],
            agent_version: (0, 1, 0),
            minimum_sequence: 1,
        };
        let staging = tempfile::tempdir_in(&parent)?;
        let candidate = staging.path().join("release.uli4");
        let manifest = uli4::pack(&self.source, &candidate, options, key, base, limits)?;
        let verified = uli4::verify(&candidate, &trust, base, limits)?;
        if verified.base_release().digest() != self.digest {
            return Err(Error::SourceChanged);
        }
        drop(verified);
        self.unchanged(limits)?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&candidate)?;
        let bytes = file.metadata()?.len();
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        file.sync_all()?;
        drop(file);
        // Same-filesystem, atomic no-clobber publication. Never expose partial bytes.
        fs::hard_link(&candidate, &destination)?;
        fs::remove_file(&candidate)?;
        #[cfg(unix)]
        fs::File::open(&parent)?.sync_all()?;
        Ok(ReleaseReceipt {
            path: destination,
            manifest,
            sha256: hex::encode(hash.finalize()),
            bytes,
        })
    }
}

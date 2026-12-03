//! Retained release lookup. Stored metadata is not an authenticated BaseRelease.
//! Every re-open rehashes a SEALED artifact; every base is signature-verified again.
use crate::store::{Error, Result, Store, id_ok, require};
use rusqlite::OptionalExtension;
use std::{collections::BTreeSet, fs::File};
use uli4::{Limits, Manifest, TrustedProject, VerifiedPackage, canonical_manifest};
pub const MAX_RELEASE_CHAIN: usize = 16;
#[derive(Clone, Debug)]
pub struct StoredRelease {
    pub manifest: Manifest,
    pub package_sha256: String,
}
fn package_error(error: uli4::Error) -> Error {
    match error {
        uli4::Error::Rejected(code) => Error::Rejected(code),
        uli4::Error::Io(e) => Error::Io(e),
        _ => Error::Rejected("STATE_RELEASE_INVALID"),
    }
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct ReleaseSummary {
    pub release_id: String,
    pub display_version: String,
    pub sequence: u64,
    pub package_sha256: String,
    pub state: String,
}

impl Store {
    pub fn release_is_retired(&self, id: &str) -> Result<bool> {
        require(id_ok(id), "STATE_RELEASE_ID_INVALID")?;
        let state: Option<String> = self
            .connection
            .query_row(
                "SELECT state FROM releases WHERE release_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(state.as_deref() == Some("RETIRED"))
    }
    pub fn list_releases(&self, after: Option<&str>, limit: u16) -> Result<Vec<ReleaseSummary>> {
        require(
            after.is_none_or(id_ok) && (1..=1000).contains(&limit),
            "STATE_PAGE_INVALID",
        )?;
        let mut statement = self.connection.prepare(
            "SELECT release_id,display_version,sequence,package_sha256,state FROM releases
             WHERE release_id>?1 ORDER BY release_id LIMIT ?2",
        )?;
        let rows = statement
            .query_map(rusqlite::params![after.unwrap_or(""), limit], |row| {
                Ok(ReleaseSummary {
                    release_id: row.get(0)?,
                    display_version: row.get(1)?,
                    sequence: row.get(2)?,
                    package_sha256: row.get(3)?,
                    state: row.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn release_id_by_package(&self, hash: &str) -> Result<Option<String>> {
        require(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v)),
            "STATE_RELEASE_INVALID",
        )?;
        Ok(self
            .connection
            .query_row(
                "SELECT release_id FROM releases WHERE package_sha256=?1",
                [hash],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn release(&self, id: &str) -> Result<Option<StoredRelease>> {
        require(id_ok(id), "STATE_RELEASE_ID_INVALID")?;
        let row:Option<(String,String)>=self.connection.query_row(
   "SELECT substr(package_sha256,1,65),substr(manifest_json,1,8388609) FROM releases WHERE release_id=?1",
   [id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((hash, json)) = row else {
            return Ok(None);
        };
        require(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
                && json.len() <= 8 * 1024 * 1024,
            "STATE_RELEASE_INVALID",
        )?;
        let manifest: Manifest =
            serde_json::from_str(&json).map_err(|_| Error::Rejected("STATE_RELEASE_INVALID"))?;
        require(
            manifest.release_id == id
                && manifest.app_id == self.instance.app_id
                && manifest.deployment_profile_id == self.instance.profile_id,
            "STATE_RELEASE_INCOMPATIBLE",
        )?;
        Ok(Some(StoredRelease {
            manifest,
            package_sha256: hash,
        }))
    }
    /// Existing checksum binding survives restart and cleanup. No caller supplies a path.
    pub fn open_release_package(&self, id: &str) -> Result<File> {
        let release = self
            .release(id)?
            .ok_or(Error::Rejected("STATE_RELEASE_NOT_FOUND"))?;
        let upload:Option<String>=self.connection.query_row(
   "SELECT upload_id FROM uploads WHERE package_sha256=?1 AND state='SEALED' ORDER BY upload_id LIMIT 1",
   [&release.package_sha256],|r|r.get(0)).optional()?;
        self.open_sealed_upload(&upload.ok_or(Error::Rejected("STATE_RELEASE_ARTIFACT_MISSING"))?)
    }
    /// Never construct a base from SQLite fields: reverify the retained signed chain.
    pub fn verify_release(
        &self,
        id: &str,
        trust: &TrustedProject,
        limits: &Limits,
    ) -> Result<VerifiedPackage> {
        self.verify_chain(id, trust, limits, &mut BTreeSet::new())
    }
    fn verify_chain(
        &self,
        id: &str,
        trust: &TrustedProject,
        limits: &Limits,
        seen: &mut BTreeSet<String>,
    ) -> Result<VerifiedPackage> {
        require(
            seen.len() < MAX_RELEASE_CHAIN,
            "STATE_RELEASE_CHAIN_TOO_LONG",
        )?;
        require(seen.insert(id.to_owned()), "STATE_RELEASE_CHAIN_CYCLE")?;
        let stored = self
            .release(id)?
            .ok_or(Error::Rejected("STATE_RELEASE_NOT_FOUND"))?;
        let base = stored
            .manifest
            .base_release_id
            .as_deref()
            .map(|parent| {
                self.verify_chain(parent, trust, limits, seen)
                    .map(|p| p.base_release())
            })
            .transpose()?;
        let verified =
            uli4::verify_opened(self.open_release_package(id)?, trust, base.as_ref(), limits)
                .map_err(package_error)?;
        require(
            canonical_manifest(verified.manifest()).map_err(package_error)?
                == canonical_manifest(&stored.manifest).map_err(package_error)?,
            "STATE_RELEASE_MANIFEST_MISMATCH",
        )?;
        Ok(verified)
    }
}

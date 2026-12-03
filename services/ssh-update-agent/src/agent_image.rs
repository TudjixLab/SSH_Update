//! Official, independently signed SSH Update Agent maintenance image.
//!
//! This service-level envelope reuses the existing ULI4 source-file format.
//! No shared format, component, signature scope or capability is introduced.
//! The caller MUST provide a private immutable snapshot of the input descriptor.
//! Never activate a destination unless verify AND copy_binary both succeed.
use crate::{Error, Result, require};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Write},
};
use uli4::{Limits, OperationKind, PackageKind, TrustedProject, VerifiedPackage};

pub const OFFICIAL_APP_ID: &str = "tudjixlab-uliups-agent";
pub const OFFICIAL_PROFILE: &str = "uliups-agent-image";
pub const OFFICIAL_RUNTIME: &str = "native-rust";
pub const OFFICIAL_HEALTH: &str = "agent-ipc-v1";
pub const NESTED_IMAGE_PATH: &str = "uliup-agent-update/agent-image.bin";
const MAX_CONTAINER: u64 = 256 * 1024 * 1024;
const MAX_PLAIN: u64 = 128 * 1024 * 1024;
const MAX_COMPAT: u64 = 8 * 1024;
const ELF_HEADER: usize = 64;

#[derive(Clone, Debug)]
pub struct ImageTrust {
    /// A public official key, independent of the project release key.
    pub official_public_key_hex: String,
    /// Root-managed durable anti-replay floor; activation must persist it.
    pub minimum_sequence: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Compatibility {
    schema_version: u16,
    agent_version: String,
    binary_sha256: String,
    config_schema: u16,
    state_schema_min: u16,
    state_schema_max: u16,
    protocol_major: u16,
    bootstrap_protocol: u16,
}
/// No public unchecked constructor. This is verification, not activation.
pub struct VerifiedAgentImage {
    package: VerifiedPackage,
    binary_index: usize,
    binary_size: u64,
    compatibility: Compatibility,
}
impl VerifiedAgentImage {
    pub fn release_id(&self) -> &str {
        &self.package.manifest().release_id
    }
    pub fn sequence(&self) -> u64 {
        self.package.manifest().release_sequence
    }
    pub fn version(&self) -> &str {
        &self.compatibility.agent_version
    }
    pub fn binary_sha256(&self) -> &str {
        &self.compatibility.binary_sha256
    }
    pub fn binary_size(&self) -> u64 {
        self.binary_size
    }
    /// Rechecks the ELF header, size and SDK content hash on every extraction.
    /// On error the destination can be partial; retain it privately, never select it.
    pub fn copy_binary(&mut self, output: impl Write) -> Result<()> {
        copy_elf(
            &mut self.package,
            self.binary_index,
            self.binary_size,
            output,
        )
    }
}
impl std::fmt::Debug for VerifiedAgentImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedAgentImage")
            .field("release_id", &self.release_id())
            .field("sequence", &self.sequence())
            .field("version", &self.version())
            .field("binary_sha256", &self.binary_sha256())
            .finish_non_exhaustive()
    }
}
fn version(text: &str) -> Option<(u64, u64, u64)> {
    fn number(text: &str) -> Option<u64> {
        if text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
            || (text.len() > 1 && text.starts_with('0'))
        {
            return None;
        }
        text.parse().ok()
    }
    let mut p = text.split('.');
    let result = (number(p.next()?)?, number(p.next()?)?, number(p.next()?)?);
    p.next().is_none().then_some(result)
}
fn limits() -> Limits {
    Limits {
        manifest_bytes: 32 * 1024,
        max_files: 2,
        package_bytes: MAX_CONTAINER,
        plain_bytes: MAX_PLAIN,
        file_bytes: MAX_PLAIN,
        max_ratio: 1000,
    }
}
fn trusted_project(trust: &ImageTrust) -> Result<TrustedProject> {
    require(
        (1..=uli4::MAX_JSON_INTEGER).contains(&trust.minimum_sequence),
        "AGENT_IMAGE_TRUST_INVALID",
    )?;
    let bytes = hex::decode(&trust.official_public_key_hex)
        .map_err(|_| Error("AGENT_IMAGE_KEY_INVALID"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error("AGENT_IMAGE_KEY_INVALID"))?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error("AGENT_IMAGE_KEY_INVALID"))?;
    require(!key.is_weak(), "AGENT_IMAGE_KEY_WEAK")?;
    Ok(TrustedProject {
        key,
        app_id: OFFICIAL_APP_ID.into(),
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        target_runtime: OFFICIAL_RUNTIME.into(),
        allowed_profiles: vec![OFFICIAL_PROFILE.into()],
        health_policies: vec![OFFICIAL_HEALTH.into()],
        agent_version: version(crate::VERSION).ok_or(Error("AGENT_IMAGE_VERSION_INVALID"))?,
        minimum_sequence: trust.minimum_sequence,
    })
}
/// The existing SDK authenticates the official envelope and every file.
/// The returned token also attests bounded compatibility metadata and ELF shape.
pub fn verify(file: File, trust: &ImageTrust) -> Result<VerifiedAgentImage> {
    let trusted = trusted_project(trust)?;
    let mut package = uli4::verify_opened(file, &trusted, None, &limits())?;
    let m = package.manifest();
    require(
        m.kind == PackageKind::Full && m.base_release_id.is_none() && m.base_state_digest.is_none(),
        "AGENT_IMAGE_FULL_REQUIRED",
    )?;
    require(
        m.file_operations.len() == 2
            && m.file_operations
                .iter()
                .all(|o| o.kind == OperationKind::Add),
        "AGENT_IMAGE_FILES_INVALID",
    )?;
    let binary_index = m
        .file_operations
        .iter()
        .position(|o| o.file.path == "uli-ups")
        .ok_or(Error("AGENT_IMAGE_FILES_INVALID"))?;
    let compat_index = m
        .file_operations
        .iter()
        .position(|o| o.file.path == "compat.json")
        .ok_or(Error("AGENT_IMAGE_FILES_INVALID"))?;
    let binary = &m.file_operations[binary_index].file;
    let compat = &m.file_operations[compat_index].file;
    require(
        (ELF_HEADER as u64..=MAX_PLAIN).contains(&binary.size)
            && (1..=MAX_COMPAT).contains(&compat.size),
        "AGENT_IMAGE_FILE_SIZE_INVALID",
    )?;
    let binary_size = binary.size;
    let signed_hash = binary.sha256.clone();
    let display = m.display_version.clone();
    let mut document = BoundedBytes::new(MAX_COMPAT as usize);
    package.copy_file(compat_index, &mut document)?;
    let compatibility: Compatibility =
        serde_json::from_slice(&document.bytes).map_err(|_| Error("AGENT_IMAGE_COMPAT_INVALID"))?;
    require(
        compatibility.schema_version == 1
            && version(&compatibility.agent_version).is_some()
            && compatibility.agent_version == display
            && compatibility.binary_sha256 == signed_hash
            && compatibility.config_schema == 1
            && compatibility.state_schema_min == 3
            && compatibility.state_schema_max == 3
            && compatibility.protocol_major == 1
            && compatibility.bootstrap_protocol == 1,
        "AGENT_IMAGE_INCOMPATIBLE",
    )?;
    copy_elf(&mut package, binary_index, binary_size, io::sink())?;
    Ok(VerifiedAgentImage {
        package,
        binary_index,
        binary_size,
        compatibility,
    })
}
/// Input is the SDK token for an already authenticated project package.
/// Official verification of the extracted bytes remains separately mandatory.
/// Combined incremental updates need durable verified-base integration; no bypass.
pub fn extract_nested(package: &mut VerifiedPackage, output: impl Write) -> Result<()> {
    require(
        package.manifest().kind == PackageKind::Full,
        "AGENT_UPDATE_FULL_REQUIRED",
    )?;
    let index = package
        .manifest()
        .file_operations
        .iter()
        .position(|o| o.file.path == NESTED_IMAGE_PATH)
        .ok_or(Error("AGENT_UPDATE_IMAGE_MISSING"))?;
    let record = &package.manifest().file_operations[index];
    require(
        record.kind == OperationKind::Add && (1..=MAX_CONTAINER).contains(&record.file.size),
        "AGENT_UPDATE_IMAGE_INVALID",
    )?;
    let mut writer = BoundedOutput {
        inner: output,
        written: 0,
        limit: record.file.size,
    };
    package.copy_file(index, &mut writer)?;
    require(writer.written == writer.limit, "AGENT_UPDATE_IMAGE_INVALID")
}
struct BoundedBytes {
    bytes: Vec<u8>,
    limit: usize,
}
impl BoundedBytes {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }
}
impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("image compatibility limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct BoundedOutput<W> {
    inner: W,
    written: u64,
    limit: u64,
}
impl<W: Write> Write for BoundedOutput<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.limit.saturating_sub(self.written) {
            return Err(io::Error::other("image output limit"));
        }
        let n = self.inner.write(bytes)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
fn elf_header(h: &[u8; ELF_HEADER], expected: u64) -> bool {
    let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
    let u32_at = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().expect("fixed header"));
    let u64_at = |i: usize| u64::from_le_bytes(h[i..i + 8].try_into().expect("fixed header"));
    let offset = u64_at(32);
    let count = u64::from(u16_at(56));
    h[..4] == *b"\x7fELF"
        && h[4] == 2
        && h[5] == 1
        && h[6] == 1
        && matches!(h[7], 0 | 3)
        && matches!(u16_at(16), 2 | 3)
        && u16_at(18) == 62
        && u32_at(20) == 1
        && u64_at(24) != 0
        && u16_at(52) == 64
        && u16_at(54) == 56
        && (1..=128).contains(&count)
        && offset >= ELF_HEADER as u64
        && count
            .checked_mul(56)
            .and_then(|n| offset.checked_add(n))
            .is_some_and(|end| end <= expected)
}
struct ElfOutput<W> {
    inner: BoundedOutput<W>,
    header: [u8; ELF_HEADER],
    buffered: usize,
    header_ok: bool,
    invalid: bool,
    expected: u64,
}
impl<W: Write> ElfOutput<W> {
    fn new(output: W, expected: u64) -> Self {
        Self {
            inner: BoundedOutput {
                inner: output,
                written: 0,
                limit: expected,
            },
            header: [0; ELF_HEADER],
            buffered: 0,
            header_ok: false,
            invalid: false,
            expected,
        }
    }
    fn complete(&self) -> bool {
        self.header_ok && !self.invalid && self.inner.written == self.expected
    }
}
impl<W: Write> Write for ElfOutput<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.invalid {
            return Err(io::Error::other("invalid ELF"));
        }
        let mut used = 0;
        if !self.header_ok {
            let n = bytes.len().min(ELF_HEADER - self.buffered);
            self.header[self.buffered..self.buffered + n].copy_from_slice(&bytes[..n]);
            self.buffered += n;
            used += n;
            if self.buffered < ELF_HEADER {
                return Ok(used);
            }
            if !elf_header(&self.header, self.expected) {
                self.invalid = true;
                return Err(io::Error::other("invalid ELF"));
            }
            self.header_ok = true;
            // No byte reaches the destination before the complete header passed.
            self.inner.write_all(&self.header)?;
        }
        self.inner.write_all(&bytes[used..])?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
fn copy_elf(
    package: &mut VerifiedPackage,
    index: usize,
    expected: u64,
    output: impl Write,
) -> Result<()> {
    let mut checked = ElfOutput::new(output, expected);
    let copied = package.copy_file(index, &mut checked);
    if checked.invalid {
        return Err(Error("AGENT_IMAGE_ELF_INVALID"));
    }
    copied?;
    require(checked.complete(), "AGENT_IMAGE_ELF_INVALID")
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{fs, io::Cursor, path::Path};
    use uli4::{PackageOptions, pack};
    fn key() -> SigningKey {
        SigningKey::from_bytes(&[71; 32])
    } // synthetic fixture only
    fn image_trust(key: &SigningKey) -> ImageTrust {
        ImageTrust {
            official_public_key_hex: hex::encode(key.verifying_key().as_bytes()),
            minimum_sequence: 1,
        }
    }
    fn options(id: &str, sequence: u64) -> PackageOptions {
        PackageOptions {
            app_id: OFFICIAL_APP_ID.into(),
            release_id: id.into(),
            release_sequence: sequence,
            display_version: "0.1.0".into(),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: OFFICIAL_RUNTIME.into(),
            profile: OFFICIAL_PROFILE.into(),
            health_policy: OFFICIAL_HEALTH.into(),
        }
    }
    fn binary() -> Vec<u8> {
        let mut b = vec![0u8; 160];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&1u16.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b[128..].fill(0x90);
        b
    }
    fn compatibility(b: &[u8]) -> Value {
        json!({"schema_version":1,"agent_version":"0.1.0","binary_sha256":hex::encode(Sha256::digest(b)),
            "config_schema":1,"state_schema_min":3,"state_schema_max":3,"protocol_major":1,"bootstrap_protocol":1})
    }
    fn source(root: &Path, data: &[u8], compat: &Value) {
        fs::create_dir_all(root).unwrap();
        fs::write(root.join("uli-ups"), data).unwrap();
        fs::write(
            root.join("compat.json"),
            serde_json::to_vec(compat).unwrap(),
        )
        .unwrap();
    }
    fn make(root: &Path, out: &Path) {
        pack(
            root,
            out,
            options("agent-1", 1),
            &key(),
            None,
            &Limits::default(),
        )
        .unwrap();
    }
    fn opened(path: &Path) -> File {
        File::open(path).unwrap()
    }
    #[test]
    fn official_full_image_has_immutable_identity_and_checked_copy() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        let data = binary();
        source(&root, &data, &compatibility(&data));
        let p = t.path().join("image.uli4");
        make(&root, &p);
        let mut image = verify(opened(&p), &image_trust(&key())).unwrap();
        assert_eq!(image.release_id(), "agent-1");
        assert_eq!(image.sequence(), 1);
        assert_eq!(image.version(), "0.1.0");
        assert_eq!(image.binary_size(), data.len() as u64);
        assert_eq!(image.binary_sha256(), hex::encode(Sha256::digest(&data)));
        let mut out = Vec::new();
        image.copy_binary(&mut out).unwrap();
        assert_eq!(out, data);
    }
    #[test]
    fn wrong_signer_weak_key_invalid_key_and_replay_floor_fail_closed() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        let data = binary();
        source(&root, &data, &compatibility(&data));
        let p = t.path().join("image.uli4");
        make(&root, &p);
        assert!(verify(opened(&p), &image_trust(&SigningKey::from_bytes(&[72; 32]))).is_err());
        let weak = ImageTrust {
            official_public_key_hex: "00".repeat(32),
            minimum_sequence: 1,
        };
        assert!(verify(opened(&p), &weak).is_err());
        let bad = ImageTrust {
            official_public_key_hex: "bad".into(),
            minimum_sequence: 1,
        };
        assert_eq!(
            verify(opened(&p), &bad).unwrap_err().0,
            "AGENT_IMAGE_KEY_INVALID"
        );
        let mut floor = image_trust(&key());
        floor.minimum_sequence = 2;
        assert!(verify(opened(&p), &floor).is_err());
        floor.minimum_sequence = 0;
        assert_eq!(
            verify(opened(&p), &floor).unwrap_err().0,
            "AGENT_IMAGE_TRUST_INVALID"
        );
    }
    #[test]
    fn only_the_two_fixed_image_files_are_accepted() {
        for shape in ["missing-binary", "missing-compat", "extra"] {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("image");
            let b = binary();
            source(&root, &b, &compatibility(&b));
            match shape {
                "missing-binary" => fs::remove_file(root.join("uli-ups")).unwrap(),
                "missing-compat" => fs::remove_file(root.join("compat.json")).unwrap(),
                _ => fs::write(root.join("extra.txt"), b"extra").unwrap(),
            }
            let p = t.path().join("image.uli4");
            make(&root, &p);
            assert!(verify(opened(&p), &image_trust(&key())).is_err(), "{shape}");
        }
    }
    #[test]
    fn compatibility_mismatch_unknown_fields_and_duplicate_keys_are_rejected() {
        let b = binary();
        for field in [
            "schema_version",
            "config_schema",
            "state_schema_min",
            "state_schema_max",
            "protocol_major",
            "bootstrap_protocol",
            "agent_version",
            "binary_sha256",
            "unknown",
        ] {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("image");
            let mut c = compatibility(&b);
            c[field] = match field {
                "agent_version" => json!("0.2.0"),
                "binary_sha256" => json!("00".repeat(32)),
                "unknown" => json!(true),
                _ => json!(99),
            };
            source(&root, &b, &c);
            let p = t.path().join("image.uli4");
            make(&root, &p);
            assert!(verify(opened(&p), &image_trust(&key())).is_err(), "{field}");
        }
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        source(&root, &b, &compatibility(&b));
        let text = fs::read_to_string(root.join("compat.json")).unwrap();
        fs::write(
            root.join("compat.json"),
            text.replacen('{', "{\"schema_version\":1,", 1),
        )
        .unwrap();
        let p = t.path().join("duplicate.uli4");
        make(&root, &p);
        assert!(verify(opened(&p), &image_trust(&key())).is_err());
    }
    #[test]
    fn compatibility_is_bounded_and_version_is_strict() {
        let b = binary();
        for v in [
            "0.1",
            "01.1.0",
            "0.1.0-alpha",
            "a.b.c",
            "18446744073709551616.1.0",
        ] {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("image");
            let mut c = compatibility(&b);
            c["agent_version"] = json!(v);
            source(&root, &b, &c);
            let p = t.path().join("image.uli4");
            make(&root, &p);
            assert!(verify(opened(&p), &image_trust(&key())).is_err());
        }
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        source(&root, &b, &compatibility(&b));
        fs::write(
            root.join("compat.json"),
            vec![b' '; MAX_COMPAT as usize + 1],
        )
        .unwrap();
        let p = t.path().join("large.uli4");
        make(&root, &p);
        assert_eq!(
            verify(opened(&p), &image_trust(&key())).unwrap_err().0,
            "AGENT_IMAGE_FILE_SIZE_INVALID"
        );
    }
    #[test]
    fn wrong_envelope_identity_target_runtime_profile_or_health_is_rejected() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        let b = binary();
        source(&root, &b, &compatibility(&b));
        for field in ["app", "os", "arch", "runtime", "profile", "health"] {
            let mut o = options("agent-1", 1);
            match field {
                "app" => o.app_id = "another".into(),
                "os" => o.target_os = "windows".into(),
                "arch" => o.target_arch = "aarch64".into(),
                "runtime" => o.target_runtime = "node24".into(),
                "profile" => o.profile = "other".into(),
                _ => o.health_policy = "other".into(),
            }
            let p = t.path().join(format!("{field}.uli4"));
            pack(&root, &p, o, &key(), None, &Limits::default()).unwrap();
            assert!(verify(opened(&p), &image_trust(&key())).is_err(), "{field}");
        }
    }
    #[test]
    fn signed_incremental_image_is_not_a_maintenance_shortcut() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        let mut b = binary();
        source(&root, &b, &compatibility(&b));
        let first = t.path().join("first.uli4");
        make(&root, &first);
        let trusted = trusted_project(&image_trust(&key())).unwrap();
        let base = uli4::verify(&first, &trusted, None, &Limits::default())
            .unwrap()
            .base_release();
        b[159] ^= 1;
        source(&root, &b, &compatibility(&b));
        let p = t.path().join("incremental.uli4");
        pack(
            &root,
            &p,
            options("agent-2", 2),
            &key(),
            Some(&base),
            &Limits::default(),
        )
        .unwrap();
        assert!(verify(opened(&p), &image_trust(&key())).is_err());
    }
    #[test]
    fn malformed_elf_cannot_be_verified_or_write_destination_bytes() {
        for kind in [
            "magic", "class", "endian", "machine", "type", "entry", "ph-range", "short",
        ] {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("image");
            let mut b = binary();
            match kind {
                "magic" => b[0] = 0,
                "class" => b[4] = 1,
                "endian" => b[5] = 2,
                "machine" => b[18..20].copy_from_slice(&183u16.to_le_bytes()),
                "type" => b[16..18].copy_from_slice(&1u16.to_le_bytes()),
                "entry" => b[24..32].fill(0),
                "ph-range" => b[32..40].copy_from_slice(&u64::MAX.to_le_bytes()),
                _ => b.truncate(63),
            }
            source(&root, &b, &compatibility(&b));
            let p = t.path().join("image.uli4");
            make(&root, &p);
            assert!(verify(opened(&p), &image_trust(&key())).is_err(), "{kind}");
        }
        let mut out = Vec::new();
        let mut writer = ElfOutput::new(&mut out, 160);
        assert!(writer.write_all(&[0u8; 64]).is_err());
        assert!(out.is_empty());
    }
    #[test]
    fn streaming_header_boundaries_and_short_writers_are_handled() {
        struct Short(Vec<u8>);
        impl Write for Short {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                let n = b.len().min(3);
                self.0.extend_from_slice(&b[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let b = binary();
        let mut out = Short(Vec::new());
        let mut writer = ElfOutput::new(&mut out, b.len() as u64);
        for part in b.chunks(7) {
            writer.write_all(part).unwrap();
        }
        assert!(writer.complete());
        assert_eq!(out.0, b);
        let mut short = ElfOutput::new(io::sink(), b.len() as u64);
        short.write_all(&b[..63]).unwrap();
        assert!(!short.complete());
        let mut bounded = BoundedOutput {
            inner: io::sink(),
            written: 0,
            limit: 3,
        };
        assert!(bounded.write_all(b"four").is_err());
        let mut compat = BoundedBytes::new(3);
        assert!(compat.write_all(b"four").is_err());
        assert!(compat.bytes.is_empty());
    }
    #[test]
    fn extraction_error_cannot_claim_a_complete_binary() {
        struct Reject;
        impl Write for Reject {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("fixture write failure"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        let b = binary();
        source(&root, &b, &compatibility(&b));
        let p = t.path().join("image.uli4");
        make(&root, &p);
        let mut image = verify(opened(&p), &image_trust(&key())).unwrap();
        assert!(image.copy_binary(Reject).is_err());
    }
    #[test]
    fn nested_full_image_uses_exact_path_and_independent_official_key() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("image");
        let b = binary();
        source(&root, &b, &compatibility(&b));
        let inner = t.path().join("inner.uli4");
        make(&root, &inner);
        let project_key = SigningKey::from_bytes(&[73; 32]);
        let outer_root = t.path().join("project");
        fs::create_dir_all(outer_root.join("uliup-agent-update")).unwrap();
        fs::write(
            outer_root.join(NESTED_IMAGE_PATH),
            fs::read(&inner).unwrap(),
        )
        .unwrap();
        fs::write(outer_root.join("package.json"), b"{}").unwrap();
        let outer = t.path().join("outer.uli4");
        let mut o = options("project-1", 1);
        o.app_id = "fixture-project".into();
        o.target_runtime = "node24".into();
        o.profile = "nextjs-systemd".into();
        o.health_policy = "http".into();
        pack(
            &outer_root,
            &outer,
            o,
            &project_key,
            None,
            &Limits::default(),
        )
        .unwrap();
        let project = TrustedProject {
            key: project_key.verifying_key(),
            app_id: "fixture-project".into(),
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            target_runtime: "node24".into(),
            allowed_profiles: vec!["nextjs-systemd".into()],
            health_policies: vec!["http".into()],
            agent_version: (0, 1, 0),
            minimum_sequence: 1,
        };
        let mut verified = uli4::verify(&outer, &project, None, &Limits::default()).unwrap();
        let mut bytes = Vec::new();
        extract_nested(&mut verified, &mut bytes).unwrap();
        assert_eq!(bytes, fs::read(&inner).unwrap());
        let extracted = t.path().join("extracted.uli4");
        fs::write(&extracted, bytes).unwrap();
        assert!(verify(opened(&extracted), &image_trust(&project_key)).is_err());
        assert!(verify(opened(&extracted), &image_trust(&key())).is_ok());
        let ordinary = t.path().join("ordinary");
        fs::create_dir(&ordinary).unwrap();
        fs::write(ordinary.join("package.json"), b"{}").unwrap();
        let p = t.path().join("ordinary.uli4");
        let mut o = options("ordinary-1", 1);
        o.app_id = "fixture-project".into();
        o.target_runtime = "node24".into();
        o.profile = "nextjs-systemd".into();
        o.health_policy = "http".into();
        pack(&ordinary, &p, o, &project_key, None, &Limits::default()).unwrap();
        let mut verified = uli4::verify(&p, &project, None, &Limits::default()).unwrap();
        assert_eq!(
            extract_nested(&mut verified, Cursor::new(Vec::new()))
                .unwrap_err()
                .0,
            "AGENT_UPDATE_IMAGE_MISSING"
        );
    }
}

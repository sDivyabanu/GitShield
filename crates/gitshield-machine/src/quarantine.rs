//! The quarantine vault.
//!
//! Quarantine is reversible by design:
//! 1. the file is validated (regular file, not a link, not in a protected
//!    system location, unchanged since the scan);
//! 2. an encoded copy is written into the vault (XOR-encoded so it cannot be
//!    executed or re-detected from the vault) together with a manifest;
//! 3. the copy is verified by hash;
//! 4. only then is the original deleted. If deletion fails, the vault entry is
//!    removed and the operation reports failure.
//!
//! Restoration verifies the hash again and refuses to overwrite an existing
//! file. Every operation is appended to `journal.jsonl`.

use chrono::{DateTime, Utc};
use gitshield_core::finding::{is_valid_finding_id, Finding};
use gitshield_core::hashing::sha256_file;
use gitshield_core::pathsafe::is_protected_system_path;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const KEY: &[u8] = b"GitShield-Quarantine-Vault/v1";
/// Files larger than this are not quarantined (explain instead).
pub const MAX_QUARANTINE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error("invalid finding id '{0}'")]
    InvalidId(String),
    #[error("{0} is not a regular file (links and directories are never quarantined)")]
    NotAFile(String),
    #[error("{0} is in a protected system location and will not be modified")]
    Protected(String),
    #[error("{path} changed since it was scanned (expected sha256 {expected}, found {actual}); rescan before cleaning")]
    Changed {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("{0} is larger than the quarantine limit")]
    TooLarge(String),
    #[error("verification of the quarantined copy failed; the original was left in place")]
    VerificationFailed,
    #[error("could not remove the original file {path}: {source}. Nothing was quarantined. Close programs using it or run as an administrator")]
    RemoveFailed {
        path: String,
        source: std::io::Error,
    },
    #[error("no quarantined item found for finding {0}")]
    NotFound(String),
    #[error("cannot restore: {0} already exists and will not be overwritten")]
    DestinationExists(String),
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault manifest is corrupt: {0}")]
    Corrupt(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub finding_id: String,
    pub entry_id: String,
    pub rule_id: String,
    pub title: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub quarantined_at: DateTime<Utc>,
    #[serde(default)]
    pub restored_at: Option<DateTime<Utc>>,
}

pub struct Vault {
    dir: PathBuf,
}

fn xor_stream<R: Read, W: Write>(mut r: R, mut w: W, offset0: usize) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut offset = offset0;
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for b in &mut buf[..n] {
            *b ^= KEY[offset % KEY.len()];
            offset += 1;
        }
        w.write_all(&buf[..n])?;
        total += n as u64;
    }
    w.flush()?;
    Ok(total)
}

fn sha256_decoded(payload: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    struct HashWriter(Sha256);
    impl Write for HashWriter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.update(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut hw = HashWriter(Sha256::new());
    xor_stream(
        std::io::BufReader::new(std::fs::File::open(payload)?),
        &mut hw,
        0,
    )?;
    Ok(hex::encode(hw.0.finalize()))
}

impl Vault {
    pub fn open(dir: &Path) -> Result<Vault, QuarantineError> {
        std::fs::create_dir_all(dir)?;
        Ok(Vault {
            dir: dir.to_path_buf(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn journal(&self, action: &str, entry: &QuarantineEntry, outcome: &str) {
        let line = serde_json::json!({
            "time": Utc::now(),
            "action": action,
            "finding_id": entry.finding_id,
            "entry_id": entry.entry_id,
            "path": entry.original_path,
            "sha256": entry.sha256,
            "outcome": outcome,
        });
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("journal.jsonl"))
        {
            let _ = writeln!(f, "{line}");
        }
    }

    /// Move a file into the vault.
    pub fn quarantine(
        &self,
        path: &Path,
        finding: &Finding,
    ) -> Result<QuarantineEntry, QuarantineError> {
        if !is_valid_finding_id(&finding.id) {
            return Err(QuarantineError::InvalidId(finding.id.clone()));
        }
        let shown = path.display().to_string();
        let meta = std::fs::symlink_metadata(path)
            .map_err(|_| QuarantineError::NotAFile(shown.clone()))?;
        if !meta.is_file() {
            return Err(QuarantineError::NotAFile(shown));
        }
        let canonical = path.canonicalize()?;
        if is_protected_system_path(path) || is_protected_system_path(&canonical) {
            return Err(QuarantineError::Protected(shown));
        }
        if meta.len() > MAX_QUARANTINE_BYTES {
            return Err(QuarantineError::TooLarge(shown));
        }
        let actual = sha256_file(path, MAX_QUARANTINE_BYTES)?;
        if let Some(expected) = &finding.sha256 {
            if !expected.eq_ignore_ascii_case(&actual) {
                return Err(QuarantineError::Changed {
                    path: shown,
                    expected: expected.clone(),
                    actual,
                });
            }
        }
        let now = Utc::now();
        let entry_id = format!("{}-{}", finding.id, now.format("%Y%m%dT%H%M%S%3fZ"));
        let entry_dir = self.dir.join(&entry_id);
        std::fs::create_dir(&entry_dir)?;
        let payload = entry_dir.join("payload.gsq");
        let entry = QuarantineEntry {
            finding_id: finding.id.clone(),
            entry_id: entry_id.clone(),
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            original_path: canonical_display(&canonical),
            sha256: actual.clone(),
            size: meta.len(),
            quarantined_at: now,
            restored_at: None,
        };
        let result = (|| -> Result<(), QuarantineError> {
            let src = std::fs::File::open(path)?;
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&payload)?;
            xor_stream(std::io::BufReader::new(src), &mut dst, 0)?;
            dst.sync_all()?;
            write_manifest(&entry_dir, &entry)?;
            if sha256_decoded(&payload)? != actual {
                return Err(QuarantineError::VerificationFailed);
            }
            std::fs::remove_file(path).map_err(|e| QuarantineError::RemoveFailed {
                path: path.display().to_string(),
                source: e,
            })?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.journal("quarantine", &entry, "succeeded");
                Ok(entry)
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&entry_dir);
                self.journal("quarantine", &entry, &format!("failed: {e}"));
                Err(e)
            }
        }
    }

    /// All entries, newest first.
    pub fn list(&self) -> Result<Vec<QuarantineEntry>, QuarantineError> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.dir)? {
            let e = e?;
            if !e.file_type()?.is_dir() {
                continue;
            }
            let manifest = e.path().join("manifest.json");
            if let Ok(text) = std::fs::read_to_string(&manifest) {
                match serde_json::from_str::<QuarantineEntry>(&text) {
                    Ok(m) => out.push(m),
                    Err(err) => {
                        return Err(QuarantineError::Corrupt(format!(
                            "{}: {err}",
                            manifest.display()
                        )))
                    }
                }
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.quarantined_at));
        Ok(out)
    }

    /// Restore the most recent unrestored entry for a finding id.
    pub fn restore(&self, finding_id: &str) -> Result<QuarantineEntry, QuarantineError> {
        if !is_valid_finding_id(finding_id) {
            return Err(QuarantineError::InvalidId(finding_id.to_string()));
        }
        let mut entry = self
            .list()?
            .into_iter()
            .find(|e| e.finding_id == finding_id && e.restored_at.is_none())
            .ok_or_else(|| QuarantineError::NotFound(finding_id.to_string()))?;
        let entry_dir = self.dir.join(&entry.entry_id);
        let payload = entry_dir.join("payload.gsq");
        let dest = PathBuf::from(&entry.original_path);
        if std::fs::symlink_metadata(&dest).is_ok() {
            return Err(QuarantineError::DestinationExists(
                entry.original_path.clone(),
            ));
        }
        let parent = dest
            .parent()
            .ok_or_else(|| QuarantineError::Corrupt("original path has no parent".into()))?;
        std::fs::create_dir_all(parent)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".gitshield-restore-")
            .tempfile_in(parent)?;
        xor_stream(
            std::io::BufReader::new(std::fs::File::open(&payload)?),
            tmp.as_file_mut(),
            0,
        )?;
        tmp.as_file().sync_all()?;
        let restored_hash = sha256_file(tmp.path(), MAX_QUARANTINE_BYTES)?;
        if restored_hash != entry.sha256 {
            return Err(QuarantineError::VerificationFailed);
        }
        tmp.persist_noclobber(&dest).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                QuarantineError::DestinationExists(entry.original_path.clone())
            } else {
                QuarantineError::Io(e.error)
            }
        })?;
        entry.restored_at = Some(Utc::now());
        write_manifest(&entry_dir, &entry)?;
        let _ = std::fs::remove_file(&payload);
        self.journal("restore", &entry, "succeeded");
        Ok(entry)
    }
}

fn canonical_display(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").map(|x| x.to_string()).unwrap_or(s)
}

fn write_manifest(dir: &Path, entry: &QuarantineEntry) -> Result<(), QuarantineError> {
    let text =
        serde_json::to_string_pretty(entry).map_err(|e| QuarantineError::Corrupt(e.to_string()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(text.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join("manifest.json"))
        .map_err(|e| QuarantineError::Io(e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitshield_core::{Category, Confidence, Resource, Severity};

    fn finding_for(path: &Path, sha: Option<String>) -> Finding {
        let mut b = Finding::builder("GS-SIG-TEST-HASH", "test")
            .severity(Severity::Critical)
            .confidence(Confidence::Confirmed)
            .category(Category::Malware)
            .resource(Resource::file(path.display().to_string()));
        if let Some(s) = sha {
            b = b.sha256(s);
        }
        b.build()
    }

    const DATA: &[u8] = b"harmless quarantine test payload\n";

    #[test]
    fn quarantine_and_restore_round_trip() {
        let work = tempfile::tempdir().unwrap();
        let vault_dir = tempfile::tempdir().unwrap();
        let file = work.path().join("dropper.ps1");
        std::fs::write(&file, DATA).unwrap();
        let sha = gitshield_core::hashing::sha256_bytes(DATA);
        let f = finding_for(&file, Some(sha.clone()));
        let vault = Vault::open(vault_dir.path()).unwrap();

        let entry = vault.quarantine(&file, &f).unwrap();
        assert!(!file.exists(), "original must be removed");
        assert_eq!(entry.sha256, sha);
        // The stored payload is not the original bytes.
        let payload = vault_dir.path().join(&entry.entry_id).join("payload.gsq");
        assert_ne!(std::fs::read(&payload).unwrap(), DATA);
        assert_eq!(vault.list().unwrap().len(), 1);

        let restored = vault.restore(&f.id).unwrap();
        assert!(restored.restored_at.is_some());
        assert_eq!(std::fs::read(&file).unwrap(), DATA);
        // Already restored: nothing left to restore.
        assert!(matches!(
            vault.restore(&f.id),
            Err(QuarantineError::NotFound(_))
        ));
        let journal = std::fs::read_to_string(vault_dir.path().join("journal.jsonl")).unwrap();
        assert_eq!(journal.lines().count(), 2);
    }

    #[test]
    fn refuses_changed_files() {
        let work = tempfile::tempdir().unwrap();
        let vault = Vault::open(&work.path().join("vault")).unwrap();
        let file = work.path().join("a.js");
        std::fs::write(&file, DATA).unwrap();
        let f = finding_for(&file, Some("0".repeat(64)));
        assert!(matches!(
            vault.quarantine(&file, &f),
            Err(QuarantineError::Changed { .. })
        ));
        assert!(file.exists());
        assert!(
            vault.list().unwrap().is_empty(),
            "failed quarantine leaves no entry"
        );
    }

    #[test]
    fn refuses_directories_and_missing_files() {
        let work = tempfile::tempdir().unwrap();
        let vault = Vault::open(&work.path().join("vault")).unwrap();
        let f = finding_for(work.path(), None);
        assert!(matches!(
            vault.quarantine(work.path(), &f),
            Err(QuarantineError::NotAFile(_))
        ));
        let missing = work.path().join("nope");
        assert!(matches!(
            vault.quarantine(&missing, &f),
            Err(QuarantineError::NotAFile(_))
        ));
    }

    #[test]
    fn restore_never_overwrites() {
        let work = tempfile::tempdir().unwrap();
        let vault = Vault::open(&work.path().join("vault")).unwrap();
        let file = work.path().join("x.bat");
        std::fs::write(&file, DATA).unwrap();
        let f = finding_for(&file, None);
        vault.quarantine(&file, &f).unwrap();
        std::fs::write(&file, b"new legitimate content").unwrap();
        assert!(matches!(
            vault.restore(&f.id),
            Err(QuarantineError::DestinationExists(_))
        ));
        assert_eq!(std::fs::read(&file).unwrap(), b"new legitimate content");
    }

    #[test]
    fn rejects_malformed_ids() {
        let work = tempfile::tempdir().unwrap();
        let vault = Vault::open(work.path()).unwrap();
        assert!(matches!(
            vault.restore("../../etc"),
            Err(QuarantineError::InvalidId(_))
        ));
        assert!(matches!(
            vault.restore("GS-ZZZZZZZZZZZZ"),
            Err(QuarantineError::InvalidId(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn protected_paths_are_refused() {
        let vault_dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(vault_dir.path()).unwrap();
        let p = Path::new(r"C:\Windows\System32\drivers\etc\hosts");
        let f = finding_for(p, None);
        assert!(matches!(
            vault.quarantine(p, &f),
            Err(QuarantineError::Protected(_))
        ));
        assert!(p.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_quarantined() {
        let work = tempfile::tempdir().unwrap();
        let vault = Vault::open(&work.path().join("vault")).unwrap();
        let target = work.path().join("t");
        std::fs::write(&target, DATA).unwrap();
        let link = work.path().join("l");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let f = finding_for(&link, None);
        assert!(matches!(
            vault.quarantine(&link, &f),
            Err(QuarantineError::NotAFile(_))
        ));
        assert!(target.exists());
    }
}

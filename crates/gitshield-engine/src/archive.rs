//! Safe extraction of `.tar.gz` repository archives.
//!
//! Archives come from the network and from repositories that may be hostile.
//! Extraction therefore:
//! * validates every entry path (no absolute paths, `..`, drive letters,
//!   device names or alternate data streams);
//! * never creates symlinks, hard links, devices or FIFOs (they are counted and
//!   reported instead);
//! * never overwrites an existing file;
//! * enforces limits on entry count, per-file size and total size, so
//!   decompression bombs stop early.

use gitshield_core::config::Limits;
use gitshield_core::pathsafe::validate_relative;
use std::io::Read;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("archive is malformed: {0}")]
    Malformed(String),
    #[error("archive exceeds the limit of {0}")]
    LimitExceeded(String),
    #[error("I/O error while extracting: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: u64,
    pub bytes: u64,
    /// Entries refused because their path was unsafe.
    pub rejected_paths: Vec<String>,
    /// Symlink / hardlink entries that were not created.
    pub links_skipped: Vec<String>,
    /// Files larger than the per-file limit (not extracted).
    pub oversized: Vec<String>,
}

/// Extract a gzip-compressed tarball into `dest` (which must exist and should
/// be empty). `strip_components` removes leading path components, as GitHub
/// archives wrap everything in a `<owner>-<repo>-<sha>/` directory.
pub fn extract_tar_gz<R: Read>(
    reader: R,
    dest: &Path,
    strip_components: usize,
    limits: &Limits,
) -> Result<ExtractStats, ArchiveError> {
    let gz = flate2::read::GzDecoder::new(reader);
    extract_tar(gz, dest, strip_components, limits)
}

pub fn extract_tar<R: Read>(
    reader: R,
    dest: &Path,
    strip_components: usize,
    limits: &Limits,
) -> Result<ExtractStats, ArchiveError> {
    let mut archive = tar::Archive::new(reader);
    let mut stats = ExtractStats::default();
    let mut entries_seen: u64 = 0;
    let entries = archive
        .entries()
        .map_err(|e| ArchiveError::Malformed(e.to_string()))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| ArchiveError::Malformed(e.to_string()))?;
        entries_seen += 1;
        if entries_seen > limits.max_archive_entries {
            return Err(ArchiveError::LimitExceeded(format!(
                "{} entries",
                limits.max_archive_entries
            )));
        }
        let raw_path = String::from_utf8_lossy(&entry.path_bytes()).to_string();
        let stripped: Vec<&str> = raw_path
            .split('/')
            .filter(|s| !s.is_empty())
            .skip(strip_components)
            .collect();
        if stripped.is_empty() {
            continue; // the wrapper directory itself
        }
        let rel_str = stripped.join("/");
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            stats.links_skipped.push(rel_str);
            continue;
        }
        if !(entry_type.is_file() || entry_type.is_dir()) {
            // pax headers, devices, FIFOs, GNU sparse files...
            continue;
        }
        let rel = match validate_relative(&rel_str) {
            Ok(r) => r,
            Err(_) => {
                stats.rejected_paths.push(raw_path);
                continue;
            }
        };
        let out_path = dest.join(&rel);
        if entry_type.is_dir() {
            std::fs::create_dir_all(&out_path)?;
            continue;
        }
        let size = entry.header().size().unwrap_or(u64::MAX);
        if size > limits.max_file_bytes.max(64 * 1024 * 1024) {
            stats.oversized.push(rel_str);
            continue;
        }
        if stats.bytes.saturating_add(size) > limits.max_archive_bytes {
            return Err(ArchiveError::LimitExceeded(format!(
                "{} bytes uncompressed",
                limits.max_archive_bytes
            )));
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // create_new: never overwrite, never follow a pre-existing link.
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                stats.rejected_paths.push(raw_path);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        // Copy at most `size` bytes even if the header lies.
        let copied = std::io::copy(&mut (&mut entry).take(size), &mut file)?;
        stats.bytes += copied;
        stats.files += 1;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;

    fn build(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder =
            tar::Builder::new(GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            // Write the raw name bytes so malicious names are preserved.
            let name = h.as_old_mut().name.as_mut();
            name[..path.len()].copy_from_slice(path.as_bytes());
            h.set_cksum();
            builder.append(&h, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn extracts_and_strips_wrapper_directory() {
        let tgz = build(&[
            ("repo-abc/src/main.rs", b"fn main(){}"),
            ("repo-abc/README.md", b"hi"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let s = extract_tar_gz(&tgz[..], dir.path(), 1, &Limits::default()).unwrap();
        assert_eq!(s.files, 2);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("src/main.rs")).unwrap(),
            "fn main(){}"
        );
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let tgz = build(&[("w/../../escape.txt", b"x"), ("w/ok.txt", b"y")]);
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("dest");
        std::fs::create_dir(&inner).unwrap();
        let s = extract_tar_gz(&tgz[..], &inner, 1, &Limits::default()).unwrap();
        assert_eq!(s.files, 1);
        assert_eq!(s.rejected_paths.len(), 1);
        assert!(!dir.path().join("escape.txt").exists());
        assert!(!inner.parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn symlinks_are_never_created() {
        let mut builder =
            tar::Builder::new(GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        builder
            .append_link(&mut h, "w/link", "/etc/passwd")
            .unwrap();
        let tgz = builder.into_inner().unwrap().finish().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let s = extract_tar_gz(&tgz[..], dir.path(), 1, &Limits::default()).unwrap();
        assert_eq!(s.links_skipped, vec!["link".to_string()]);
        assert!(std::fs::symlink_metadata(dir.path().join("link")).is_err());
    }

    #[test]
    fn enforces_entry_and_size_limits() {
        let tgz = build(&[("w/a", b"1"), ("w/b", b"2"), ("w/c", b"3")]);
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_archive_entries: 2,
            ..Limits::default()
        };
        assert!(matches!(
            extract_tar_gz(&tgz[..], dir.path(), 1, &limits),
            Err(ArchiveError::LimitExceeded(_))
        ));
        let big = vec![b'z'; 4096];
        let tgz = build(&[("w/a", &big), ("w/b", &big)]);
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_archive_bytes: 5000,
            ..Limits::default()
        };
        assert!(matches!(
            extract_tar_gz(&tgz[..], dir.path(), 1, &limits),
            Err(ArchiveError::LimitExceeded(_))
        ));
    }

    #[test]
    fn malformed_archives_fail_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let garbage = b"\x1f\x8b\x08\x00not really gzip data at all";
        assert!(extract_tar_gz(&garbage[..], dir.path(), 1, &Limits::default()).is_err());
        let truncated = &build(&[("w/a", &[b'x'; 2000])])[..40];
        assert!(extract_tar_gz(truncated, dir.path(), 1, &Limits::default()).is_err());
    }

    #[test]
    fn duplicate_entries_do_not_overwrite() {
        let tgz = build(&[("w/a.txt", b"first"), ("w/a.txt", b"second")]);
        let dir = tempfile::tempdir().unwrap();
        let s = extract_tar_gz(&tgz[..], dir.path(), 1, &Limits::default()).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
            "first"
        );
        assert_eq!(s.rejected_paths.len(), 1);
    }
}

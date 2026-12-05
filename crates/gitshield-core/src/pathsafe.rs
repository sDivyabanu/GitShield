//! Path-safety primitives: traversal prevention, symlink-escape detection and
//! protection of operating-system locations from cleanup operations.

use std::path::{Component, Path, PathBuf};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("absolute paths are not allowed here: {0}")]
    Absolute(String),
    #[error("path escapes its root via '..': {0}")]
    Traversal(String),
    #[error("path contains a forbidden component: {0}")]
    Forbidden(String),
    #[error("path resolves outside the permitted root: {0}")]
    OutsideRoot(String),
}

/// Validate a relative path taken from untrusted data (archive entries, API
/// responses, workflow inputs) and join it onto `root`.
///
/// Rejects absolute paths, drive prefixes, `..` components, NUL bytes and
/// Windows device names / alternate data streams.
pub fn join_untrusted(root: &Path, untrusted: &str) -> Result<PathBuf, PathError> {
    let rel = validate_relative(untrusted)?;
    Ok(root.join(rel))
}

/// Validate a relative path and return it normalized (without `.` parts).
pub fn validate_relative(untrusted: &str) -> Result<PathBuf, PathError> {
    if untrusted.is_empty() {
        return Err(PathError::Empty);
    }
    if untrusted.contains('\0') {
        return Err(PathError::Forbidden(untrusted.escape_default().to_string()));
    }
    let normalized = untrusted.replace('\\', "/");
    if normalized.starts_with('/') || has_drive_prefix(&normalized) {
        return Err(PathError::Absolute(untrusted.to_string()));
    }
    let mut out = PathBuf::new();
    for part in normalized.split('/') {
        match part {
            "" | "." => continue,
            ".." => return Err(PathError::Traversal(untrusted.to_string())),
            p => {
                if is_forbidden_component(p) {
                    return Err(PathError::Forbidden(untrusted.to_string()));
                }
                out.push(p);
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(PathError::Empty);
    }
    // Defence in depth: the std parser must agree that nothing escapes.
    for c in out.components() {
        match c {
            Component::Normal(_) => {}
            _ => return Err(PathError::Traversal(untrusted.to_string())),
        }
    }
    Ok(out)
}

fn has_drive_prefix(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_forbidden_component(part: &str) -> bool {
    // Alternate data streams (file.txt:stream) and Windows reserved device names.
    if part.contains(':') {
        return true;
    }
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "LPT1"
            | "LPT2"
            | "LPT3"
    )
}

/// Returns true when `candidate` (after resolving symlinks) is inside `root`.
/// Non-existent paths are resolved through their closest existing ancestor.
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    match resolve_existing_prefix(candidate) {
        Some(resolved) => resolved.starts_with(&root),
        None => false,
    }
}

fn resolve_existing_prefix(path: &Path) -> Option<PathBuf> {
    let mut suffix = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(c) = cur.canonicalize() {
            let mut out = c;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        let name = cur.file_name()?.to_os_string();
        if name == ".." {
            return None;
        }
        suffix.push(name);
        cur = cur.parent()?.to_path_buf();
    }
}

/// Check whether a symlink at `link` points outside `root`.
pub fn symlink_escapes(root: &Path, link: &Path) -> bool {
    match std::fs::read_link(link) {
        Ok(target) => {
            let absolute = if target.is_absolute() {
                target
            } else {
                link.parent().unwrap_or(Path::new("")).join(target)
            };
            !lexically_within(root, &absolute) || !is_within_if_exists(root, &absolute)
        }
        Err(_) => false,
    }
}

fn is_within_if_exists(root: &Path, p: &Path) -> bool {
    if p.exists() {
        is_within(root, p)
    } else {
        true
    }
}

/// Purely lexical containment check (handles `..` without touching the disk).
pub fn lexically_within(root: &Path, candidate: &Path) -> bool {
    let normalize = |p: &Path| {
        let mut out: Vec<std::ffi::OsString> = Vec::new();
        let mut prefix = PathBuf::new();
        for c in p.components() {
            match c {
                Component::Prefix(_) | Component::RootDir => prefix.push(c.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop()?;
                }
                Component::Normal(n) => out.push(n.to_os_string()),
            }
        }
        let mut full = prefix;
        for n in out {
            full.push(n);
        }
        Some(full)
    };
    match (normalize(root), normalize(candidate)) {
        (Some(r), Some(c)) => c.starts_with(r),
        _ => false,
    }
}

/// Locations GitShield never modifies, regardless of what a detector says.
/// Matching is case-insensitive and works on both `\` and `/` separators.
pub fn is_protected_system_path(path: &Path) -> bool {
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let lower = lower.trim_start_matches("//?/");
    const WINDOWS: &[&str] = &[
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "c:/programdata/microsoft",
        "c:/boot",
        "c:/recovery",
        "c:/system volume information",
        "c:/$recycle.bin",
    ];
    const UNIX: &[&str] = &[
        "/bin",
        "/sbin",
        "/usr",
        "/lib",
        "/lib64",
        "/etc",
        "/boot",
        "/system",
        "/library",
        "/applications",
        "/opt",
        "/var/lib",
        "/proc",
        "/sys",
        "/dev",
    ];
    if let Ok(windir) = std::env::var("SystemRoot") {
        let w = windir.replace('\\', "/").to_ascii_lowercase();
        if !w.is_empty() && starts_with_dir(lower, &w) {
            return true;
        }
    }
    WINDOWS
        .iter()
        .chain(UNIX.iter())
        .any(|p| starts_with_dir(lower, p))
        || lower.contains("/.git/objects/")
        || lower.ends_with("/.git/objects")
}

fn starts_with_dir(path: &str, dir: &str) -> bool {
    path == dir || path.starts_with(&format!("{dir}/"))
}

/// Make a string safe for use as a single file name component.
pub fn sanitize_file_component(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    let mut s = if trimmed.is_empty() {
        "_".to_string()
    } else {
        trimmed.to_string()
    };
    s.truncate(100);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_and_absolute_paths_are_rejected() {
        assert!(matches!(
            validate_relative("../x"),
            Err(PathError::Traversal(_))
        ));
        assert!(matches!(
            validate_relative("a/../../x"),
            Err(PathError::Traversal(_))
        ));
        assert!(matches!(
            validate_relative("a\\..\\..\\x"),
            Err(PathError::Traversal(_))
        ));
        assert!(matches!(
            validate_relative("/etc/passwd"),
            Err(PathError::Absolute(_))
        ));
        assert!(matches!(
            validate_relative("C:\\Windows"),
            Err(PathError::Absolute(_))
        ));
        assert!(matches!(
            validate_relative("c:x"),
            Err(PathError::Absolute(_))
        ));
        assert!(matches!(validate_relative(""), Err(PathError::Empty)));
        assert!(matches!(validate_relative("./."), Err(PathError::Empty)));
    }

    #[test]
    fn forbidden_components_are_rejected() {
        assert!(validate_relative("a/NUL").is_err());
        assert!(validate_relative("con.txt").is_err());
        assert!(validate_relative("file.txt:evil").is_err());
        assert!(validate_relative("a\0b").is_err());
    }

    #[test]
    fn valid_paths_are_normalized() {
        assert_eq!(
            validate_relative("./src//main.rs").unwrap(),
            PathBuf::from("src").join("main.rs")
        );
        let root = Path::new("root");
        assert_eq!(
            join_untrusted(root, "a/b").unwrap(),
            root.join("a").join("b")
        );
    }

    #[test]
    fn lexical_containment() {
        let root = Path::new("/srv/data");
        assert!(lexically_within(root, Path::new("/srv/data/a/b")));
        assert!(!lexically_within(root, Path::new("/srv/data/../etc")));
        assert!(!lexically_within(root, Path::new("/srv/other")));
    }

    #[test]
    fn is_within_follows_real_paths() {
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        assert!(is_within(dir.path(), &inner));
        assert!(is_within(dir.path(), &inner.join("not-yet-created.txt")));
        let outside = tempfile::tempdir().unwrap();
        assert!(!is_within(dir.path(), outside.path()));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_detection() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = dir.path().join("evil");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        assert!(symlink_escapes(dir.path(), &link));
        let ok = dir.path().join("ok");
        std::fs::write(dir.path().join("target.txt"), "x").unwrap();
        std::os::unix::fs::symlink("target.txt", &ok).unwrap();
        assert!(!symlink_escapes(dir.path(), &ok));
    }

    #[test]
    fn protected_paths() {
        assert!(is_protected_system_path(Path::new(
            r"C:\Windows\System32\kernel32.dll"
        )));
        assert!(is_protected_system_path(Path::new(
            r"C:\Program Files\Git\bin\git.exe"
        )));
        assert!(is_protected_system_path(Path::new("/usr/bin/ls")));
        assert!(is_protected_system_path(Path::new(
            "/home/u/repo/.git/objects/ab/cd"
        )));
        assert!(!is_protected_system_path(Path::new(
            r"C:\Users\dev\AppData\Local\Temp\x.ps1"
        )));
        assert!(!is_protected_system_path(Path::new(
            "/home/u/project/evil.js"
        )));
        // A directory that merely shares a prefix is not protected.
        assert!(!is_protected_system_path(Path::new(
            r"C:\WindowsApps-fake\x.exe"
        )));
    }

    #[test]
    fn file_components_are_sanitized() {
        assert_eq!(sanitize_file_component("../../etc"), "_.._etc");
        assert_eq!(sanitize_file_component("owner/repo"), "owner_repo");
        assert_eq!(sanitize_file_component("..."), "_");
    }
}

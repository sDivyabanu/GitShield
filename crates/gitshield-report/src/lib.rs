//! GitShield report output: standalone HTML (primary) and JSON (machine
//! readable). Reports are written atomically and never overwrite an existing
//! report.

pub mod html;

use gitshield_core::report::ScanReport;
use gitshield_core::scoring::Policy;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("could not create report directory {path}: {source}")]
    CreateDir {
        path: String,
        source: std::io::Error,
    },
    #[error("could not write report {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("could not serialize report: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("invalid report file {path}: {message}")]
    Invalid { path: String, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Json,
    Both,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s {
            "html" => Some(Format::Html),
            "json" => Some(Format::Json),
            "both" | "all" => Some(Format::Both),
            _ => None,
        }
    }
}

/// Paths of the reports written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WrittenReports {
    pub html: Option<PathBuf>,
    pub json: Option<PathBuf>,
}

/// Serialize a report as pretty JSON.
pub fn to_json(report: &ScanReport) -> Result<String, ReportError> {
    Ok(serde_json::to_string_pretty(report)? + "\n")
}

/// Load a JSON report written by GitShield (size-limited).
pub fn load_json(path: &Path) -> Result<ScanReport, ReportError> {
    let meta = std::fs::metadata(path).map_err(|e| ReportError::Write {
        path: path.display().to_string(),
        source: e,
    })?;
    if meta.len() > 256 * 1024 * 1024 {
        return Err(ReportError::Invalid {
            path: path.display().to_string(),
            message: "file larger than 256 MiB".into(),
        });
    }
    let text = std::fs::read_to_string(path).map_err(|e| ReportError::Write {
        path: path.display().to_string(),
        source: e,
    })?;
    serde_json::from_str(&text).map_err(|e| ReportError::Invalid {
        path: path.display().to_string(),
        message: e.to_string(),
    })
}

fn unique_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let first = dir.join(format!("{stem}.{ext}"));
    if !first.exists() {
        return first;
    }
    for i in 1..10_000 {
        let p = dir.join(format!("{stem}-{i}.{ext}"));
        if !p.exists() {
            return p;
        }
    }
    dir.join(format!("{stem}-{}.{ext}", std::process::id()))
}

/// Write `contents` atomically: write to a temp file in the same directory,
/// flush, then rename into place without replacing an existing file.
fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), ReportError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let err = |e: std::io::Error| ReportError::Write {
        path: path.display().to_string(),
        source: e,
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(".gitshield-report-")
        .tempfile_in(dir)
        .map_err(err)?;
    tmp.write_all(contents).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    tmp.persist_noclobber(path).map_err(|e| err(e.error))?;
    Ok(())
}

/// Write the report in the requested formats into `dir`.
pub fn write_reports(
    report: &ScanReport,
    dir: &Path,
    format: Format,
    policy: &Policy,
) -> Result<WrittenReports, ReportError> {
    std::fs::create_dir_all(dir).map_err(|e| ReportError::CreateDir {
        path: dir.display().to_string(),
        source: e,
    })?;
    let stem = report.file_stem();
    let mut out = WrittenReports::default();
    if matches!(format, Format::Html | Format::Both) {
        let p = unique_path(dir, &stem, "html");
        write_atomic(&p, html::render(report, policy).as_bytes())?;
        out.html = Some(p);
    }
    if matches!(format, Format::Json | Format::Both) {
        let p = unique_path(dir, &stem, "json");
        write_atomic(&p, to_json(report)?.as_bytes())?;
        out.json = Some(p);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitshield_core::report::{ScanKind, ScanReport};

    #[test]
    fn writes_both_formats_without_overwriting() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = ScanReport::new(ScanKind::Machine, "rules@1");
        r.finalize();
        let a = write_reports(&r, dir.path(), Format::Both, &Policy::default()).unwrap();
        let b = write_reports(&r, dir.path(), Format::Both, &Policy::default()).unwrap();
        let ah = a.html.unwrap();
        let bh = b.html.unwrap();
        assert_ne!(ah, bh);
        assert!(ah
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("machine-scan-"));
        assert!(bh.to_string_lossy().ends_with("-1.html"));
        let loaded = load_json(&a.json.unwrap()).unwrap();
        assert_eq!(loaded.kind, ScanKind::Machine);
        // No temp files left behind.
        let leftovers = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".gitshield-report-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn creates_missing_directories_and_rejects_bad_json() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b/gitshield-reports");
        let mut r = ScanReport::new(ScanKind::Account, "rules@1");
        r.finalize();
        let w = write_reports(&r, &nested, Format::Json, &Policy::default()).unwrap();
        assert!(w.html.is_none());
        assert!(w.json.unwrap().exists());
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "{\"nope\":1}").unwrap();
        assert!(matches!(load_json(&bad), Err(ReportError::Invalid { .. })));
    }

    #[test]
    fn format_parsing() {
        assert_eq!(Format::parse("html"), Some(Format::Html));
        assert_eq!(Format::parse("both"), Some(Format::Both));
        assert_eq!(Format::parse("pdf"), None);
    }
}

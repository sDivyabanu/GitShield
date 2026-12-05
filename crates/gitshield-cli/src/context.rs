//! Shared command context: configuration, engine construction, report output
//! and the latest-results state used by `findings`, `defend` and `report`.

use crate::error::{code, CliError, CliResult};
use crate::ui::Ui;
use gitshield_core::config::{
    gitshield_home, state_dir, user_config_path, PolicyConfig, UserConfig,
};
use gitshield_core::{Policy, ScanKind, ScanReport, Verdict};
use gitshield_engine::Engine;
use gitshield_report::{write_reports, Format, WrittenReports};
use std::path::{Path, PathBuf};

pub struct App {
    pub config: UserConfig,
    pub home: PathBuf,
}

impl App {
    pub fn load() -> CliResult<App> {
        let path = user_config_path();
        let config = UserConfig::load(&path).map_err(|e| {
            CliError::usage(e.to_string()).with_hint(format!(
                "Fix or delete {} (recreate it with `gitshield init --force`).",
                path.display()
            ))
        })?;
        Ok(App {
            config,
            home: gitshield_home(),
        })
    }

    /// Detection engine with built-in rules, user signature packs from
    /// `<home>/signatures`, and the given policy's disabled rules.
    pub fn engine(&self, policy: &PolicyConfig, ui: &mut Ui) -> CliResult<Engine> {
        let mut engine = Engine::builtin()
            .map_err(|e| CliError::general(format!("built-in rules are invalid: {e}")))?;
        let dir = self.home.join("signatures");
        let n = engine
            .rules
            .load_signature_dir(&dir)
            .map_err(|e| CliError::usage(format!("invalid signature pack: {e}")))?;
        if n > 0 {
            ui.info(&format!(
                "Loaded {n} signature pack(s) from {}",
                dir.display()
            ));
        }
        let refused = engine.disable_rules(policy.disabled_rules.iter().cloned());
        if !refused.is_empty() {
            ui.warn(&format!(
                "signature rules cannot be disabled and stay active: {}",
                refused.join(", ")
            ));
        }
        Ok(engine)
    }

    pub fn osv_url(&self, offline: bool) -> Option<String> {
        if offline || self.config.osv_lookups == Some(false) {
            None
        } else {
            Some(gitshield_engine::osv::DEFAULT_OSV_URL.to_string())
        }
    }

    pub fn output_dir(&self, explicit: Option<&Path>) -> PathBuf {
        explicit
            .map(Path::to_path_buf)
            .or_else(|| self.config.report_dir.as_ref().map(PathBuf::from))
            .unwrap_or_else(|| self.home.join("reports"))
    }
}

fn state_file(kind: ScanKind) -> PathBuf {
    state_dir().join(format!("latest-{}.json", kind.as_str()))
}

/// Remember the most recent report of each kind.
pub fn save_state(report: &ScanReport) -> CliResult<()> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| CliError::general(format!("cannot create {}: {e}", dir.display())))?;
    let json = gitshield_report::to_json(report)?;
    let mut tmp =
        tempfile::NamedTempFile::new_in(&dir).map_err(|e| CliError::general(e.to_string()))?;
    std::io::Write::write_all(&mut tmp, json.as_bytes())
        .map_err(|e| CliError::general(e.to_string()))?;
    tmp.persist(state_file(report.kind))
        .map_err(|e| CliError::general(format!("cannot save scan state: {}", e.error)))?;
    Ok(())
}

pub fn load_state(kind: ScanKind) -> CliResult<Option<ScanReport>> {
    let p = state_file(kind);
    if !p.exists() {
        return Ok(None);
    }
    Ok(Some(gitshield_report::load_json(&p)?))
}

pub fn verdict_exit_code(v: Verdict) -> i32 {
    match v {
        Verdict::Fail => code::POLICY_FAIL,
        Verdict::Inconclusive => code::INCOMPLETE,
        Verdict::Pass | Verdict::Warn => code::OK,
    }
}

/// Common output options of commands that produce a report.
#[derive(Debug, Clone)]
pub struct OutputOptions {
    pub format: Format,
    pub dir: PathBuf,
}

/// Write the report files, remember the result, print the summary and
/// return the policy exit code.
pub fn finish_scan(
    ui: &mut Ui,
    report: &ScanReport,
    policy: &Policy,
    out: &OutputOptions,
) -> CliResult<i32> {
    ui.done();
    let written = write_reports(report, &out.dir, out.format, policy)?;
    if let Err(e) = save_state(report) {
        ui.warn(&format!(
            "results were not saved for `gitshield findings`: {e}"
        ));
    }
    let verdict = policy.evaluate(
        &report.findings,
        report.status == gitshield_core::ScanStatus::Complete,
    );
    crate::summary::print_summary(report, policy, verdict, &written);
    if ui.ci {
        crate::ci::publish(report, policy, verdict, &written);
    }
    Ok(verdict_exit_code(verdict))
}

/// Paths written, for display.
pub fn written_lines(w: &WrittenReports) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(h) = &w.html {
        v.push(format!("  HTML report: {}", h.display()));
    }
    if let Some(j) = &w.json {
        v.push(format!("  JSON report: {}", j.display()));
    }
    v
}

//! Terminal interaction: progress, messages and confirmations.
//!
//! Progress goes to stderr so stdout stays machine-readable. Spinners are
//! only drawn on interactive terminals; otherwise each phase is one line.

use crate::error::{CliError, CliResult};
use indicatif::{ProgressBar, ProgressStyle};
use std::io::{BufRead, IsTerminal, Write};
use std::time::Duration;

pub struct Ui {
    pub quiet: bool,
    pub ci: bool,
    pub assume_yes: bool,
    spinner: Option<ProgressBar>,
}

impl Ui {
    pub fn new(quiet: bool, ci: bool, assume_yes: bool) -> Self {
        Ui {
            quiet,
            ci,
            assume_yes,
            spinner: None,
        }
    }

    fn fancy(&self) -> bool {
        !self.quiet && !self.ci && std::io::stderr().is_terminal()
    }

    /// Report the start of a phase.
    pub fn step(&mut self, msg: &str) {
        if self.quiet {
            return;
        }
        if self.fancy() {
            let sp = self.spinner.get_or_insert_with(|| {
                let p = ProgressBar::new_spinner();
                p.set_style(
                    ProgressStyle::with_template("{spinner} {msg} [{elapsed}]")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                p.enable_steady_tick(Duration::from_millis(120));
                p
            });
            sp.set_message(msg.to_string());
        } else {
            eprintln!("• {msg}");
        }
    }

    pub fn done(&mut self) {
        if let Some(sp) = self.spinner.take() {
            sp.finish_and_clear();
        }
    }

    pub fn info(&mut self, msg: &str) {
        self.done();
        if !self.quiet {
            eprintln!("{msg}");
        }
    }

    pub fn warn(&mut self, msg: &str) {
        self.done();
        eprintln!("warning: {msg}");
    }

    /// Ask for confirmation. Non-interactive sessions must pass `--yes`.
    pub fn confirm(&mut self, question: &str) -> CliResult<bool> {
        self.done();
        if self.assume_yes {
            eprintln!("{question} yes (--yes)");
            return Ok(true);
        }
        if !std::io::stdin().is_terminal() {
            return Err(CliError::usage(format!(
                "{question}\nConfirmation is required but the session is not interactive; re-run with --yes to approve."
            )));
        }
        eprint!("{question} [y/N] ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::general(e.to_string()))?;
        Ok(matches!(
            line.trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        ))
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        self.done();
    }
}

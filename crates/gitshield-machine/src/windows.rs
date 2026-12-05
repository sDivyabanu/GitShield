//! Windows system inspection: processes, autostart registry values, startup
//! folders, scheduled tasks and network connections.
//!
//! Everything here is read-only. External tools (`schtasks`, `netstat`) are
//! invoked with fixed argument vectors and never through a shell.

use crate::commandline::{analyze_command, in_scratch_location};
use crate::parse::{parse_netstat, parse_schtasks_csv, SUSPICIOUS_PORTS};
use gitshield_core::pathsafe::is_protected_system_path;
use gitshield_core::{
    Category, Cleanup, Confidence, CoverageItem, CoverageStatus, DetectionMethod, Finding,
    Resource, ResourceKind, Severity,
};
use gitshield_engine::{Engine, FileInput, Target};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct SystemInspection {
    pub findings: Vec<Finding>,
    pub coverage: Vec<CoverageItem>,
}

fn run_tool(exe: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("{exe}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{exe} exited with {}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

struct ProcInfo {
    name: String,
    exe: Option<PathBuf>,
}

pub fn inspect_system(engine: &Engine) -> SystemInspection {
    let mut findings = Vec::new();
    let mut coverage = Vec::new();

    // --- Processes -------------------------------------------------------------
    let procs = inspect_processes(engine, &mut findings, &mut coverage);

    // --- Registry autostart --------------------------------------------------------
    inspect_registry(engine, &mut findings, &mut coverage);

    // --- Startup folders -------------------------------------------------------------
    let mut startup_dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        startup_dirs
            .push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        startup_dirs.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    let mut startup_items = 0u64;
    for dir in startup_dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.eq_ignore_ascii_case("desktop.ini") || !p.is_file() {
                continue;
            }
            startup_items += 1;
            let lower = name.to_ascii_lowercase();
            let script = [
                ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ps1", ".hta", ".wsf",
            ]
            .iter()
            .any(|x| lower.ends_with(x));
            let shown = p.display().to_string();
            if script {
                findings.push(
                    Finding::builder("GS-WIN-STARTUP-SCRIPT", format!("Script in Startup folder: {name}"))
                        .severity(Severity::Medium)
                        .confidence(Confidence::Medium)
                        .category(Category::Persistence)
                        .method(DetectionMethod::PlatformInspection)
                        .resource(Resource::new(ResourceKind::StartupItem, &shown))
                        .explanation("Scripts placed directly in a Startup folder run at every logon. Installers normally add shortcuts, not scripts, so this is a common malware persistence technique.")
                        .recommendation("Open the script in a text editor (do not run it) and remove it if you do not recognize it.")
                        .cleanup(Cleanup::manual("Review the script content before removing it."))
                        .build(),
                );
            }
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.len() <= 8 * 1024 * 1024 {
                    if let Ok(bytes) = std::fs::read(&p) {
                        for mut f in engine.scan_file(
                            &FileInput {
                                rel_path: &name,
                                bytes: &bytes,
                            },
                            &Target::local(),
                            &|_| None,
                        ) {
                            f.resource.location = shown.clone();
                            f.category = if f.category == Category::SuspiciousCode {
                                Category::Persistence
                            } else {
                                f.category
                            };
                            findings.push(f);
                        }
                    }
                }
            }
        }
    }
    coverage.push(
        CoverageItem::new(
            "startup folders",
            "user and all-users Startup",
            CoverageStatus::Completed,
            format!("{startup_items} startup item(s) inspected"),
        )
        .with_count(startup_items),
    );

    // --- Scheduled tasks ----------------------------------------------------------------
    match run_tool("schtasks.exe", &["/query", "/fo", "CSV", "/v"]) {
        Ok(text) => {
            let tasks = parse_schtasks_csv(&text);
            for t in &tasks {
                findings.extend(analyze_command(
                    engine,
                    &t.command,
                    ResourceKind::ScheduledTask,
                    &t.name,
                    &format!("Scheduled task '{}'", t.name),
                ));
            }
            coverage.push(
                CoverageItem::new(
                    "scheduled tasks",
                    "Task Scheduler",
                    CoverageStatus::Completed,
                    format!(
                        "{} task actions inspected (tasks visible to the current user)",
                        tasks.len()
                    ),
                )
                .with_count(tasks.len() as u64),
            );
        }
        Err(e) => coverage.push(CoverageItem::new(
            "scheduled tasks",
            "Task Scheduler",
            CoverageStatus::Failed,
            e,
        )),
    }

    // --- Network ----------------------------------------------------------------------
    match run_tool("netstat.exe", &["-ano", "-p", "TCP"]) {
        Ok(text) => {
            let conns = parse_netstat(&text);
            for c in &conns {
                let p = procs.get(&c.pid);
                let pname = p
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| format!("pid {}", c.pid));
                let loc = format!("{} -> {} ({pname})", c.local, c.remote);
                if let Some(exe) = p.and_then(|p| p.exe.as_ref()) {
                    if in_scratch_location(exe) {
                        findings.push(
                            Finding::builder("GS-WIN-NET-SCRATCH-PROCESS", format!("Process from a temporary folder has a network connection: {pname}"))
                                .severity(Severity::Medium)
                                .confidence(Confidence::Medium)
                                .category(Category::Network)
                                .method(DetectionMethod::PlatformInspection)
                                .resource(Resource::new(ResourceKind::NetworkConnection, &loc))
                                .explanation("A program running from a Temp, Downloads or Public folder is talking to a remote host. Installers do this legitimately, but so do droppers and remote-access trojans.")
                                .evidence(format!("{} (pid {})", exe.display(), c.pid))
                                .recommendation("Identify the program. If unknown, disconnect from the network and investigate.")
                                .cleanup(Cleanup::manual("Stop the process only after identifying it."))
                                .build(),
                        );
                    }
                }
                if SUSPICIOUS_PORTS.contains(&c.remote_port) {
                    findings.push(
                        Finding::builder("GS-WIN-NET-SUSPICIOUS-PORT", format!("Connection to port {} ({pname})", c.remote_port))
                            .severity(Severity::Low)
                            .confidence(Confidence::Low)
                            .category(Category::Network)
                            .method(DetectionMethod::PlatformInspection)
                            .resource(Resource::new(ResourceKind::NetworkConnection, &loc))
                            .explanation("The remote port is the default of several remote-access tools and IRC botnets. Many legitimate services also use it; this is a weak indicator.")
                            .recommendation("Confirm the process and destination are expected.")
                            .cleanup(Cleanup::manual("Investigate manually."))
                            .build(),
                    );
                }
            }
            coverage.push(CoverageItem::new("network connections", "TCP (netstat)", CoverageStatus::Completed, format!("{} established TCP connections inspected; remote addresses are not sent anywhere", conns.len())).with_count(conns.len() as u64));
        }
        Err(e) => coverage.push(CoverageItem::new(
            "network connections",
            "TCP (netstat)",
            CoverageStatus::Failed,
            e,
        )),
    }

    SystemInspection { findings, coverage }
}

fn inspect_processes(
    engine: &Engine,
    findings: &mut Vec<Finding>,
    coverage: &mut Vec<CoverageItem>,
) -> HashMap<u32, ProcInfo> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );
    let mut map = HashMap::new();
    let mut without_exe = 0u64;
    let mut hashed: HashMap<PathBuf, ()> = HashMap::new();
    for (pid, p) in sys.processes() {
        let name = p.name().to_string_lossy().to_string();
        let exe = p.exe().map(Path::to_path_buf);
        let pid = pid.as_u32();
        if exe.is_none() {
            without_exe += 1;
        }
        let cmd: Vec<String> = p
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        let cmdline = cmd.join(" ");
        let loc = format!("{name} (pid {pid})");
        if let Some(exe) = &exe {
            if in_scratch_location(exe) {
                findings.push(
                    Finding::builder("GS-WIN-PROC-SCRATCH", format!("Process running from a temporary folder: {name}"))
                        .severity(Severity::Medium)
                        .confidence(Confidence::Medium)
                        .category(Category::SuspiciousCode)
                        .method(DetectionMethod::PlatformInspection)
                        .resource(Resource::new(ResourceKind::Process, &loc))
                        .explanation("The program was started from a Temp, Downloads or Public folder. Installers and updaters do this, but long-running programs from these locations are a common malware indicator.")
                        .evidence(exe.display().to_string())
                        .recommendation("Identify the program and its publisher.")
                        .cleanup(Cleanup::manual("Processes are never terminated automatically. If the program is malicious, stop it in Task Manager and quarantine its file."))
                        .discriminator(exe.display().to_string())
                        .build(),
                );
            }
            // Hash executables outside protected system locations once.
            if !is_protected_system_path(exe) && hashed.insert(exe.clone(), ()).is_none() {
                if let Ok(h) = gitshield_core::hashing::sha256_file(exe, 128 * 1024 * 1024) {
                    if let Some(f) =
                        engine.check_hash(&exe.display().to_string(), &h, &Target::local())
                    {
                        findings.push(f);
                    }
                }
            }
        }
        if !cmdline.is_empty() {
            for mut f in engine.scan_file(
                &FileInput {
                    rel_path: "process-command.cmd",
                    bytes: cmdline.as_bytes(),
                },
                &Target::local(),
                &|_| None,
            ) {
                f.resource = Resource::new(ResourceKind::Process, &loc);
                f.title = format!("{} (running process {name})", f.title);
                f.cleanup = Cleanup::manual(
                    "Processes are never terminated automatically. Investigate the parent program.",
                );
                f.sha256 = None;
                f.id = gitshield_core::finding::finding_id(&f.rule_id, &f.resource, &cmdline);
                findings.push(f);
            }
        }
        map.insert(pid, ProcInfo { name, exe });
    }
    let status = if without_exe > 0 {
        CoverageStatus::Partial
    } else {
        CoverageStatus::Completed
    };
    coverage.push(
        CoverageItem::new(
            "running processes",
            "local machine",
            status,
            format!("{} processes inspected; {without_exe} could not be opened (protected or elevated processes; run as administrator for full coverage)", map.len()),
        )
        .with_count(map.len() as u64),
    );
    map
}

fn inspect_registry(
    engine: &Engine,
    findings: &mut Vec<Finding>,
    coverage: &mut Vec<CoverageItem>,
) {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    let run_keys: &[(&str, winreg::HKEY, &str)] = &[
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
    ];
    let mut values = 0u64;
    let mut denied = Vec::new();
    for (hive, root, path) in run_keys {
        let key = match RegKey::predef(*root).open_subkey_with_flags(path, KEY_READ) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                denied.push(format!("{hive}\\{path}"));
                continue;
            }
        };
        for (name, value) in key.enum_values().filter_map(Result::ok) {
            values += 1;
            let cmd = value.to_string();
            let loc = format!("{hive}\\{path}\\{name}");
            findings.extend(analyze_command(
                engine,
                &cmd,
                ResourceKind::RegistryValue,
                &loc,
                &format!("Run key '{name}'"),
            ));
        }
    }
    // Winlogon shell / userinit replacement.
    if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        KEY_READ,
    ) {
        for (name, expected) in [
            ("Shell", "explorer.exe"),
            ("Userinit", r"c:\windows\system32\userinit.exe,"),
        ] {
            if let Ok(v) = k.get_value::<String, _>(name) {
                values += 1;
                let norm = v.trim().to_ascii_lowercase();
                if norm != expected && norm.trim_end_matches(',') != expected.trim_end_matches(',')
                {
                    findings.push(
                        Finding::builder("GS-WIN-WINLOGON", format!("Winlogon {name} value is modified"))
                            .severity(Severity::High)
                            .confidence(Confidence::High)
                            .category(Category::Persistence)
                            .method(DetectionMethod::PlatformInspection)
                            .resource(Resource::new(ResourceKind::RegistryValue, format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\{name}")))
                            .explanation(format!("The Winlogon `{name}` value normally is `{expected}`. Malware appends its own program here to run at every logon."))
                            .evidence(engine.redact(&v))
                            .recommendation("Restore the default value after identifying the added program.")
                            .cleanup(Cleanup::manual("Edit the registry as an administrator after confirming the change is not from legitimate software."))
                            .discriminator(name.to_string())
                            .build(),
                    );
                }
            }
        }
    }
    // Image File Execution Options debugger hijacks.
    if let Ok(ifeo) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        KEY_READ,
    ) {
        for sub in ifeo.enum_keys().filter_map(Result::ok) {
            if let Ok(k) = ifeo.open_subkey_with_flags(&sub, KEY_READ) {
                if let Ok(dbg) = k.get_value::<String, _>("Debugger") {
                    values += 1;
                    findings.push(
                        Finding::builder("GS-WIN-IFEO-DEBUGGER", format!("Program launch redirected via IFEO: {sub}"))
                            .severity(Severity::Medium)
                            .confidence(Confidence::Medium)
                            .category(Category::Persistence)
                            .method(DetectionMethod::PlatformInspection)
                            .resource(Resource::new(ResourceKind::RegistryValue, format!(r"HKLM\...\Image File Execution Options\{sub}\Debugger")))
                            .explanation(format!("Whenever `{sub}` starts, Windows launches the configured debugger instead. Malware uses this to hijack common programs or block security tools."))
                            .evidence(engine.redact(&dbg))
                            .recommendation("Remove the Debugger value unless you configured it for debugging.")
                            .cleanup(Cleanup::manual("Delete the value as an administrator after review."))
                            .discriminator(sub.clone())
                            .build(),
                    );
                }
            }
        }
    }
    let status = if denied.is_empty() {
        CoverageStatus::Completed
    } else {
        CoverageStatus::Partial
    };
    let mut detail =
        format!("{values} autostart registry values inspected (Run/RunOnce, Winlogon, IFEO)");
    if !denied.is_empty() {
        detail.push_str(&format!("; access denied: {}", denied.join(", ")));
    }
    coverage.push(
        CoverageItem::new(
            "registry autostart locations",
            "HKCU / HKLM",
            status,
            detail,
        )
        .with_count(values),
    );
}

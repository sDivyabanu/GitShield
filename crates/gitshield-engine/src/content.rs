//! File classification: text vs binary and the file groups rules apply to.

/// Bit set of file groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileGroups(u8);

impl FileGroups {
    pub const SCRIPT: FileGroups = FileGroups(1);
    pub const CODE: FileGroups = FileGroups(2);
    pub const CONFIG: FileGroups = FileGroups(4);
    pub const WORKFLOW: FileGroups = FileGroups(8);
    pub const MANIFEST: FileGroups = FileGroups(16);
    pub const TEXT: FileGroups = FileGroups(32);
    pub const ANY: FileGroups = FileGroups(0xFF);

    pub fn empty() -> Self {
        FileGroups(0)
    }

    pub fn contains(self, other: FileGroups) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn intersects(self, other: FileGroups) -> bool {
        self.0 & other.0 != 0
    }

    pub fn union(self, other: FileGroups) -> FileGroups {
        FileGroups(self.0 | other.0)
    }

    pub fn parse(name: &str) -> Option<FileGroups> {
        Some(match name {
            "script" => Self::SCRIPT,
            "code" => Self::CODE,
            "config" => Self::CONFIG,
            "workflow" => Self::WORKFLOW,
            "manifest" => Self::MANIFEST,
            "text" => Self::TEXT,
            "any" => Self::ANY,
            _ => return None,
        })
    }

    pub fn parse_list(names: &[String]) -> Result<FileGroups, String> {
        let mut g = FileGroups::empty();
        for n in names {
            g = g.union(FileGroups::parse(n).ok_or_else(|| n.clone())?);
        }
        Ok(g)
    }
}

const SCRIPT_EXT: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "ksh",
    "fish",
    "ps1",
    "psm1",
    "psd1",
    "bat",
    "cmd",
    "vbs",
    "vbe",
    "wsf",
    "hta",
    "command",
    "applescript",
    "scpt",
];
const CODE_EXT: &[&str] = &[
    "js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx", "py", "pyw", "rb", "pl", "pm", "php",
    "lua", "go", "rs", "java", "cs", "kt", "kts", "swift", "c", "cc", "cpp", "h", "hpp", "scala",
    "groovy", "r", "dart", "ex", "exs",
];
const CONFIG_EXT: &[&str] = &[
    "json",
    "jsonc",
    "json5",
    "yml",
    "yaml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "xml",
    "plist",
    "properties",
    "env",
    "npmrc",
    "yarnrc",
    "gitconfig",
    "code-workspace",
];
const MANIFEST_NAMES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "setup.py",
    "setup.cfg",
    "pyproject.toml",
    "cargo.toml",
    "cargo.lock",
    "gemfile",
    "composer.json",
    "makefile",
    "dockerfile",
    "build.gradle",
    "pom.xml",
];
const CONFIG_NAMES: &[&str] = &[
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".gitconfig",
    ".gitmodules",
    ".gitattributes",
    ".env",
    "pip.conf",
    "pip.ini",
    ".pypirc",
    "config",
];

/// Classify a path (forward slashes, relative to the scan root) and the
/// beginning of its content into file groups.
pub fn classify(rel_path: &str, head: &[u8]) -> FileGroups {
    let lower = rel_path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let mut g = FileGroups::TEXT;

    if SCRIPT_EXT.contains(&ext)
        || head.starts_with(b"#!")
        || lower.contains(".git/hooks/")
        || lower.starts_with(".husky/")
        || lower.contains("/.husky/")
    {
        g = g.union(FileGroups::SCRIPT);
    }
    if CODE_EXT.contains(&ext) {
        g = g.union(FileGroups::CODE);
    }
    if CONFIG_EXT.contains(&ext) || CONFIG_NAMES.contains(&name) || name.starts_with(".env") {
        g = g.union(FileGroups::CONFIG);
    }
    if MANIFEST_NAMES.contains(&name) || (name.starts_with("requirements") && ext == "txt") {
        g = g.union(FileGroups::MANIFEST);
    }
    if is_workflow_path(&lower) {
        g = g.union(FileGroups::WORKFLOW).union(FileGroups::CONFIG);
    }
    g
}

/// `.github/workflows/*.yml` (or `.yaml`), at the scan root or nested.
pub fn is_workflow_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase().replace('\\', "/");
    let in_dir = lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/");
    in_dir && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

/// A file is treated as binary if its first 8 KiB contain a NUL byte or are
/// mostly non-text.
pub fn is_binary(data: &[u8]) -> bool {
    let head = &data[..data.len().min(8192)];
    if head.is_empty() {
        return false;
    }
    if head.contains(&0) {
        return true;
    }
    let suspicious = head
        .iter()
        .filter(|&&b| b < 0x09 || (0x0e..0x20).contains(&b) || b == 0x7f)
        .count();
    suspicious * 10 > head.len()
}

/// Executable / library extensions (used for "binary added" heuristics).
pub fn is_executable_name(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    [
        ".exe", ".dll", ".scr", ".msi", ".sys", ".so", ".dylib", ".bin", ".com", ".pif", ".jar",
        ".elf", ".cpl", ".ocx",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
}

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_files() {
        let g = classify("scripts/install.ps1", b"");
        assert!(g.contains(FileGroups::SCRIPT));
        let g = classify("package.json", b"{");
        assert!(g.contains(FileGroups::MANIFEST) && g.contains(FileGroups::CONFIG));
        let g = classify(".github/workflows/ci.yml", b"");
        assert!(g.contains(FileGroups::WORKFLOW));
        let g = classify("tools/run", b"#!/bin/sh\n");
        assert!(g.contains(FileGroups::SCRIPT));
        let g = classify(".git/hooks/pre-commit", b"");
        assert!(g.contains(FileGroups::SCRIPT));
        let g = classify("src/index.ts", b"");
        assert!(g.contains(FileGroups::CODE) && !g.contains(FileGroups::SCRIPT));
        let g = classify("requirements-dev.txt", b"");
        assert!(g.contains(FileGroups::MANIFEST));
        assert!(classify("README.md", b"").contains(FileGroups::TEXT));
    }

    #[test]
    fn workflow_paths() {
        assert!(is_workflow_path(".github/workflows/a.yaml"));
        assert!(is_workflow_path("sub/.github/workflows/b.yml"));
        assert!(!is_workflow_path(".github/workflows/readme.md"));
        assert!(!is_workflow_path("workflows/a.yml"));
    }

    #[test]
    fn binary_detection() {
        assert!(is_binary(b"MZ\x90\x00\x03"));
        assert!(!is_binary(b"plain text\nwith lines\r\n\t"));
        assert!(!is_binary(b""));
        assert!(is_binary(&[1u8; 100]));
    }

    #[test]
    fn group_set_operations() {
        let g = FileGroups::parse_list(&["script".into(), "code".into()]).unwrap();
        assert!(g.intersects(FileGroups::CODE));
        assert!(!g.intersects(FileGroups::WORKFLOW));
        assert!(FileGroups::parse_list(&["nope".into()]).is_err());
        assert!(FileGroups::ANY.contains(FileGroups::MANIFEST));
    }

    #[test]
    fn entropy_and_executables() {
        assert!(shannon_entropy("aaaaaaaa") < 0.01);
        assert!(shannon_entropy("aB3$xY9!qW2#") > 3.0);
        assert!(is_executable_name("dist/tool.EXE"));
        assert!(!is_executable_name("src/main.rs"));
    }
}

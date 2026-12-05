//! Rule and signature loading.
//!
//! The built-in packs live in the repository's `rules/` directory and are
//! compiled into the binary, so scans work fully offline. Additional signature
//! packs (same format as `rules/signatures.toml`) can be loaded at runtime.

use crate::content::FileGroups;
use gitshield_core::{Category, Confidence, Severity};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const BUILTIN_SIGNATURES: &str = include_str!("../../../rules/signatures.toml");
const BUILTIN_STATIC: &str = include_str!("../../../rules/static.toml");
const BUILTIN_SECRETS: &str = include_str!("../../../rules/secrets.toml");

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("rule pack {pack}: {message}")]
    Invalid { pack: String, message: String },
    #[error("could not read rule pack {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
}

fn invalid(pack: &str, message: impl Into<String>) -> RuleError {
    RuleError::Invalid {
        pack: pack.to_string(),
        message: message.into(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignaturePack {
    meta: Meta,
    #[serde(default)]
    hash: Vec<RawHash>,
    #[serde(default)]
    content: Vec<RawContent>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHash {
    id: String,
    name: String,
    sha256: String,
    severity: Severity,
    description: String,
    #[serde(default)]
    reference: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContent {
    id: String,
    name: String,
    pattern: String,
    severity: Severity,
    description: String,
    #[serde(default)]
    reference: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStaticPack {
    meta: Meta,
    #[serde(default)]
    rule: Vec<RawStatic>,
    #[serde(default)]
    combination: Vec<RawCombination>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStatic {
    id: String,
    title: String,
    severity: Severity,
    confidence: Confidence,
    category: Category,
    files: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    pattern: String,
    #[serde(default)]
    signal: bool,
    explanation: String,
    recommendation: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCombination {
    id: String,
    title: String,
    severity: Severity,
    confidence: Confidence,
    category: Category,
    requires: Vec<String>,
    explanation: String,
    recommendation: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecretPack {
    meta: Meta,
    secret: Vec<RawSecret>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecret {
    id: String,
    title: String,
    service: String,
    severity: Severity,
    confidence: Confidence,
    keywords: Vec<String>,
    pattern: String,
    #[serde(default)]
    min_entropy: Option<f64>,
    #[serde(default)]
    rotate_url: String,
}

#[derive(Debug, Clone)]
pub struct HashSignature {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub description: String,
    pub reference: String,
    pub pack: String,
}

#[derive(Debug, Clone)]
pub struct ContentSignature {
    pub id: String,
    pub name: String,
    pub regex: regex::bytes::Regex,
    pub severity: Severity,
    pub description: String,
    pub reference: String,
    pub pack: String,
}

#[derive(Debug, Clone)]
pub struct StaticRule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub groups: FileGroups,
    pub paths: Option<GlobSet>,
    pub exclude: Option<GlobSet>,
    pub regex: Regex,
    pub signal: bool,
    pub explanation: String,
    pub recommendation: String,
}

impl StaticRule {
    pub fn applies_to(&self, rel_path: &str, groups: FileGroups) -> bool {
        if let Some(ex) = &self.exclude {
            if ex.is_match(rel_path) {
                return false;
            }
        }
        if let Some(paths) = &self.paths {
            return paths.is_match(rel_path);
        }
        self.groups.intersects(groups)
    }
}

#[derive(Debug, Clone)]
pub struct CombinationRule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub requires: Vec<String>,
    pub explanation: String,
    pub recommendation: String,
}

#[derive(Debug, Clone)]
pub struct SecretRule {
    pub id: String,
    pub title: String,
    pub service: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// Lower-cased keywords used as a cheap pre-filter.
    pub keywords: Vec<String>,
    pub regex: Regex,
    pub min_entropy: Option<f64>,
    pub rotate_url: String,
}

/// All compiled rules used by the engine.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub hashes: HashMap<String, HashSignature>,
    pub content: Vec<ContentSignature>,
    pub statics: Vec<StaticRule>,
    pub combinations: Vec<CombinationRule>,
    pub secrets: Vec<SecretRule>,
    /// `name@version` of every loaded pack.
    pub packs: Vec<String>,
}

/// Regex size limit protects against pathological user supplied patterns.
const REGEX_SIZE_LIMIT: usize = 4 * 1024 * 1024;

fn compile(pack: &str, id: &str, pattern: &str) -> Result<Regex, RuleError> {
    regex::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| invalid(pack, format!("rule {id}: invalid pattern: {e}")))
}

fn globs(pack: &str, id: &str, pats: &[String]) -> Result<Option<GlobSet>, RuleError> {
    if pats.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in pats {
        b.add(Glob::new(p).map_err(|e| invalid(pack, format!("rule {id}: glob {p}: {e}")))?);
    }
    Ok(Some(
        b.build()
            .map_err(|e| invalid(pack, format!("rule {id}: {e}")))?,
    ))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
}

impl RuleSet {
    /// Load the built-in packs compiled into the binary.
    pub fn builtin() -> Result<RuleSet, RuleError> {
        let mut set = RuleSet {
            hashes: HashMap::new(),
            content: Vec::new(),
            statics: Vec::new(),
            combinations: Vec::new(),
            secrets: Vec::new(),
            packs: Vec::new(),
        };
        set.add_signature_pack(BUILTIN_SIGNATURES, "rules/signatures.toml")?;
        set.add_static_pack(BUILTIN_STATIC, "rules/static.toml")?;
        set.add_secret_pack(BUILTIN_SECRETS, "rules/secrets.toml")?;
        Ok(set)
    }

    /// Combined version string of all loaded packs.
    pub fn version(&self) -> String {
        self.packs.join(", ")
    }

    pub fn add_signature_pack(&mut self, text: &str, origin: &str) -> Result<(), RuleError> {
        let raw: RawSignaturePack =
            toml::from_str(text).map_err(|e| invalid(origin, e.to_string()))?;
        let pack = format!("{}@{}", raw.meta.name, raw.meta.version);
        let mut seen: HashSet<String> = self
            .hashes
            .values()
            .map(|h| h.id.clone())
            .chain(self.content.iter().map(|c| c.id.clone()))
            .collect();
        for h in raw.hash {
            if !valid_id(&h.id) || !seen.insert(h.id.clone()) {
                return Err(invalid(origin, format!("invalid or duplicate id {}", h.id)));
            }
            let sha = h.sha256.to_ascii_lowercase();
            if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid(
                    origin,
                    format!("{}: sha256 must be 64 hex chars", h.id),
                ));
            }
            self.hashes.insert(
                sha,
                HashSignature {
                    id: h.id,
                    name: h.name,
                    severity: h.severity,
                    description: h.description,
                    reference: h.reference,
                    pack: pack.clone(),
                },
            );
        }
        for c in raw.content {
            if !valid_id(&c.id) || !seen.insert(c.id.clone()) {
                return Err(invalid(origin, format!("invalid or duplicate id {}", c.id)));
            }
            let regex = regex::bytes::RegexBuilder::new(&c.pattern)
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| invalid(origin, format!("{}: {e}", c.id)))?;
            self.content.push(ContentSignature {
                id: c.id,
                name: c.name,
                regex,
                severity: c.severity,
                description: c.description,
                reference: c.reference,
                pack: pack.clone(),
            });
        }
        self.packs.push(pack);
        Ok(())
    }

    fn add_static_pack(&mut self, text: &str, origin: &str) -> Result<(), RuleError> {
        let raw: RawStaticPack =
            toml::from_str(text).map_err(|e| invalid(origin, e.to_string()))?;
        let mut ids = HashSet::new();
        for r in raw.rule {
            if !valid_id(&r.id) || !ids.insert(r.id.clone()) {
                return Err(invalid(origin, format!("invalid or duplicate id {}", r.id)));
            }
            if r.confidence == Confidence::Confirmed {
                return Err(invalid(
                    origin,
                    format!("{}: heuristics may not claim confirmed confidence", r.id),
                ));
            }
            let groups = FileGroups::parse_list(&r.files)
                .map_err(|g| invalid(origin, format!("{}: unknown file group {g}", r.id)))?;
            self.statics.push(StaticRule {
                regex: compile(origin, &r.id, &r.pattern)?,
                paths: globs(origin, &r.id, &r.paths)?,
                exclude: globs(origin, &r.id, &r.exclude)?,
                id: r.id,
                title: r.title,
                severity: r.severity,
                confidence: r.confidence,
                category: r.category,
                groups,
                signal: r.signal,
                explanation: r.explanation,
                recommendation: r.recommendation,
            });
        }
        for c in raw.combination {
            if !valid_id(&c.id) || !ids.insert(c.id.clone()) {
                return Err(invalid(origin, format!("invalid or duplicate id {}", c.id)));
            }
            if c.requires.len() < 2 {
                return Err(invalid(
                    origin,
                    format!("{}: needs at least two rules", c.id),
                ));
            }
            for req in &c.requires {
                if !self.statics.iter().any(|s| &s.id == req) {
                    return Err(invalid(origin, format!("{}: unknown rule {req}", c.id)));
                }
            }
            if c.confidence == Confidence::Confirmed {
                return Err(invalid(origin, format!("{}: may not be confirmed", c.id)));
            }
            self.combinations.push(CombinationRule {
                id: c.id,
                title: c.title,
                severity: c.severity,
                confidence: c.confidence,
                category: c.category,
                requires: c.requires,
                explanation: c.explanation,
                recommendation: c.recommendation,
            });
        }
        self.packs
            .push(format!("{}@{}", raw.meta.name, raw.meta.version));
        Ok(())
    }

    fn add_secret_pack(&mut self, text: &str, origin: &str) -> Result<(), RuleError> {
        let raw: RawSecretPack =
            toml::from_str(text).map_err(|e| invalid(origin, e.to_string()))?;
        let mut ids = HashSet::new();
        for s in raw.secret {
            if !valid_id(&s.id) || !ids.insert(s.id.clone()) {
                return Err(invalid(origin, format!("invalid or duplicate id {}", s.id)));
            }
            let regex = compile(origin, &s.id, &s.pattern)?;
            if !regex.capture_names().any(|n| n == Some("secret")) {
                return Err(invalid(
                    origin,
                    format!("{}: missing (?P<secret>...) group", s.id),
                ));
            }
            if s.keywords.is_empty() {
                return Err(invalid(
                    origin,
                    format!("{}: keywords must not be empty", s.id),
                ));
            }
            self.secrets.push(SecretRule {
                id: s.id,
                title: s.title,
                service: s.service,
                severity: s.severity,
                confidence: s.confidence,
                keywords: s.keywords.iter().map(|k| k.to_ascii_lowercase()).collect(),
                regex,
                min_entropy: s.min_entropy,
                rotate_url: s.rotate_url,
            });
        }
        self.packs
            .push(format!("{}@{}", raw.meta.name, raw.meta.version));
        Ok(())
    }

    /// Load every `*.toml` signature pack in a directory (non-recursive).
    /// Returns the number of packs loaded. A missing directory is not an error.
    pub fn load_signature_dir(&mut self, dir: &Path) -> Result<usize, RuleError> {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(RuleError::Io {
                    path: dir.display().to_string(),
                    source: e,
                })
            }
        };
        let mut paths: Vec<_> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml") && p.is_file())
            .collect();
        paths.sort();
        for p in &paths {
            self.load_signature_file(p)?;
        }
        Ok(paths.len())
    }

    pub fn load_signature_file(&mut self, path: &Path) -> Result<(), RuleError> {
        let meta = std::fs::metadata(path).map_err(|e| RuleError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        if meta.len() > 16 * 1024 * 1024 {
            return Err(invalid(
                &path.display().to_string(),
                "pack larger than 16 MiB",
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| RuleError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        self.add_signature_pack(&text, &path.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_load_and_validate() {
        let rs = RuleSet::builtin().expect("built-in rules must load");
        assert!(rs.hashes.len() >= 2);
        assert!(!rs.content.is_empty());
        assert!(rs.statics.len() >= 15);
        assert!(rs.combinations.len() >= 2);
        assert!(rs.secrets.len() >= 15);
        assert_eq!(rs.packs.len(), 3);
        assert!(rs.version().contains("gitshield-core-signatures@"));
    }

    #[test]
    fn heuristics_cannot_be_confirmed() {
        let pack = r#"
[meta]
name = "x"
version = "1"
[[rule]]
id = "GS-X"
title = "t"
severity = "high"
confidence = "confirmed"
category = "malware"
files = ["any"]
pattern = "x"
explanation = "e"
recommendation = "r"
"#;
        let mut rs = RuleSet::builtin().unwrap();
        let err = rs.add_static_pack(pack, "test").unwrap_err().to_string();
        assert!(err.contains("confirmed"), "{err}");
    }

    #[test]
    fn signature_pack_validation() {
        let mut rs = RuleSet::builtin().unwrap();
        let bad_hash = "[meta]\nname=\"x\"\nversion=\"1\"\n[[hash]]\nid=\"GS-A\"\nname=\"n\"\nsha256=\"abc\"\nseverity=\"high\"\ndescription=\"d\"\n";
        assert!(rs.add_signature_pack(bad_hash, "t").is_err());
        let dup = "[meta]\nname=\"x\"\nversion=\"1\"\n[[content]]\nid=\"GS-SIG-TEST-MARKER\"\nname=\"n\"\npattern=\"x\"\nseverity=\"high\"\ndescription=\"d\"\n";
        assert!(rs.add_signature_pack(dup, "t").is_err());
        let bad_id = "[meta]\nname=\"x\"\nversion=\"1\"\n[[content]]\nid=\"../evil\"\nname=\"n\"\npattern=\"x\"\nseverity=\"high\"\ndescription=\"d\"\n";
        assert!(rs.add_signature_pack(bad_id, "t").is_err());
        let unknown = "[meta]\nname=\"x\"\nversion=\"1\"\nbogus=1\n";
        assert!(rs.add_signature_pack(unknown, "t").is_err());
    }

    #[test]
    fn extra_signature_dir_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("team.toml"),
            format!(
                "[meta]\nname=\"team\"\nversion=\"7\"\n[[hash]]\nid=\"GS-TEAM-1\"\nname=\"n\"\nsha256=\"{}\"\nseverity=\"high\"\ndescription=\"d\"\n",
                "a".repeat(64)
            ),
        )
        .unwrap();
        std::fs::write(dir.path().join("ignored.txt"), "x").unwrap();
        let mut rs = RuleSet::builtin().unwrap();
        assert_eq!(rs.load_signature_dir(dir.path()).unwrap(), 1);
        assert!(rs.hashes.contains_key(&"a".repeat(64)));
        assert_eq!(
            rs.load_signature_dir(&dir.path().join("missing")).unwrap(),
            0
        );
    }

    #[test]
    fn secret_rules_require_named_group() {
        let mut rs = RuleSet::builtin().unwrap();
        let pack = "[meta]\nname=\"s\"\nversion=\"1\"\n[[secret]]\nid=\"GS-S\"\ntitle=\"t\"\nservice=\"x\"\nseverity=\"high\"\nconfidence=\"high\"\nkeywords=[\"k\"]\npattern=\"k[0-9]+\"\n";
        assert!(rs.add_secret_pack(pack, "t").is_err());
    }
}

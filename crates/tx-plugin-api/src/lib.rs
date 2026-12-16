//! Plugin manifests and discovery.
//!
//! External plugin *execution* is intentionally restricted: manifests can be
//! discovered and shown, but a plugin binary is only ever marked loadable when
//! its id is on an explicit allowlist. No plugin code is loaded in-process by
//! this crate.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Manifest schema version understood by this build.
pub const SUPPORTED_API_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("manifest could not be read: {0}")]
    Io(String),
    #[error("manifest is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("manifest is invalid: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, PluginError>;

/// What a plugin declares it needs. Used for display and policy decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadOnlyDiagnostics,
    RepairActions,
    NetworkAccess,
    FileRead,
    ElevatedOperations,
}

impl Capability {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ReadOnlyDiagnostics => "Read-only diagnostics",
            Self::RepairActions => "Repair actions",
            Self::NetworkAccess => "Network access",
            Self::FileRead => "File read",
            Self::ElevatedOperations => "Elevated operations",
        }
    }

    /// Capabilities that are never granted to an external plugin by default.
    pub fn needs_review(&self) -> bool {
        matches!(
            self,
            Self::RepairActions | Self::NetworkAccess | Self::FileRead | Self::ElevatedOperations
        )
    }
}

/// A plugin manifest, stored as `plugin.json` in the plugin directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: Option<String>,
    pub api_version: u32,
    /// Relative path to the plugin binary, if it has one.
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub troubleshooter_ids: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

impl PluginManifest {
    /// Structural validation. Returns the list of problems, empty if valid.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if !valid_id(&self.id) {
            problems.push(format!(
                "id '{}' must be 3..64 chars of lowercase letters, digits, '.', '-' or '_'",
                self.id
            ));
        }
        if self.name.trim().is_empty() {
            problems.push("name must not be empty".to_string());
        }
        if self.version.trim().is_empty() {
            problems.push("version must not be empty".to_string());
        }
        if self.api_version != SUPPORTED_API_VERSION {
            problems.push(format!(
                "api_version {} is not supported (this build supports {})",
                self.api_version, SUPPORTED_API_VERSION
            ));
        }
        if let Some(entry) = &self.entrypoint {
            let path = Path::new(entry);
            if path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                problems.push(format!(
                    "entrypoint '{entry}' must be a relative path without '..'"
                ));
            }
        }
        if self.capabilities.is_empty() {
            problems.push("at least one capability must be declared".to_string());
        }
        problems
    }
}

fn valid_id(id: &str) -> bool {
    let len = id.len();
    (3..=64).contains(&len)
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
}

/// Policy deciding whether a discovered plugin may be loaded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginPolicy {
    /// Plugin ids explicitly allowed to load.
    pub allowed_ids: Vec<String>,
    /// Master switch; external execution stays off unless set.
    pub allow_execution: bool,
}

impl PluginPolicy {
    pub fn is_allowed(&self, manifest: &PluginManifest) -> bool {
        self.allow_execution && self.allowed_ids.iter().any(|id| id == &manifest.id)
    }
}

/// Discovery state of one plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PluginStatus {
    /// Manifest is valid and the plugin is not allowed to run.
    Discovered,
    /// Manifest is valid and the plugin may be loaded by the host.
    Loadable,
    /// Manifest is valid but the plugin was disabled by the user.
    Disabled,
    /// Manifest could not be used.
    Invalid { reasons: Vec<String> },
}

impl PluginStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Discovered => "Discovered (not allowed to run)",
            Self::Loadable => "Loadable",
            Self::Disabled => "Disabled",
            Self::Invalid { .. } => "Invalid",
        }
    }
}

/// A manifest plus its location and effective status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginDescriptor {
    pub manifest: PluginManifest,
    pub manifest_path: PathBuf,
    pub status: PluginStatus,
    /// True only when the policy allows this plugin.
    pub executable: bool,
}

/// Read one manifest file.
pub fn read_manifest(path: impl AsRef<Path>) -> Result<PluginManifest> {
    let path = path.as_ref();
    let text = std::fs::read_to_string(path)
        .map_err(|err| PluginError::Io(format!("{}: {err}", path.display())))?;
    Ok(serde_json::from_str(&text)?)
}

/// Discover `plugin.json` files in `dir` (one level of subdirectories).
///
/// A missing directory is not an error: it simply means no plugins are
/// installed. A malformed manifest is reported as `Invalid`, never skipped
/// silently.
pub fn discover(dir: impl AsRef<Path>, policy: &PluginPolicy) -> Vec<PluginDescriptor> {
    let dir = dir.as_ref();
    let mut out = Vec::new();
    let read_dir = match std::fs::read_dir(dir) {
        Ok(read_dir) => read_dir,
        Err(_) => return out,
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("plugin.json");
        if !manifest_path.is_file() {
            continue;
        }
        match read_manifest(&manifest_path) {
            Ok(manifest) => {
                let problems = manifest.problems();
                let executable = problems.is_empty() && policy.is_allowed(&manifest);
                let status = if !problems.is_empty() {
                    PluginStatus::Invalid { reasons: problems }
                } else if executable {
                    PluginStatus::Loadable
                } else {
                    PluginStatus::Discovered
                };
                out.push(PluginDescriptor {
                    manifest,
                    manifest_path,
                    status,
                    executable,
                });
            }
            Err(err) => {
                out.push(PluginDescriptor {
                    manifest: PluginManifest {
                        id: format!("invalid-{}", entry.file_name().to_string_lossy()),
                        name: entry.file_name().to_string_lossy().to_string(),
                        version: "unknown".to_string(),
                        description: String::new(),
                        author: None,
                        api_version: 0,
                        entrypoint: None,
                        troubleshooter_ids: Vec::new(),
                        capabilities: Vec::new(),
                    },
                    manifest_path,
                    status: PluginStatus::Invalid {
                        reasons: vec![err.to_string()],
                    },
                    executable: false,
                });
            }
        }
    }
    out.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(id: &str) -> PluginManifest {
        PluginManifest {
            id: id.to_string(),
            name: "Test plugin".to_string(),
            version: "0.1.0".to_string(),
            description: String::new(),
            author: None,
            api_version: SUPPORTED_API_VERSION,
            entrypoint: Some("plugin.dll".to_string()),
            troubleshooter_ids: vec!["test".to_string()],
            capabilities: vec![Capability::ReadOnlyDiagnostics],
        }
    }

    #[test]
    fn valid_manifest_has_no_problems() {
        assert!(manifest("com.example.test").problems().is_empty());
    }

    #[test]
    fn rejects_path_traversal_and_api_mismatch() {
        let mut bad = manifest("com.example.test");
        bad.entrypoint = Some("..\\evil.dll".to_string());
        bad.api_version = 99;
        let problems = bad.problems();
        assert!(problems.iter().any(|p| p.contains("entrypoint")));
        assert!(problems.iter().any(|p| p.contains("api_version")));
    }

    #[test]
    fn policy_gates_execution() {
        let manifest = manifest("com.example.test");
        let mut policy = PluginPolicy::default();
        assert!(!policy.is_allowed(&manifest));
        policy.allow_execution = true;
        assert!(!policy.is_allowed(&manifest));
        policy.allowed_ids.push(manifest.id.clone());
        assert!(policy.is_allowed(&manifest));
    }

    #[test]
    fn discovery_reports_invalid_manifests() {
        let dir = std::env::temp_dir().join(format!(
            "tx-plugin-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let plugin_dir = dir.join("broken");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.json"), "{not json").unwrap();
        let found = discover(&dir, &PluginPolicy::default());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(found.len(), 1);
        assert!(matches!(found[0].status, PluginStatus::Invalid { .. }));
        assert!(!found[0].executable);
    }
}

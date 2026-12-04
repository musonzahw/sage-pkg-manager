use anyhow::{Context, Result};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LicensePolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PackageJson {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scripts: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dev_dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub optional_dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolutions: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalog: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalogs: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub patched_dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_policy: Option<LicensePolicy>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

pub fn init_manifest(dir: &Path, name: Option<String>, _yes: bool) -> Result<()> {
    let manifest_path = dir.join("package.json");
    if manifest_path.exists() {
        anyhow::bail!("package.json already exists in {}", dir.display());
    }

    let inferred_name = name.unwrap_or_else(|| {
        dir.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sage-project")
            .to_lowercase()
            .replace(' ', "-")
    });

    let mut scripts = BTreeMap::new();
    scripts.insert("test".to_string(), "sage test".to_string());
    scripts.insert("lint".to_string(), "sage lint".to_string());
    scripts.insert("format".to_string(), "sage fmt".to_string());

    let pkg = PackageJson {
        name: inferred_name,
        version: "0.1.0".to_string(),
        license: Some("MIT".to_string()),
        scripts,
        ..Default::default()
    };

    write_manifest(dir, &pkg)?;
    println!("{} Created package.json", "sage".green().bold());
    let gitignore = dir.join(".gitignore");
    let has_sage_ignore = fs::read_to_string(&gitignore)
        .map(|s| s.contains(".sage"))
        .unwrap_or(false);
    if !has_sage_ignore {
        println!(
            "  {} Remember to ignore `node_modules/` and `.sage/` in `.gitignore`",
            "tip".cyan()
        );
    }
    Ok(())
}

pub fn read_manifest(dir: &Path) -> Result<PackageJson> {
    let path = dir.join("package.json");
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let parsed: PackageJson =
        serde_json::from_str(&raw).with_context(|| "Invalid package.json format")?;
    Ok(parsed)
}

pub fn write_manifest(dir: &Path, pkg: &PackageJson) -> Result<()> {
    let path = dir.join("package.json");
    let formatted = serde_json::to_string_pretty(pkg)?;
    fs::write(&path, format!("{}\n", formatted))
        .with_context(|| format!("Failed to write {}", path.display()))?;
    Ok(())
}

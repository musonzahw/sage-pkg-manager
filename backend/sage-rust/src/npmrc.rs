use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct NpmrcConfig {
    pub default_registry: String,
    pub scoped_registries: HashMap<String, String>,
    pub auth_tokens: HashMap<String, String>,
    pub basic_auth: HashMap<String, String>,
    pub proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub cafile: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub shamefully_hoist: bool,
    pub public_hoist_patterns: Vec<String>,
}

impl Default for NpmrcConfig {
    fn default() -> Self {
        Self {
            default_registry: "https://registry.npmjs.org".to_string(),
            scoped_registries: HashMap::new(),
            auth_tokens: HashMap::new(),
            basic_auth: HashMap::new(),
            proxy: None,
            https_proxy: None,
            cafile: None,
            cert: None,
            key: None,
            shamefully_hoist: false,
            public_hoist_patterns: Vec::new(),
        }
    }
}

impl NpmrcConfig {
    pub fn load(project_dir: &Path) -> Self {
        let mut cfg = Self::default();
        if let Some(home) = dirs::home_dir() {
            let user_npmrc = home.join(".npmrc");
            if let Ok(raw) = fs::read_to_string(user_npmrc) {
                cfg.parse_str(&raw);
            }
        }
        let local_npmrc = project_dir.join(".npmrc");
        if let Ok(raw) = fs::read_to_string(local_npmrc) {
            cfg.parse_str(&raw);
        }
        cfg
    }

    pub fn parse_str(&mut self, raw: &str) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            let k = key.trim();
            let v = expand_env_vars(val.trim().trim_matches('"').trim_matches('\''));

            if k == "registry" {
                if v.starts_with("https://") || v.starts_with("http://") {
                    self.default_registry = v.trim_end_matches('/').to_string();
                }
            } else if k.starts_with('@') && k.ends_with(":registry") {
                if let Some(scope) = k.strip_suffix(":registry") {
                    if v.starts_with("https://") || v.starts_with("http://") {
                        self.scoped_registries
                            .insert(scope.to_string(), v.trim_end_matches('/').to_string());
                    }
                }
            } else if k.ends_with(":_authToken") && !v.is_empty() {
                let host_prefix = k.trim_end_matches(":_authToken").trim_start_matches("//");
                self.auth_tokens.insert(host_prefix.to_string(), v);
            } else if k.ends_with(":_auth") && !v.is_empty() {
                let host_prefix = k.trim_end_matches(":_auth").trim_start_matches("//");
                self.basic_auth.insert(host_prefix.to_string(), v);
            } else if k == "proxy" && !v.is_empty() {
                self.proxy = Some(v);
            } else if k == "https-proxy" && !v.is_empty() {
                self.https_proxy = Some(v);
            } else if k == "cafile" && !v.is_empty() {
                self.cafile = Some(v);
            } else if k == "cert" && !v.is_empty() {
                self.cert = Some(v);
            } else if k == "key" && !v.is_empty() {
                self.key = Some(v);
            } else if k == "shamefully-hoist" {
                self.shamefully_hoist = v.eq_ignore_ascii_case("true");
            } else if (k == "public-hoist-pattern[]" || k == "public-hoist-pattern") && !v.is_empty()
            {
                if !self.public_hoist_patterns.contains(&v) {
                    self.public_hoist_patterns.push(v);
                }
            }
        }
    }

    pub fn registry_for(&self, pkg_name: &str) -> &str {
        if let Some((scope, _)) = pkg_name.split_once('/') {
            if pkg_name.starts_with('@') {
                if let Some(reg) = self.scoped_registries.get(scope) {
                    return reg.as_str();
                }
            }
        }
        &self.default_registry
    }

    pub fn auth_header_for_url(&self, url: &str) -> Option<String> {
        let stripped = url
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        for (host_key, token) in &self.auth_tokens {
            let clean_host = host_key.trim_end_matches('/');
            if stripped.starts_with(clean_host) {
                return Some(format!("Bearer {}", token));
            }
        }
        for (host_key, basic) in &self.basic_auth {
            let clean_host = host_key.trim_end_matches('/');
            if stripped.starts_with(clean_host) {
                return Some(format!("Basic {}", basic));
            }
        }
        None
    }

    pub fn should_public_hoist(&self, pkg_name: &str) -> bool {
        if self.shamefully_hoist {
            return true;
        }
        self.public_hoist_patterns
            .iter()
            .any(|pat| wildcard_match(pat, pkg_name))
    }
}

pub fn write_auth_token_to_user_npmrc(registry_url: &str, token: &str) -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not resolve home directory")?;
    let npmrc_path = home.join(".npmrc");
    let host = registry_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let entry_key = format!("//{}/:_authToken", host);
    let new_line = format!("{}={}", entry_key, token.trim());

    let existing = fs::read_to_string(&npmrc_path).unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.trim().starts_with(&format!("{}=", entry_key)))
        .map(|l| l.to_string())
        .collect();
    lines.push(new_line);
    fs::write(&npmrc_path, format!("{}\n", lines.join("\n")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&npmrc_path, fs::Permissions::from_mode(0o600));
    }

    Ok(npmrc_path)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        if !prefix.contains('*') {
            return text.starts_with(prefix);
        }
    }
    if let Some(suffix) = pat.strip_prefix('*') {
        if !suffix.contains('*') {
            return text.ends_with(suffix);
        }
    }
    pat == text
}

fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let var_name = &after[..end];
            if let Ok(val) = std::env::var(var_name) {
                out.push_str(&val);
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scoped_registries_and_env_tokens() {
        std::env::set_var("SAGE_TEST_TOKEN", "secret-123");
        let mut cfg = NpmrcConfig::default();
        cfg.parse_str(
            r#"
registry=https://npm.pkg.internal/
@acme:registry=https://acme.jfrog.io/api/npm/
//acme.jfrog.io/api/npm/:_authToken=${SAGE_TEST_TOKEN}
public-hoist-pattern[]=@types/*
"#,
        );
        assert_eq!(cfg.registry_for("lodash"), "https://npm.pkg.internal");
        assert_eq!(cfg.registry_for("@acme/ui"), "https://acme.jfrog.io/api/npm");
        assert_eq!(
            cfg.auth_header_for_url("https://acme.jfrog.io/api/npm/@acme/ui"),
            Some("Bearer secret-123".to_string())
        );
        assert!(cfg.should_public_hoist("@types/node"));
        assert!(!cfg.should_public_hoist("chalk"));
        std::env::remove_var("SAGE_TEST_TOKEN");
    }
}

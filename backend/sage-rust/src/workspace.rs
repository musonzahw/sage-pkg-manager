use crate::manifest::PackageJson;
use anyhow::{Context, Result};
use colored::Colorize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SageWorkspaceConfig {
    pub exists: bool,
    pub filename: String,
    pub packages: Vec<String>,
    pub catalog: BTreeMap<String, String>,
    pub catalogs: BTreeMap<String, BTreeMap<String, String>>,
    pub only_built_dependencies: Vec<String>,
    pub never_built_dependencies: Vec<String>,
    pub overrides: BTreeMap<String, String>,
    pub patched_dependencies: BTreeMap<String, String>,
    pub shamefully_hoist: bool,
    pub public_hoist_pattern: Vec<String>,
    pub link_workspace_packages: bool,
    pub save_workspace_protocol: String,
    pub auto_install_peers: bool,
    pub strict_peer_dependencies: bool,
    pub minimum_release_age: u64,
}

impl Default for SageWorkspaceConfig {
    fn default() -> Self {
        Self {
            exists: false,
            filename: "sage-workspace.yaml".to_string(),
            packages: Vec::new(),
            catalog: BTreeMap::new(),
            catalogs: BTreeMap::new(),
            only_built_dependencies: Vec::new(),
            never_built_dependencies: Vec::new(),
            overrides: BTreeMap::new(),
            patched_dependencies: BTreeMap::new(),
            shamefully_hoist: false,
            public_hoist_pattern: Vec::new(),
            link_workspace_packages: true,
            save_workspace_protocol: "rolling".to_string(),
            auto_install_peers: true,
            strict_peer_dependencies: false,
            minimum_release_age: 0,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum YamlSection {
    None,
    AnchorCapture,
    Packages,
    Catalog,
    Catalogs,
    OnlyBuiltDependencies,
    NeverBuiltDependencies,
    Overrides,
    PatchedDependencies,
    PublicHoistPattern,
}

impl SageWorkspaceConfig {
    pub fn default_for_manifest(pkg_json: Option<&PackageJson>) -> Self {
        let packages = pkg_json
            .map(|p| p.workspaces.clone())
            .filter(|w| !w.is_empty())
            .unwrap_or_else(|| {
                vec![
                    "packages/*".to_string(),
                    "apps/*".to_string(),
                    "!**/test/**".to_string(),
                ]
            });

        Self {
            exists: false,
            filename: "sage-workspace.yaml".to_string(),
            packages,
            catalog: pkg_json.map(|p| p.catalog.clone()).unwrap_or_default(),
            catalogs: pkg_json.map(|p| p.catalogs.clone()).unwrap_or_default(),
            only_built_dependencies: pkg_json
                .map(|p| p.trusted_dependencies.clone())
                .unwrap_or_default(),
            never_built_dependencies: Vec::new(),
            overrides: pkg_json.map(|p| p.overrides.clone()).unwrap_or_default(),
            patched_dependencies: pkg_json
                .map(|p| p.patched_dependencies.clone())
                .unwrap_or_default(),
            shamefully_hoist: false,
            public_hoist_pattern: vec!["*eslint*".to_string(), "*prettier*".to_string()],
            link_workspace_packages: true,
            save_workspace_protocol: "rolling".to_string(),
            auto_install_peers: true,
            strict_peer_dependencies: false,
            minimum_release_age: 0,
        }
    }

    pub fn load(root: &Path) -> Self {
        let sage_path = root.join("sage-workspace.yaml");
        if sage_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&sage_path) {
                let mut cfg = Self::parse(&raw);
                cfg.exists = true;
                cfg.filename = "sage-workspace.yaml".to_string();
                return cfg;
            }
        }

        let pnpm_path = root.join("pnpm-workspace.yaml");
        if pnpm_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&pnpm_path) {
                let mut cfg = Self::parse(&raw);
                cfg.exists = true;
                cfg.filename = "pnpm-workspace.yaml".to_string();
                return cfg;
            }
        }

        Self::default()
    }

    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        let mut section = YamlSection::None;
        let mut current_group = String::new();
        let mut section_anchor = String::new();
        let mut scalar_anchors: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut list_anchors: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let mut map_anchors: std::collections::HashMap<String, BTreeMap<String, String>> =
            std::collections::HashMap::new();

        struct BlockScalarState {
            target: YamlSection,
            group: String,
            key: String,
            base_indent: usize,
            folded: bool,
            lines: Vec<String>,
        }
        let mut block_scalar: Option<BlockScalarState> = None;

        let flush_block = |bs: &mut Option<BlockScalarState>, cfg: &mut Self| {
            if let Some(state) = bs.take() {
                let text = if state.folded {
                    state.lines.join(" ")
                } else {
                    state.lines.join("\n")
                };
                let trimmed_text = text.trim().to_string();
                if trimmed_text.is_empty() {
                    return;
                }
                match state.target {
                    YamlSection::Catalog => {
                        cfg.catalog.insert(state.key, trimmed_text);
                    }
                    YamlSection::Overrides => {
                        cfg.overrides.insert(state.key, trimmed_text);
                    }
                    YamlSection::PatchedDependencies => {
                        cfg.patched_dependencies.insert(state.key, trimmed_text);
                    }
                    YamlSection::Catalogs if !state.group.is_empty() => {
                        cfg.catalogs
                            .entry(state.group)
                            .or_default()
                            .insert(state.key, trimmed_text);
                    }
                    _ => {}
                }
            }
        };

        let assign_list_item = |cfg: &mut Self,
                                target: YamlSection,
                                item: String,
                                sec_anchor: &str,
                                list_anchors: &mut std::collections::HashMap<String, Vec<String>>| {
            if item.is_empty() {
                return;
            }
            match target {
                YamlSection::Packages => cfg.packages.push(item.clone()),
                YamlSection::OnlyBuiltDependencies => cfg.only_built_dependencies.push(item.clone()),
                YamlSection::NeverBuiltDependencies => {
                    cfg.never_built_dependencies.push(item.clone())
                }
                YamlSection::PublicHoistPattern => cfg.public_hoist_pattern.push(item.clone()),
                _ => {}
            }
            if !sec_anchor.is_empty() {
                list_anchors
                    .entry(sec_anchor.to_string())
                    .or_default()
                    .push(item);
            }
        };

        let assign_map_entry = |cfg: &mut Self,
                                target: YamlSection,
                                group: &str,
                                k: String,
                                v: String,
                                sec_anchor: &str,
                                map_anchors: &mut std::collections::HashMap<
                                    String,
                                    BTreeMap<String, String>,
                                >| {
            if k.is_empty() || v.is_empty() {
                return;
            }
            match target {
                YamlSection::AnchorCapture if !sec_anchor.is_empty() => {
                    map_anchors
                        .entry(sec_anchor.to_string())
                        .or_default()
                        .insert(k, v);
                }
                YamlSection::Catalog => {
                    cfg.catalog.insert(k.clone(), v.clone());
                    if !sec_anchor.is_empty() {
                        map_anchors
                            .entry(sec_anchor.to_string())
                            .or_default()
                            .insert(k, v);
                    }
                }
                YamlSection::Catalogs if !group.is_empty() => {
                    cfg.catalogs
                        .entry(group.to_string())
                        .or_default()
                        .insert(k, v);
                }
                YamlSection::Overrides => {
                    cfg.overrides.insert(k.clone(), v.clone());
                    if !sec_anchor.is_empty() {
                        map_anchors
                            .entry(sec_anchor.to_string())
                            .or_default()
                            .insert(k, v);
                    }
                }
                YamlSection::PatchedDependencies => {
                    cfg.patched_dependencies.insert(k.clone(), v.clone());
                    if !sec_anchor.is_empty() {
                        map_anchors
                            .entry(sec_anchor.to_string())
                            .or_default()
                            .insert(k, v);
                    }
                }
                _ => {}
            }
        };

        for raw_line in raw.lines() {
            let without_comment = strip_yaml_inline_comment(raw_line);
            let trimmed = without_comment.trim();
            let indent = without_comment.len() - without_comment.trim_start().len();

            if let Some(ref mut state) = block_scalar {
                if trimmed.is_empty() {
                    state.lines.push(String::new());
                    continue;
                }
                if indent > state.base_indent {
                    state.lines.push(trimmed.to_string());
                    continue;
                }
                flush_block(&mut block_scalar, &mut cfg);
            }

            if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
                continue;
            }

            if indent == 0 {
                current_group.clear();
                section_anchor.clear();
                let Some((key, raw_val)) = parse_yaml_key_value_raw(trimmed) else {
                    section = YamlSection::None;
                    continue;
                };
                let (anchor_opt, val) = extract_yaml_anchor(raw_val, &mut scalar_anchors);
                let anchor_name = anchor_opt.unwrap_or_default();
                let alias_target = parse_yaml_alias(raw_val);

                match key.as_str() {
                    "packages" => {
                        section = YamlSection::Packages;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(items) = list_anchors.get(&alias).cloned() {
                                for item in items {
                                    assign_list_item(
                                        &mut cfg,
                                        section,
                                        item,
                                        &section_anchor,
                                        &mut list_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(items) = parse_inline_list(&val) {
                            for item in items {
                                assign_list_item(
                                    &mut cfg,
                                    section,
                                    item,
                                    &section_anchor,
                                    &mut list_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "catalog" => {
                        section = YamlSection::Catalog;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(entries) = map_anchors.get(&alias).cloned() {
                                for (mk, mv) in entries {
                                    assign_map_entry(
                                        &mut cfg,
                                        section,
                                        "",
                                        mk,
                                        mv,
                                        &section_anchor,
                                        &mut map_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(entries) = parse_flow_map(&val) {
                            for (mk, mv) in entries {
                                let (_, resolved_v) = extract_yaml_anchor(&mv, &mut scalar_anchors);
                                assign_map_entry(
                                    &mut cfg,
                                    section,
                                    "",
                                    mk,
                                    resolved_v,
                                    &section_anchor,
                                    &mut map_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "catalogs" => {
                        section = YamlSection::Catalogs;
                    }
                    "onlyBuiltDependencies" => {
                        section = YamlSection::OnlyBuiltDependencies;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(items) = list_anchors.get(&alias).cloned() {
                                for item in items {
                                    assign_list_item(
                                        &mut cfg,
                                        section,
                                        item,
                                        &section_anchor,
                                        &mut list_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(items) = parse_inline_list(&val) {
                            for item in items {
                                assign_list_item(
                                    &mut cfg,
                                    section,
                                    item,
                                    &section_anchor,
                                    &mut list_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "neverBuiltDependencies" => {
                        section = YamlSection::NeverBuiltDependencies;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(items) = list_anchors.get(&alias).cloned() {
                                for item in items {
                                    assign_list_item(
                                        &mut cfg,
                                        section,
                                        item,
                                        &section_anchor,
                                        &mut list_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(items) = parse_inline_list(&val) {
                            for item in items {
                                assign_list_item(
                                    &mut cfg,
                                    section,
                                    item,
                                    &section_anchor,
                                    &mut list_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "overrides" => {
                        section = YamlSection::Overrides;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(entries) = map_anchors.get(&alias).cloned() {
                                for (mk, mv) in entries {
                                    assign_map_entry(
                                        &mut cfg,
                                        section,
                                        "",
                                        mk,
                                        mv,
                                        &section_anchor,
                                        &mut map_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(entries) = parse_flow_map(&val) {
                            for (mk, mv) in entries {
                                let (_, resolved_v) = extract_yaml_anchor(&mv, &mut scalar_anchors);
                                assign_map_entry(
                                    &mut cfg,
                                    section,
                                    "",
                                    mk,
                                    resolved_v,
                                    &section_anchor,
                                    &mut map_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "patchedDependencies" => {
                        section = YamlSection::PatchedDependencies;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(entries) = map_anchors.get(&alias).cloned() {
                                for (mk, mv) in entries {
                                    assign_map_entry(
                                        &mut cfg,
                                        section,
                                        "",
                                        mk,
                                        mv,
                                        &section_anchor,
                                        &mut map_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(entries) = parse_flow_map(&val) {
                            for (mk, mv) in entries {
                                let (_, resolved_v) = extract_yaml_anchor(&mv, &mut scalar_anchors);
                                assign_map_entry(
                                    &mut cfg,
                                    section,
                                    "",
                                    mk,
                                    resolved_v,
                                    &section_anchor,
                                    &mut map_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "publicHoistPattern" => {
                        section = YamlSection::PublicHoistPattern;
                        section_anchor = anchor_name;
                        if let Some(alias) = alias_target {
                            if let Some(items) = list_anchors.get(&alias).cloned() {
                                for item in items {
                                    assign_list_item(
                                        &mut cfg,
                                        section,
                                        item,
                                        &section_anchor,
                                        &mut list_anchors,
                                    );
                                }
                            }
                            section = YamlSection::None;
                        } else if let Some(items) = parse_inline_list(&val) {
                            for item in items {
                                assign_list_item(
                                    &mut cfg,
                                    section,
                                    item,
                                    &section_anchor,
                                    &mut list_anchors,
                                );
                            }
                            section = YamlSection::None;
                        }
                    }
                    "shamefullyHoist" => {
                        cfg.shamefully_hoist = val.eq_ignore_ascii_case("true");
                        section = YamlSection::None;
                    }
                    "linkWorkspacePackages" => {
                        cfg.link_workspace_packages = !val.eq_ignore_ascii_case("false");
                        section = YamlSection::None;
                    }
                    "saveWorkspaceProtocol" => {
                        cfg.save_workspace_protocol = match val.as_str() {
                            "true" | "false" | "strict" => val,
                            _ => "rolling".to_string(),
                        };
                        section = YamlSection::None;
                    }
                    "autoInstallPeers" => {
                        cfg.auto_install_peers = !val.eq_ignore_ascii_case("false");
                        section = YamlSection::None;
                    }
                    "strictPeerDependencies" => {
                        cfg.strict_peer_dependencies = val.eq_ignore_ascii_case("true");
                        section = YamlSection::None;
                    }
                    "minimumReleaseAge" => {
                        cfg.minimum_release_age = val.parse::<u64>().unwrap_or(0);
                        section = YamlSection::None;
                    }
                    "<<" => {
                        let aliases = if let Some(single) = parse_yaml_alias(raw_val) {
                            vec![single]
                        } else if let Some(flow) = parse_inline_list(raw_val) {
                            flow.into_iter()
                                .filter_map(|item| parse_yaml_alias(&item))
                                .collect()
                        } else {
                            Vec::new()
                        };
                        for merge_alias in aliases {
                            if let Some(entries) = map_anchors.get(&merge_alias).cloned() {
                                for (mk, mv) in entries {
                                    match mk.as_str() {
                                        "shamefullyHoist" => {
                                            cfg.shamefully_hoist = mv.eq_ignore_ascii_case("true")
                                        }
                                        "linkWorkspacePackages" => {
                                            cfg.link_workspace_packages =
                                                !mv.eq_ignore_ascii_case("false")
                                        }
                                        "saveWorkspaceProtocol" => {
                                            cfg.save_workspace_protocol = match mv.as_str() {
                                                "true" | "false" | "strict" => mv,
                                                _ => "rolling".to_string(),
                                            };
                                        }
                                        "autoInstallPeers" => {
                                            cfg.auto_install_peers =
                                                !mv.eq_ignore_ascii_case("false")
                                        }
                                        "strictPeerDependencies" => {
                                            cfg.strict_peer_dependencies =
                                                mv.eq_ignore_ascii_case("true")
                                        }
                                        "minimumReleaseAge" => {
                                            cfg.minimum_release_age = mv.parse::<u64>().unwrap_or(0)
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        section = YamlSection::None;
                    }
                    _ => {
                        if !anchor_name.is_empty() {
                            section = YamlSection::AnchorCapture;
                            section_anchor = anchor_name;
                            if let Some(entries) = parse_flow_map(&val) {
                                let mut captured = BTreeMap::new();
                                for (mk, mv) in entries {
                                    let (_, resolved_v) =
                                        extract_yaml_anchor(&mv, &mut scalar_anchors);
                                    captured.insert(mk, resolved_v);
                                }
                                map_anchors.insert(section_anchor.clone(), captured);
                                section = YamlSection::None;
                            }
                        } else {
                            section = YamlSection::None;
                        }
                    }
                }
                continue;
            }

            if let Some(item_raw) = trimmed.strip_prefix("- ") {
                let (_, item) = extract_yaml_anchor(item_raw, &mut scalar_anchors);
                assign_list_item(&mut cfg, section, item, &section_anchor, &mut list_anchors);
                continue;
            }

            let Some((k, raw_v)) = parse_yaml_key_value_raw(trimmed) else {
                continue;
            };

            if k == "<<" {
                if let Some(merge_alias) = parse_yaml_alias(raw_v) {
                    if let Some(entries) = map_anchors.get(&merge_alias).cloned() {
                        for (mk, mv) in entries {
                            assign_map_entry(
                                &mut cfg,
                                section,
                                &current_group,
                                mk,
                                mv,
                                &section_anchor,
                                &mut map_anchors,
                            );
                        }
                    }
                }
                continue;
            }

            let trimmed_v = raw_v.trim();
            if matches!(trimmed_v, "|" | "|-" | ">" | ">-") {
                if matches!(
                    section,
                    YamlSection::Catalog
                        | YamlSection::Catalogs
                        | YamlSection::Overrides
                        | YamlSection::PatchedDependencies
                ) {
                    block_scalar = Some(BlockScalarState {
                        target: section,
                        group: current_group.clone(),
                        key: k,
                        base_indent: indent,
                        folded: trimmed_v.starts_with('>'),
                        lines: Vec::new(),
                    });
                }
                continue;
            }

            let (v_anchor, v) = extract_yaml_anchor(raw_v, &mut scalar_anchors);

            match section {
                YamlSection::Catalogs => {
                    let group_flow = parse_flow_map(&v);
                    if indent <= 2 && (v.is_empty() || group_flow.is_some()) {
                        current_group = k;
                        let group_map = cfg.catalogs.entry(current_group.clone()).or_default();
                        if let Some(entries) = group_flow {
                            for (gk, gv) in entries {
                                let (_, resolved_gv) =
                                    extract_yaml_anchor(&gv, &mut scalar_anchors);
                                group_map.insert(gk, resolved_gv);
                            }
                            if let Some(anc) = v_anchor {
                                map_anchors.insert(anc, group_map.clone());
                            }
                        } else if let Some(alias) = parse_yaml_alias(raw_v) {
                            if let Some(entries) = map_anchors.get(&alias) {
                                for (mk, mv) in entries {
                                    group_map.insert(mk.clone(), mv.clone());
                                }
                            }
                        }
                    } else if !current_group.is_empty() && !v.is_empty() {
                        assign_map_entry(
                            &mut cfg,
                            YamlSection::Catalogs,
                            &current_group,
                            k,
                            v,
                            &section_anchor,
                            &mut map_anchors,
                        );
                    }
                }
                YamlSection::Catalog
                | YamlSection::Overrides
                | YamlSection::PatchedDependencies => {
                    assign_map_entry(
                        &mut cfg,
                        section,
                        &current_group,
                        k,
                        v,
                        &section_anchor,
                        &mut map_anchors,
                    );
                }
                _ => {}
            }
        }

        flush_block(&mut block_scalar, &mut cfg);
        cfg
    }

    pub fn to_yaml(&self) -> String {
        let mut lines = vec![
            "# sage-workspace.yaml — Sage Monorepo & Supply-Chain Workspace Configuration"
                .to_string(),
            "packages:".to_string(),
        ];

        if self.packages.is_empty() {
            lines.push("  - 'packages/*'".to_string());
        } else {
            for p in &self.packages {
                lines.push(format!("  - {}", format_yaml_scalar(p)));
            }
        }

        lines.push(String::new());
        lines.push("# Default dependency SemVer catalog (use \"catalog:\" in package.json)".to_string());
        if self.catalog.is_empty() {
            lines.push("catalog: {}".to_string());
        } else {
            lines.push("catalog:".to_string());
            for (k, v) in &self.catalog {
                lines.push(format!("  {}: {}", format_yaml_scalar(k), format_yaml_scalar(v)));
            }
        }

        if !self.catalogs.is_empty() {
            lines.push(String::new());
            lines.push("# Named catalogs (use \"catalog:<name>\" in package.json)".to_string());
            lines.push("catalogs:".to_string());
            for (group, entries) in &self.catalogs {
                lines.push(format!("  {}:", format_yaml_scalar(group)));
                for (k, v) in entries {
                    lines.push(format!("    {}: {}", format_yaml_scalar(k), format_yaml_scalar(v)));
                }
            }
        }

        lines.push(String::new());
        lines.push("# Supply-chain lifecycle build script policy".to_string());
        if self.only_built_dependencies.is_empty() {
            lines.push("onlyBuiltDependencies: []".to_string());
        } else {
            lines.push("onlyBuiltDependencies:".to_string());
            for dep in &self.only_built_dependencies {
                lines.push(format!("  - {}", format_yaml_scalar(dep)));
            }
        }

        if !self.never_built_dependencies.is_empty() {
            lines.push("neverBuiltDependencies:".to_string());
            for dep in &self.never_built_dependencies {
                lines.push(format!("  - {}", format_yaml_scalar(dep)));
            }
        }

        if !self.overrides.is_empty() {
            lines.push(String::new());
            lines.push("# Workspace-wide SemVer resolution overrides".to_string());
            lines.push("overrides:".to_string());
            for (k, v) in &self.overrides {
                lines.push(format!("  {}: {}", format_yaml_scalar(k), format_yaml_scalar(v)));
            }
        }

        if !self.patched_dependencies.is_empty() {
            lines.push(String::new());
            lines.push("# Workspace-wide unified diff patches".to_string());
            lines.push("patchedDependencies:".to_string());
            for (k, v) in &self.patched_dependencies {
                lines.push(format!("  {}: {}", format_yaml_scalar(k), format_yaml_scalar(v)));
            }
        }

        lines.push(String::new());
        lines.push("# Hoisting, linking & peer policies".to_string());
        lines.push(format!("shamefullyHoist: {}", self.shamefully_hoist));
        if !self.public_hoist_pattern.is_empty() {
            lines.push("publicHoistPattern:".to_string());
            for pat in &self.public_hoist_pattern {
                lines.push(format!("  - {}", format_yaml_scalar(pat)));
            }
        }
        lines.push(format!("linkWorkspacePackages: {}", self.link_workspace_packages));
        lines.push(format!("saveWorkspaceProtocol: {}", self.save_workspace_protocol));
        lines.push(format!("autoInstallPeers: {}", self.auto_install_peers));
        lines.push(format!("strictPeerDependencies: {}", self.strict_peer_dependencies));
        lines.push(format!("minimumReleaseAge: {}", self.minimum_release_age));

        format!("{}\n", lines.join("\n"))
    }

    pub fn default_template(pkg_json: Option<&PackageJson>) -> String {
        let mut cfg = Self::default_for_manifest(pkg_json);
        if cfg.catalog.is_empty() {
            cfg.catalog.insert("zod".to_string(), "^3.23.8".to_string());
        }
        cfg.to_yaml()
    }

    pub fn should_public_hoist(&self, pkg_name: &str) -> bool {
        if self.shamefully_hoist {
            return true;
        }
        self.public_hoist_pattern.iter().any(|pat| {
            let clean = pat.trim();
            !clean.is_empty() && !clean.starts_with('!') && wildcard_match(clean, pkg_name)
        })
    }

    pub fn is_trusted_build(&self, pkg_name: &str, pkg_json: &PackageJson) -> bool {
        if self.never_built_dependencies.iter().any(|x| x == pkg_name) {
            return false;
        }
        self.only_built_dependencies.iter().any(|x| x == pkg_name)
            || pkg_json.trusted_dependencies.iter().any(|x| x == pkg_name)
    }

    pub fn patch_for<'a>(
        &'a self,
        pkg_json: &'a PackageJson,
        exact_key: &str,
        pkg_key: &str,
        pkg_name: &str,
    ) -> Option<&'a str> {
        pkg_json
            .patched_dependencies
            .get(exact_key)
            .or_else(|| pkg_json.patched_dependencies.get(pkg_key))
            .or_else(|| pkg_json.patched_dependencies.get(pkg_name))
            .or_else(|| self.patched_dependencies.get(exact_key))
            .or_else(|| self.patched_dependencies.get(pkg_key))
            .or_else(|| self.patched_dependencies.get(pkg_name))
            .map(String::as_str)
    }
}

pub fn init_workspace_yaml(
    root: &Path,
    pkg_json: Option<&PackageJson>,
    force: bool,
) -> Result<PathBuf> {
    let target = root.join("sage-workspace.yaml");
    if target.exists() && !force {
        anyhow::bail!("sage-workspace.yaml already exists in {}", root.display());
    }
    let content = SageWorkspaceConfig::default_template(pkg_json);
    fs::write(&target, &content)
        .with_context(|| format!("Failed to write {}", target.display()))?;
    println!("{} Created sage-workspace.yaml", "sage".green().bold());
    Ok(target)
}

pub fn print_workspace_config(root: &Path, pkg_json: Option<&PackageJson>) {
    let cfg = SageWorkspaceConfig::load(root);
    if cfg.exists {
        println!(
            "{} {} (active on disk)",
            "sage".green().bold(),
            cfg.filename.cyan()
        );
        if let Ok(raw) = fs::read_to_string(root.join(&cfg.filename)) {
            print!("{}", raw);
            if !raw.ends_with('\n') {
                println!();
            }
            return;
        }
    } else {
        println!(
            "{} sage-workspace.yaml (template — run {} to write)",
            "sage".yellow().bold(),
            "sage workspace init".cyan()
        );
        print!("{}", SageWorkspaceConfig::default_template(pkg_json));
    }
}

fn strip_yaml_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        let ch = bytes[i];
        if ch == b'\'' && !in_double {
            in_single = !in_single;
        } else if ch == b'"' && !in_single {
            in_double = !in_double;
        } else if ch == b'#'
            && !in_single
            && !in_double
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return &line[..i];
        }
    }
    line
}

fn strip_yaml_quotes(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].replace("''", "'");
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        return t[1..t.len() - 1].to_string();
    }
    t.to_string()
}

fn parse_yaml_key_value_raw(trimmed: &str) -> Option<(String, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = trimmed.as_bytes();
    for i in 0..bytes.len() {
        let ch = bytes[i];
        if ch == b'\'' && !in_double {
            in_single = !in_single;
        } else if ch == b'"' && !in_single {
            in_double = !in_double;
        } else if ch == b':' && !in_single && !in_double && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
            let key = strip_yaml_quotes(&trimmed[..i]);
            let val = trimmed[i + 1..].trim();
            return Some((key, val));
        }
    }
    None
}

fn split_yaml_top_level(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in inner.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
        } else if ch == ',' && !in_single && !in_double {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_string());
    }
    parts
}

fn is_valid_anchor_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn parse_yaml_alias(raw_val: &str) -> Option<String> {
    let t = raw_val.trim();
    let rest = t.strip_prefix('*')?;
    if is_valid_anchor_ident(rest) {
        Some(rest.to_string())
    } else {
        None
    }
}

fn extract_yaml_anchor(
    raw_val: &str,
    scalar_anchors: &mut std::collections::HashMap<String, String>,
) -> (Option<String>, String) {
    let t = raw_val.trim();
    if let Some(after_amp) = t.strip_prefix('&') {
        let mut split_idx = after_amp.len();
        for (idx, ch) in after_amp.char_indices() {
            if ch.is_whitespace() {
                split_idx = idx;
                break;
            }
        }
        let anchor = &after_amp[..split_idx];
        if is_valid_anchor_ident(anchor) {
            let rest = strip_yaml_quotes(after_amp[split_idx..].trim());
            if !rest.is_empty() && !rest.starts_with('[') && !rest.starts_with('{') {
                scalar_anchors.insert(anchor.to_string(), rest.clone());
            }
            return (Some(anchor.to_string()), rest);
        }
    }
    if let Some(alias) = parse_yaml_alias(t) {
        return (
            None,
            scalar_anchors.get(&alias).cloned().unwrap_or_default(),
        );
    }
    (None, strip_yaml_quotes(t))
}

fn parse_inline_list(val: &str) -> Option<Vec<String>> {
    let t = val.trim();
    if t.starts_with('[') && t.ends_with(']') {
        let inner = t[1..t.len() - 1].trim();
        if inner.is_empty() {
            return Some(Vec::new());
        }
        let items = split_yaml_top_level(inner)
            .into_iter()
            .map(|s| strip_yaml_quotes(&s))
            .filter(|s| !s.is_empty())
            .collect();
        Some(items)
    } else {
        None
    }
}

fn parse_flow_map(val: &str) -> Option<Vec<(String, String)>> {
    let t = val.trim();
    if t.starts_with('{') && t.ends_with('}') {
        let inner = t[1..t.len() - 1].trim();
        if inner.is_empty() {
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        for part in split_yaml_top_level(inner) {
            if let Some((k, v)) = parse_yaml_key_value_raw(&part) {
                if !k.is_empty() {
                    out.push((k, v.to_string()));
                }
            }
        }
        Some(out)
    } else {
        None
    }
}

fn format_yaml_scalar(val: &str) -> String {
    let needs_quotes = val.is_empty()
        || val.starts_with('-')
        || val.starts_with(' ')
        || val.ends_with(' ')
        || val.chars().any(|c| {
            matches!(
                c,
                ':' | '#' | '{' | '}' | '[' | ']' | ',' | '&' | '*' | '!' | '|' | '>' | '\''
                    | '"' | '%' | '@' | '`' | '?'
            )
        });
    if needs_quotes {
        format!("'{}'", val.replace('\'', "''"))
    } else {
        val.to_string()
    }
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.trim().chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == txt[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }

    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_roundtrips_sage_workspace_yaml() {
        let raw = r#"
packages:
  - 'packages/*'
  - 'apps/*'
  - '!**/test/**'

catalog:
  zod: '^3.23.8'

catalogs:
  react19:
    react: '^19.0.0'
    'react-dom': '^19.0.0'

onlyBuiltDependencies:
  - esbuild
  - sharp

neverBuiltDependencies:
  - evil-postinstall

overrides:
  semver: '^7.6.3'

patchedDependencies:
  'chalk@5.3.0': 'patches/chalk@5.3.0.patch'

shamefullyHoist: true
publicHoistPattern:
  - '*eslint*'
linkWorkspacePackages: true
saveWorkspaceProtocol: strict
autoInstallPeers: true
strictPeerDependencies: true
minimumReleaseAge: 1440
"#;
        let cfg = SageWorkspaceConfig::parse(raw);
        assert_eq!(cfg.packages, vec!["packages/*", "apps/*", "!**/test/**"]);
        assert_eq!(cfg.catalog.get("zod").map(String::as_str), Some("^3.23.8"));
        assert_eq!(
            cfg.catalogs.get("react19").and_then(|c| c.get("react")).map(String::as_str),
            Some("^19.0.0")
        );
        assert_eq!(cfg.only_built_dependencies, vec!["esbuild", "sharp"]);
        assert_eq!(cfg.never_built_dependencies, vec!["evil-postinstall"]);
        assert_eq!(cfg.overrides.get("semver").map(String::as_str), Some("^7.6.3"));
        assert_eq!(
            cfg.patched_dependencies.get("chalk@5.3.0").map(String::as_str),
            Some("patches/chalk@5.3.0.patch")
        );
        assert!(cfg.shamefully_hoist);
        assert!(cfg.strict_peer_dependencies);
        assert_eq!(cfg.save_workspace_protocol, "strict");
        assert_eq!(cfg.minimum_release_age, 1440);
        assert!(cfg.should_public_hoist("eslint-plugin-react"));

        let yaml_out = cfg.to_yaml();
        let reparsed = SageWorkspaceConfig::parse(&yaml_out);
        assert_eq!(reparsed.packages, cfg.packages);
        assert_eq!(reparsed.catalog, cfg.catalog);
        assert_eq!(reparsed.catalogs, cfg.catalogs);
        assert_eq!(reparsed.only_built_dependencies, cfg.only_built_dependencies);
        assert_eq!(reparsed.never_built_dependencies, cfg.never_built_dependencies);
        assert_eq!(reparsed.overrides, cfg.overrides);
        assert_eq!(reparsed.patched_dependencies, cfg.patched_dependencies);
        assert_eq!(reparsed.minimum_release_age, cfg.minimum_release_age);
    }

    #[test]
    fn parses_yaml_anchors_aliases_flow_and_block_scalars() {
        let raw = r#"---
defaults: &shared_policy
  strictPeerDependencies: true
  autoInstallPeers: false
  minimumReleaseAge: 1440
  saveWorkspaceProtocol: strict

packages: ['packages/*', 'apps/*']
onlyBuiltDependencies: &trusted [esbuild, 'sharp']
publicHoistPattern: *trusted

catalog: &base_cat
  zod: &zod_ver '^3.24.1'
  chalk: '^5.3.0'

catalogs:
  react19: { react: '^19.0.0', 'react-dom': '^19.0.0' }
  copied:
    <<: *base_cat
    tsup: '^8.3.0'

overrides:
  zod: *zod_ver
  semver: >-
    >=7.6.3
    <8.0.0
<<: *shared_policy
...
"#;
        let cfg = SageWorkspaceConfig::parse(raw);
        assert!(cfg.strict_peer_dependencies);
        assert!(!cfg.auto_install_peers);
        assert_eq!(cfg.minimum_release_age, 1440);
        assert_eq!(cfg.save_workspace_protocol, "strict");
        assert_eq!(cfg.packages, vec!["packages/*", "apps/*"]);
        assert_eq!(cfg.only_built_dependencies, vec!["esbuild", "sharp"]);
        assert_eq!(cfg.public_hoist_pattern, vec!["esbuild", "sharp"]);
        assert_eq!(cfg.catalog.get("zod").map(String::as_str), Some("^3.24.1"));
        assert_eq!(
            cfg.catalogs
                .get("react19")
                .and_then(|c| c.get("react-dom"))
                .map(String::as_str),
            Some("^19.0.0")
        );
        assert_eq!(
            cfg.catalogs
                .get("copied")
                .and_then(|c| c.get("chalk"))
                .map(String::as_str),
            Some("^5.3.0")
        );
        assert_eq!(
            cfg.overrides.get("zod").map(String::as_str),
            Some("^3.24.1")
        );
        assert_eq!(
            cfg.overrides.get("semver").map(String::as_str),
            Some(">=7.6.3 <8.0.0")
        );
    }

    #[test]
    fn enforces_build_trust_and_wildcard_hoist() {
        let mut cfg = SageWorkspaceConfig::default();
        cfg.only_built_dependencies = vec!["esbuild".to_string(), "sharp".to_string()];
        cfg.never_built_dependencies = vec!["sharp".to_string()];
        cfg.public_hoist_pattern = vec!["*eslint*".to_string(), "@types/*".to_string()];

        let pkg = PackageJson {
            trusted_dependencies: vec!["sharp".to_string(), "prisma".to_string()],
            ..Default::default()
        };

        assert!(cfg.is_trusted_build("esbuild", &pkg));
        assert!(cfg.is_trusted_build("prisma", &pkg));
        assert!(!cfg.is_trusted_build("sharp", &pkg));
        assert!(!cfg.is_trusted_build("unknown", &pkg));
        assert!(cfg.should_public_hoist("@typescript-eslint/parser"));
        assert!(cfg.should_public_hoist("@types/node"));
        assert!(!cfg.should_public_hoist("lodash"));
    }
}

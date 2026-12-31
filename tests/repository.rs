// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the repository promises beyond its code: every source file names its author and its
//! license, and the fuzz targets and the comparison, Cargo workspaces of their own, follow the same
//! rules as the crate.

use std::fs;
use std::path::{Path, PathBuf};

/// The first two lines of every source file.
const SOURCE_HEADER: &str = "\
// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later
";

/// Where the sources are; what a build writes is elsewhere.
const SOURCE_DIRECTORIES: [&str; 6] = [
    "src",
    "tests",
    "benches",
    "fuzz/fuzz_targets",
    "comparison/src",
    "comparison/tests",
];

/// The workspaces beside the crate: they are built apart, for what they need is heavy.
const OTHER_WORKSPACES: [&str; 2] = ["fuzz", "comparison"];

fn crate_path(relative_path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative_path)
}

fn crate_file(relative_path: &str) -> String {
    fs::read_to_string(crate_path(relative_path)).unwrap()
}

/// Every `.rs` file under `directory`, however deep; none when it does not exist.
fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !directory.exists() {
        return files;
    }
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The lines of one `[section]` of a TOML file, comments and blank lines left out.
fn toml_section_lines(toml_text: &str, section_header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut is_inside_section = false;
    for line in toml_text.lines() {
        let trimmed = line.trim();
        let is_section_header = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_section_header {
            is_inside_section = trimmed == section_header;
            continue;
        }
        let is_meaningful = !trimmed.is_empty() && !trimmed.starts_with('#');
        if is_inside_section && is_meaningful {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}
/// A library that asks for one exact version of another stops whoever needs a later one.
#[test]
fn derived_no_dependency_is_held_at_one_version() {
    let manifest = crate_file("Cargo.toml");
    for dependency in toml_section_lines(&manifest, "[dependencies]") {
        assert!(!dependency.contains("\"="), "{dependency}");
    }
}

#[test]
fn derived_every_source_file_names_its_author_and_its_license() {
    let mut file_count = 0;
    for directory in SOURCE_DIRECTORIES {
        for path in rust_files_under(&crate_path(directory)) {
            let source = fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
            file_count += 1;
        }
    }
    assert_ne!(file_count, 0);
}

#[test]
fn derived_every_workspace_is_under_the_lints_of_the_crate() {
    let crate_manifest = crate_file("Cargo.toml");
    for section_header in ["[lints.rust]", "[lints.clippy]"] {
        let crate_lints = toml_section_lines(&crate_manifest, section_header);
        assert_ne!(crate_lints.len(), 0, "{section_header}");
        for workspace in OTHER_WORKSPACES {
            let manifest = crate_file(&format!("{workspace}/Cargo.toml"));
            let lints = toml_section_lines(&manifest, section_header);
            assert_eq!(lints, crate_lints, "{section_header} of {workspace}");
        }
    }
}

/// `cargo deny check` runs in every workspace, each with the policy beside its manifest.
#[test]
fn derived_every_workspace_has_the_dependency_policy_of_the_crate() {
    let crate_policy = crate_file("deny.toml");
    // What one of them meets twice is allowed there only: the rules are compared.
    let denials = |policy: &str| {
        let mut lines = toml_section_lines(policy, "[bans]");
        lines.retain(|line| line.ends_with("\"deny\""));
        lines
    };
    assert_ne!(denials(&crate_policy).len(), 0);
    for workspace in OTHER_WORKSPACES {
        let policy = crate_file(&format!("{workspace}/deny.toml"));
        for section_header in ["[graph]", "[advisories]", "[sources]"] {
            let crate_rules = toml_section_lines(&crate_policy, section_header);
            assert_ne!(crate_rules.len(), 0, "{section_header}");
            let rules = toml_section_lines(&policy, section_header);
            assert_eq!(rules, crate_rules, "{section_header} of {workspace}");
        }
        assert_eq!(denials(&policy), denials(&crate_policy), "{workspace}");
    }
}

/// The README gives a figure only once it is measured: a line that promises one later is refused.
#[test]
fn derived_the_readme_promises_no_figure_it_lacks() {
    assert!(!crate_file("README.md").contains("to be measured"));
}

/// A target its manifest does not declare is never built, and nothing says so.
#[test]
fn derived_every_fuzz_target_is_declared() {
    let manifest = crate_file("fuzz/Cargo.toml");
    let targets = rust_files_under(&crate_path("fuzz/fuzz_targets"));
    assert_ne!(targets.len(), 0);
    for target in targets {
        let file_name = target.file_name().unwrap().to_str().unwrap();
        let declaration = format!("path = \"fuzz_targets/{file_name}\"");
        assert!(manifest.contains(&declaration), "{file_name}");
    }
}

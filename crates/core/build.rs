//! Bakes version + commit provenance into the binary at compile time.
//!
//! Resolution order: CI-injected `CLOUDTRAIL_RS_VERSION`/`CLOUDTRAIL_RS_GIT_SHA`
//! (GitHub's checkout is shallow and tag-less, so `git describe` cannot be
//! trusted in CI), then local git, then the crate semver.
//!
//! No build timestamp is captured, so a commit builds reproducibly.

use std::process::Command;

/// Runs a git subcommand, returning trimmed stdout only on success.
fn run_git(args: &[&str]) -> Option<String> {
    // Git sets these for hooks; they would replace the repository found from the directory.
    let out = Command::new("git")
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Non-empty env var, or `None`.
fn env_opt(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

fn main() {
    // Unpacked inside another repository, git would describe that one.
    let own_repo = run_git(&["rev-parse", "--show-cdup"]).as_deref() == Some("../../");
    let git = |args: &[&str]| own_repo.then(|| run_git(args)).flatten();

    let version = env_opt("CLOUDTRAIL_RS_VERSION")
        .or_else(|| git(&["describe", "--tags", "--always", "--dirty"]))
        .unwrap_or_else(|| {
            format!(
                "v{}",
                std::env::var("CARGO_PKG_VERSION").unwrap_or_default()
            )
        });

    // Normalize to a 12-char short SHA — `github.sha` is the full 40 chars,
    // `git rev-parse --short=12` already 12.
    let sha: String = env_opt("CLOUDTRAIL_RS_GIT_SHA")
        .or_else(|| git(&["rev-parse", "--short=12", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_string())
        .chars()
        .take(12)
        .collect();

    println!("cargo:rustc-env=CLOUDTRAIL_RS_BUILD_VERSION={version}");
    println!("cargo:rustc-env=CLOUDTRAIL_RS_BUILD_GIT_SHA={sha}");
    println!("cargo:rustc-env=CLOUDTRAIL_RS_BUILD_LONG={version} ({sha})");

    println!("cargo:rerun-if-env-changed=CLOUDTRAIL_RS_VERSION");
    println!("cargo:rerun-if-env-changed=CLOUDTRAIL_RS_GIT_SHA");
    // A commit or tag changes a ref, not HEAD; cargo reruns every time for a missing path.
    for name in ["HEAD", "packed-refs", "refs/heads", "refs/tags", "reftable"] {
        if let Some(path) = git(&["rev-parse", "--git-path", name])
            && std::path::Path::new(&path).exists()
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    // An edit in any crate or the workspace manifest makes the tree dirty.
    if own_repo {
        println!("cargo:rerun-if-changed=..");
        println!("cargo:rerun-if-changed=../../Cargo.toml");
        println!("cargo:rerun-if-changed=../../Cargo.lock");
    }
}

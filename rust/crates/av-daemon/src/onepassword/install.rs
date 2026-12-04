//! Where a machine-wide `op` is installed, and how to install one when there
//! is none, for `GET /v1/sources` to offer when a source is set up. No JS
//! source: new with 1Password sources (docs/design/1password-source.md).
//!
//! Only these fixed places are looked at, never `PATH`, which the owner's
//! account (and so an agent) can change; and what is found still has to
//! pass the trust check, now and before every run.

use std::path::PathBuf;

use serde_json::{json, Value};

use super::TrustCheck;

/// 1Password's page on installing the CLI.
pub const INSTALL_URL: &str = "https://www.1password.dev/cli/get-started";

/// Where 1Password's own installers put `op` for the whole machine, in the
/// order looked at.
pub fn standard_places() -> Vec<PathBuf> {
    if cfg!(windows) {
        let mut places = Vec::new();
        for var in ["ProgramFiles", "ProgramW6432"] {
            if let Some(dir) = std::env::var_os(var) {
                let dir = PathBuf::from(dir);
                // The manual install, then winget's machine-wide link.
                places.push(dir.join("1Password CLI").join("op.exe"));
                places.push(dir.join("WinGet").join("Links").join("op.exe"));
            }
        }
        places
    } else {
        // 1Password's apt, dnf and apk packages, then its macOS package and
        // the manual install.
        vec![
            PathBuf::from("/usr/bin/op"),
            PathBuf::from("/usr/local/bin/op"),
        ]
    }
}

/// What [`find_in`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The first place that is there and passes the check, as listed: a
    /// link in it is followed, and checked, again on every run.
    Op(PathBuf),
    /// None passes; why the first one there was refused.
    Refused(String),
    /// None is there.
    Missing,
}

/// The first of `places` that is there and passes `check`.
pub fn find_in(places: &[PathBuf], check: TrustCheck) -> Found {
    let mut refused = None;
    for place in places.iter().filter(|p| p.exists()) {
        match check(place) {
            Ok(_) => return Found::Op(place.clone()),
            Err(why) => {
                refused.get_or_insert(why);
            }
        }
    }
    refused.map_or(Found::Missing, Found::Refused)
}

/// How to put `op` in one of [`standard_places`] on this system: a
/// sentence, the command when one command does it, and 1Password's page.
pub fn install_help() -> Value {
    let (how, command) = if cfg!(windows) {
        (
            "Install it for the whole machine, from an elevated PowerShell:",
            Some("winget install AgileBits.1Password.CLI --scope machine"),
        )
    } else if cfg!(target_os = "macos") {
        (
            "Install it with 1Password's op.pkg, which puts op in /usr/local/bin.",
            None,
        )
    } else {
        (
            "Install the 1password-cli package from 1Password's apt, dnf or apk repository, which puts op at /usr/bin/op.",
            None,
        )
    };
    json!({"how": how, "command": command, "url": INSTALL_URL})
}

/// [`install_help`] as one line, for a hint.
pub fn install_line() -> String {
    let help = install_help();
    let text = |k: &str| help[k].as_str().unwrap_or_default().to_string();
    let command = text("command");
    if command.is_empty() {
        format!("{} See {INSTALL_URL}.", text("how"))
    } else {
        format!("{} {command} (see {INSTALL_URL}).", text("how"))
    }
}

/// What `GET /v1/sources` says about `op`: `path` when one was found,
/// `problem` when one is there but refused, and how to install it.
pub fn op_setup(found: Found) -> Value {
    let (path, problem) = match found {
        Found::Op(p) => (Some(super::trust::shown(&p)), None),
        Found::Refused(why) => (None, Some(why)),
        Found::Missing => (None, None),
    };
    json!({"path": path, "problem": problem, "install": install_help()})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn pass_ok(p: &Path) -> Result<PathBuf, String> {
        if p.to_string_lossy().contains("bad") {
            Err(format!("refusing to run {}", p.display()))
        } else {
            Ok(p.to_path_buf())
        }
    }

    #[test]
    fn the_first_place_that_passes_is_found_and_a_refusal_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad-op");
        let good = dir.path().join("op");
        let gone = dir.path().join("gone");
        std::fs::write(&bad, b"").unwrap();
        assert_eq!(
            find_in(std::slice::from_ref(&gone), pass_ok),
            Found::Missing
        );
        assert_eq!(find_in(&[], pass_ok), Found::Missing);
        assert_eq!(
            find_in(&[gone.clone(), bad.clone()], pass_ok),
            Found::Refused(format!("refusing to run {}", bad.display()))
        );
        std::fs::write(&good, b"").unwrap();
        // A refused place is passed over for one that passes, in either order.
        assert_eq!(
            find_in(&[bad.clone(), good.clone()], pass_ok),
            Found::Op(good.clone())
        );
        assert_eq!(
            find_in(&[gone, good.clone(), bad], pass_ok),
            Found::Op(good)
        );
    }

    #[test]
    fn the_places_are_absolute_and_never_from_path() {
        let places = standard_places();
        assert!(!places.is_empty());
        assert!(places.iter().all(|p| p.is_absolute()));
        let help = install_help();
        assert_eq!(help["url"], INSTALL_URL);
        assert!(!help["how"].as_str().unwrap().is_empty());
        assert!(install_line().contains(INSTALL_URL));
    }

    #[test]
    fn the_setup_names_the_path_only_when_it_passes() {
        let found = op_setup(Found::Op(PathBuf::from("/usr/bin/op")));
        assert_eq!(found["path"], "/usr/bin/op");
        assert!(found["problem"].is_null());
        let refused = op_setup(Found::Refused(
            "refusing to run /usr/local/bin/op: x".into(),
        ));
        assert!(refused["path"].is_null());
        assert_eq!(refused["problem"], "refusing to run /usr/local/bin/op: x");
        let missing = op_setup(Found::Missing);
        assert!(missing["path"].is_null() && missing["problem"].is_null());
        assert_eq!(missing["install"]["url"], INSTALL_URL);
    }
}

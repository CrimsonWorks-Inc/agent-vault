//! `companion install | upgrade | open` and `browser install | upgrade |
//! open`: the macOS apps from the release this CLI belongs to, the companion
//! and ioLite Browser. New in the port; no JS source.
//!
//! An app comes from this CLI's own GitHub release (the same version, so the
//! app and the CLI it runs with agree), fetched with the system's curl,
//! checked against the release's `SHA256SUMS` (and, when the GitHub CLI is
//! installed, against the build provenance GitHub recorded for it), then
//! copied out of the `.dmg` and checked again: its bundle id, the release it
//! says it belongs to and its code signature. Only then does it replace an
//! installed copy, in one rename, so a failure part way leaves the old app as
//! it was.
//!
//! Gatekeeper checks an app the first time it opens only if a browser (or
//! another app that marks its downloads) put the quarantine mark on it.
//! curl does not, so a copy installed here opens without macOS's "cannot
//! be checked" dialog. The checksum and the provenance are what vouch for
//! it instead, as they do for the CLI's own archive in `install.sh`.
//!
//! The two apps differ where a [`Product`] says: the browser's own version is
//! Chromium's, so the release it belongs to is a key of its own
//! (`AgentVaultRelease`); it is built for Apple Silicon only; and an upgrade
//! never quits it, since it holds the user's tabs.

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use av_core::errors::Exit;

use crate::{CliError, Context, Outcome};

/// One of the apps a release carries, and what sets it apart.
#[derive(Debug)]
pub struct Product {
    /// The header an install prints above its steps, with the version.
    pub title: &'static str,
    /// What a message calls it: "companion" ("installed companion 0.7.0").
    pub what: &'static str,
    /// What "is not installed" says: "the companion app".
    pub the_app: &'static str,
    /// The command group: `agent-vault <command> install`.
    pub command: &'static str,
    /// The app bundle's name, in `/Applications` or `~/Applications`.
    pub app: &'static str,
    /// The app's bundle id.
    pub bundle_id: &'static str,
    /// The release's `.dmg` is `<dmg_prefix>-<version>.dmg`.
    pub dmg_prefix: &'static str,
    /// The `Info.plist` key that holds the release the app belongs to.
    pub release_key: &'static str,
    /// The executable a running copy is found by, under `Contents/MacOS`;
    /// `None`: any process running from inside the bundle.
    pub executable: Option<&'static str>,
    /// The largest `.dmg` this app's could be; anything bigger is not it.
    pub max_dmg: u64,
    /// Whether an upgrade may quit a running copy (and reopen it). If not,
    /// it asks the user to quit it first.
    pub quit_to_replace: bool,
    /// Built for Apple Silicon only.
    pub apple_silicon_only: bool,
    /// What to suggest where the app cannot run (not macOS).
    pub elsewhere: Option<&'static str>,
}

/// The companion: `desktop/`, built by the release workflow's `companion` job.
pub static COMPANION: Product = Product {
    title: "agent-vault companion",
    what: "companion",
    the_app: "the companion app",
    command: "companion",
    app: "agent-vault companion.app",
    bundle_id: "com.iolitelabs.agentvault.companion",
    dmg_prefix: "agent-vault-companion",
    release_key: "CFBundleShortVersionString",
    executable: Some("agent-vault-companion"),
    // A few megabytes.
    max_dmg: 256 * 1024 * 1024,
    quit_to_replace: true,
    apple_silicon_only: false,
    elsewhere: Some("agent-vault ui   (the web UI does the same things)"),
};

/// ioLite Browser: CrimsonWorks-Inc/iolite_browser, built by the release
/// workflow's `browser` job from the commits `packaging/browser/sources.json`
/// pins. Its `CFBundleShortVersionString` is Chromium's.
pub static BROWSER: Product = Product {
    title: "ioLite Browser",
    what: "ioLite Browser",
    the_app: "ioLite Browser",
    command: "browser",
    app: "ioLite Browser.app",
    bundle_id: "com.iolitelabs.agentvault.browser",
    dmg_prefix: "iolite-browser",
    release_key: "AgentVaultRelease",
    // The launcher execs the engine, and the engine starts its helpers,
    // all from inside the bundle.
    executable: None,
    // About 180 MB.
    max_dmg: 768 * 1024 * 1024,
    quit_to_replace: false,
    apple_silicon_only: true,
    elsewhere: None,
};

/// The repository whose releases carry the apps.
const REPO: &str = "CrimsonWorks-Inc/agent-vault";
/// This CLI's version: the apps it installs belong to the same release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// `SHA256SUMS` lists a handful of files.
const MAX_SUMS: u64 = 64 * 1024;

fn fail(message: impl Into<String>) -> CliError {
    CliError {
        message: message.into(),
        exit: Exit::Failure,
        next: None,
        problem: None,
        skew: false,
    }
}

fn fail_next(message: impl Into<String>, exit: Exit, next: impl Into<String>) -> CliError {
    CliError {
        message: message.into(),
        exit,
        next: Some(next.into()),
        problem: None,
        skew: false,
    }
}

/// The `.dmg` a release carries for `version`.
pub(crate) fn dmg_name(p: &Product, version: &str) -> String {
    format!("{}-{version}.dmg", p.dmg_prefix)
}

/// Where a release's file is downloaded from.
pub(crate) fn release_url(version: &str, file: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/v{version}/{file}")
}

/// The digest `SHA256SUMS` lists for exactly `name`: 64 lowercase hex
/// digits on one line. A name listed twice, or a digest of another shape,
/// is no answer at all.
pub(crate) fn listed_digest(sums: &str, name: &str) -> Option<String> {
    let mut found = None;
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let (Some(digest), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if file.strip_prefix('*').unwrap_or(file) != name {
            continue;
        }
        let plain = digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if found.is_some() || !plain {
            return None;
        }
        found = Some(digest.to_string());
    }
    found
}

/// Whether `bytes` are the file `SHA256SUMS` lists as `name`.
pub(crate) fn check_download(bytes: &[u8], sums: &str, name: &str) -> Result<(), CliError> {
    let Some(expected) = listed_digest(sums, name) else {
        return Err(fail(format!(
            "the release's SHA256SUMS does not list {name}; refusing to install"
        )));
    };
    if av_core::canon::sha256(bytes) != expected {
        return Err(fail(format!(
            "checksum mismatch for {name}: refusing to install"
        )));
    }
    Ok(())
}

/// What an app bundle's `Info.plist` says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppInfo {
    /// `CFBundleIdentifier`.
    pub id: String,
    /// The release it belongs to: the product's `release_key`.
    pub version: String,
}

/// Whether the app copied out of the `.dmg` is the product, at `version`.
pub(crate) fn check_app(p: &Product, info: &AppInfo, version: &str) -> Result<(), CliError> {
    if info.id != p.bundle_id {
        return Err(fail(format!(
            "the .dmg holds an app with the id {:?}, not the {}'s; refusing to install",
            info.id, p.what
        )));
    }
    if info.version != version {
        return Err(fail(format!(
            "the .dmg holds {} {}, not {version}; refusing to install",
            p.what, info.version
        )));
    }
    Ok(())
}

/// A dotted version's numbers, or `None` for anything else.
fn numbers(version: &str) -> Option<Vec<u64>> {
    version.split('.').map(|n| n.parse().ok()).collect()
}

/// Whether the installed app is newer than this CLI's.
pub(crate) fn is_newer(installed: &str, ours: &str) -> bool {
    match (numbers(installed), numbers(ours)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// What `install` and `upgrade` do about the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plan {
    /// None is installed: install this CLI's release.
    Install,
    /// This CLI's release is installed, and macOS will open it.
    Keep,
    /// A newer one is installed: never go back a version.
    KeepNewer,
    /// Another version, an unreadable one (a local build of the browser
    /// says no release), or one macOS marked as downloaded (a browser's or
    /// the Homebrew cask's copy, which macOS will not open until it is
    /// notarized): replace it with a checked copy of this CLI's release.
    Replace,
}

/// The plan for an installed app (`installed`, its `version` if readable,
/// whether macOS `marked` it as downloaded) against this CLI's `ours`.
pub(crate) fn plan(installed: bool, version: Option<&str>, marked: bool, ours: &str) -> Plan {
    match version {
        _ if !installed => Plan::Install,
        Some(v) if is_newer(v, ours) => Plan::KeepNewer,
        Some(v) if v == ours && !marked => Plan::Keep,
        _ => Plan::Replace,
    }
}

/// Whether macOS has marked the app as downloaded (`com.apple.quarantine`),
/// so that Gatekeeper checks it, and refuses an app that is not notarized.
fn quarantined(app: &Path) -> bool {
    run_quiet(
        "/usr/bin/xattr",
        &[
            "-p".as_ref(),
            "com.apple.quarantine".as_ref(),
            app.as_os_str(),
        ],
    )
}

/// Where the app can be: the system's Applications folder, then the user's.
pub(crate) fn app_dirs(home: &Path) -> [PathBuf; 2] {
    [PathBuf::from("/Applications"), home.join("Applications")]
}

/// The installed copy: the first of `dirs` that has one.
pub(crate) fn installed_in(p: &Product, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter()
        .map(|d| d.join(p.app))
        .find(|a| a.symlink_metadata().is_ok_and(|m| m.is_dir()))
}

/// Where to put the app: over the installed copy, else in the first of
/// `dirs` this user can write to, else the last (the user's own folder,
/// made if it is missing).
pub(crate) fn destination(
    p: &Product,
    dirs: &[PathBuf],
    existing: Option<&Path>,
    writable: impl Fn(&Path) -> bool,
) -> PathBuf {
    if let Some(app) = existing {
        return app.to_path_buf();
    }
    let dir = dirs
        .iter()
        .find(|d| writable(d))
        .or(dirs.last())
        .cloned()
        .unwrap_or_default();
    dir.join(p.app)
}

/// Whether this user can make a folder in `dir` (a probe, removed again).
fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".agent-vault-probe-{}", std::process::id()));
    match fs::create_dir(&probe) {
        Ok(()) => {
            let _ = fs::remove_dir(&probe);
            true
        }
        Err(_) => false,
    }
}

/// The app's id and the release it belongs to, read from its `Info.plist`
/// by `plutil`.
fn read_info(p: &Product, app: &Path) -> Option<AppInfo> {
    let plist = app.join("Contents/Info.plist");
    let key = |k: &str| {
        let out = Command::new("/usr/bin/plutil")
            .args(["-extract", k, "raw", "-o", "-"])
            .arg(&plist)
            .stderr(Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    Some(AppInfo {
        id: key("CFBundleIdentifier")?,
        version: key(p.release_key)?,
    })
}

fn run_quiet(program: &str, args: &[&OsStr]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The `pgrep -f` pattern for the app running from `app`, and from no other
/// copy: its executable's whole path (or the bundle's, for any process in
/// it), from the start of the command line. (The process name alone is cut
/// to 16 characters.)
pub(crate) fn running_pattern(p: &Product, app: &Path) -> String {
    let mut pattern = String::from("^");
    for c in app.to_string_lossy().chars() {
        if r"\.^$|?*+()[]{}".contains(c) {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    match p.executable {
        Some(exe) => pattern.push_str(&format!("/Contents/MacOS/{exe}( |$)")),
        None => pattern.push_str("/Contents/"),
    }
    pattern
}

/// Run `pgrep` or `pkill` over this user's copy of the app running from `app`.
fn run_matching(p: &Product, program: &str, signal: Option<&str>, app: &Path) -> bool {
    let mut args: Vec<String> = signal.map(String::from).into_iter().collect();
    if let Some(uid) = crate::own_uid() {
        args.extend(["-U".into(), uid.to_string()]);
    }
    args.extend(["-f".into(), running_pattern(p, app)]);
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    run_quiet(program, &args)
}

/// The app is running from `app`.
fn running(p: &Product, app: &Path) -> bool {
    run_matching(p, "/usr/bin/pgrep", None, app)
}

/// Ask the app running from `app` to quit (the companion quits cleanly on
/// SIGTERM, taking its `watch` and `ui` processes with it), and wait for it.
fn stop_running(p: &Product, app: &Path) -> bool {
    run_matching(p, "/usr/bin/pkill", Some("-TERM"), app);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if !running(p, app) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// The refusal when the app is open and may not be quit for it.
fn quit_it_first(p: &Product, app: &Path) -> CliError {
    fail_next(
        format!(
            "{} is open from {}; it is not replaced while it runs",
            p.what,
            app.display()
        ),
        Exit::Failure,
        format!("quit {}, then run this again", p.what),
    )
}

fn open_app(app: &Path) -> Result<(), CliError> {
    if run_quiet("/usr/bin/open", &[app.as_os_str()]) {
        Ok(())
    } else {
        Err(fail(format!("macOS could not open {}", app.display())))
    }
}

/// A folder of this process's own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, CliError> {
        let base = std::env::temp_dir();
        for n in 0..32u32 {
            let path = base.join(format!("agent-vault-app-{}-{n}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(fail(format!("could not make a temporary folder: {e}"))),
            }
        }
        Err(fail("could not make a temporary folder"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The `.dmg`, attached read-only at a mount point of ours; detached when
/// dropped.
struct Mounted(PathBuf);

impl Mounted {
    fn attach(dmg: &Path, at: &Path) -> Result<Self, CliError> {
        fs::create_dir(at).map_err(|e| fail(format!("could not make a mount point: {e}")))?;
        let ok = run_quiet(
            "/usr/bin/hdiutil",
            &[
                "attach".as_ref(),
                "-nobrowse".as_ref(),
                "-readonly".as_ref(),
                "-noautoopen".as_ref(),
                "-quiet".as_ref(),
                "-mountpoint".as_ref(),
                at.as_os_str(),
                dmg.as_os_str(),
            ],
        );
        if ok {
            Ok(Self(at.to_path_buf()))
        } else {
            Err(fail(
                "macOS could not open the .dmg (hdiutil attach failed)",
            ))
        }
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let at = self.0.as_os_str();
        if !run_quiet(
            "/usr/bin/hdiutil",
            &["detach".as_ref(), "-quiet".as_ref(), at],
        ) {
            run_quiet(
                "/usr/bin/hdiutil",
                &["detach".as_ref(), "-force".as_ref(), "-quiet".as_ref(), at],
            );
        }
    }
}

/// A copy of the app beside its destination, removed if it is never moved
/// into place.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        if self.0.symlink_metadata().is_ok() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn sibling(p: &Product, dest: &Path, tag: &str) -> PathBuf {
    dest.with_file_name(format!(".{}.{tag}-{}", p.app, std::process::id()))
}

/// Put `staged` at `dest` in one rename, moving an installed copy aside
/// first and back if the rename fails.
fn swap_in(p: &Product, staged: &Path, dest: &Path) -> std::io::Result<()> {
    if dest.symlink_metadata().is_err() {
        return fs::rename(staged, dest);
    }
    let old = sibling(p, dest, "old");
    fs::rename(dest, &old)?;
    if let Err(e) = fs::rename(staged, dest) {
        let _ = fs::rename(&old, dest);
        return Err(e);
    }
    let _ = fs::remove_dir_all(&old);
    Ok(())
}

/// Download one file of the release with the system's curl: HTTPS only,
/// redirects included, and no `~/.curlrc` (`-q`).
fn fetch(url: &str, to: &Path, max: u64) -> bool {
    let max = max.to_string();
    run_quiet(
        "/usr/bin/curl",
        &[
            "-q".as_ref(),
            "-fsSL".as_ref(),
            "--proto".as_ref(),
            "=https".as_ref(),
            "--proto-redir".as_ref(),
            "=https".as_ref(),
            "--tlsv1.2".as_ref(),
            "--max-filesize".as_ref(),
            max.as_ref(),
            "-o".as_ref(),
            to.as_os_str(),
            url.as_ref(),
        ],
    )
}

fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, CliError> {
    let file = fs::File::open(path)
        .map_err(|e| fail(format!("could not read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(format!("could not read {}: {e}", path.display())))?;
    if bytes.len() as u64 > max {
        return Err(fail(format!("{} is too large", path.display())));
    }
    Ok(bytes)
}

/// What `gh attestation verify` said about the `.dmg`: `None` when the
/// GitHub CLI is not installed.
fn provenance(dmg: &Path) -> Option<bool> {
    match Command::new("gh")
        .args(["attestation", "verify"])
        .arg(dmg)
        .args(["--repo", REPO])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) => Some(s.success()),
        Err(_) => None,
    }
}

/// Whether this Mac has an Apple Silicon processor, even when this CLI is
/// the Intel build running under Rosetta.
fn apple_silicon() -> bool {
    if cfg!(target_arch = "aarch64") {
        return true;
    }
    Command::new("/usr/sbin/sysctl")
        .args(["-n", "hw.optional.arm64"])
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
}

/// Where the product can run: macOS, and Apple Silicon for the browser.
fn can_run_here(p: &Product) -> Result<(), CliError> {
    if !cfg!(target_os = "macos") {
        let message = format!("{} is for macOS", p.the_app);
        return Err(match p.elsewhere {
            Some(next) => fail_next(message, Exit::Usage, next),
            None => CliError {
                exit: Exit::Usage,
                ..fail(message)
            },
        });
    }
    if p.apple_silicon_only && !apple_silicon() {
        return Err(CliError {
            exit: Exit::Usage,
            ..fail(format!(
                "{} is built for Apple Silicon Macs only",
                p.the_app
            ))
        });
    }
    Ok(())
}

/// Download this CLI's release of the app and install it at `dest`.
/// Returns whether a running copy was stopped for it.
fn install_at(p: &Product, dest: &Path, say: &dyn Fn(&str)) -> Result<bool, CliError> {
    let name = dmg_name(p, VERSION);
    let scratch = Scratch::new()?;
    let dmg = scratch.0.join(&name);
    let sums = scratch.0.join("SHA256SUMS");
    say(&format!("  downloading {}", release_url(VERSION, &name)));
    if !fetch(&release_url(VERSION, &name), &dmg, p.max_dmg) {
        return Err(fail_next(
            format!(
                "could not download {name}: release v{VERSION} has no {}, or GitHub could not be reached",
                p.the_app
            ),
            Exit::Failure,
            format!("https://github.com/{REPO}/releases/tag/v{VERSION}"),
        ));
    }
    if !fetch(&release_url(VERSION, "SHA256SUMS"), &sums, MAX_SUMS) {
        return Err(fail(format!(
            "could not download release v{VERSION}'s SHA256SUMS"
        )));
    }
    let sums_text = String::from_utf8_lossy(&read_capped(&sums, MAX_SUMS)?).into_owned();
    install_from(p, &dmg, &sums_text, dest, say, &provenance)
}

/// Check a downloaded `.dmg` and install its app at `dest`, replacing what
/// is there only once every check has passed: the checksum, the build
/// provenance (when `gh` can say), and the app's id, release and code
/// signature. Returns whether a running copy was stopped for it.
fn install_from(
    p: &Product,
    dmg: &Path,
    sums_text: &str,
    dest: &Path,
    say: &dyn Fn(&str),
    provenance: &dyn Fn(&Path) -> Option<bool>,
) -> Result<bool, CliError> {
    let name = dmg_name(p, VERSION);
    check_download(&read_capped(dmg, p.max_dmg)?, sums_text, &name)?;
    say("  checksum ok");
    let built_here = provenance(dmg);
    if built_here == Some(false) {
        return Err(fail_next(
            format!("gh attestation verify failed for {name}: refusing to install"),
            Exit::Failure,
            "gh auth status   (the check needs gh signed in)",
        ));
    }
    if built_here == Some(true) {
        say(&format!(
            "  build provenance ok (built by {REPO}'s release workflow)"
        ));
    } else {
        say("  (install the GitHub CLI, gh, to also verify where this .dmg was built)");
    }

    let scratch = Scratch::new()?;
    let mounted = Mounted::attach(dmg, &scratch.0.join("mnt"))?;
    let source = mounted.0.join(p.app);
    if !source.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(fail(format!("the .dmg has no {}", p.app)));
    }
    let parent = dest.parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(parent)
        .map_err(|e| fail(format!("could not make {}: {e}", parent.display())))?;
    let staged = Staged(sibling(p, dest, "new"));
    if staged.0.symlink_metadata().is_ok() {
        let _ = fs::remove_dir_all(&staged.0);
    }
    if !run_quiet(
        "/usr/bin/ditto",
        &[source.as_os_str(), staged.0.as_os_str()],
    ) {
        return Err(fail_next(
            format!("could not copy the app into {}", parent.display()),
            Exit::Failure,
            "check that you can write there",
        ));
    }
    drop(mounted);
    let Some(info) = read_info(p, &staged.0) else {
        return Err(fail("the app in the .dmg has no readable Info.plist"));
    };
    check_app(p, &info, VERSION)?;
    if !run_quiet(
        "/usr/bin/codesign",
        &[
            "--verify".as_ref(),
            "--strict".as_ref(),
            staged.0.as_os_str(),
        ],
    ) {
        return Err(fail(
            "the app's code signature does not verify: refusing to install",
        ));
    }
    say("  app checked (id, version, signature)");

    let was_running = running(p, dest);
    if was_running {
        if !p.quit_to_replace {
            return Err(quit_it_first(p, dest));
        }
        say(&format!("  quitting the running {}", p.what));
        if !stop_running(p, dest) {
            return Err(fail_next(
                format!("the running {} did not quit", p.what),
                Exit::Failure,
                "quit it from its menu, then run this again",
            ));
        }
    }
    swap_in(p, &staged.0, dest).map_err(|e| {
        fail_next(
            format!("could not put the app at {}: {e}", dest.display()),
            Exit::Failure,
            "check that you can write there",
        )
    })?;
    Ok(was_running)
}

/// `<command> install` and `<command> upgrade`.
pub fn install(ctx: &Context, p: &Product, upgrade: bool, no_open: bool) -> Outcome {
    can_run_here(p)?;
    let dirs = app_dirs(&crate::home_dir());
    let existing = installed_in(p, &dirs);
    let previous = existing
        .as_deref()
        .and_then(|a| read_info(p, a))
        .map(|i| i.version);
    let say = |line: &str| {
        if !ctx.json {
            println!("{line}");
        }
    };
    if upgrade && existing.is_none() {
        return Err(fail_next(
            format!("{} is not installed", p.the_app),
            Exit::NotFound,
            format!("agent-vault {} install", p.command),
        ));
    }
    let marked = existing.as_deref().is_some_and(quarantined);
    let step = plan(existing.is_some(), previous.as_deref(), marked, VERSION);
    if let (Some(app), Plan::Keep | Plan::KeepNewer) = (&existing, step) {
        let opened = !no_open && open_app(app).is_ok();
        let version = previous.clone().unwrap_or_default();
        let human = if step == Plan::KeepNewer {
            format!(
                "{} {version} is installed at {}, newer than this CLI ({VERSION}); left as it is",
                p.what,
                app.display()
            )
        } else {
            format!("{} {version} is installed at {}", p.what, app.display())
        };
        ctx.out(
            Some(&human),
            &json!({ "app": app, "version": version, "changed": false, "opened": opened }),
        );
        return Ok(0);
    }
    // An app that may not be quit for this is asked about before the
    // download, not after it.
    if let Some(app) = existing.as_deref() {
        if !p.quit_to_replace && running(p, app) {
            return Err(quit_it_first(p, app));
        }
    }
    let dest = destination(p, &dirs, existing.as_deref(), writable);
    say(&format!("{} {VERSION}", p.title));
    if marked && previous.as_deref() == Some(VERSION) {
        say("  the installed copy is marked as downloaded, so macOS would ask about it; replacing it with a checked one");
    }
    let was_running = install_at(p, &dest, &say)?;
    let opened = (!no_open || was_running) && open_app(&dest).is_ok();
    let verb = match previous.as_deref() {
        None if existing.is_none() => "installed",
        Some(VERSION) => "replaced",
        _ => "upgraded",
    };
    let human = format!(
        "{} {} {VERSION} at {}{}",
        ctx.paint("32", verb),
        p.what,
        dest.display(),
        if opened { "; it is open" } else { "" }
    );
    ctx.out(
        Some(&human),
        &json!({
            "app": dest,
            "version": VERSION,
            "previous": previous,
            "changed": true,
            "opened": opened,
        }),
    );
    Ok(0)
}

/// `<command> open`.
pub fn open(ctx: &Context, p: &Product) -> Outcome {
    can_run_here(p)?;
    let Some(app) = installed_in(p, &app_dirs(&crate::home_dir())) else {
        return Err(fail_next(
            format!("{} is not installed", p.the_app),
            Exit::NotFound,
            format!("agent-vault {} install", p.command),
        ));
    };
    open_app(&app)?;
    let version = read_info(p, &app).map(|i| i.version);
    let behind = version
        .as_deref()
        .is_some_and(|v| v != VERSION && !is_newer(v, VERSION));
    let mut human = format!("opened {}", app.display());
    if behind {
        human.push_str(&format!(
            "\n{} it is {} {}; this CLI is {VERSION}: agent-vault {} upgrade",
            ctx.paint("2", "note:"),
            p.what,
            version.as_deref().unwrap_or(""),
            p.command
        ));
    }
    ctx.out(
        Some(&human),
        &json!({ "app": app, "version": version, "opened": true }),
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// hdiutil now and then fails to make or attach an image while other
    /// images are being made and attached, which the tests that install a
    /// real .dmg do in parallel. They take turns.
    #[cfg(target_os = "macos")]
    fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
        static HDIUTIL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        HDIUTIL.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn the_release_names_and_urls_are_this_version() {
        assert_eq!(
            dmg_name(&COMPANION, "0.5.3"),
            "agent-vault-companion-0.5.3.dmg"
        );
        assert_eq!(dmg_name(&BROWSER, "0.8.0"), "iolite-browser-0.8.0.dmg");
        assert_eq!(
            release_url("0.5.3", "SHA256SUMS"),
            "https://github.com/CrimsonWorks-Inc/agent-vault/releases/download/v0.5.3/SHA256SUMS"
        );
    }

    #[test]
    fn sha256sums_gives_the_digest_of_exactly_that_file() {
        let name = "agent-vault-companion-0.5.3.dmg";
        let other = "1".repeat(64);
        let sums =
            format!("{other}  agent-vault-0.5.3-aarch64-apple-darwin.tar.gz\n{DIGEST}  {name}\n");
        assert_eq!(listed_digest(&sums, name).as_deref(), Some(DIGEST));
        // The binary-mode marker sha256sum -b writes.
        assert_eq!(
            listed_digest(&format!("{DIGEST} *{name}\n"), name).as_deref(),
            Some(DIGEST)
        );
        // Another file's line, a prefix or a suffix of the name, is not it.
        assert_eq!(listed_digest(&format!("{DIGEST}  x{name}\n"), name), None);
        assert_eq!(
            listed_digest(&format!("{DIGEST}  {name}.sig\n"), name),
            None
        );
        assert_eq!(
            listed_digest(&format!("{other}  agent-vault-companion-0.5.2.dmg\n"), name),
            None
        );
        // Listed twice, even with the same digest: no answer.
        assert_eq!(
            listed_digest(&format!("{DIGEST}  {name}\n{DIGEST}  {name}\n"), name),
            None
        );
        // A digest of another shape.
        assert_eq!(
            listed_digest(&format!("{}  {name}\n", &DIGEST[1..]), name),
            None
        );
        assert_eq!(
            listed_digest(&format!("{}  {name}\n", DIGEST.to_uppercase()), name),
            None
        );
        assert_eq!(
            listed_digest(&format!("{DIGEST}  {name} extra\n"), name),
            None
        );
    }

    #[test]
    fn a_download_is_installed_only_if_its_checksum_is_listed_for_it() {
        let name = "agent-vault-companion-0.5.3.dmg";
        let bytes = b"the dmg";
        let good = av_core::canon::sha256(bytes);
        let sums = format!("{good}  {name}\n");
        assert!(check_download(bytes, &sums, name).is_ok());
        let tampered = check_download(b"the dmh", &sums, name).unwrap_err();
        assert!(
            tampered.message.contains("checksum mismatch"),
            "{}",
            tampered.message
        );
        let unlisted = check_download(bytes, &format!("{good}  other.dmg\n"), name).unwrap_err();
        assert!(
            unlisted.message.contains("does not list"),
            "{}",
            unlisted.message
        );
    }

    #[test]
    fn only_the_companion_at_this_version_is_installed() {
        let app = |id: &str, version: &str| AppInfo {
            id: id.into(),
            version: version.into(),
        };
        let id = COMPANION.bundle_id;
        assert!(check_app(&COMPANION, &app(id, "0.5.3"), "0.5.3").is_ok());
        assert!(check_app(&COMPANION, &app("com.example.other", "0.5.3"), "0.5.3").is_err());
        assert!(check_app(&COMPANION, &app(id, "0.5.2"), "0.5.3").is_err());
        assert!(check_app(&COMPANION, &app(&format!("{id}.x"), "0.5.3"), "0.5.3").is_err());
    }

    /// Each app is itself and no other: the companion's .dmg never installs
    /// as the browser, nor the browser's as the companion.
    #[test]
    fn only_the_browser_of_this_release_is_installed_as_the_browser() {
        let app = |id: &str, version: &str| AppInfo {
            id: id.into(),
            version: version.into(),
        };
        let id = BROWSER.bundle_id;
        assert!(check_app(&BROWSER, &app(id, "0.8.0"), "0.8.0").is_ok());
        let other = check_app(&BROWSER, &app(COMPANION.bundle_id, "0.8.0"), "0.8.0").unwrap_err();
        assert!(
            other.message.contains("not the ioLite Browser's"),
            "{}",
            other.message
        );
        assert!(check_app(&COMPANION, &app(id, "0.8.0"), "0.8.0").is_err());
        let older = check_app(&BROWSER, &app(id, "0.7.0"), "0.8.0").unwrap_err();
        assert!(
            older.message.contains("holds ioLite Browser 0.7.0"),
            "{}",
            older.message
        );
    }

    #[test]
    fn upgrade_never_goes_back_a_version() {
        assert!(is_newer("0.5.10", "0.5.9"));
        assert!(is_newer("1.0.0", "0.9.9"));
        assert!(!is_newer("0.5.2", "0.5.3"));
        assert!(!is_newer("0.5.3", "0.5.3"));
        assert!(!is_newer("garbage", "0.5.3"));
    }

    #[test]
    fn a_copy_macos_would_block_is_replaced_but_never_with_an_older_one() {
        assert_eq!(plan(false, None, false, "0.5.3"), Plan::Install);
        assert_eq!(plan(true, Some("0.5.3"), false, "0.5.3"), Plan::Keep);
        // The cask's copy of the same version: macOS will not open it.
        assert_eq!(plan(true, Some("0.5.3"), true, "0.5.3"), Plan::Replace);
        assert_eq!(plan(true, Some("0.5.2"), false, "0.5.3"), Plan::Replace);
        // A local build of the browser says no release.
        assert_eq!(plan(true, None, false, "0.5.3"), Plan::Replace);
        // Newer stays, marked or not.
        assert_eq!(plan(true, Some("0.5.4"), false, "0.5.3"), Plan::KeepNewer);
        assert_eq!(plan(true, Some("0.5.4"), true, "0.5.3"), Plan::KeepNewer);
    }

    /// The mark a browser or the Homebrew cask leaves is read off the app.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_quarantine_mark_is_seen() {
        let scratch = Scratch::new().unwrap();
        let app = scratch.0.join(COMPANION.app);
        fs::create_dir_all(&app).unwrap();
        assert!(!quarantined(&app));
        let mark: [&OsStr; 4] = [
            "-w".as_ref(),
            "com.apple.quarantine".as_ref(),
            "0081;00000000;Test;".as_ref(),
            app.as_os_str(),
        ];
        assert!(run_quiet("/usr/bin/xattr", &mark));
        assert!(quarantined(&app));
    }

    #[test]
    fn the_app_goes_over_the_installed_copy_else_where_this_user_can_write() {
        let home = PathBuf::from("/Users/someone");
        let dirs = app_dirs(&home);
        for p in [&COMPANION, &BROWSER] {
            let user = home.join("Applications").join(p.app);
            let system = PathBuf::from("/Applications").join(p.app);
            assert_eq!(destination(p, &dirs, Some(&user), |_| true), user);
            assert_eq!(destination(p, &dirs, None, |_| true), system);
            assert_eq!(
                destination(p, &dirs, None, |d| d != Path::new("/Applications")),
                user
            );
            assert_eq!(destination(p, &dirs, None, |_| false), user);
        }
    }

    #[test]
    fn the_installed_copy_is_found_in_either_applications_folder() {
        let root = std::env::temp_dir().join(format!("av-companion-find-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let system = root.join("system");
        let user = root.join("user");
        let app = COMPANION.app;
        fs::create_dir_all(&system).unwrap();
        fs::create_dir_all(user.join(app)).unwrap();
        let dirs = [system.clone(), user.clone()];
        assert_eq!(installed_in(&COMPANION, &dirs), Some(user.join(app)));
        // The other app's copy is not this one.
        assert_eq!(installed_in(&BROWSER, &dirs), None);
        fs::create_dir_all(system.join(app)).unwrap();
        assert_eq!(installed_in(&COMPANION, &dirs), Some(system.join(app)));
        // A file of that name is not an app.
        fs::remove_dir_all(system.join(app)).unwrap();
        fs::write(system.join(app), b"").unwrap();
        assert_eq!(installed_in(&COMPANION, &dirs), Some(user.join(app)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_swap_puts_the_installed_copy_back() {
        let root = std::env::temp_dir().join(format!("av-companion-swap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let dest = root.join(COMPANION.app);
        fs::create_dir_all(dest.join("old")).unwrap();
        // Nothing staged: the rename fails, and the old copy is back.
        assert!(swap_in(&COMPANION, &root.join("missing"), &dest).is_err());
        assert!(dest.join("old").is_dir());
        // Staged: it replaces the old copy, which is gone.
        let staged = root.join("staged");
        fs::create_dir_all(staged.join("new")).unwrap();
        swap_in(&COMPANION, &staged, &dest).unwrap();
        assert!(dest.join("new").is_dir());
        assert!(!dest.join("old").exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    /// A stand-in app packed in a .dmg the way the release packs it:
    /// `/usr/bin/true` as its executable, its release under the product's
    /// key (the browser's own version is Chromium's), signed ad hoc, and
    /// changed after signing when `tamper` is set.
    #[cfg(target_os = "macos")]
    fn fake_dmg(p: &Product, dir: &Path, id: &str, version: &str, tamper: bool) -> PathBuf {
        let stage = dir.join(format!("stage-{id}-{version}-{tamper}"));
        let app = stage.join(p.app);
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::copy("/usr/bin/true", app.join("Contents/MacOS/main")).unwrap();
        let release = if p.release_key == "CFBundleShortVersionString" {
            format!("<key>CFBundleShortVersionString</key><string>{version}</string>")
        } else {
            format!(
                "<key>CFBundleShortVersionString</key><string>160.0.8190.0</string>\n<key>{}</key><string>{version}</string>",
                p.release_key
            )
        };
        fs::write(
            app.join("Contents/Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>main</string>
<key>CFBundleIdentifier</key><string>{id}</string>
{release}
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>"#
            ),
        )
        .unwrap();
        let sign: [&OsStr; 4] = [
            "--force".as_ref(),
            "--sign".as_ref(),
            "-".as_ref(),
            app.as_os_str(),
        ];
        assert!(run_quiet("/usr/bin/codesign", &sign));
        if tamper {
            let exe = app.join("Contents/MacOS/main");
            let mut bytes = fs::read(&exe).unwrap();
            bytes.push(0);
            fs::write(&exe, bytes).unwrap();
        }
        let dmg = dir.join(format!("{id}-{version}-{tamper}.dmg"));
        let create: [&OsStr; 8] = [
            "create".as_ref(),
            "-quiet".as_ref(),
            "-ov".as_ref(),
            "-srcfolder".as_ref(),
            stage.as_os_str(),
            "-format".as_ref(),
            "UDZO".as_ref(),
            dmg.as_os_str(),
        ];
        // hdiutil still fails on a busy machine now and then; a release's
        // .dmg is made once, by CI, so only this stand-in tries again.
        let made = (0..3).any(|attempt| {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            run_quiet("/usr/bin/hdiutil", &create)
        });
        assert!(made, "hdiutil create failed three times");
        dmg
    }

    /// The install after the download, on real .dmgs: every refusal leaves
    /// the installed copy exactly as it was, and a good one replaces it with
    /// nothing left beside it.
    #[cfg(target_os = "macos")]
    fn installs_only_once_every_check_passes(p: &Product) {
        let _turn = one_at_a_time();
        let scratch = Scratch::new().unwrap();
        let good = fake_dmg(p, &scratch.0, p.bundle_id, VERSION, false);
        let older = fake_dmg(p, &scratch.0, p.bundle_id, "0.0.1", false);
        let other = fake_dmg(p, &scratch.0, "com.example.other", VERSION, false);
        let tampered = fake_dmg(p, &scratch.0, p.bundle_id, VERSION, true);
        let name = dmg_name(p, VERSION);
        let listed = |dmg: &Path| {
            format!(
                "{}  {name}\n",
                av_core::canon::sha256(&fs::read(dmg).unwrap())
            )
        };
        let apps = scratch.0.join("Applications");
        let dest = apps.join(p.app);
        fs::create_dir_all(dest.join("Contents/installed")).unwrap();
        let untouched = || {
            assert!(
                dest.join("Contents/installed").is_dir(),
                "the installed copy is as it was"
            );
            assert_eq!(
                fs::read_dir(&apps).unwrap().count(),
                1,
                "nothing left beside it"
            );
        };
        let quiet = |_: &str| {};
        let unknown = |_: &Path| None;

        // The checksum listed is another file's.
        let refused = install_from(p, &good, &listed(&older), &dest, &quiet, &unknown).unwrap_err();
        assert!(
            refused.message.contains("checksum mismatch"),
            "{}",
            refused.message
        );
        untouched();
        // gh says the .dmg was not built by the release workflow.
        let refused =
            install_from(p, &good, &listed(&good), &dest, &quiet, &|_| Some(false)).unwrap_err();
        assert!(
            refused.message.contains("attestation"),
            "{}",
            refused.message
        );
        untouched();
        // The .dmg holds another release, or another app.
        let refused =
            install_from(p, &older, &listed(&older), &dest, &quiet, &unknown).unwrap_err();
        assert!(
            refused.message.contains(&format!("holds {} 0.0.1", p.what)),
            "{}",
            refused.message
        );
        untouched();
        // The app was changed after it was signed.
        let refused =
            install_from(p, &tampered, &listed(&tampered), &dest, &quiet, &unknown).unwrap_err();
        assert!(
            refused.message.contains("code signature"),
            "{}",
            refused.message
        );
        untouched();
        let refused =
            install_from(p, &other, &listed(&other), &dest, &quiet, &unknown).unwrap_err();
        assert!(
            refused.message.contains("com.example.other"),
            "{}",
            refused.message
        );
        untouched();

        let stopped =
            install_from(p, &good, &listed(&good), &dest, &quiet, &|_| Some(true)).unwrap();
        assert!(!stopped, "nothing was running from the scratch folder");
        assert_eq!(
            read_info(p, &dest),
            Some(AppInfo {
                id: p.bundle_id.into(),
                version: VERSION.into()
            })
        );
        assert!(
            !dest.join("Contents/installed").exists(),
            "the old copy is gone"
        );
        assert_eq!(
            fs::read_dir(&apps).unwrap().count(),
            1,
            "only the app is left"
        );
        let verify: [&OsStr; 3] = ["--verify".as_ref(), "--strict".as_ref(), dest.as_os_str()];
        assert!(run_quiet("/usr/bin/codesign", &verify));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_dmg_is_installed_only_once_every_check_passes() {
        installs_only_once_every_check_passes(&COMPANION);
    }

    /// The same for the browser, whose release is its own key: a .dmg whose
    /// app says Chromium's version alone, or another release, is refused.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_browser_dmg_is_installed_only_once_every_check_passes() {
        installs_only_once_every_check_passes(&BROWSER);
    }

    #[test]
    fn only_the_copy_being_replaced_is_quit() {
        assert_eq!(
            running_pattern(
                &COMPANION,
                Path::new("/Applications/agent-vault companion.app")
            ),
            r"^/Applications/agent-vault companion\.app/Contents/MacOS/agent-vault-companion( |$)"
        );
        // The pattern is a regular expression; the path's own characters
        // match only themselves.
        assert_eq!(
            running_pattern(&COMPANION, Path::new("/x/a+b (1)/[c]")),
            r"^/x/a\+b \(1\)/\[c\]/Contents/MacOS/agent-vault-companion( |$)"
        );
        // The browser: the launcher execs the engine, which starts helpers;
        // any of them from inside the bundle is the browser running.
        assert_eq!(
            running_pattern(
                &BROWSER,
                Path::new("/Users/me/Applications/ioLite Browser.app")
            ),
            r"^/Users/me/Applications/ioLite Browser\.app/Contents/"
        );
    }

    /// pgrep reads the pattern the way the escaping assumes: a copy in
    /// another folder, or a path that differs only where the pattern has a
    /// dot, is not this one.
    #[cfg(target_os = "macos")]
    #[test]
    fn pgrep_finds_the_copy_at_that_path_only() {
        use std::os::unix::process::CommandExt;
        let scratch = Scratch::new().unwrap();
        // Runs from ".../agent-vault companionXapp": an unescaped dot in
        // the pattern for ".../agent-vault companion.app" would match it.
        let app = scratch.0.join("Apps").join("agent-vault companionXapp");
        let exe = app.join("Contents/MacOS/agent-vault-companion");
        // `sleep` itself, with the companion's path as its argv[0], which is
        // what `pgrep -f` reads. (A copied executable would be checked by
        // macOS before its first run, which is slow on a busy machine.)
        let mut child = Command::new("/bin/sleep")
            .arg0(&exe)
            .arg("30")
            .spawn()
            .unwrap();
        let found = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(50));
            running(&COMPANION, &app)
        });
        let elsewhere = running(&COMPANION, &scratch.0.join("Apps").join(COMPANION.app))
            || running(
                &COMPANION,
                &scratch.0.join("Other").join("agent-vault companionXapp"),
            );
        assert!(stop_running(&COMPANION, &app), "SIGTERM reached it");
        let _ = child.kill();
        let _ = child.wait();
        assert!(found, "pgrep found the copy at that path");
        assert!(!elsewhere, "and no other");
    }

    /// A browser that is open is never quit for an upgrade: the install
    /// refuses, and the installed copy stays as it was.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_open_browser_is_not_replaced() {
        use std::os::unix::process::CommandExt;
        let _turn = one_at_a_time();
        let scratch = Scratch::new().unwrap();
        let good = fake_dmg(&BROWSER, &scratch.0, BROWSER.bundle_id, VERSION, false);
        let sums = format!(
            "{}  {}\n",
            av_core::canon::sha256(&fs::read(&good).unwrap()),
            dmg_name(&BROWSER, VERSION)
        );
        let dest = scratch.0.join("Applications").join(BROWSER.app);
        fs::create_dir_all(dest.join("Contents/installed")).unwrap();
        // A helper of the installed browser, as `pgrep -f` sees one.
        let helper = dest.join("Contents/Frameworks/x/Helpers/ioLite Helper");
        let mut child = Command::new("/bin/sleep")
            .arg0(&helper)
            .arg("30")
            .spawn()
            .unwrap();
        let seen = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(50));
            running(&BROWSER, &dest)
        });
        let refused = install_from(&BROWSER, &good, &sums, &dest, &|_| {}, &|_| None).unwrap_err();
        let still_running = running(&BROWSER, &dest);
        let _ = child.kill();
        let _ = child.wait();
        assert!(seen, "the browser's helper was seen");
        assert!(
            refused.message.contains("not replaced while it runs"),
            "{}",
            refused.message
        );
        assert!(still_running, "it was not quit");
        assert!(
            dest.join("Contents/installed").is_dir(),
            "the copy is as it was"
        );
    }
}

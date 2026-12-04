//! Runs the 1Password CLI (`op`) for the 1Password source: the only way the
//! daemon talks to 1Password. No JS source: new with 1Password sources
//! (docs/design/1password-source.md, "How the daemon runs `op`").
//!
//! Every run:
//! - re-checks the binary ([`trust::check`]) and runs its canonical path;
//! - clears the environment and passes only what `op` needs, the token in
//!   `OP_SERVICE_ACCOUNT_TOKEN` (never in argv), `OP_CONFIG_DIR` inside the
//!   vault directory and the cache off, so `OP_CONNECT_*` or a desktop-app
//!   integration can never take over;
//! - passes 1Password ids, never names, except the one vault lookup;
//! - has no stdin, a timeout, a cap on output, and is killed when dropped;
//! - never logs stdout, and wipes its own output buffer after use (a copy
//!   left by the buffer growing, the JSON parser or the OS is not wiped).

pub mod install;
pub mod trust;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use av_core::secret::{ExposeSecret, SecretString};
use av_core::sources::onepassword::{parse_item_list, ItemSummary};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::{Zeroize, Zeroizing};

/// The longest a run may take.
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// The most stdout a run may print.
pub const STDOUT_MAX: usize = 4 * 1024 * 1024;
/// The most stderr read; the rest is drained and dropped.
const STDERR_READ_MAX: usize = 64 * 1024;
/// The most of `op`'s error message kept.
const STDERR_KEEP: usize = 1024;
/// `op`'s own folder, under the vault directory.
pub const CONFIG_DIR: &str = "onepassword";

/// Why a run gave nothing usable. Display text is for the owner and never
/// holds the token or an item's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
    /// The binary failed its trust check.
    Untrusted(String),
    /// An argument was not a plain 1Password id or name.
    BadArgument(String),
    /// It could not be started.
    Start(String),
    /// It ran past [`TIMEOUT`].
    TimedOut,
    /// It printed more than [`STDOUT_MAX`].
    TooLarge,
    /// It failed; `op`'s message, scrubbed.
    Failed(String),
    /// It printed something other than the JSON expected.
    Output(String),
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpError::Untrusted(why) => write!(f, "{why}"),
            OpError::BadArgument(why) => write!(f, "{why}"),
            OpError::Start(why) => write!(f, "op could not be started: {why}"),
            OpError::TimedOut => write!(f, "op took longer than {}s", TIMEOUT.as_secs()),
            OpError::TooLarge => write!(f, "op printed more than {STDOUT_MAX} bytes"),
            OpError::Failed(why) => write!(f, "1Password said: {why}"),
            OpError::Output(why) => write!(f, "op printed something unexpected: {why}"),
        }
    }
}

/// The trust check a runner applies: the file to run, or why not.
pub type TrustCheck = fn(&Path) -> Result<PathBuf, String>;

/// One configured `op`: where it is, its folder, and the token.
pub struct Op {
    path: PathBuf,
    config_dir: PathBuf,
    token: SecretString,
    timeout: Duration,
    check: TrustCheck,
}

impl std::fmt::Debug for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Op")
            .field("path", &self.path)
            .field("config_dir", &self.config_dir)
            .finish_non_exhaustive()
    }
}

/// A full item from `op item get`, values included. Every string in it is
/// zeroized when it is dropped.
pub struct ItemJson(Value);

impl ItemJson {
    /// The item, as `op` printed it.
    pub fn value(&self) -> &Value {
        &self.0
    }
}

impl Drop for ItemJson {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::fmt::Debug for ItemJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemJson(..)")
    }
}

/// Zeroize every string in a JSON value.
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(m) => m.values_mut().for_each(wipe),
        _ => {}
    }
}

/// A 1Password id: what `op` prints for vaults and items.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A vault name the owner typed: one argv element that `op` cannot read as
/// a flag.
fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= 100
        && !name.starts_with('-')
        && !name.chars().any(char::is_control)
}

impl Op {
    /// The `op` at `path`, keeping its folder under `vault_dir`, with the daemon's trust check, which is
    /// [`trust::check`] everywhere but in-process tests of the daemon.
    pub fn checked_by(path: &Path, vault_dir: &Path, token: SecretString, check: TrustCheck) -> Op {
        Op {
            path: path.to_path_buf(),
            config_dir: vault_dir.join(CONFIG_DIR),
            token,
            timeout: TIMEOUT,
            check,
        }
    }

    /// Look a vault up by name or id: its id and name.
    pub async fn vault(&self, vault: &str) -> Result<(String, String), OpError> {
        if !valid_name(vault) {
            return Err(OpError::BadArgument(
                "the 1Password vault must be named by its name or id".into(),
            ));
        }
        let out = self
            .run(&["vault", "get", vault, "--format", "json"])
            .await?;
        let v: Value =
            serde_json::from_slice(&out).map_err(|e| OpError::Output(format!("vault: {e}")))?;
        let id = v.get("id").and_then(Value::as_str).unwrap_or("");
        let name = v.get("name").and_then(Value::as_str).unwrap_or("");
        if !valid_id(id) || name.is_empty() {
            return Err(OpError::Output("vault: no id or name".into()));
        }
        Ok((id.to_string(), name.to_string()))
    }

    /// Every item in a vault: ids, titles, versions.
    pub async fn list(&self, vault_id: &str) -> Result<Vec<ItemSummary>, OpError> {
        if !valid_id(vault_id) {
            return Err(OpError::BadArgument("not a 1Password vault id".into()));
        }
        let out = self
            .run(&["item", "list", "--vault", vault_id, "--format", "json"])
            .await?;
        let text = std::str::from_utf8(&out).map_err(|_| OpError::Output("not UTF-8".into()))?;
        parse_item_list(text).map_err(OpError::Output)
    }

    /// One full item, its values included.
    pub async fn item(&self, vault_id: &str, item_id: &str) -> Result<ItemJson, OpError> {
        if !valid_id(vault_id) || !valid_id(item_id) {
            return Err(OpError::BadArgument("not a 1Password id".into()));
        }
        let out = self
            .run(&[
                "item", "get", item_id, "--vault", vault_id, "--format", "json",
            ])
            .await?;
        let item = ItemJson(
            serde_json::from_slice(&out)
                .map_err(|_| OpError::Output("an item that is not JSON".into()))?,
        );
        if !item.0.is_object() {
            return Err(OpError::Output("an item that is not an object".into()));
        }
        Ok(item)
    }

    /// Run `op` with `args`: its stdout, or why not.
    async fn run(&self, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, OpError> {
        let path = self.path.clone();
        let check = self.check;
        let exe = tokio::task::spawn_blocking(move || check(&path))
            .await
            .map_err(|_| OpError::Untrusted("the trust check did not finish".into()))?
            .map_err(OpError::Untrusted)?;
        prepare_dir(&self.config_dir)
            .map_err(|e| OpError::Start(format!("its folder can't be made: {e}")))?;

        let mut cmd = tokio::process::Command::new(&exe);
        cmd.args(args).env_clear();
        for (k, v) in base_env(&self.config_dir) {
            cmd.env(k, v);
        }
        cmd.env("OP_SERVICE_ACCOUNT_TOKEN", self.token.expose_secret())
            .current_dir(&self.config_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

        let mut child = cmd.spawn().map_err(|e| OpError::Start(e.to_string()))?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let work = async {
            tokio::try_join!(
                read_capped(stdout.as_mut(), STDOUT_MAX, true),
                read_capped(stderr.as_mut(), STDERR_READ_MAX, false),
                async {
                    child
                        .wait()
                        .await
                        .map_err(|e| OpError::Output(e.to_string()))
                },
            )
        };
        let outcome = tokio::time::timeout(self.timeout, work).await;
        let (out, err, status) = match outcome {
            Ok(Ok(done)) => done,
            Ok(Err(e)) => {
                let _ = child.start_kill();
                return Err(e);
            }
            Err(_) => {
                let _ = child.start_kill();
                return Err(OpError::TimedOut);
            }
        };
        if !status.success() {
            return Err(OpError::Failed(clean_stderr(&err, &self.token)));
        }
        Ok(out)
    }
}

/// Make `op`'s folder: private on Unix, where `op` refuses a folder others
/// can read; on Windows it inherits the vault directory's access list.
fn prepare_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Everything `op` is given besides the token.
fn base_env(config_dir: &Path) -> Vec<(&'static str, std::ffi::OsString)> {
    let dir = config_dir.as_os_str().to_os_string();
    let mut env = vec![
        ("OP_CONFIG_DIR", dir.clone()),
        ("OP_CACHE", "false".into()),
        ("OP_BIOMETRIC_UNLOCK_ENABLED", "false".into()),
        ("HOME", dir.clone()),
    ];
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .filter(|r| Path::new(r).is_absolute())
            .unwrap_or_else(|| r"C:\Windows".into());
        let mut path = root.clone();
        path.push(r"\System32");
        env.extend([
            ("SystemRoot", root),
            ("PATH", path),
            ("USERPROFILE", dir.clone()),
            ("APPDATA", dir.clone()),
            ("LOCALAPPDATA", dir.clone()),
            ("TEMP", dir.clone()),
            ("TMP", dir),
        ]);
    }
    #[cfg(unix)]
    env.extend([("PATH", "/usr/bin:/bin".into()), ("TMPDIR", dir)]);
    env
}

/// Read at most `cap` bytes. Past it: an error for stdout (`strict`), or
/// keep draining and drop the rest (stderr, so `op` never blocks on it).
async fn read_capped<R: AsyncRead + Unpin>(
    reader: Option<&mut R>,
    cap: usize,
    strict: bool,
) -> Result<Zeroizing<Vec<u8>>, OpError> {
    let mut out = Zeroizing::new(Vec::with_capacity(64 * 1024));
    let Some(reader) = reader else {
        return Ok(out);
    };
    let mut chunk = Zeroizing::new(vec![0u8; 16 * 1024]);
    loop {
        let n = reader
            .read(&mut chunk[..])
            .await
            .map_err(|e| OpError::Output(e.to_string()))?;
        if n == 0 {
            return Ok(out);
        }
        let room = cap.saturating_sub(out.len());
        if n > room {
            if strict {
                return Err(OpError::TooLarge);
            }
            out.extend_from_slice(&chunk[..room]);
        } else {
            out.extend_from_slice(&chunk[..n]);
        }
    }
}

/// `op`'s error message, safe to show: its log prefix (`[ERROR] <date>
/// <time>`) dropped, the token removed, control characters and runs of
/// space collapsed, cut to [`STDERR_KEEP`].
fn clean_stderr(raw: &[u8], token: &SecretString) -> String {
    let text = String::from_utf8_lossy(raw);
    let text = text.replace(token.expose_secret(), "[token]");
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut l = line.trim();
        if let Some(rest) = l.strip_prefix('[') {
            if let Some((_, after)) = rest.split_once(']') {
                let mut words = after.trim_start().splitn(3, ' ');
                let (d, t, msg) = (words.next(), words.next(), words.next());
                let stamp = |s: Option<&str>| {
                    s.is_some_and(|s| {
                        s.len() >= 8
                            && s.bytes()
                                .all(|b| b.is_ascii_digit() || b"/:-.".contains(&b))
                    })
                };
                l = if stamp(d) && stamp(t) {
                    msg.unwrap_or("")
                } else {
                    after
                };
            }
        }
        let l: String = l
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let l = l.split_whitespace().collect::<Vec<_>>().join(" ");
        if !l.is_empty() {
            lines.push(l);
        }
    }
    let mut msg = lines.join(" / ");
    if msg.is_empty() {
        msg = "op failed without a message".into();
    }
    if msg.len() > STDERR_KEEP {
        let mut end = STDERR_KEEP;
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        msg.truncate(end);
        msg.push('…');
    }
    msg
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// The test-only stand-in `op` (`examples/fake_op.rs`), which `cargo
    /// test` builds next to the test binaries.
    pub(crate) fn fake_op() -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap().parent().unwrap().join("examples");
        let p = dir.join(format!("fake_op{}", std::env::consts::EXE_SUFFIX));
        assert!(
            p.exists(),
            "{} is missing: run the tests with `cargo test`, which builds examples",
            p.display()
        );
        p
    }

    const TOKEN: &str = "ops_FAKETOKENnotreal0123456789";
    const VAULT: &str = "vaultid00000000000000000001";

    fn trust_anything(p: &Path) -> Result<PathBuf, String> {
        Ok(p.to_path_buf())
    }

    fn refuse_everything(p: &Path) -> Result<PathBuf, String> {
        Err(format!("refusing to run {}", p.display()))
    }

    struct Fx {
        dir: tempfile::TempDir,
        config: PathBuf,
    }

    impl Fx {
        fn new() -> Fx {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join(CONFIG_DIR);
            let fake = config.join("fake");
            std::fs::create_dir_all(&fake).unwrap();
            std::fs::write(
                fake.join("vault.json"),
                json!({"id": VAULT, "name": "agent-vault"}).to_string(),
            )
            .unwrap();
            let items = json!([
                {"id": "item0000000000000000000001", "title": "Lab HA", "version": 2,
                 "category": "API_CREDENTIAL", "vault": {"id": VAULT},
                 "urls": [{"href": "http://192.168.1.20:8123", "primary": true}],
                 "fields": [{"id": "credential", "type": "CONCEALED", "label": "credential",
                             "value": "fake-key-value"}]},
                {"id": "item0000000000000000000002", "title": "Empty", "version": 1,
                 "vault": {"id": VAULT}, "fields": []}
            ]);
            std::fs::write(fake.join("items.json"), items.to_string()).unwrap();
            Fx { dir, config }
        }

        fn op(&self, check: TrustCheck, timeout: Duration) -> Op {
            let token = SecretString::from(TOKEN.to_string());
            let mut op = Op::checked_by(&fake_op(), self.dir.path(), token, check);
            op.timeout = timeout;
            op
        }

        fn calls(&self) -> String {
            std::fs::read_to_string(self.config.join("fake").join("calls.log")).unwrap_or_default()
        }
    }

    /// What the real check hands back: the canonical path (on Windows a
    /// `\\?\` one), which is what is then run.
    fn trust_canonical(p: &Path) -> Result<PathBuf, String> {
        std::fs::canonicalize(p).map_err(|e| e.to_string())
    }

    #[tokio::test]
    async fn the_canonical_path_the_check_returns_is_the_one_run() {
        let fx = Fx::new();
        let op = fx.op(trust_canonical, TIMEOUT);
        assert_eq!(op.list(VAULT).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn it_lists_gets_and_looks_up_by_id() {
        let fx = Fx::new();
        let op = fx.op(trust_anything, TIMEOUT);
        assert_eq!(
            op.vault("agent-vault").await.unwrap(),
            (VAULT.to_string(), "agent-vault".to_string())
        );
        let list = op.list(VAULT).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].version, 2);
        let item = op.item(VAULT, "item0000000000000000000001").await.unwrap();
        assert_eq!(item.value()["title"], "Lab HA");
        let calls = fx.calls();
        assert!(
            calls.contains("item\tget\titem0000000000000000000001\t--vault\t"),
            "{calls}"
        );
        assert!(!calls.contains(TOKEN), "the token reached argv");
    }

    #[tokio::test]
    async fn the_environment_is_rebuilt_from_nothing() {
        // The exact set of names: nothing of the daemon's own environment
        // (OP_CONNECT_*, proxies, a desktop session) reaches op.
        let fx = Fx::new();
        let out = fx
            .op(trust_anything, TIMEOUT)
            .run(&["__env"])
            .await
            .unwrap();
        let env: serde_json::Map<String, Value> = serde_json::from_slice(&out).unwrap();
        let mut names: Vec<&str> = env.keys().map(String::as_str).collect();
        names.sort_unstable();
        let mut expected = vec![
            "HOME",
            "OP_BIOMETRIC_UNLOCK_ENABLED",
            "OP_CACHE",
            "OP_CONFIG_DIR",
            "OP_SERVICE_ACCOUNT_TOKEN",
            "PATH",
        ];
        if cfg!(windows) {
            expected.extend([
                "APPDATA",
                "LOCALAPPDATA",
                "SystemRoot",
                "TEMP",
                "TMP",
                "USERPROFILE",
            ]);
        } else {
            expected.push("TMPDIR");
        }
        expected.sort_unstable();
        assert_eq!(names, expected);
        assert_eq!(env["OP_SERVICE_ACCOUNT_TOKEN"], TOKEN);
        assert_eq!(env["OP_CACHE"], "false");
        assert_eq!(env["OP_CONFIG_DIR"], fx.config.display().to_string());
    }

    #[tokio::test]
    async fn a_runner_with_the_real_check_never_runs_the_stand_in() {
        #[cfg(unix)]
        if crate::peercred::effective_uid() == 0 {
            return; // as root, a file it builds is root's own
        }
        let fx = Fx::new();
        let vault_dir = fx.config.parent().unwrap();
        let op = Op::checked_by(
            &fake_op(),
            vault_dir,
            SecretString::from(TOKEN.to_string()),
            trust::check,
        );
        let e = op.list(VAULT).await.unwrap_err();
        assert!(
            matches!(&e, OpError::Untrusted(m) if m.starts_with("refusing to run")),
            "{e:?}"
        );
        assert_eq!(fx.calls(), "", "it ran");
    }

    #[tokio::test]
    async fn an_untrusted_binary_never_runs() {
        let fx = Fx::new();
        let e = fx
            .op(refuse_everything, TIMEOUT)
            .list(VAULT)
            .await
            .unwrap_err();
        assert!(matches!(e, OpError::Untrusted(_)), "{e:?}");
        assert_eq!(fx.calls(), "", "it ran");
    }

    #[tokio::test]
    async fn arguments_that_are_not_ids_never_reach_op() {
        let fx = Fx::new();
        let op = fx.op(trust_anything, TIMEOUT);
        for bad in ["--format=text", "", "a b", "../x"] {
            assert!(
                matches!(op.list(bad).await, Err(OpError::BadArgument(_))),
                "{bad}"
            );
            assert!(
                matches!(op.item(VAULT, bad).await, Err(OpError::BadArgument(_))),
                "{bad}"
            );
        }
        assert!(matches!(
            op.vault("--help").await,
            Err(OpError::BadArgument(_))
        ));
        assert_eq!(fx.calls(), "");
    }

    #[tokio::test]
    async fn a_slow_or_noisy_op_is_cut_off() {
        let fx = Fx::new();
        let started = std::time::Instant::now();
        let e = fx
            .op(trust_anything, Duration::from_secs(2))
            .run(&["__sleep"])
            .await
            .unwrap_err();
        assert_eq!(e, OpError::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(20));
        let e = fx
            .op(trust_anything, TIMEOUT)
            .run(&["__flood"])
            .await
            .unwrap_err();
        assert_eq!(e, OpError::TooLarge);
    }

    #[tokio::test]
    async fn a_noisy_op_that_succeeds_is_read_without_waiting() {
        // 1 MiB on stderr fills the pipe many times over: it must be drained
        // while stdout is read, or op blocks until the timeout.
        let fx = Fx::new();
        let started = std::time::Instant::now();
        let out = fx
            .op(trust_anything, Duration::from_secs(20))
            .run(&["__noisy"])
            .await
            .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&out).unwrap()["ok"], true);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_failure_shows_ops_message_without_the_token() {
        let fx = Fx::new();
        let e = fx
            .op(trust_anything, TIMEOUT)
            .run(&["__fail"])
            .await
            .unwrap_err();
        let OpError::Failed(msg) = &e else {
            panic!("{e:?}");
        };
        assert!(!msg.contains(TOKEN), "{msg}");
        assert!(msg.starts_with("you are not signed in [token]"), "{msg}");
        assert!(!msg.contains("2026/"), "the log prefix stays: {msg}");
        let e = fx
            .op(trust_anything, TIMEOUT)
            .item(VAULT, "nosuchitem")
            .await
            .unwrap_err();
        assert!(matches!(e, OpError::Failed(m) if m.contains("isn't an item")));
    }

    #[test]
    fn an_item_is_wiped_when_dropped() {
        let mut v = json!({"a": "secret", "b": [{"c": "deeper"}], "n": 1});
        wipe(&mut v);
        assert_eq!(v, json!({"a": "", "b": [{"c": ""}], "n": 1}));
        assert_eq!(
            format!("{:?}", ItemJson(json!({"value": "x"}))),
            "ItemJson(..)"
        );
    }

    #[test]
    fn stderr_is_cleaned() {
        let token = SecretString::from("ops_TOK".to_string());
        assert_eq!(
            clean_stderr(b"[ERROR] 2026/11/30 10:00:00 \"x\" isn't a vault\n", &token),
            "\"x\" isn't a vault"
        );
        assert_eq!(
            clean_stderr(b"bad ops_TOK\x1b[31m here", &token),
            "bad [token] [31m here"
        );
        assert_eq!(clean_stderr(b"", &token), "op failed without a message");
        let long = vec![b'x'; 5000];
        assert!(clean_stderr(&long, &token).chars().count() <= STDERR_KEEP + 1);
    }

    #[test]
    fn ids_and_names() {
        assert!(valid_id("abcdefghijklmnopqrstuvwxyz"));
        assert!(!valid_id("-x") && !valid_id("") && !valid_id("a b") && !valid_id(&"a".repeat(65)));
        assert!(valid_name("Agent Vault (home)") && !valid_name("-x") && !valid_name(" "));
    }
}

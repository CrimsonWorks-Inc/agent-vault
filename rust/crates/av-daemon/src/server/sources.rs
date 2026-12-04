//! The 1Password source's control routes and its sync. No JS source: new
//! with 1Password sources (docs/design/1password-source.md).
//!
//! | Route | Gate |
//! |---|---|
//! | `GET /v1/sources` | none: no secret in it |
//! | `POST /v1/sources` | fresh presence (`source.add`, the token digested) |
//! | `POST /v1/sources/remove` | none: credentials stay, nothing widens |
//! | `POST /v1/sources/sync` | none, at most once a minute |
//!
//! A sync reads 1Password outside the lock and writes under it, as
//! `cred test` does. It adds new items, rotates the credentials it made,
//! and takes over a credential already here that matches an item exactly
//! and already holds its key;
//! anything else (where a key goes, a name two items want, a gone item) is
//! left for the owner. It never deletes and never grants access.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use av_core::secret::{ExposeSecret, SecretString};
use av_core::sources::onepassword::{
    self as mapping, Action, CredentialSpec, LiveCredential, Row, SourceItem,
};
use av_store::vault::{
    NewCredential, NewOnePasswordSource, OnePasswordSource, RotateMode, RotateOptions,
};
use serde_json::{json, Map, Value};

use super::*;
use crate::onepassword::{install, Op, OpError, TrustCheck};
use crate::util::now_ms;

/// How often the source syncs on its own while the vault is unlocked.
pub const SYNC_EVERY_MS: i64 = 15 * 60_000;
/// The least time between syncs: each one reads 1Password, and the sync
/// route is open to anything on the control socket.
pub const SYNC_GAP_MS: i64 = 60_000;
/// How often the loop looks whether a sync is due (after an unlock, say).
const SYNC_TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// The daemon's in-memory state for the source.
pub struct SourceState {
    /// The check every `op` run applies. In-process tests swap in one that
    /// accepts their stand-in `op`; no route can change it.
    pub trust: TrustCheck,
    /// Where `GET /v1/sources` looks for a machine-wide `op`. In-process
    /// tests point it at their own files; no route can change it.
    pub op_places: Vec<PathBuf>,
    /// A sync is running; [`Syncing`] clears it however that ends.
    syncing: bool,
    /// When the last sync started.
    last_sync_ms: i64,
    /// What it did (in memory: the next sync after a restart says it again).
    last_sync: Option<Value>,
    /// Items that could not become credentials, with the version read: read
    /// again only once the item is edited.
    problems: BTreeMap<String, (u64, String)>,
}

impl Default for SourceState {
    fn default() -> Self {
        SourceState {
            trust: crate::onepassword::trust::check,
            op_places: crate::onepassword::install::standard_places(),
            syncing: false,
            last_sync_ms: i64::MIN / 2,
            last_sync: None,
            problems: BTreeMap::new(),
        }
    }
}

impl SourceState {
    /// Forget what the source did, as removing it (or a panic) does.
    pub(crate) fn forget(&mut self) {
        self.last_sync_ms = i64::MIN / 2;
        self.last_sync = None;
        self.problems.clear();
    }
}

#[cfg(test)]
impl SourceState {
    /// As if the last sync were long ago.
    pub(crate) fn make_sync_due(&mut self) {
        self.last_sync_ms = i64::MIN / 2;
    }

    /// Hold the source, as a running sync does.
    pub(crate) fn hold(&mut self) {
        self.syncing = true;
    }
}

/// Whether the loop would sync now (for tests).
#[cfg(test)]
pub(crate) fn sources_sync_due(core: &Core) -> bool {
    sync_due(core, now_ms())
}

/// Whether the loop should sync now: a source, an unlocked vault, nothing
/// running, and the interval passed.
fn sync_due(core: &Core, now: i64) -> bool {
    !core.vault.locked()
        && !core.src.syncing
        && now - core.src.last_sync_ms >= SYNC_EVERY_MS
        && core.vault.onepassword_source().ok().flatten().is_some()
}

/// Holds the source while a sync runs, and frees it however that ends: a
/// request dropped half way included.
struct Syncing(Option<VaultRef>);

impl Drop for Syncing {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = shared.run(|core| core.src.syncing = false).await;
                });
            }
        }
    }
}

fn busy_error() -> VaultError {
    dr(C::QuotaExceeded, "a sync is already running", "source_busy").retry(5)
}

fn op_error(e: OpError) -> VaultError {
    match e {
        OpError::Untrusted(why) => dr(C::PolicyDenied, why, "op_untrusted").hinted(format!(
            "{} Then run: agent-vault source add 1password --vault <name>",
            install::install_line()
        )),
        OpError::BadArgument(why) => dr(C::PolicyDenied, why, "source_input"),
        other => dr(C::UpstreamUnreachable, other.to_string(), "op_failed"),
    }
}

fn no_source() -> VaultError {
    d(C::NotFound, "no 1Password source is set up")
        .hinted("A human sets one up with a read-only 1Password service-account token: agent-vault source add 1password --vault <name>")
}

fn text_field(input: &Value, key: &str) -> R<String> {
    match input.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        _ => Err(dr(
            C::PolicyDenied,
            format!("{key} is required text"),
            "source_input",
        )),
    }
}

/// The source as `GET /v1/sources` shows it.
fn source_view(s: &OnePasswordSource) -> Value {
    let mut v = serde_json::to_value(s).unwrap_or_else(|_| json!({}));
    v["kind"] = "1password".into();
    v
}

/// Every credential as a sync compares it.
fn live_credentials(core: &Core) -> R<Vec<LiveCredential>> {
    let text =
        |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_str).map(str::to_string);
    Ok(core
        .vault
        .list_credentials()
        .v()?
        .into_iter()
        .map(|c| LiveCredential {
            host: text(&c.connector, "host"),
            scheme: text(&c.connector, "scheme"),
            fields: c.fields.len(),
            id: c.id,
            slug: c.slug,
            kind: c.kind,
        })
        .collect())
}

/// Put a key from 1Password in as a new credential, as `cred add` would
/// with the item's kind, host and scheme.
fn add_from_spec(core: &mut Core, spec: &CredentialSpec, secret: SecretString) -> R<String> {
    let profile =
        av_core::profiles::get_profile(&spec.kind).map_err(|e| d(C::NotFound, e.to_string()))?;
    let field = av_core::profiles::default_field(&spec.kind).to_string();
    let sites: Vec<String> = av_core::profiles::default_sites(&spec.kind, &field)
        .iter()
        .map(|s| s.to_string())
        .collect();
    let host = spec
        .host
        .clone()
        .unwrap_or_else(|| profile.hosts.first().copied().unwrap_or("").into());
    let scheme = spec.scheme.clone().unwrap_or_else(|| "https".into());
    let connector = Map::from_iter([
        ("host".into(), host.into()),
        ("scheme".into(), scheme.into()),
    ]);
    let cred = core
        .vault
        .add_credential(NewCredential {
            slug: spec.slug.clone(),
            kind: spec.kind.clone(),
            connector,
            fields: vec![(field.clone(), secret)],
            sites: BTreeMap::from([(field, sites)]),
        })
        .v()?;
    Ok(cred.id)
}

/// Rotate a credential to the item's key, keeping its grants and expiry
/// note; the old key is retired after a day, and held approvals for it are
/// denied. The same key changes nothing.
fn rotate_to(core: &mut Core, cred_id: &str, secret: SecretString) -> R<&'static str> {
    let cred = core
        .vault
        .list_credentials()
        .v()?
        .into_iter()
        .find(|c| c.id == cred_id)
        .ok_or_else(|| d(C::NotFound, "its credential is no longer in agent-vault"))?;
    let rotated = core.vault.rotate_credential(
        &cred.slug,
        RotateOptions {
            field: None,
            value: secret,
            mode: RotateMode::Keep,
            retire_ms: av_store::vault::DAY_MS,
            expires_at: cred.expires_at.clone(),
        },
    );
    match rotated.v() {
        Ok(_) => {
            let filter = crate::pipeline::ApprovalFilter {
                credential_id: Some(cred.id.clone()),
                ..Default::default()
            };
            core.pl_deny_approvals(&filter, "credential_rotated")?;
            Ok("updated")
        }
        Err(e) if rule_of(&e) == Some("rotate_same_value") => Ok("unchanged"),
        Err(e) => Err(e),
    }
}

/// Whether a credential already holds this key in its one field, compared in
/// constant time: only then does a sync take over a credential made by hand.
fn holds_key(core: &Core, cred_id: &str, secret: &SecretString) -> R<bool> {
    let field = core
        .vault
        .list_credentials()
        .v()?
        .into_iter()
        .find(|c| c.id == cred_id)
        .and_then(|c| c.fields.into_iter().next())
        .ok_or_else(|| d(C::NotFound, "its credential is no longer in agent-vault"))?;
    let held = core.vault.reveal_field(cred_id, &field.name).v()?;
    Ok(av_store::crypto::constant_time_eq(
        held.expose_secret().as_bytes(),
        secret.expose_secret().as_bytes(),
    ))
}

/// Rows a sync left for the owner.
fn needs_you(rows: &[Row]) -> Vec<Value> {
    rows.iter()
        .filter(|r| r.action == Action::Report)
        .map(
            |r| json!({"item_id": r.item_id, "title": r.title, "slug": r.slug, "detail": r.detail}),
        )
        .collect()
}

/// What a sync starts from, read under the lock.
struct Started {
    source: OnePasswordSource,
    token: SecretString,
    trust: TrustCheck,
    live: Vec<LiveCredential>,
    problems: BTreeMap<String, (u64, String)>,
}

impl Daemon {
    /// `GET /v1/sources`.
    pub(super) async fn sources_list(&self) -> R<Value> {
        let (mut listed, trust, places) = self
            .shared
            .run(|core| -> R<_> {
                let sources: Vec<Value> = core
                    .vault
                    .onepassword_source()
                    .v()?
                    .iter()
                    .map(source_view)
                    .collect();
                let listed = json!({
                    "sources": sources,
                    "sync": {"every_minutes": SYNC_EVERY_MS / 60_000, "last": core.src.last_sync},
                });
                Ok((listed, core.src.trust, core.src.op_places.clone()))
            })
            .await??;
        // Outside the lock: the check reads owners and permissions on disk.
        let op = install::op_setup(install::find_in(&places, trust));
        listed["setup"] = json!({"1password": {"op": op}});
        Ok(listed)
    }

    /// `POST /v1/sources`: set up the 1Password source, or give it a new
    /// token. `value` is the service-account token.
    pub(super) async fn sources_add(
        &self,
        input: Value,
        op: R<Option<Value>>,
        presence: Option<Value>,
    ) -> R<Value> {
        if input
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("1password")
            != "1password"
        {
            return Err(dr(
                C::PolicyDenied,
                "the only kind of source is 1password",
                "source_kind",
            ));
        }
        let vault = text_field(&input, "vault")?;
        let op_path = text_field(&input, "op_path")?;
        let token = SecretString::from(text_field(&input, "value")?);
        // Refuse what can't be stored before asking the human.
        if let Some(problem) = av_store::vault::source_token_problem(token.expose_secret()) {
            return Err(dr(C::PolicyDenied, problem, "source_input"));
        }
        if !std::path::Path::new(&op_path).is_absolute() {
            return Err(dr(
                C::PolicyDenied,
                "the op path must be an absolute path",
                "source_input",
            ));
        }
        self.require_fresh("source add", op?.unwrap_or(Value::Null), presence)
            .await?;
        let trust = self
            .shared
            .run(|core| -> R<TrustCheck> {
                if core.vault.locked() {
                    return Err(d(C::Locked, "the vault is locked"));
                }
                if core.src.syncing {
                    return Err(busy_error());
                }
                Ok(core.src.trust)
            })
            .await??;
        let runner = Op::checked_by(
            &PathBuf::from(&op_path),
            self.shared.dir(),
            token.clone(),
            trust,
        );
        let (vault_id, vault_name) = runner.vault(&vault).await.map_err(op_error)?;
        self.shared
            .run(move |core| -> R<Value> {
                let source = core
                    .vault
                    .set_onepassword_source(&NewOnePasswordSource {
                        vault_id: &vault_id,
                        vault_name: &vault_name,
                        op_path: &op_path,
                        token: &token,
                    })
                    .v()?;
                core.src.forget();
                Ok(source_view(&source))
            })
            .await?
    }

    /// `POST /v1/sources/remove`: forget the source and its token; its
    /// credentials stay. Not while a sync runs, so a sync always records
    /// what it made.
    pub(super) async fn sources_remove(&self) -> R<Value> {
        let removed = self
            .shared
            .run(|core| -> R<bool> {
                if core.src.syncing {
                    return Err(busy_error());
                }
                let removed = core.vault.remove_onepassword_source().v()?;
                core.src.forget();
                Ok(removed)
            })
            .await??;
        Ok(json!({"removed": removed}))
    }

    /// `POST /v1/sources/sync`, the loop, and the first run after `source
    /// add`: read the vault and do what [`mapping::plan`] says.
    pub(crate) async fn sources_sync(&self, trigger: &'static str) -> R<Value> {
        let now = now_ms();
        let started = self
            .shared
            .run(move |core| -> R<Started> {
                let source = core.vault.onepassword_source().v()?.ok_or_else(no_source)?;
                let since = now - core.src.last_sync_ms;
                if since < SYNC_GAP_MS {
                    let wait = (SYNC_GAP_MS - since + 999) / 1000;
                    return Err(dr(
                        C::QuotaExceeded,
                        "the source synced under a minute ago",
                        "source_throttle",
                    )
                    .retry(wait as u64));
                }
                if core.src.syncing {
                    return Err(busy_error());
                }
                let token = core.vault.onepassword_token().v()?.ok_or_else(no_source)?;
                let live = live_credentials(core)?;
                core.src.syncing = true;
                core.src.last_sync_ms = now;
                Ok(Started {
                    source,
                    token,
                    trust: core.src.trust,
                    live,
                    problems: core.src.problems.clone(),
                })
            })
            .await??;
        // Frees the source if this sync stops early; the final write frees it otherwise.
        let mut held = Syncing(Some(self.shared.clone()));
        let Started {
            source,
            token,
            trust,
            live,
            problems,
        } = started;
        let runner = Op::checked_by(
            &PathBuf::from(&source.op_path),
            self.shared.dir(),
            token,
            trust,
        );

        // Read: the list, then each item that is new, edited or lost, unless
        // it had a problem at this version already.
        let list = runner.list(&source.vault_id).await.map_err(op_error)?;
        let mut fetched: BTreeMap<String, Result<CredentialSpec, String>> = BTreeMap::new();
        let mut keys: BTreeMap<String, SecretString> = BTreeMap::new();
        // Items `op` failed to read (a timeout, a rate limit): read again next time.
        let mut unread = BTreeSet::new();
        for id in mapping::items_to_fetch(&list, &source.items, &live) {
            let version = list.iter().find(|i| i.id == id).map_or(0, |i| i.version);
            if let Some((_, p)) = problems.get(&id).filter(|(v, _)| *v == version) {
                fetched.insert(id, Err(p.clone()));
                continue;
            }
            if self.shared.run(|core| core.vault.locked()).await? {
                return Err(d(C::Locked, "the vault is locked"));
            }
            let read = runner.item(&source.vault_id, &id).await;
            if read.is_err() {
                unread.insert(id.clone());
            }
            let mapped = match read {
                Ok(item) => {
                    let pinned = source.items.get(&id).map(|s| s.slug.as_str());
                    mapping::map_item(item.value(), pinned).map(|m| {
                        keys.insert(id.clone(), m.secret);
                        m.spec
                    })
                }
                Err(OpError::Failed(why)) => Err(format!("1Password said: {why}")),
                Err(e @ (OpError::TimedOut | OpError::TooLarge | OpError::Output(_))) => {
                    Err(format!("could not read it: {e}"))
                }
                Err(e) => return Err(op_error(e)),
            };
            fetched.insert(id, mapped);
        }
        let rows = mapping::plan(&list, &fetched, &source.items, &live);

        // Write, checking each credential again as it is now: the key may
        // replace one only where it already goes.
        let source_id = source.id.clone();
        let owned = source.items.clone();
        let versions: BTreeMap<String, u64> =
            list.iter().map(|i| (i.id.clone(), i.version)).collect();
        let mut waiting = needs_you(&rows);
        let written = self
            .shared
            .run(move |core| -> R<Value> {
                // Removed (a panic, `source rm`) while 1Password was read: write nothing.
                if core.vault.onepassword_source().v()?.map(|s| s.id) != Some(source_id.clone()) {
                    return Err(no_source());
                }
                let live = live_credentials(core)?;
                let mut results = Vec::new();
                for row in &rows {
                    let (Some(spec), Some(secret)) = (&row.spec, keys.remove(&row.item_id)) else {
                        continue;
                    };
                    let done = match row.action {
                        Action::Add => add_from_spec(core, spec, secret).map(|id| (id, "added")),
                        _ => {
                            let target = if row.action == Action::Update {
                                owned.get(&row.item_id).and_then(|s| live.iter().find(|c| c.id == s.cred_id))
                            } else {
                                live.iter()
                                    .find(|c| c.slug == spec.slug)
                                    .filter(|c| !owned.values().any(|s| s.cred_id == c.id))
                            };
                            match target {
                                Some(c) if mapping::fixed_differences(spec, c).is_empty() => match row.action {
                                    Action::Adopt => match holds_key(core, &c.id, &secret) {
                                        Ok(true) => Ok((c.id.clone(), "adopted")),
                                        Ok(false) => {
                                            waiting.push(json!({"item_id": row.item_id, "title": row.title, "slug": row.slug,
                                                "detail": "a credential by this name is already here with another key: give the item the same key, or remove the credential so the item is added"}));
                                            continue;
                                        }
                                        Err(e) => Err(e),
                                    },
                                    _ => rotate_to(core, &c.id, secret).map(|what| (c.id.clone(), what)),
                                },
                                _ => Err(d(C::PolicyDenied, "its credential changed during the sync; it is looked at again next time")),
                            }
                        }
                    };
                    let (outcome, detail) = match done {
                        Ok((cred_id, outcome)) => {
                            let kept = SourceItem { cred_id, slug: spec.slug.clone(), version: spec.version };
                            match core.vault.set_source_item(&row.item_id, &kept).v() {
                                Ok(()) => (outcome, String::new()),
                                Err(e) => (outcome, format!("done, but the source could not record it: {}", e.detail)),
                            }
                        }
                        Err(e) => ("failed", e.detail.clone()),
                    };
                    results.push(json!({"item_id": row.item_id, "slug": row.slug, "outcome": outcome, "detail": detail}));
                }
                let _ = core.vault.mark_source_checked();
                // Remember problems at the version read, for items still listed
                // and read.
                core.src.problems = fetched
                    .into_iter()
                    .filter(|(id, _)| !unread.contains(id))
                    .filter_map(|(id, r)| Some((id.clone(), (*versions.get(&id)?, r.err()?))))
                    .collect();
                let summary = json!({
                    "at": crate::util::iso_of_ms(now),
                    "trigger": trigger,
                    "results": results,
                    "needs_you": waiting,
                });
                // A routine run that changed nothing isn't recorded: that
                // would be four records an hour saying nothing.
                if !results.is_empty() || trigger != "auto" {
                    let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for r in &results {
                        let outcome = r["outcome"].as_str().unwrap_or("").to_string();
                        by.entry(outcome).or_default().push(r["slug"].as_str().unwrap_or("").to_string());
                    }
                    core.audit_opt(
                        "source.synced",
                        json!({"source_id": source_id, "trigger": trigger, "results": by,
                               "needs_you": summary["needs_you"].as_array().map_or(0, Vec::len)}),
                    );
                }
                core.decided();
                core.src.last_sync = Some(summary.clone());
                core.src.syncing = false;
                Ok(summary)
            })
            .await?;
        if written.is_ok() {
            held.0 = None;
        }
        written
    }

    /// The background check: sync the source every [`SYNC_EVERY_MS`] while
    /// the vault is unlocked. A failure is kept for `source list` and
    /// audited by its code, never 1Password's text.
    pub(crate) async fn source_sync_loop(self: std::sync::Arc<Self>) {
        loop {
            tokio::time::sleep(SYNC_TICK).await;
            let now = now_ms();
            let due = self
                .shared
                .run(move |core| sync_due(core, now))
                .await
                .unwrap_or(false);
            if !due {
                continue;
            }
            if let Err(e) = self.sources_sync("auto").await {
                let detail = e.detail.clone();
                let code = rule_of(&e).unwrap_or("source_failed").to_string();
                let _ = self
                    .shared
                    .run(move |core| {
                        core.audit_opt("source.failed", json!({"reason_code": code}));
                        core.src.last_sync =
                            Some(json!({"at": crate::util::iso_of_ms(now), "trigger": "auto", "error": detail}));
                    })
                    .await;
            }
        }
    }
}

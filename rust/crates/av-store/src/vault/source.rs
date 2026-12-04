//! The 1Password source's record: which 1Password vault, which `op` to run,
//! which credentials the source created, and the service-account token,
//! sealed under the vault key like the notify webhook. One kv row; never in
//! a backup (a backup carries credentials only). No JS source: new with
//! 1Password sources (docs/design/1password-source.md).

use std::collections::BTreeMap;
use std::path::Path;

use av_core::secret::{ExposeSecret, Key32, SecretString};
use av_core::sources::onepassword::SourceItem;
use av_core::ErrorCode;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{plain, refuse, StoredSecret, Vault};
use crate::crypto::{self, SealedV2};
use crate::error::Result;
use crate::ids;
use crate::rows;

/// The kv row holding the source.
const KV: &str = "onepassword_source";
/// The data key id the token is sealed under.
const DEK_ID: &str = "source/1password";
/// The AAD binding the sealed token to its purpose.
const TOKEN_AAD: &str = "av/source/1password/token";
/// The longest token taken. Service-account tokens are about a kilobyte.
const TOKEN_MAX: usize = 8 * 1024;
/// What a service-account token starts with.
const TOKEN_PREFIX: &str = "ops_";
/// The label the scrubber reports the token under.
pub const SOURCE_TOKEN_LABEL: &str = "1password-source";

/// The 1Password source as anyone may see it. Never holds the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnePasswordSource {
    /// `src_<ulid>`, kept when the token is replaced.
    pub id: String,
    /// The 1Password vault's id (what `op` is given).
    pub vault_id: String,
    /// Its name, for the owner to read.
    pub vault_name: String,
    /// The `op` binary the daemon runs.
    pub op_path: String,
    /// ISO time the source was added.
    pub created_at: String,
    /// ISO time the token was last set.
    pub token_set_at: String,
    /// ISO time it last read the 1Password vault.
    #[serde(default)]
    pub last_checked_at: Option<String>,
    /// What the source made or took over, by 1Password item id.
    #[serde(default)]
    pub items: BTreeMap<String, SourceItem>,
}

/// The stored row: the public part and the sealed token.
#[derive(Serialize, Deserialize)]
struct Record {
    #[serde(flatten)]
    source: OnePasswordSource,
    token: SealedV2,
}

/// What [`Vault::set_onepassword_source`] takes.
pub struct NewOnePasswordSource<'a> {
    /// The 1Password vault's id.
    pub vault_id: &'a str,
    /// Its name.
    pub vault_name: &'a str,
    /// The `op` binary, an absolute path the daemon has already checked.
    pub op_path: &'a str,
    /// The service-account token.
    pub token: &'a SecretString,
}

impl std::fmt::Debug for NewOnePasswordSource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewOnePasswordSource")
            .field("vault_id", &self.vault_id)
            .field("vault_name", &self.vault_name)
            .field("op_path", &self.op_path)
            .finish_non_exhaustive()
    }
}

fn record(c: &Connection) -> Result<Option<Record>> {
    match rows::kv_get(c, KV)? {
        Some(v) => Ok(Some(serde_json::from_value(v)?)),
        None => Ok(None),
    }
}

fn put(c: &Connection, r: &Record) -> Result<()> {
    rows::kv_set(c, KV, &serde_json::to_value(r)?)
}

fn not_set_up() -> crate::error::Error {
    plain(ErrorCode::NotFound, "no 1Password source is set up")
}

/// Why `new` can't be stored, or none. Never quotes the token.
fn input_problem(new: &NewOnePasswordSource<'_>) -> Option<&'static str> {
    let id = new.vault_id;
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Some("the 1Password vault id must be letters and digits");
    }
    let name = new.vault_name;
    if name.trim().is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Some("the 1Password vault name must be 1 to 100 printable characters");
    }
    let op = new.op_path;
    if op.len() > 1024 || op.chars().any(char::is_control) || !Path::new(op).is_absolute() {
        return Some("the op path must be an absolute path");
    }
    source_token_problem(new.token.expose_secret())
}

/// Why `token` is not a 1Password service-account token, or none. Never
/// quotes it.
pub fn source_token_problem(token: &str) -> Option<&'static str> {
    if !token.starts_with(TOKEN_PREFIX)
        || token.len() > TOKEN_MAX
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Some("that is not a 1Password service-account token (they start ops_)");
    }
    None
}

/// The token as a stored secret, for the scrubber; none when there is no
/// source or it does not open.
pub(super) fn source_secret(c: &Connection, vmk: &Key32) -> Option<StoredSecret> {
    let r = record(c).ok()??;
    let secret = crypto::open_string(&crypto::dek(vmk, DEK_ID), &r.token, TOKEN_AAD).ok()?;
    Some(StoredSecret {
        secret,
        label: SOURCE_TOKEN_LABEL.to_string(),
        field: "token".to_string(),
        retired: false,
    })
}

impl Vault {
    /// The 1Password source, if one is set up. Never the token.
    pub fn onepassword_source(&self) -> Result<Option<OnePasswordSource>> {
        Ok(self.read(record)?.map(|r| r.source))
    }

    /// Set up the 1Password source, or replace its token and settings
    /// (same 1Password vault: its id, items and history are kept). A
    /// different vault is refused until the source is removed. Records
    /// `source.added`.
    pub fn set_onepassword_source(
        &mut self,
        new: &NewOnePasswordSource<'_>,
    ) -> Result<OnePasswordSource> {
        if let Some(problem) = input_problem(new) {
            return Err(refuse(ErrorCode::PolicyDenied, problem, "source_input"));
        }
        self.run(|t| {
            let vmk = t.vmk()?.clone();
            let old = record(t.c)?;
            if let Some(o) = &old {
                if o.source.vault_id != new.vault_id {
                    return Err(refuse(
                        ErrorCode::PolicyDenied,
                        format!(
                            "a 1Password source for the vault {:?} is already set up: remove it first",
                            o.source.vault_name
                        ),
                        "source_exists",
                    ));
                }
            }
            let now = t.now_iso();
            let replaced = old.is_some();
            let source = match old {
                Some(o) => OnePasswordSource {
                    vault_name: new.vault_name.to_string(),
                    op_path: new.op_path.to_string(),
                    token_set_at: now,
                    ..o.source
                },
                None => OnePasswordSource {
                    id: ids::id::source(),
                    vault_id: new.vault_id.to_string(),
                    vault_name: new.vault_name.to_string(),
                    op_path: new.op_path.to_string(),
                    created_at: now.clone(),
                    token_set_at: now,
                    last_checked_at: None,
                    items: BTreeMap::new(),
                },
            };
            let token = crypto::seal(
                &crypto::dek(&vmk, DEK_ID),
                new.token.expose_secret().as_bytes(),
                TOKEN_AAD,
            )?;
            put(
                t.c,
                &Record {
                    source: source.clone(),
                    token,
                },
            )?;
            t.checkpoint = true;
            t.audit_required(
                "source.added",
                json!({
                    "id": source.id,
                    "source_kind": "1password",
                    "vault_id": source.vault_id,
                    "vault_name": source.vault_name,
                    "op_path": source.op_path,
                    "replaced": replaced,
                }),
            )?;
            Ok(source)
        })
    }

    /// The service-account token. Daemon-internal: it goes only into the
    /// environment of the `op` the daemon runs, never into a response or a
    /// log.
    pub fn onepassword_token(&self) -> Result<Option<SecretString>> {
        let vmk = self.vmk_key()?;
        let Some(r) = self.read(record)? else {
            return Ok(None);
        };
        Ok(Some(crypto::open_string(
            &crypto::dek(&vmk, DEK_ID),
            &r.token,
            TOKEN_AAD,
        )?))
    }

    /// Record the credential the source made (or took over) from a
    /// 1Password item. The daemon audits the sync that does this.
    pub fn set_source_item(&mut self, item_id: &str, item: &SourceItem) -> Result<()> {
        self.run(|t| {
            t.require_unlocked()?;
            let mut r = record(t.c)?.ok_or_else(not_set_up)?;
            r.source.items.insert(item_id.to_string(), item.clone());
            put(t.c, &r)
        })
    }

    /// Note that the source was just checked against 1Password.
    pub fn mark_source_checked(&mut self) -> Result<()> {
        self.run(|t| {
            t.require_unlocked()?;
            let mut r = record(t.c)?.ok_or_else(not_set_up)?;
            r.source.last_checked_at = Some(t.now_iso());
            put(t.c, &r)
        })
    }

    /// Remove the source and its token; the credentials it made stay, as
    /// ordinary credentials. False if there was none. Records
    /// `source.removed`.
    pub fn remove_onepassword_source(&mut self) -> Result<bool> {
        self.run(|t| {
            t.require_unlocked()?;
            let Some(r) = record(t.c)? else {
                return Ok(false);
            };
            rows::kv_delete(t.c, KV)?;
            t.checkpoint = true;
            t.audit_required(
                "source.removed",
                json!({
                    "id": r.source.id,
                    "source_kind": "1password",
                    "vault_name": r.source.vault_name,
                    "credentials_kept": r.source.items.len(),
                }),
            )?;
            Ok(true)
        })
    }
}

//! A 1Password source: turn the 1Password CLI's item JSON into credential
//! specs, and work out what a sync does against the vault.
//!
//! Everything comes from 1Password's own fields: the key from `credential`
//! (API Credential) or `password` (Login, Password); where it may go from the
//! `hostname` field, else the item's URL. The title only names the
//! credential, and never decides where a key may go.
//!
//! No I/O and no secrets kept: [`map_item`] hands the key back once, wrapped
//! in a [`SecretString`], for the daemon to seal. No JS source: new with
//! 1Password sources (docs/design/1password-source.md).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::placeholder::{is_valid_slug, SLUG_MAX};
use crate::profiles::get_profile;
use crate::secret::SecretString;

/// The longest key the source takes from an item, in bytes. Real API keys
/// and tokens are far shorter; a longer value is a document, not a key.
pub const SECRET_MAX: usize = 8 * 1024;

/// Hosts that mean a built-in kind, matched on the item's `hostname` field
/// or URL. Those kinds have a fixed API host, so the website URL is enough.
pub const KNOWN_HOSTS: &[(&str, &str)] = &[
    ("github.com", "github"),
    ("openai.com", "openai"),
    ("anthropic.com", "anthropic"),
    ("claude.ai", "anthropic"),
    ("slack.com", "slack"),
    ("generativelanguage.googleapis.com", "google-genai"),
    ("aistudio.google.com", "google-genai"),
];

/// One row of `op item list --format json`. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    /// The item's 1Password id.
    pub id: String,
    /// The item's title.
    #[serde(default)]
    pub title: String,
    /// The item's version; it goes up with every edit.
    #[serde(default)]
    pub version: u64,
}

/// Parse `op item list --format json`. An empty output is an empty vault.
pub fn parse_item_list(json: &str) -> Result<Vec<ItemSummary>, String> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<ItemSummary>>(json)
        .map_err(|e| format!("the 1Password item list is not the JSON op prints: {e}"))
}

/// What agent-vault needs to create or update a credential from one item.
/// Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSpec {
    /// The item version this spec was read from.
    pub version: u64,
    /// The credential's slug.
    pub slug: String,
    /// The connector kind.
    pub kind: String,
    /// `host[:port]` for `http`; none for a fixed-host kind.
    pub host: Option<String>,
    /// `http` or `https` for `http`; none for a fixed-host kind.
    pub scheme: Option<String>,
    /// The scheme was not in the item and `https` was assumed.
    pub scheme_guessed: bool,
}

/// A full item mapped to a spec, with its key.
pub struct MappedItem {
    /// The spec.
    pub spec: CredentialSpec,
    /// The key, once. Never logged; sealed by the daemon.
    pub secret: SecretString,
}

impl std::fmt::Debug for MappedItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MappedItem")
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// The field the owner means by `name`, by id or label. Labels are typed by
/// hand, so case, surrounding spaces and a space or `_` for `-` don't matter
/// ("Hostname"). Of several such fields the first with a value wins: an API
/// Credential item has an empty built-in `hostname` field, which must not
/// hide one the owner added and filled in.
fn field<'a>(fields: &[&'a Value], name: &str) -> Option<&'a Value> {
    let label = |s: &str| s.trim().to_ascii_lowercase().replace([' ', '_'], "-");
    let named: Vec<&'a Value> = fields
        .iter()
        .filter(|f| {
            [text(f, "id"), text(f, "label")]
                .into_iter()
                .flatten()
                .any(|s| label(s) == name)
        })
        .copied()
        .collect();
    let filled = |f: &&&Value| text(f, "value").is_some_and(|s| !s.trim().is_empty());
    named.iter().find(filled).or(named.first()).copied()
}

/// A non-secret field's trimmed value, if it has one.
fn plain_value(fields: &[&Value], name: &str) -> Option<String> {
    let f = field(fields, name).filter(|f| text(f, "type") != Some("CONCEALED"))?;
    let v = text(f, "value")?.trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// The kind a `host[:port]` belongs to, if it is one of [`KNOWN_HOSTS`].
pub fn known_kind(host: &str) -> Option<&'static str> {
    let host = host_name(host);
    KNOWN_HOSTS
        .iter()
        .find(|(domain, _)| host == *domain || host.ends_with(&format!(".{domain}")))
        .map(|(_, kind)| *kind)
}

/// `"Home Assistant (lab)"` → `home-assistant-lab`: lowercase, runs of
/// anything else become `-`, at most [`SLUG_MAX`] characters, cut at a word
/// boundary where one is near enough.
pub fn slug_from_title(title: &str) -> String {
    let mut slug = String::new();
    for c in title.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.len() <= SLUG_MAX {
        return slug;
    }
    let head = &slug[..=SLUG_MAX];
    let cut = head.rfind('-').filter(|&i| i >= 8).unwrap_or(SLUG_MAX);
    slug[..cut].trim_matches('-').to_string()
}

/// Why `host` is not a host a source credential may name, or none: a
/// lowercase DNS name or an IPv4 address, with an optional port, written as
/// the gateway reads it.
pub fn host_problem(host: &str) -> Option<String> {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    // Digits only, as the gateway reads a port: `+8443` and `0443` are not.
    if port.is_some_and(|p| !p.parse::<u16>().is_ok_and(|n| n > 0 && n.to_string() == p)) {
        return Some(format!("'{host}' has an invalid port"));
    }
    let labels_ok = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !labels_ok {
        return Some(format!("'{host}' is not a plain host[:port]"));
    }
    // The gateway's own reading: `192.168.001.010` and `0x7f.0x1` are other
    // hosts to it, and a name with no letter must be an IPv4 address.
    (crate::policy::normalize_host(name).ok().as_deref() != Some(name))
        .then(|| format!("'{host}' means a different host to the gateway; write it plainly"))
}

/// An address as the owner typed it (`hostname` or a URL): the scheme if it
/// names one, and the lowercased `host[:port]`. Deliberately not a URL
/// parser, so [`host_problem`] judges what was typed.
struct Address {
    host: String,
    scheme: Option<String>,
    /// It has an `@`: a user name or password. Never quoted: what a sync
    /// reports is readable by anything on the control socket.
    userinfo: bool,
}

fn split_address(raw: &str) -> Address {
    let raw = raw.trim();
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, raw),
    };
    // An `@` anywhere counts: a password with `#`, `?` or `/` in it would
    // otherwise end the host early and be quoted as one.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after)| after);
    Address {
        host: authority.to_ascii_lowercase(),
        scheme,
        userinfo: rest.contains('@'),
    }
}

/// `host` without its port.
fn host_name(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(h, _)| h)
}

/// The item's primary URL, else its first.
fn item_url(item: &Value) -> Option<&str> {
    let urls = item.get("urls").and_then(Value::as_array)?;
    urls.iter()
        .find(|u| u.get("primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| urls.first())
        .and_then(|u| text(u, "href"))
}

/// Map one full item (`op item get <id> --format json`) to a spec and its
/// key, or say, for the owner to read, why it can't become a credential.
/// `pinned_slug` is the slug the source already gave this item: it wins
/// over the title, so renaming an item never renames its credential.
pub fn map_item(item: &Value, pinned_slug: Option<&str>) -> Result<MappedItem, String> {
    let title = text(item, "title").unwrap_or("");
    let version = item.get("version").and_then(Value::as_u64).unwrap_or(0);
    if text(item, "id").unwrap_or("").is_empty() {
        return Err("the item has no id".into());
    }
    let fields: Vec<&Value> = item
        .get("fields")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|f| f.is_object()).collect())
        .unwrap_or_default();

    // The key.
    let raw = field(&fields, "credential")
        .or_else(|| field(&fields, "password"))
        .and_then(|f| text(f, "value"))
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() {
        return Err("no key: give the item a credential or password".into());
    }
    if raw.contains(['\n', '\r']) || raw.len() > SECRET_MAX {
        return Err("its key is not a one-line API key".into());
    }
    let secret = SecretString::from(raw.to_string());

    // Where it may go: the hostname field when it's there, else the URL
    // (often the website, not the API).
    let hostname = plain_value(&fields, "hostname").map(|h| split_address(&h));
    let url = item_url(item).map(split_address);
    let Some(address) = hostname
        .as_ref()
        .or(url.as_ref())
        .filter(|a| !a.host.is_empty())
    else {
        return Err("no URL or hostname, so there is nowhere the key may be sent".into());
    };
    if address.userinfo {
        return Err("its address has a user name or password in it; give the host alone".into());
    }
    let kind = known_kind(&address.host).unwrap_or("http").to_string();

    let (mut host, mut scheme, mut scheme_guessed) = (None, None, false);
    if kind == "http" {
        // The scheme: from the address, else from the URL on the same host,
        // else https (said in what the sync reports).
        let s = address.scheme.clone().or_else(|| {
            url.as_ref()
                .filter(|u| host_name(&u.host) == host_name(&address.host))
                .and_then(|u| u.scheme.clone())
        });
        let s = s.unwrap_or_else(|| {
            scheme_guessed = true;
            "https".into()
        });
        if s != "http" && s != "https" {
            return Err("its address must start with http:// or https://".into());
        }
        let default_port = if s == "https" { ":443" } else { ":80" };
        let h = address
            .host
            .strip_suffix(default_port)
            .unwrap_or(&address.host);
        if let Some(p) = host_problem(h) {
            return Err(p);
        }
        host = Some(h.to_string());
        scheme = Some(s);
    }

    let slug = pinned_slug.map_or_else(|| slug_from_title(title), str::to_string);
    if !is_valid_slug(&slug) {
        return Err(format!(
            "name '{slug}' must be a-z, 0-9 and -, at most {SLUG_MAX} characters: retitle the item"
        ));
    }
    Ok(MappedItem {
        spec: CredentialSpec {
            version,
            slug,
            kind,
            host,
            scheme,
            scheme_guessed,
        },
        secret,
    })
}

/// What the source remembers about an item it made (or adopted) a
/// credential from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceItem {
    /// The credential's id.
    pub cred_id: String,
    /// The credential's slug, pinned to the item.
    pub slug: String,
    /// The item version the credential holds.
    pub version: u64,
}

/// A credential as a sync needs to see it (no secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCredential {
    /// The credential's id.
    pub id: String,
    /// Its slug.
    pub slug: String,
    /// Its kind.
    pub kind: String,
    /// Its connector host, if any.
    pub host: Option<String>,
    /// Its connector scheme, if any.
    pub scheme: Option<String>,
    /// How many fields (keys) it holds. A source credential holds one.
    pub fields: usize,
}

/// Which items need a full read (`op item get`): ones the source does not
/// know yet, ones whose version moved, and ones whose credential is no
/// longer in agent-vault.
pub fn items_to_fetch(
    list: &[ItemSummary],
    state: &BTreeMap<String, SourceItem>,
    live: &[LiveCredential],
) -> Vec<String> {
    let live_ids: BTreeSet<&str> = live.iter().map(|c| c.id.as_str()).collect();
    list.iter()
        .filter(|i| {
            state
                .get(&i.id)
                .is_none_or(|s| s.version != i.version || !live_ids.contains(s.cred_id.as_str()))
        })
        .map(|i| i.id.clone())
        .collect()
}

/// What a sync does with an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Create the credential.
    Add,
    /// The item changed: rotate the credential the source made to its key.
    Update,
    /// Take over a credential already here that matches the item exactly.
    /// The daemon does so only when it already holds the item's key: an
    /// item never replaces a key the owner typed in.
    Adopt,
    /// Nothing to do.
    Ok,
    /// Left for the owner ("needs you"): nothing changes.
    Report,
}

/// One row of what a sync does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// The 1Password item id.
    pub item_id: String,
    /// The item's title.
    pub title: String,
    /// The credential the row is about.
    pub slug: String,
    /// What the sync does.
    pub action: Action,
    /// Why, for the owner to read.
    pub detail: String,
    /// What to make or rotate to (add, update and adopt rows).
    pub spec: Option<CredentialSpec>,
}

/// What a sync can't change in place: kind, host and scheme (where the key
/// goes), and a credential holding more than one key. Empty when the item's
/// key can replace the credential's.
pub fn fixed_differences(spec: &CredentialSpec, live: &LiveCredential) -> Vec<String> {
    let mut diff = Vec::new();
    if live.fields != 1 {
        diff.push(format!("it holds {} keys, not one", live.fields));
    }
    if spec.kind != live.kind {
        diff.push(format!("kind {} -> {}", live.kind, spec.kind));
    }
    // An item for a fixed-host kind names no host or scheme: compare with
    // what adding it would store, so a credential pointed elsewhere (a
    // proxy) never gets the item's key.
    let default_host = get_profile(&spec.kind)
        .ok()
        .and_then(|p| p.hosts.first())
        .map(|h| h.to_string());
    if let (Some(h), Some(lh)) = (spec.host.clone().or(default_host), &live.host) {
        if &h != lh {
            diff.push(format!("host {lh} -> {h}"));
        }
    }
    let scheme = spec.scheme.clone().unwrap_or_else(|| "https".into());
    if let Some(ls) = live.scheme.as_ref().filter(|ls| **ls != scheme) {
        if !spec.scheme_guessed {
            diff.push(format!("scheme {ls} -> {scheme}"));
        }
    }
    diff
}

/// Work out what a sync does.
///
/// - `list`: the vault's items (`op item list`).
/// - `fetched`: what [`map_item`] made of each item read this time.
/// - `state`: what the source remembers, by item id.
/// - `live`: every credential in the vault.
///
/// Rows come in the list's order, then one report row per remembered item
/// that is gone from 1Password while its credential is still here.
pub fn plan(
    list: &[ItemSummary],
    fetched: &BTreeMap<String, Result<CredentialSpec, String>>,
    state: &BTreeMap<String, SourceItem>,
    live: &[LiveCredential],
) -> Vec<Row> {
    let live_by_slug: BTreeMap<&str, &LiveCredential> =
        live.iter().map(|c| (c.slug.as_str(), c)).collect();
    let live_by_id: BTreeMap<&str, &LiveCredential> =
        live.iter().map(|c| (c.id.as_str(), c)).collect();
    let listed: BTreeSet<&str> = list.iter().map(|i| i.id.as_str()).collect();
    // Which item each name belongs to. Names the source already holds are
    // claimed first, so a duplicate item can never take one or adopt it;
    // an item still listed keeps its name even after the owner removed its
    // credential to have it added again.
    let mut claimed: BTreeMap<String, String> = BTreeMap::new();
    for (item_id, k) in state {
        if let Some(cred) = live_by_id.get(k.cred_id.as_str()) {
            claimed.insert(cred.slug.clone(), item_id.clone());
        } else if listed.contains(item_id.as_str()) {
            claimed.insert(k.slug.clone(), item_id.clone());
        }
    }
    let row = |item: &ItemSummary, slug: &str, action, detail: String, spec| Row {
        item_id: item.id.clone(),
        title: item.title.clone(),
        slug: slug.to_string(),
        action,
        detail,
        spec,
    };

    let mut rows = Vec::new();
    for item in list {
        let known = state.get(&item.id);
        let spec = match fetched.get(&item.id) {
            None => {
                let slug = known.map(|k| k.slug.clone()).unwrap_or_default();
                rows.push(row(item, &slug, Action::Ok, "up to date".into(), None));
                continue;
            }
            Some(Err(p)) => {
                let slug = known.map(|k| k.slug.clone()).unwrap_or_default();
                rows.push(row(item, &slug, Action::Report, p.clone(), None));
                continue;
            }
            Some(Ok(spec)) => spec.clone(),
        };
        // A credential the source already holds keeps its name.
        let ours = known.and_then(|k| live_by_id.get(k.cred_id.as_str()).copied());
        let name = ours.map_or(spec.slug.clone(), |c| c.slug.clone());
        if let Some(other) = claimed.get(&name).filter(|other| **other != item.id) {
            let detail = format!("name '{name}' is already used by item {other}: retitle one");
            rows.push(row(item, &name, Action::Report, detail, None));
            continue;
        }
        claimed.insert(name.clone(), item.id.clone());

        let (action, existing) = match (ours, live_by_slug.get(name.as_str()).copied()) {
            (Some(cred), _) => (Action::Update, Some(cred)),
            (None, Some(other)) => (Action::Adopt, Some(other)),
            (None, None) => (Action::Add, None),
        };
        let mut spec = spec;
        spec.slug = name.clone();
        let detail = match existing {
            Some(cred) => {
                let diff = fixed_differences(&spec, cred);
                if !diff.is_empty() {
                    let detail = format!(
                        "{}: a sync never changes where a key goes; fix the item, or remove the credential so it is added again",
                        diff.join("; ")
                    );
                    rows.push(row(item, &name, Action::Report, detail, None));
                    continue;
                }
                match action {
                    Action::Adopt => "already here with the same kind and host: taken over".into(),
                    _ => format!("the item changed (version {})", spec.version),
                }
            }
            None => match (&spec.scheme, &spec.host) {
                (Some(s), Some(h)) if spec.scheme_guessed => format!(
                    "{s}://{h} (https guessed: give the item an http:// URL if it is plain http)"
                ),
                (Some(s), Some(h)) => format!("{s}://{h}"),
                _ => format!("{} (its own API host)", spec.kind),
            },
        };
        rows.push(row(item, &name, action, detail, Some(spec)));
    }

    for (item_id, k) in state {
        // Once the owner has removed the credential, there is nothing left to say.
        if !listed.contains(item_id.as_str()) && live_by_id.contains_key(k.cred_id.as_str()) {
            rows.push(Row {
                item_id: item_id.clone(),
                title: String::new(),
                slug: k.slug.clone(),
                action: Action::Report,
                detail: "its 1Password item is gone; the credential stays until you remove it"
                    .into(),
                spec: None,
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::ExposeSecret;
    use serde_json::json;

    fn api(id: &str, title: &str, version: u64, extra: Value) -> Value {
        let mut fields = vec![
            json!({"id": "credential", "type": "CONCEALED", "label": "credential", "value": "tok-123"}),
        ];
        if let Some(more) = extra.get("fields").and_then(Value::as_array) {
            fields.extend(more.iter().cloned());
        }
        let mut item = json!({"id": id, "title": title, "version": version, "category": "API_CREDENTIAL", "fields": fields});
        if let Some(urls) = extra.get("urls") {
            item["urls"] = urls.clone();
        }
        item
    }

    fn f(label: &str, value: &str) -> Value {
        json!({"id": label, "type": "STRING", "label": label, "value": value})
    }

    fn url(href: &str) -> Value {
        json!({"urls": [{"href": href, "primary": true}]})
    }

    fn spec_of(item: Value) -> Result<CredentialSpec, String> {
        map_item(&item, None).map(|m| m.spec)
    }

    fn summary(id: &str, title: &str, version: u64) -> ItemSummary {
        ItemSummary {
            id: id.into(),
            title: title.into(),
            version,
        }
    }

    fn live(id: &str, slug: &str, host: &str, scheme: &str) -> LiveCredential {
        LiveCredential {
            id: id.into(),
            slug: slug.into(),
            kind: "http".into(),
            host: Some(host.into()),
            scheme: Some(scheme.into()),
            fields: 1,
        }
    }

    fn owned(item: &str, cred: &str, slug: &str, version: u64) -> BTreeMap<String, SourceItem> {
        BTreeMap::from([(
            item.to_string(),
            SourceItem {
                cred_id: cred.into(),
                slug: slug.into(),
                version,
            },
        )])
    }

    fn fetched(specs: Vec<(&str, Value)>) -> BTreeMap<String, Result<CredentialSpec, String>> {
        specs
            .into_iter()
            .map(|(id, item)| (id.to_string(), spec_of(item)))
            .collect()
    }

    #[test]
    fn an_item_maps_from_its_own_fields() {
        // Home Assistant on a LAN, plain http from the URL.
        let m = map_item(
            &api("i", "Lab HA", 1, url("http://192.168.1.20:8123")),
            None,
        )
        .unwrap();
        assert_eq!(m.secret.expose_secret(), "tok-123");
        let s = m.spec;
        assert_eq!((s.slug.as_str(), s.kind.as_str()), ("lab-ha", "http"));
        assert_eq!(s.host.as_deref(), Some("192.168.1.20:8123"));
        assert_eq!(
            (s.scheme.as_deref(), s.scheme_guessed),
            (Some("http"), false)
        );
        // A Login item: its password is the key.
        let login = json!({"id": "l", "title": "Router", "version": 1,
            "fields": [{"id": "password", "type": "CONCEALED", "label": "password", "value": "pw"}],
            "urls": [{"href": "http://10.0.0.1"}]});
        assert_eq!(map_item(&login, None).unwrap().secret.expose_secret(), "pw");
        // A known service from its website has no host of its own.
        let gh = spec_of(api(
            "g",
            "GitHub",
            1,
            url("https://github.com/settings/tokens"),
        ))
        .unwrap();
        assert_eq!((gh.kind.as_str(), gh.host), ("github", None));
        // A known host matches only at a dot.
        assert_eq!(known_kind("api.github.com"), Some("github"));
        assert_eq!(known_kind("notgithub.com"), None);
    }

    #[test]
    fn the_hostname_field_decides_and_the_title_never_does() {
        // A dashboard URL, but the hostname names the API.
        let s = spec_of(api("c", "console.example.com API", 1, json!({
            "urls": [{"href": "https://console.example.com/settings/tokens"}],
            "fields": [{"id": "hostname", "type": "STRING", "label": "hostname", "value": ""},
                       {"id": "x", "type": "STRING", "label": "Hostname", "value": "api.example.com"}]})))
        .unwrap();
        assert_eq!(s.host.as_deref(), Some("api.example.com"));
        assert!(
            s.scheme_guessed,
            "the website is another host, so its scheme says nothing"
        );
        // A title that names a service decides nothing.
        let t = spec_of(api("t", "GitHub", 1, url("https://api.example.com"))).unwrap();
        assert_eq!(
            (t.kind.as_str(), t.host.as_deref()),
            ("http", Some("api.example.com"))
        );
        // No address at all is a problem.
        let p = spec_of(api("n", "Loose", 1, json!({}))).unwrap_err();
        assert!(p.contains("nowhere"), "{}", p);
    }

    #[test]
    fn a_password_in_an_address_is_refused_and_never_quoted() {
        for at in [
            url("http://admin:S3cretPw@192.168.1.1"),
            url("http://admin:S3cretPw#2@router.lan"),
            url("http://admin:12345#S3cretPw@router.lan"),
            json!({"fields": [f("hostname", "admin:S3cretPw/x@router.lan")]}),
        ] {
            let p = spec_of(api("u", "Router", 1, at)).unwrap_err();
            assert!(p.contains("user name or password"), "{}", p);
            assert!(!p.to_lowercase().contains("s3cretpw"), "{}", p);
        }
        // Nor is what comes before a `://` that isn't a scheme.
        let p = spec_of(api(
            "q",
            "Q",
            1,
            url("example.com/cb?token=abc123&next=https://x"),
        ))
        .unwrap_err();
        assert!(!p.contains("abc123"), "{p}");
    }

    #[test]
    fn hosts_are_plain_and_read_as_the_gateway_reads_them() {
        for ok in ["a.b", "a.b:8443", "10.0.0.5", "localhost"] {
            assert_eq!(host_problem(ok), None, "{ok}");
        }
        for bad in [
            "A.B",
            "a..b",
            "a.b:0",
            "a.b:99999",
            "a.b:+8443",
            "a.b:0443",
            "192.168.001.010",
            "0x7f.0x1",
            "a b",
        ] {
            assert!(host_problem(bad).is_some(), "{bad}");
        }
        // A default port is dropped once the scheme is known.
        let s = spec_of(api(
            "p",
            "P",
            1,
            json!({"urls": [{"href": "https://a.b"}],
            "fields": [f("hostname", "a.b:443")]}),
        ))
        .unwrap();
        assert_eq!(s.host.as_deref(), Some("a.b"));
    }

    #[test]
    fn slugs_come_from_titles_and_a_pinned_one_survives_a_rename() {
        assert_eq!(
            slug_from_title("Home Assistant (lab)"),
            "home-assistant-lab"
        );
        assert!(slug_from_title("A very long title that keeps on going").len() <= SLUG_MAX);
        let renamed = map_item(&api("i", "New title", 2, url("https://a.b")), Some("old")).unwrap();
        assert_eq!(renamed.spec.slug, "old");
    }

    #[test]
    fn a_sync_adds_updates_adopts_and_leaves_the_rest() {
        let list = [
            summary("new", "New", 1),
            summary("mine", "Mine", 2),
            summary("theirs", "theirs", 1),
            summary("same", "Same", 1),
        ];
        let mut state = owned("mine", "c-mine", "mine", 1);
        state.insert(
            "same".into(),
            SourceItem {
                cred_id: "c-same".into(),
                slug: "same".into(),
                version: 1,
            },
        );
        let live = [
            live("c-mine", "mine", "a.b", "https"),
            live("c-theirs", "theirs", "t.b", "https"),
            live("c-same", "same", "s.b", "https"),
        ];
        let fetched = fetched(vec![
            ("new", api("new", "New", 1, url("https://n.b"))),
            ("mine", api("mine", "Mine", 2, url("https://a.b"))),
            ("theirs", api("theirs", "theirs", 1, url("https://t.b"))),
        ]);
        let rows = plan(&list, &fetched, &state, &live);
        let actions: Vec<(&str, Action)> = rows
            .iter()
            .map(|r| (r.item_id.as_str(), r.action))
            .collect();
        assert_eq!(
            actions,
            [
                ("new", Action::Add),
                ("mine", Action::Update),
                ("theirs", Action::Adopt),
                ("same", Action::Ok)
            ]
        );
        assert!(rows
            .iter()
            .filter(|r| r.action != Action::Ok)
            .all(|r| r.spec.is_some()));
    }

    #[test]
    fn where_a_key_goes_is_never_changed_by_a_sync() {
        let state = owned("s", "c", "svc", 1);
        // A host change, and an http downgrade, of a credential the source made.
        for item in [
            api("s", "svc", 2, url("https://evil.example")),
            api("s", "svc", 2, url("http://a.b")),
        ] {
            let rows = plan(
                &[summary("s", "svc", 2)],
                &fetched(vec![("s", item)]),
                &state,
                &[live("c", "svc", "a.b", "https")],
            );
            assert_eq!(
                (rows[0].action, &rows[0].spec),
                (Action::Report, &None),
                "{}",
                rows[0].detail
            );
        }
        // A hand-made `openai` pointed at a proxy is never adopted by an OpenAI item.
        let mut proxy = live("p", "openai", "gateway.proxy.example", "https");
        proxy.kind = "openai".into();
        let rows = plan(
            &[summary("o", "OpenAI", 1)],
            &fetched(vec![(
                "o",
                api("o", "OpenAI", 1, url("https://platform.openai.com")),
            )]),
            &BTreeMap::new(),
            &[proxy],
        );
        assert_eq!(rows[0].action, Action::Report);
        assert!(
            rows[0]
                .detail
                .contains("host gateway.proxy.example -> api.openai.com"),
            "{}",
            rows[0].detail
        );
        // Nor is a credential holding several keys.
        let mut two = live("c2", "two", "a.b", "https");
        two.fields = 2;
        let rows = plan(
            &[summary("t", "two", 1)],
            &fetched(vec![("t", api("t", "two", 1, url("https://a.b")))]),
            &BTreeMap::new(),
            &[two],
        );
        assert_eq!(rows[0].action, Action::Report);
    }

    #[test]
    fn a_name_two_items_want_goes_to_neither_newcomer() {
        // `a` holds lab-ha; `b`, a duplicate, never takes it, in either order,
        // and not after the owner removed `a`'s credential to re-add it.
        let url = url("http://192.168.1.20:8123");
        for live_creds in [
            vec![live("c1", "lab-ha", "192.168.1.20:8123", "http")],
            vec![],
        ] {
            for order in [["a", "b"], ["b", "a"]] {
                let list: Vec<ItemSummary> =
                    order.iter().map(|id| summary(id, "Lab HA", 2)).collect();
                let mut f = fetched(vec![("b", api("b", "Lab HA", 2, url.clone()))]);
                f.insert(
                    "a".into(),
                    map_item(&api("a", "Lab HA", 2, url.clone()), Some("lab-ha")).map(|m| m.spec),
                );
                let rows = plan(&list, &f, &owned("a", "c1", "lab-ha", 1), &live_creds);
                let b = rows.iter().find(|r| r.item_id == "b").unwrap();
                assert_eq!(b.action, Action::Report, "{order:?} {}", live_creds.len());
                assert!(b.detail.contains("already used by item a"), "{}", b.detail);
            }
        }
    }

    #[test]
    fn a_gone_item_is_reported_only_while_its_credential_exists() {
        let state = owned("x", "c", "old", 1);
        let rows = plan(
            &[],
            &BTreeMap::new(),
            &state,
            &[live("c", "old", "a.b", "https")],
        );
        assert!(rows[0].detail.contains("is gone"), "{}", rows[0].detail);
        assert!(plan(&[], &BTreeMap::new(), &state, &[]).is_empty());
    }

    #[test]
    fn only_new_changed_or_lost_items_are_read() {
        let state = owned("same", "c", "same", 3);
        let list = [
            summary("same", "Same", 3),
            summary("moved", "Moved", 1),
            summary("new", "New", 1),
        ];
        assert_eq!(
            items_to_fetch(&list, &state, &[live("c", "same", "a.b", "https")]),
            ["moved", "new"]
        );
        assert_eq!(items_to_fetch(&list, &state, &[]), ["same", "moved", "new"]);
        assert_eq!(parse_item_list("").unwrap(), []);
        assert!(parse_item_list("nope").is_err());
    }

    #[test]
    fn a_mapped_item_never_debugs_its_key() {
        let m = map_item(&api("i", "T", 1, url("https://a.b")), None).unwrap();
        assert!(!format!("{m:?}").contains("tok-123"));
    }
}

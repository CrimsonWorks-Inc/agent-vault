//! ioLite Browser: the vault as a browser's proxy (docs/iolite-browser.md).
//!
//! The browser never holds a credential. The daemon runs one proxy on a
//! fixed loopback port; ioLite Browser always browses through it. Traffic to
//! a host some stored credential may reach is decrypted here with a
//! certificate the vault mints for that host; every other host is tunneled
//! untouched, and the vault never decrypts traffic it has no business with.
//!
//! Nothing is opened per browser. Each decrypted request names its own
//! session: a placeholder names the session it was issued to, a custody
//! token the session holding it. Such a request goes through the gateway
//! pipeline as `/t/https/<host>/<path>`, so a placeholder is substituted only
//! at its declared site, and cookies and login tokens the site returns are
//! kept here (custody) with a token in their place. A request that names no
//! session (a page before login) goes to the site as it is.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use av_core::scrub::ScrubEntry;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::http::{response, streamed, AvBody, Resp};
use crate::pipeline::{GatewayRequest, ListenerInfo, Pipeline, HOP_BY_HOP};

/// The listener kind the pipeline reads as browser mode.
pub const LISTENER_KIND: &str = "browser";
/// What a custody token starts with.
pub const CUSTODY_PREFIX: &str = "avc1.";
/// Characters after the prefix (130 bits of the CSPRNG).
const CUSTODY_CHARS: usize = 26;
/// A cookie shorter than this is a preference, not a credential, and goes to
/// the browser as it is. Session ids are long; `theme=dark` is not, and
/// scrubbing a two-letter value would rewrite every page.
pub const MIN_CUSTODY_LEN: usize = 16;
/// JSON keys whose string values are session tokens a site mints: Feathers
/// and api-core (`accessToken`), OAuth (`access_token`, `refresh_token`,
/// `id_token`) and their camel-case twins.
pub const TOKEN_KEYS: &[&str] = &[
    "accessToken",
    "access_token",
    "refreshToken",
    "refresh_token",
    "idToken",
    "id_token",
];
/// Largest request head the proxy reads (the CONNECT line and its headers).
const MAX_HEAD: usize = 16 * 1024;
/// Largest request body to a guarded host, as for any gateway request.
const MAX_BODY: usize = 16 * 1024 * 1024;

// ===================================================================== custody

/// One cookie the vault keeps for a browser session.
#[derive(Clone)]
struct Held {
    token: String,
    name: String,
    value: SecretString,
    /// Lower-case, without a leading dot.
    domain: String,
    /// No `Domain` attribute: only the host that set it.
    host_only: bool,
    path: String,
}

impl Held {
    fn matches(&self, host: &str, path: &str) -> bool {
        let host_ok = if self.host_only {
            host == self.domain
        } else {
            domain_match(host, &self.domain)
        };
        host_ok && path_match(path, &self.path)
    }
}

/// The cookie jars, one per browser session.
#[derive(Default)]
pub struct Jars {
    by_session: HashMap<String, Vec<Held>>,
}

impl Jars {
    /// Take the cookie in one `Set-Cookie` line from `host` into custody.
    /// Returns the line the browser gets instead, or `None` when it gets none.
    pub fn take_custody(
        &mut self,
        sid: &str,
        host: &str,
        req_path: &str,
        line: &str,
    ) -> Option<String> {
        let host = host.to_ascii_lowercase();
        let (pair, attrs) = match line.split_once(';') {
            Some((p, a)) => (p, Some(a)),
            None => (line, None),
        };
        let (name, value) = pair.split_once('=')?;
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() {
            return None;
        }
        let mut domain_attr: Option<String> = None;
        let mut path_attr: Option<String> = None;
        let mut deleting = false;
        for a in attrs.unwrap_or("").split(';') {
            let (k, v) = match a.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
                None => (a.trim().to_ascii_lowercase(), ""),
            };
            match k.as_str() {
                "domain" if !v.is_empty() => {
                    domain_attr = Some(v.trim_start_matches('.').to_ascii_lowercase())
                }
                "path" if v.starts_with('/') => path_attr = Some(v.to_string()),
                "max-age" => deleting |= v.parse::<i64>().is_ok_and(|n| n <= 0),
                _ => {}
            }
        }
        let (domain, host_only) = match domain_attr {
            Some(d) if domain_match(&host, &d) => (d, false),
            // A Domain the browser would reject anyway. Its raw header is
            // still readable over the DevTools protocol, so it goes nowhere.
            Some(_) => return None,
            None => (host.clone(), true),
        };
        let path = path_attr.unwrap_or_else(|| default_path(req_path));
        let rest = attrs.map(|a| format!(";{a}")).unwrap_or_default();
        let jar = self.by_session.entry(sid.to_string()).or_default();
        let same = |h: &Held| {
            h.name == name && h.domain == domain && h.host_only == host_only && h.path == path
        };
        if deleting || value.is_empty() {
            jar.retain(|h| !same(h));
            return Some(format!("{name}={rest}"));
        }
        // A CSRF token is not a credential: it is worthless without the
        // session cookie. Pages read it, from the cookie or from their own
        // HTML, and send it back; held, the page sees a custody token where
        // its token should be, and an app can stall (Instagram does).
        if is_csrf_cookie(name) {
            jar.retain(|h| !same(h));
            return Some(line.to_string());
        }
        if value.len() < MIN_CUSTODY_LEN {
            return Some(line.to_string());
        }
        let token = match jar.iter_mut().find(|h| same(h)) {
            Some(h) => {
                h.value = SecretString::from(value.to_string());
                h.token.clone()
            }
            None => {
                let token = mint_token();
                jar.push(Held {
                    token: token.clone(),
                    name: name.to_string(),
                    value: SecretString::from(value.to_string()),
                    domain,
                    host_only,
                    path,
                });
                token
            }
        };
        Some(format!("{name}={token}{rest}"))
    }

    /// Put the real values back for every custody token in a request header
    /// bound for `host` and `path`. A token that belongs elsewhere is left as
    /// it is: it is worth nothing to anyone but the vault.
    pub fn restore(&self, sid: &str, host: &str, path: &str, value: &str) -> String {
        let Some(jar) = self.by_session.get(sid) else {
            return value.to_string();
        };
        restore_with(host, path, value, |t| jar.iter().find(|h| h.token == t))
    }

    /// [`Jars::restore`] for whichever session holds each token (a
    /// WebSocket message is relayed before any session is named).
    pub fn restore_any(&self, host: &str, path: &str, value: &str) -> String {
        restore_with(host, path, value, |t| self.find(t).map(|(_, h)| h))
    }

    /// The sessions holding the custody tokens in `texts` that belong to
    /// `host` and `path`, each once.
    pub fn owners_in(&self, host: &str, path: &str, texts: &[String]) -> Vec<String> {
        let host = host.to_ascii_lowercase();
        let mut out: Vec<String> = Vec::new();
        for t in texts {
            for token in tokens_in(t) {
                if let Some((sid, h)) = self.find(token) {
                    if h.matches(&host, path) && !out.iter().any(|s| s == sid) {
                        out.push(sid.to_string());
                    }
                }
            }
        }
        out
    }

    fn find(&self, token: &str) -> Option<(&str, &Held)> {
        self.by_session.iter().find_map(|(sid, jar)| {
            jar.iter()
                .find(|h| h.token == token)
                .map(|h| (sid.as_str(), h))
        })
    }
}

/// Whether a cookie's name says it carries a CSRF token (`csrftoken`,
/// `XSRF-TOKEN`, `_csrf`, …), which custody leaves to the browser.
fn is_csrf_cookie(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("csrf") || name.contains("xsrf")
}

/// The cookies in one `Set-Cookie` value. A value should hold one, but a
/// server, or anything between it and the vault, may have folded several
/// into one with `, `. Read as one cookie, a short first value would let the
/// rest of the line, a session cookie with it, reach the browser as it was.
/// A comma starts a cookie only where `name=` follows it, so the comma in
/// `Expires=Wed, 01 Dec 2027 …` does not.
pub fn split_set_cookie(value: &str) -> Vec<&str> {
    let is_tchar = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    let mut out = Vec::new();
    let mut start = 0;
    for (i, _) in value.match_indices(',') {
        let rest = value[i + 1..].trim_start();
        let name = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
        if name > 0 && rest[name..].starts_with('=') {
            out.push(value[start..i].trim());
            start = value.len() - rest.len();
        }
    }
    out.push(value[start..].trim());
    out.retain(|c| !c.is_empty());
    out
}

/// Every well-formed custody token in `text`.
fn tokens_in(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices(CUSTODY_PREFIX).filter_map(|(i, _)| {
        text.get(i..i + CUSTODY_PREFIX.len() + CUSTODY_CHARS)
            .filter(|t| {
                t[CUSTODY_PREFIX.len()..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric())
            })
    })
}

/// Put real values back for the custody tokens in `value` that `lookup`
/// knows and that belong to `host` and `path`.
fn restore_with<'a>(
    host: &str,
    path: &str,
    value: &str,
    lookup: impl Fn(&str) -> Option<&'a Held>,
) -> String {
    {
        if !value.contains(CUSTODY_PREFIX) {
            return value.to_string();
        }
        let host = host.to_ascii_lowercase();
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        while let Some(i) = rest.find(CUSTODY_PREFIX) {
            out.push_str(&rest[..i]);
            let tail = &rest[i..];
            let len = CUSTODY_PREFIX.len() + CUSTODY_CHARS;
            let token = tail.get(..len).filter(|t| {
                t[CUSTODY_PREFIX.len()..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric())
            });
            match token.and_then(|t| lookup(t).filter(|h| h.matches(&host, path))) {
                Some(h) => {
                    out.push_str(h.value.expose_secret());
                    rest = &tail[len..];
                }
                None => {
                    out.push_str(CUSTODY_PREFIX);
                    rest = &tail[CUSTODY_PREFIX.len()..];
                }
            }
        }
        out.push_str(rest);
        out
    }
}

impl Jars {
    /// Scrubber entries for a session's cookies: a page that echoes a real
    /// value shows the browser its token instead.
    pub fn scrub_entries(&self, sid: &str) -> Vec<ScrubEntry> {
        self.by_session
            .get(sid)
            .map(|jar| {
                jar.iter()
                    .map(|h| ScrubEntry {
                        secret: h.value.clone(),
                        label: format!("cookie:{}", h.name),
                        replacement: Some(h.token.clone()),
                        always: false,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Take every token a guarded host returned at the root of a JSON object
    /// (or of each object in a JSON array: a socket.io ack is `[err, result]`)
    /// into custody, host-only, and put its custody token in its place.
    /// Returns whether anything changed.
    pub fn capture_json(&mut self, sid: &str, host: &str, v: &mut serde_json::Value) -> bool {
        let mut changed = false;
        let mut take = |o: &mut serde_json::Map<String, serde_json::Value>, jars: &mut Self| {
            for key in TOKEN_KEYS {
                let found = o.get(*key).and_then(|v| v.as_str()).map(str::to_string);
                if let Some(token) = found.and_then(|s| jars.take_token(sid, host, key, &s)) {
                    o.insert((*key).to_string(), serde_json::Value::String(token));
                    changed = true;
                }
            }
        };
        match v {
            serde_json::Value::Object(o) => take(o, self),
            serde_json::Value::Array(a) => {
                for x in a.iter_mut() {
                    if let serde_json::Value::Object(o) = x {
                        take(o, self);
                    }
                }
            }
            _ => {}
        }
        changed
    }

    /// One token into custody, host-only and valid on every path of `host`.
    /// The same key keeps the same custody token when the host renews it.
    pub fn take_token(&mut self, sid: &str, host: &str, key: &str, value: &str) -> Option<String> {
        if value.len() < MIN_CUSTODY_LEN || value.starts_with(CUSTODY_PREFIX) {
            return None;
        }
        let host = host.to_ascii_lowercase();
        let name = format!("json:{key}");
        let jar = self.by_session.entry(sid.to_string()).or_default();
        if let Some(h) = jar
            .iter_mut()
            .find(|h| h.name == name && h.domain == host && h.host_only)
        {
            h.value = SecretString::from(value.to_string());
            return Some(h.token.clone());
        }
        let token = mint_token();
        jar.push(Held {
            token: token.clone(),
            name,
            value: SecretString::from(value.to_string()),
            domain: host,
            host_only: true,
            path: "/".into(),
        });
        Some(token)
    }

    /// How many cookies a session holds.
    pub fn held(&self, sid: &str) -> usize {
        self.by_session.get(sid).map_or(0, Vec::len)
    }

    /// Drop one session's jar (its session ended).
    pub fn drop_session(&mut self, sid: &str) {
        self.by_session.remove(sid);
    }

    /// Drop every jar (panic).
    pub fn clear(&mut self) {
        self.by_session.clear();
    }
}

/// RFC 6265 5.1.3: `host` is `domain` or a subdomain of it.
fn domain_match(host: &str, domain: &str) -> bool {
    host == domain || (host.ends_with(domain) && host[..host.len() - domain.len()].ends_with('.'))
}

/// RFC 6265 5.1.4.
fn path_match(path: &str, cookie_path: &str) -> bool {
    path == cookie_path
        || (path.starts_with(cookie_path)
            && (cookie_path.ends_with('/') || path[cookie_path.len()..].starts_with('/')))
}

/// RFC 6265 5.1.4: the directory of the request path.
fn default_path(req_path: &str) -> String {
    let p = req_path.split('?').next().unwrap_or("/");
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].to_string(),
    }
}

fn mint_token() -> String {
    let bytes: [u8; 17] = rand::random();
    format!(
        "{CUSTODY_PREFIX}{}",
        av_core::base32::encode(&bytes, CUSTODY_CHARS)
    )
}

// ========================================================================= CA

/// The CA's name, as a certificate viewer shows it.
const CA_NAME: &str = "ioLite Browser (agent-vault)";
/// A host certificate is minted again after this long.
const LEAF_REFRESH: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The browser's certificate authority: it signs one certificate per guarded
/// host. Only ioLite Browser trusts it, by its key's hash. It is made once
/// and kept in the vault, its key sealed, so the hash the browser starts
/// with stays good across daemon restarts.
pub struct BrowserCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca_der: Vec<u8>,
    spki_sha256: String,
    acceptors: Mutex<HashMap<String, (std::time::Instant, tokio_rustls::TlsAcceptor)>>,
}

impl BrowserCa {
    fn params() -> Result<rcgen::CertificateParams, rcgen::Error> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, CA_NAME);
        params.distinguished_name = dn;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        Ok(params)
    }

    /// A new CA: its certificate and its private key (PKCS#8), both DER.
    pub fn make() -> io::Result<(Vec<u8>, Vec<u8>)> {
        let fail =
            |e: rcgen::Error| io::Error::other(format!("could not make the browser CA: {e}"));
        let key = rcgen::KeyPair::generate().map_err(fail)?;
        let mut params = Self::params().map_err(fail)?;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(3650);
        let cert = params.self_signed(&key).map_err(fail)?;
        Ok((cert.der().to_vec(), key.serialize_der()))
    }

    /// The CA from its stored certificate and key. Refused when the key is
    /// not the certificate's.
    pub fn load(cert_der: &[u8], key_der: &[u8]) -> io::Result<BrowserCa> {
        let fail =
            |e: rcgen::Error| io::Error::other(format!("could not load the browser CA: {e}"));
        let key = rcgen::KeyPair::try_from(key_der).map_err(fail)?;
        let spki_sha256 = Self::spki_of(cert_der)?;
        use base64::Engine;
        use rcgen::PublicKeyData;
        let key_spki = base64::engine::general_purpose::STANDARD
            .encode(Sha256::digest(key.subject_public_key_info()));
        if key_spki != spki_sha256 {
            return Err(io::Error::other(
                "the browser CA's key does not match its certificate",
            ));
        }
        Ok(BrowserCa {
            issuer: rcgen::Issuer::new(Self::params().map_err(fail)?, key),
            ca_der: cert_der.to_vec(),
            spki_sha256,
            acceptors: Mutex::new(HashMap::new()),
        })
    }

    /// Base64 SHA-256 of a certificate's SubjectPublicKeyInfo, for
    /// Chromium's `--ignore-certificate-errors-spki-list`.
    pub fn spki_of(cert_der: &[u8]) -> io::Result<String> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|e| io::Error::other(format!("could not read the browser CA: {e}")))?;
        use base64::Engine;
        Ok(base64::engine::general_purpose::STANDARD
            .encode(Sha256::digest(parsed.tbs_certificate.subject_pki.raw)))
    }

    /// A new CA in memory (tests).
    #[cfg(test)]
    pub fn generate() -> io::Result<BrowserCa> {
        let (cert, key) = Self::make()?;
        Self::load(&cert, &key)
    }

    /// Base64 SHA-256 of the CA's SubjectPublicKeyInfo.
    pub fn spki_sha256(&self) -> &str {
        &self.spki_sha256
    }

    /// The CA certificate, DER.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// A TLS acceptor presenting a certificate for `host`, minted on first
    /// use and again once a day.
    pub fn acceptor(&self, host: &str) -> io::Result<tokio_rustls::TlsAcceptor> {
        if let Some((at, a)) = self.acceptors.lock().expect("acceptors").get(host) {
            if at.elapsed() < LEAF_REFRESH {
                return Ok(a.clone());
            }
        }
        let fail = |e: rcgen::Error| {
            io::Error::other(format!("could not mint a certificate for {host}: {e}"))
        };
        let key = rcgen::KeyPair::generate().map_err(fail)?;
        let mut params = rcgen::CertificateParams::new(vec![host.to_string()]).map_err(fail)?;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(7);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&key, &self.issuer).map_err(fail)?;
        let chain = vec![
            CertificateDer::from(leaf.der().to_vec()),
            CertificateDer::from(self.ca_der.clone()),
        ];
        let pk = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(chain, pk)
        .map_err(io::Error::other)?;
        // HTTP/1.1 only: the request goes through the pipeline one at a time.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        self.acceptors.lock().expect("acceptors").insert(
            host.to_string(),
            (std::time::Instant::now(), acceptor.clone()),
        );
        Ok(acceptor)
    }
}

// ================================================================ the daemon

/// The loopback port ioLite Browser finds the vault on.
pub const DEFAULT_BROWSER_PORT: u16 = 7413;
/// How often open blind tunnels are checked against the guarded hosts.
const TUNNEL_SWEEP: std::time::Duration = std::time::Duration::from_secs(2);

/// Tests only: where a guarded host's WebSocket is dialled.
pub type WsTargetSlot = Arc<Mutex<Option<Arc<crate::browser_ws::WsTarget>>>>;

impl crate::server::Daemon {
    /// Bind the browser proxy on loopback `port` (0 picks one) for the
    /// daemon's lifetime. There is nothing to open per browser: a request
    /// names its own session (see [`crate::pipeline::Core::pl_browser_session_for`]).
    pub(crate) async fn start_browser_proxy(
        self: &Arc<Self>,
        port: u16,
    ) -> io::Result<Arc<BrowserProxy>> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let port = listener.local_addr()?.port();
        let proxy = Arc::new(BrowserProxy {
            port,
            pipeline: self.pipeline.clone(),
            ca: tokio::sync::Mutex::new(None),
            ws_target: self.browser_ws_target.clone(),
            tunnels: Mutex::new(Vec::new()),
        });
        let p = proxy.clone();
        self.spawn_browser_loop(async move {
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let p = p.clone();
                    tokio::spawn(async move {
                        let _ = handle(stream, p).await;
                    });
                }
            }
        });
        let p = proxy.clone();
        self.spawn_browser_loop(async move {
            loop {
                tokio::time::sleep(TUNNEL_SWEEP).await;
                if p.tunnels.lock().map(|t| !t.is_empty()).unwrap_or(false) {
                    let guarded = p.pipeline.browser_guarded().await;
                    p.close_stale_tunnels(&guarded);
                }
            }
        });
        Ok(proxy)
    }
}

// ====================================================================== proxy

/// The browser proxy: one for the daemon, on a fixed loopback port.
pub struct BrowserProxy {
    /// Its port.
    pub port: u16,
    /// The gateway pipeline.
    pub pipeline: Arc<Pipeline>,
    ca: tokio::sync::Mutex<Option<Arc<BrowserCa>>>,
    ws_target: WsTargetSlot,
    /// Blind tunnels open now, by host. One to a host that has since become
    /// guarded (a credential was added for it) is closed, so the browser
    /// reconnects and the vault sees its traffic.
    tunnels: Mutex<Vec<(String, tokio::task::AbortHandle)>>,
}

impl BrowserProxy {
    /// The CA with its key, loaded from the vault (made there on first use).
    /// `None` while the vault is locked and the key has not been loaded.
    async fn ca(&self) -> Option<Arc<BrowserCa>> {
        let mut slot = self.ca.lock().await;
        if let Some(ca) = slot.as_ref() {
            return Some(ca.clone());
        }
        let (cert, key, _) = self.pipeline.browser_ca().await?;
        let key = key?;
        let ca = Arc::new(BrowserCa::load(&cert, key.expose_secret()).ok()?);
        *slot = Some(ca.clone());
        Some(ca)
    }

    fn ws_target(&self) -> Option<Arc<crate::browser_ws::WsTarget>> {
        self.ws_target.lock().ok().and_then(|g| g.clone())
    }

    fn close_stale_tunnels(&self, guarded: &[String]) {
        if let Ok(mut t) = self.tunnels.lock() {
            t.retain(|(host, h)| {
                let stale = guarded.iter().any(|p| av_core::policy::match_host(p, host));
                if stale {
                    h.abort();
                }
                !stale && !h.is_finished()
            });
        }
    }

    /// `GET /iolite.json`: what the browser needs to start. Public: the CA's
    /// certificate and its key's hash, never the key.
    async fn info(&self, stream: &mut TcpStream) -> io::Result<()> {
        let (status, body) = match self.pipeline.browser_ca().await {
            Some((cert, _, locked)) => match BrowserCa::spki_of(&cert) {
                Ok(spki) => {
                    use base64::Engine;
                    (
                        200,
                        serde_json::json!({
                            "spki_sha256": spki,
                            "proxy": format!("http://127.0.0.1:{}", self.port),
                            "ca_der_base64": base64::engine::general_purpose::STANDARD.encode(&cert),
                            // The new tab page shows it: pages still load,
                            // logins wait until it is unlocked.
                            "locked": locked,
                        }),
                    )
                }
                Err(e) => (500, serde_json::json!({"error": e.to_string()})),
            },
            None => (
                503,
                serde_json::json!({"error": "The vault could not make ioLite Browser's certificate. Check that its daemon can read its vault folder."}),
            ),
        };
        let body = body.to_string();
        let reason = match status {
            200 => "OK",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        let msg = format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(msg.as_bytes()).await
    }
}

async fn handle(mut stream: TcpStream, p: Arc<BrowserProxy>) -> io::Result<()> {
    let head = read_head(&mut stream).await?;
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method == "GET" && target == "/iolite.json" {
        return p.info(&mut stream).await;
    }
    if !method.eq_ignore_ascii_case("CONNECT") {
        return refuse(&mut stream, 405, "ioLite Browser proxies HTTPS only.").await;
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase(),
            p.parse::<u16>().unwrap_or(0),
        ),
        None => (target.to_ascii_lowercase(), 443),
    };
    if host.is_empty() || port == 0 {
        return refuse(&mut stream, 400, "CONNECT needs host:port.").await;
    }
    let guarded = p.pipeline.browser_guarded().await;
    p.close_stale_tunnels(&guarded);
    if !guarded
        .iter()
        .any(|g| av_core::policy::match_host(g, &host))
    {
        // No credential reaches this host: a blind tunnel. Nothing in it is
        // read or kept.
        let mut up = match TcpStream::connect((host.as_str(), port)).await {
            Ok(up) => up,
            Err(_) => return refuse(&mut stream, 502, "The host could not be reached.").await,
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let task = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut up).await;
        });
        if let Ok(mut t) = p.tunnels.lock() {
            t.push((host, task.abort_handle()));
        }
        let _ = task.await;
        return Ok(());
    }
    if port != 443 {
        return refuse(
            &mut stream,
            403,
            "A host the vault holds a credential for is reached on port 443 only.",
        )
        .await;
    }
    let Some(ca) = p.ca().await else {
        return refuse(
            &mut stream,
            503,
            "The vault could not open ioLite Browser's certificate. Unlock it once (agent-vault unlock) to finish moving it.",
        )
        .await;
    };
    let acceptor = match ca.acceptor(&host) {
        Ok(a) => a,
        Err(_) => {
            return refuse(
                &mut stream,
                502,
                "The vault could not make a certificate for this host.",
            )
            .await
        }
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let tls = acceptor.accept(stream).await?;
    let svc = move |req: hyper::Request<Incoming>| {
        let (p, host) = (p.clone(), host.clone());
        async move { Ok::<_, std::convert::Infallible>(intercept(req, &host, &p).await) }
    };
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(true)
        .serve_connection(TokioIo::new(tls), service_fn(svc))
        .with_upgrades()
        .await;
    Ok(())
}

fn is_websocket(req: &hyper::Request<Incoming>) -> bool {
    req.headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn browser_listener(sid: String) -> Option<ListenerInfo> {
    Some(ListenerInfo {
        id: sid,
        kind: LISTENER_KIND.into(),
        remote: false,
        advertise: Vec::new(),
    })
}

/// What the vault looks in for a placeholder or a custody token: the
/// request target, every header value, and the body.
fn texts_of(pq: &str, headers: &[(String, String)], body: &[u8]) -> Vec<String> {
    let mut texts = vec![pq.to_string()];
    texts.extend(headers.iter().map(|(_, v)| v.clone()));
    if !body.is_empty() {
        texts.push(String::from_utf8_lossy(body).into_owned());
    }
    texts
}

fn gateway_answer(res: crate::pipeline::GatewayResponse) -> Resp {
    match res.stream {
        Some(rx) => streamed(res.status, &res.headers, AvBody::Frames(rx)),
        None => response(res.status, &res.headers, res.body),
    }
}

/// A WebSocket to a guarded host. An upgrade that names a session is checked
/// by the pipeline like any request (its cookies restored); one that names
/// none is opened as it is, and its messages name their own session (a
/// single-page app's login call). Compression is taken out of the
/// handshake, and every message is relayed through
/// [`crate::browser_ws::relay`].
async fn websocket(mut req: hyper::Request<Incoming>, host: &str, p: &Arc<BrowserProxy>) -> Resp {
    let on_upgrade = hyper::upgrade::on(&mut req);
    let pq = req
        .uri()
        .path_and_query()
        .map(|x| x.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let (path, query) = pq
        .split_once('?')
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .unwrap_or((pq.clone(), String::new()));
    let mut headers = Vec::new();
    for (n, v) in req.headers() {
        let lower = n.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str()) || lower == "sec-websocket-extensions" {
            continue;
        }
        headers.push((lower, String::from_utf8_lossy(v.as_bytes()).into_owned()));
    }
    let sid = match p
        .pipeline
        .browser_session_for(host.to_string(), path.clone(), texts_of(&pq, &headers, &[]))
        .await
    {
        Ok(s) => s,
        Err(res) => return gateway_answer(*res),
    };
    let (wire, up_headers) = match &sid {
        Some(sid) => {
            let planned = match p
                .pipeline
                .plan_virtual(GatewayRequest {
                    method: "GET".into(),
                    path: format!("/t/https/{host}{path}"),
                    query,
                    headers,
                    body: None,
                    listener: browser_listener(sid.clone()),
                })
                .await
            {
                Ok(pl) => pl,
                Err(res) => return gateway_answer(*res),
            };
            let wire = url::Url::parse(&planned.url)
                .map(|u| match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_string(),
                })
                .unwrap_or_else(|_| pq.clone());
            (wire, planned.headers)
        }
        None => (pq.clone(), headers),
    };
    let (upstream, answer) = match crate::browser_ws::connect(
        host,
        &wire,
        &up_headers,
        p.ws_target().as_deref(),
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            return response(
                502,
                &[("content-type".into(), "text/plain".into())],
                format!("ioLite Browser could not open the site's WebSocket: {e}").into_bytes(),
            )
        }
    };
    let ctx = Arc::new(crate::browser_ws::WsCtx {
        pipeline: p.pipeline.clone(),
        host: host.to_string(),
        session: Mutex::new(sid),
    });
    tokio::spawn(async move {
        if let Ok(client) = on_upgrade.await {
            crate::browser_ws::relay(TokioIo::new(client), upstream, ctx).await;
        }
    });
    let mut out: Vec<(String, String)> = vec![
        ("upgrade".into(), "websocket".into()),
        ("connection".into(), "Upgrade".into()),
    ];
    for (n, v) in answer {
        if n == "sec-websocket-accept" || n == "sec-websocket-protocol" {
            out.push((n, v));
        }
    }
    let mut r = response(101, &out, Vec::new());
    *r.body_mut() = AvBody::Full(None);
    r
}

/// One decrypted request to a guarded host. One that names a session goes
/// through the pipeline as that session; one that names none goes to the
/// site as it is.
async fn intercept(req: hyper::Request<Incoming>, host: &str, p: &Arc<BrowserProxy>) -> Resp {
    if is_websocket(&req) {
        return websocket(req, host, p).await;
    }
    let (parts, body) = req.into_parts();
    let body = match crate::http::read_body(body, MAX_BODY).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let pq = parts
        .uri
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/");
    let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
    let mut headers = Vec::new();
    for (n, v) in &parts.headers {
        let lower = n.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str()) {
            continue;
        }
        headers.push((lower, String::from_utf8_lossy(v.as_bytes()).into_owned()));
    }
    let sid = match p
        .pipeline
        .browser_session_for(
            host.to_string(),
            path.to_string(),
            texts_of(pq, &headers, &body),
        )
        .await
    {
        Ok(s) => s,
        Err(res) => return gateway_answer(*res),
    };
    let Some(sid) = sid else {
        return passthrough(parts.method.as_str(), host, pq, headers, body, p).await;
    };
    gateway_answer(
        p.pipeline
            .handle(GatewayRequest {
                method: parts.method.as_str().to_string(),
                path: format!("/t/https/{host}{path}"),
                query: query.to_string(),
                headers,
                body: (!body.is_empty()).then_some(body),
                listener: browser_listener(sid),
            })
            .await,
    )
}

/// A request that carries nothing of the vault's (a page before login, an
/// image): sent to the site as it is, its answer returned as it is.
async fn passthrough(
    method: &str,
    host: &str,
    pq: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    p: &Arc<BrowserProxy>,
) -> Resp {
    let mut out: Vec<(String, String)> = headers
        .into_iter()
        .filter(|(n, _)| !matches!(n.as_str(), "host" | "accept-encoding" | "content-length"))
        .collect();
    out.push(("host".into(), host.to_string()));
    // Plain bytes, as for every gateway request: what is relayed is what
    // was read.
    out.push(("accept-encoding".into(), "identity".into()));
    if !body.is_empty() {
        out.push(("content-length".into(), body.len().to_string()));
    }
    let req = crate::upstream::UpstreamRequest {
        url: format!("https://{host}{pq}"),
        method: method.to_string(),
        headers: out,
        body: (!body.is_empty()).then_some(body),
        pins: crate::upstream::Pins::None,
    };
    let res = match p.pipeline.browser_passthrough(req).await {
        Ok(r) => r,
        Err(e) => {
            return response(
                502,
                &[("content-type".into(), "text/plain".into())],
                format!(
                    "ioLite Browser could not reach {host}: {} ({})",
                    e.message, e.code
                )
                .into_bytes(),
            )
        }
    };
    let headers: Vec<(String, String)> = res
        .headers
        .into_iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            !HOP_BY_HOP.contains(&n.as_str()) && n != "content-length"
        })
        .collect();
    match res.body {
        crate::upstream::Body::Full(b) => response(res.status, &headers, b),
        crate::upstream::Body::Stream(mut rx) => {
            let (tx, frames) = tokio::sync::mpsc::channel(16);
            tokio::spawn(async move {
                while let Some(Ok(chunk)) = rx.recv().await {
                    if tx.send(chunk).await.is_err() {
                        break;
                    }
                }
            });
            streamed(res.status, &headers, AvBody::Frames(frames))
        }
    }
}

async fn read_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() >= MAX_HEAD || stream.read(&mut byte).await? == 0 {
            return Err(io::Error::other("no request head"));
        }
        buf.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn refuse(stream: &mut TcpStream, status: u16, why: &str) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Bad Gateway",
    };
    let msg = format!("HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{why}", why.len());
    stream.write_all(msg.as_bytes()).await
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn a_folded_set_cookie_value_splits_only_where_a_cookie_starts() {
        assert_eq!(split_set_cookie("a=1; Path=/"), vec!["a=1; Path=/"]);
        assert_eq!(
            split_set_cookie("a=1; Expires=Wed, 01 Dec 2027 10:00:00 GMT; Path=/"),
            vec!["a=1; Expires=Wed, 01 Dec 2027 10:00:00 GMT; Path=/"],
            "the comma in a date is not a cookie's start"
        );
        assert_eq!(
            split_set_cookie(
                "ds_user_id=1; Path=/; Secure, sessionid=s; Expires=Wed, 01-Dec-2027 10:00:00 GMT; HttpOnly,c=3"
            ),
            vec![
                "ds_user_id=1; Path=/; Secure",
                "sessionid=s; Expires=Wed, 01-Dec-2027 10:00:00 GMT; HttpOnly",
                "c=3"
            ]
        );
        assert_eq!(split_set_cookie(""), Vec::<&str>::new());
    }

    #[test]
    fn a_session_cookie_is_kept_and_only_its_host_gets_it_back() {
        let mut j = Jars::default();
        let real = "s3ss10n-0123456789abcdef-fixture";
        let out = j
            .take_custody(
                "s1",
                "github.com",
                "/session",
                &format!("user_session={real}; Path=/; HttpOnly; Secure"),
            )
            .unwrap();
        assert!(out.starts_with("user_session=avc1."), "{out}");
        assert!(out.ends_with("; Path=/; HttpOnly; Secure"), "{out}");
        assert!(!out.contains(real));
        let token = out
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_string();
        let header = format!("theme=dark; user_session={token}");
        assert_eq!(
            j.restore("s1", "github.com", "/settings", &header),
            format!("theme=dark; user_session={real}")
        );
        assert_eq!(
            j.restore("s1", "evil.example", "/", &header),
            header,
            "another host gets the token, which is worthless"
        );
        assert_eq!(
            j.restore("s1", "api.github.com", "/", &header),
            header,
            "host-only means host-only"
        );
        assert_eq!(
            j.restore("s2", "github.com", "/", &header),
            header,
            "another session's jar is not this one"
        );
    }

    #[test]
    fn a_domain_cookie_reaches_subdomains_and_a_path_cookie_stays_on_its_path() {
        let mut j = Jars::default();
        let v = "0123456789abcdef0123";
        let d = j
            .take_custody(
                "s",
                "github.com",
                "/",
                &format!("_gh_sess={v}; Domain=.github.com"),
            )
            .unwrap();
        let t = d
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_string();
        assert_eq!(j.restore("s", "api.github.com", "/x", &t), v);
        assert_eq!(j.restore("s", "notgithub.com", "/x", &t), t);
        let p = j
            .take_custody(
                "s",
                "github.com",
                "/org/repo",
                &format!("scoped={v}; Path=/org"),
            )
            .unwrap();
        let t2 = p
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_string();
        assert_eq!(j.restore("s", "github.com", "/org/x", &t2), v);
        assert_eq!(j.restore("s", "github.com", "/organization", &t2), t2);
    }

    #[test]
    fn short_values_pass_and_foreign_domains_are_dropped() {
        let mut j = Jars::default();
        assert_eq!(
            j.take_custody("s", "github.com", "/", "color_mode=dark; Path=/")
                .as_deref(),
            Some("color_mode=dark; Path=/")
        );
        assert_eq!(
            j.take_custody(
                "s",
                "github.com",
                "/",
                "steal=0123456789abcdef0123; Domain=evil.example"
            ),
            None
        );
        assert_eq!(j.held("s"), 0);
    }

    #[test]
    fn a_csrf_cookie_goes_to_the_browser_as_it_is() {
        let mut j = Jars::default();
        for line in [
            "csrftoken=0123456789abcdef0123456789abcdef; Domain=.h.test; Path=/; Secure",
            "XSRF-TOKEN=0123456789abcdef0123456789abcdef; Path=/",
            "_csrf=0123456789abcdef0123456789abcdef; Path=/; HttpOnly",
        ] {
            assert_eq!(
                j.take_custody("s", "www.h.test", "/", line).as_deref(),
                Some(line),
                "a CSRF token is not a credential"
            );
        }
        assert_eq!(j.held("s"), 0);
        let session = j
            .take_custody(
                "s",
                "www.h.test",
                "/",
                "sessionid=0123456789abcdef0123; Path=/",
            )
            .unwrap();
        assert!(session.starts_with("sessionid=avc1."), "{session}");
        assert_eq!(j.held("s"), 1, "the session cookie is still held");
    }

    #[test]
    fn a_csrf_cookie_held_before_is_let_go_when_the_site_sets_it_again() {
        let mut j = Jars::default();
        // As a jar from before this rule may hold it.
        j.by_session.entry("s".into()).or_default().push(Held {
            token: mint_token(),
            name: "csrftoken".into(),
            value: SecretString::from("0123456789abcdef0123456789abcdef".to_string()),
            domain: "h.test".into(),
            host_only: false,
            path: "/".into(),
        });
        let line = "csrftoken=fedcba9876543210fedcba9876543210; Domain=.h.test; Path=/";
        assert_eq!(
            j.take_custody("s", "www.h.test", "/", line).as_deref(),
            Some(line)
        );
        assert_eq!(j.held("s"), 0);
    }

    #[test]
    fn deleting_a_cookie_drops_it_and_reusing_a_name_keeps_the_token() {
        let mut j = Jars::default();
        let a = j
            .take_custody("s", "h.test", "/", "sid=0123456789abcdef0123; Path=/")
            .unwrap();
        let b = j
            .take_custody("s", "h.test", "/", "sid=fedcba9876543210fedc; Path=/")
            .unwrap();
        assert_eq!(
            a.split(';').next(),
            b.split(';').next(),
            "the browser's token stays the same"
        );
        let t = a
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_string();
        assert_eq!(j.restore("s", "h.test", "/", &t), "fedcba9876543210fedc");
        assert_eq!(
            j.take_custody("s", "h.test", "/", "sid=; Path=/; Max-Age=0")
                .as_deref(),
            Some("sid=; Path=/; Max-Age=0")
        );
        assert_eq!(j.held("s"), 0);
    }

    #[test]
    fn the_scrubber_shows_the_token_where_a_page_echoes_the_value() {
        let mut j = Jars::default();
        let out = j
            .take_custody("s", "h.test", "/", "sid=0123456789abcdef0123")
            .unwrap();
        let e = j.scrub_entries("s");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].secret.expose_secret(), "0123456789abcdef0123");
        assert_eq!(
            Some(e[0].replacement.clone().unwrap()),
            out.split_once('=').map(|x| x.1.to_string())
        );
    }

    #[test]
    fn the_ca_mints_a_certificate_per_host_and_reports_its_key_hash() {
        let ca = BrowserCa::generate().unwrap();
        assert_eq!(ca.spki_sha256().len(), 44, "base64 of 32 bytes");
        ca.acceptor("github.com").unwrap();
        ca.acceptor("github.com").unwrap();
        assert_eq!(
            ca.acceptors.lock().unwrap().len(),
            1,
            "minted once, then reused"
        );
    }
}

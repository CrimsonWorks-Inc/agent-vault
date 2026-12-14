//! ioLite Browser end to end: a client speaks to the proxy the way Chromium
//! does (CONNECT, then TLS that trusts only the vault's browser CA), and the
//! fake upstream sees what the real site would. See docs/iolite-browser.md.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;
use crate::upstream::Body;

const PASS: &str = "test-passphrase-123";
const HOST: &str = "app.example.test";
/// The login password the vault holds (obviously fake).
const PASSWORD: &str = "test-password-browser-0123456789";
/// The session cookie the site sets after login (obviously fake).
const SESSION: &str = "test-session-cookie-abcdef0123456789";

struct Browser {
    w: World,
    port: u16,
    ca: Vec<u8>,
    placeholder: String,
    session_id: String,
}

/// A vault with a login password for HOST (form:password) and a session
/// over it, as an agent gets one: the browser needs nothing else.
async fn browser() -> Browser {
    browser_for(HOST, "form:password", None).await
}

/// [`browser`] for any host and site, optionally dialing a test site for
/// that host's WebSockets.
async fn browser_for(host: &str, site: &str, ws: Option<crate::browser_ws::WsTarget>) -> Browser {
    let w = World::bare().await;
    if let Some(t) = ws {
        *w.daemon.browser_ws_target.lock().unwrap() = Some(Arc::new(t));
    }
    let (s, v) = w
        .control("POST", "/v1/credentials", json!({"slug": "app-login", "kind": "http", "host": host, "value": PASSWORD, "sites": [site]}))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = w
        .control("POST", "/v1/passphrase", json!({"passphrase": PASS}))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = w
        .control(
            "POST",
            "/v1/sessions",
            json!({"cred": "app-login", "methods": ["GET", "POST"], "paths": ["/**"], "approval": "auto", "ttl_hours": 1, "presence": {"passphrase": PASS}}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let placeholder = v["placeholder"].as_str().unwrap().to_string();
    let session_id = v["session_id"].as_str().unwrap().to_string();
    // Nothing is opened for the browser: the daemon's proxy is always there,
    // and tells the browser which CA to trust.
    let port = w.daemon.browser_port().expect("the browser proxy is bound");
    let v = info(port).await;
    use base64::Engine;
    let ca = base64::engine::general_purpose::STANDARD
        .decode(v["ca_der_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        v["spki_sha256"].as_str().unwrap(),
        crate::browser::BrowserCa::spki_of(&ca).unwrap()
    );
    Browser {
        w,
        port,
        ca,
        placeholder,
        session_id,
    }
}

/// `GET /iolite.json` from the proxy, as the ioLite Browser launcher asks.
async fn info(port: u16) -> Value {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(b"GET /iolite.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// What came back: status, header lines, body.
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// CONNECT to `host`, then one HTTPS request through the tunnel, trusting
/// only the browser CA (as the ioLite Browser profile does).
async fn through(b: &Browser, host: &str, raw_request: String) -> Result<Answer, String> {
    let mut tcp = TcpStream::connect(("127.0.0.1", b.port))
        .await
        .map_err(|e| e.to_string())?;
    tcp.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tcp.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(head);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(b.ca.clone()))
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    tls.write_all(raw_request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Ok(Answer {
        status,
        headers,
        body: body.to_string(),
    })
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: Chromium-test\r\nSec-Fetch-Site: same-origin\r\n{extra}Connection: close\r\n\r\n")
}

fn post_form(path: &str, form: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://{HOST}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    )
}

/// The site: a login form, a page that needs the session cookie and
/// (carelessly) prints it.
fn site(r: &UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
    let header = |n: &str| {
        r.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    if r.url.ends_with("/session") {
        let body = String::from_utf8_lossy(r.body.as_deref().unwrap_or_default()).to_string();
        let ok = body.contains(&format!("password={PASSWORD}"));
        return Ok(UpstreamResponse {
            status: if ok { 302 } else { 401 },
            headers: vec![
                ("location".into(), "/dashboard".into()),
                (
                    "set-cookie".into(),
                    format!("user_session={SESSION}; Path=/; HttpOnly; Secure; SameSite=Lax"),
                ),
                ("set-cookie".into(), "color_mode=dark; Path=/".into()),
            ],
            body: Body::Full(Vec::new()),
        });
    }
    let signed_in = header("cookie").contains(&format!("user_session={SESSION}"));
    Ok(UpstreamResponse {
        status: if signed_in { 200 } else { 401 },
        headers: vec![("content-type".into(), "text/html".into())],
        body: Body::Full(
            format!("<p>signed in: {signed_in}</p><!-- debug {SESSION} -->").into_bytes(),
        ),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_logs_in_with_a_placeholder_and_never_holds_the_session_cookie() {
    let b = browser().await;
    b.w.up.answer(Box::new(site));

    // The agent typed the placeholder into the password field.
    let form = format!("login=me&password={}", b.placeholder);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    assert_eq!(a.status, 302, "{}", a.body);
    assert_eq!(
        a.all("location"),
        vec!["/dashboard"],
        "the browser follows the redirect itself"
    );
    let cookies = a.all("set-cookie");
    assert_eq!(cookies.len(), 2, "{cookies:?}");
    assert!(cookies[0].starts_with("user_session=avc1."), "{cookies:?}");
    assert!(
        cookies[0].ends_with("; Path=/; HttpOnly; Secure; SameSite=Lax"),
        "{cookies:?}"
    );
    assert_eq!(
        cookies[1], "color_mode=dark; Path=/",
        "a preference is not a credential"
    );
    let everything = format!("{:?}{}", a.headers, a.body);
    assert!(
        !everything.contains(SESSION) && !everything.contains(PASSWORD),
        "{everything}"
    );

    // The site got the real password, from the form field and nowhere else.
    {
        let hits = b.w.up.hits.lock().unwrap();
        let body = String::from_utf8_lossy(hits[0].body.as_deref().unwrap()).to_string();
        assert_eq!(body, format!("login=me&password={PASSWORD}"));
        assert!(hits[0].url.starts_with(&format!("https://{HOST}/session")));
        assert!(
            hits[0]
                .headers
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("origin") && v == &format!("https://{HOST}")),
            "the site still sees its own Origin"
        );
    }

    // The next page: the browser sends the token; the site gets the cookie.
    let token = cookies[0]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let a = through(
        &b,
        HOST,
        get(
            "/dashboard",
            &format!("Cookie: color_mode=dark; user_session={token}\r\n"),
        ),
    )
    .await
    .unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body.contains("signed in: true"), "{}", a.body);
    assert!(
        !a.body.contains(SESSION),
        "a page that prints the cookie shows the token: {}",
        a.body
    );
    assert!(a.body.contains(&token), "{}", a.body);
    {
        let hits = b.w.up.hits.lock().unwrap();
        let cookie = hits[1]
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(cookie, format!("color_mode=dark; user_session={SESSION}"));
    }
    assert!(
        !b.w.audit_text().await.contains(SESSION),
        "the audit log never holds the cookie"
    );
}

/// A site's `Set-Cookie` lines joined into one with `, `, as the upstream
/// client handed them over before it kept them apart (and as a server may
/// still send them). Instagram's login answer sets a short `ds_user_id` before
/// `sessionid`: read as one cookie, the short value let the whole line, the
/// session cookie in it, through to the browser as it was.
#[tokio::test(flavor = "multi_thread")]
async fn hardening_set_cookie_lines_joined_into_one_are_each_taken_into_custody() {
    let b = browser().await;
    b.w.up.answer(Box::new(|_: &UpstreamRequest| {
        Ok(UpstreamResponse {
            status: 200,
            headers: vec![(
                "set-cookie".into(),
                format!(
                    "ds_user_id=12345678901; Domain=.example.test; Path=/; Secure; SameSite=None, \
                     sessionid={SESSION}; Domain=.example.test; Expires=Wed, 01 Dec 2027 10:00:00 GMT; Path=/; Secure; HttpOnly; SameSite=None"
                ),
            )],
            body: Body::Full(Vec::new()),
        })
    }));
    let form = format!("login=me&password={}", b.placeholder);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    let cookies = a.all("set-cookie");
    assert_eq!(cookies.len(), 2, "one line per cookie: {cookies:?}");
    assert_eq!(
        cookies[0], "ds_user_id=12345678901; Domain=.example.test; Path=/; Secure; SameSite=None",
        "a value too short to be a credential passes as it is"
    );
    assert!(cookies[1].starts_with("sessionid=avc1."), "{cookies:?}");
    assert!(
        cookies[1].ends_with(
            "; Domain=.example.test; Expires=Wed, 01 Dec 2027 10:00:00 GMT; Path=/; Secure; HttpOnly; SameSite=None"
        ),
        "the comma in Expires does not start a cookie: {cookies:?}"
    );
    let everything = format!("{:?}{}", a.headers, a.body);
    assert!(!everything.contains(SESSION), "{everything}");
}

/// A site that sets a CSRF token beside its session cookie and prints the
/// token into its pages, as Instagram does. The token is not a credential:
/// it reaches the browser as it is and the page is not rewritten, while the
/// session cookie stays in the vault.
#[tokio::test(flavor = "multi_thread")]
async fn a_csrf_token_reaches_the_page_as_it_is_and_the_session_cookie_stays_held() {
    const CSRF: &str = "test-csrf-token-0123456789abcdef";
    let b = browser().await;
    b.w.up.answer(Box::new(|r: &UpstreamRequest| {
        if r.url.ends_with("/session") {
            return Ok(UpstreamResponse {
                status: 200,
                headers: vec![
                    (
                        "set-cookie".into(),
                        format!("csrftoken={CSRF}; Domain=.example.test; Path=/; Secure"),
                    ),
                    (
                        "set-cookie".into(),
                        format!(
                            "sessionid={SESSION}; Domain=.example.test; Path=/; Secure; HttpOnly"
                        ),
                    ),
                ],
                body: Body::Full(Vec::new()),
            });
        }
        Ok(UpstreamResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: Body::Full(
                format!(r#"<script>config({{"csrf_token":"{CSRF}"}})</script>"#).into_bytes(),
            ),
        })
    }));
    let form = format!("login=me&password={}", b.placeholder);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    let cookies = a.all("set-cookie");
    assert_eq!(
        cookies[0],
        format!("csrftoken={CSRF}; Domain=.example.test; Path=/; Secure"),
        "{cookies:?}"
    );
    assert!(cookies[1].starts_with("sessionid=avc1."), "{cookies:?}");
    let token = cookies[1]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();

    // The next page names the session with the custody token and prints the
    // CSRF token: it arrives unchanged.
    let a = through(
        &b,
        HOST,
        get(
            "/home",
            &format!("Cookie: csrftoken={CSRF}; sessionid={token}\r\n"),
        ),
    )
    .await
    .unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(
        a.body,
        format!(r#"<script>config({{"csrf_token":"{CSRF}"}})</script>"#)
    );
    assert!(a.all("av-redacted").is_empty(), "{:?}", a.headers);
    let hits = b.w.up.hits.lock().unwrap();
    let cookie = hits[1]
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .map(|(_, v)| v.clone())
        .unwrap();
    assert_eq!(cookie, format!("csrftoken={CSRF}; sessionid={SESSION}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn hardening_a_placeholder_anywhere_but_its_site_is_refused_through_the_browser_too() {
    let b = browser().await;
    b.w.up.answer(Box::new(site));
    // A prompt injection gets the agent to post the "password" in a comment.
    let form = format!("comment={}", b.placeholder);
    let a = through(&b, HOST, post_form("/issues/1/comments", &form))
        .await
        .unwrap();
    assert_eq!(a.status, 403, "{}", a.body);
    assert!(a.body.contains("AV_BAD_LOCATION"), "{}", a.body);
    assert_eq!(b.w.up.count(), 0, "refused before any upstream byte");
}

#[tokio::test(flavor = "multi_thread")]
async fn hardening_a_custody_token_is_worthless_off_its_host_and_after_panic() {
    let b = browser().await;
    b.w.up.answer(Box::new(site));
    let form = format!("login=me&password={}", b.placeholder);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    let token = a.all("set-cookie")[0]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();

    // Panic ends every session and drops every jar.
    let (s, v) =
        b.w.control("POST", "/v1/panic", json!({"reason": "test"}))
            .await;
    assert_eq!(s, 200, "{v}");
    let a = through(
        &b,
        HOST,
        get("/dashboard", &format!("Cookie: user_session={token}\r\n")),
    )
    .await
    .unwrap();
    assert_ne!(a.status, 200, "{}", a.body);
    let sent: Vec<String> =
        b.w.up
            .hits
            .lock()
            .unwrap()
            .iter()
            .flat_map(|h| h.headers.iter().map(|(_, v)| v.clone()))
            .collect();
    assert_eq!(
        sent.iter().filter(|v| v.contains(SESSION)).count(),
        0,
        "the cookie never went out again: {sent:?}"
    );
    let _ = b.session_id;
}

#[tokio::test(flavor = "multi_thread")]
async fn other_hosts_are_tunneled_untouched_and_plain_http_is_refused() {
    let b = browser().await;
    // An unguarded host: the proxy opens a blind tunnel, reads and keeps nothing.
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        }
    });
    let mut tcp = TcpStream::connect(("127.0.0.1", b.port)).await.unwrap();
    tcp.write_all(format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = vec![0u8; 39];
    tcp.read_exact(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200"));
    tcp.write_all(b"opaque bytes").await.unwrap();
    let mut back = vec![0u8; 12];
    tcp.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"opaque bytes");
    assert_eq!(b.w.up.count(), 0, "nothing tunneled reaches the pipeline");

    // Plain HTTP is not proxied at all.
    let mut tcp = TcpStream::connect(("127.0.0.1", b.port)).await.unwrap();
    tcp.write_all(format!("GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 405"), "{out}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_carries_nothing_of_the_vaults_goes_to_the_site_as_it_is() {
    let b = browser().await;
    b.w.up.answer(Box::new(|_r: &UpstreamRequest| {
        Ok(UpstreamResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "text/html".into()),
                (
                    "set-cookie".into(),
                    "_csrf_pre_login=0123456789abcdef0123; Path=/".into(),
                ),
            ],
            body: Body::Full(b"<form>login</form>".to_vec()),
        })
    }));
    // The login page, before anyone logs in: no placeholder, no token.
    let a = through(&b, HOST, get("/login", "Cookie: theme=dark\r\n"))
        .await
        .unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body, "<form>login</form>");
    assert_eq!(
        a.all("set-cookie"),
        vec!["_csrf_pre_login=0123456789abcdef0123; Path=/"],
        "a cookie set before any credential was used is the site's business"
    );
    {
        let hits = b.w.up.hits.lock().unwrap();
        assert_eq!(hits[0].url, format!("https://{HOST}/login"));
        let cookie = hits[0]
            .headers
            .iter()
            .find(|(n, _)| n == "cookie")
            .map(|(_, v)| v.clone());
        assert_eq!(cookie.as_deref(), Some("theme=dark"));
    }
    let sid = b.session_id.clone();
    assert_eq!(
        b.w.shared
            .run(move |core| core.pl.jars.held(&sid))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn when_the_session_ends_its_custody_tokens_log_the_browser_out() {
    let b = browser().await;
    b.w.up.answer(Box::new(site));
    let form = format!("login=me&password={}", b.placeholder);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    let token = a.all("set-cookie")[0]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let (s, v) =
        b.w.control(
            "DELETE",
            &format!("/v1/sessions?sid={}", b.session_id),
            Value::Null,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let a = through(
        &b,
        HOST,
        get("/dashboard", &format!("Cookie: user_session={token}\r\n")),
    )
    .await
    .unwrap();
    assert_eq!(a.status, 401, "the site sees a worthless token: {}", a.body);
    let sent = b.w.up.hits.lock().unwrap()[1]
        .headers
        .iter()
        .find(|(n, _)| n == "cookie")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert_eq!(sent, format!("user_session={token}"));
    let sid = b.session_id.clone();
    assert_eq!(
        b.w.shared
            .run(move |core| core.pl.jars.held(&sid))
            .await
            .unwrap(),
        0,
        "the jar went with the session"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hardening_a_placeholder_this_vault_did_not_mint_is_refused() {
    let b = browser().await;
    b.w.up.answer(Box::new(site));
    // Same session id, a checksum that does not verify.
    let mut forged = b.placeholder.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == 'a' { 'b' } else { 'a' });
    let form = format!("login=me&password={forged}");
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    assert_eq!(a.status, 400, "{}", a.body);
    assert!(a.body.contains("AV_PH_MALFORMED"), "{}", a.body);
    assert_eq!(b.w.up.count(), 0, "refused before any upstream byte");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browsers_ca_is_kept_in_the_vault_so_its_hash_survives_a_restart() {
    let b = browser().await;
    let first = info(b.port).await;
    // Another daemon over the same vault: a restart, as far as the CA goes.
    let again = crate::server::Daemon::new(
        b.w.shared.clone(),
        crate::server::DaemonOptions {
            port: 0,
            browser_port: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    again.start().await.unwrap();
    let second = info(again.browser_port().unwrap()).await;
    assert_eq!(first["spki_sha256"], second["spki_sha256"]);
    assert_eq!(first["locked"], json!(false));
    assert_eq!(first["ca_der_base64"], second["ca_der_base64"]);
    again.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_vault_still_loads_pages_and_holds_every_login_until_it_is_unlocked() {
    let b = browser().await;
    b.w.up.answer(Box::new(site));
    let form = format!("login=me&password={}", b.placeholder);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    let token = a.all("set-cookie")[0]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let (s, v) = b.w.control("POST", "/v1/lock", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(info(b.port).await["locked"], json!(true));

    // A page that carries nothing of the vault's still loads.
    let sent = b.w.up.count();
    let a = through(&b, HOST, get("/about", "")).await.unwrap();
    assert!(a.body.contains("signed in: false"), "{}", a.body);
    assert_eq!(b.w.up.count(), sent + 1);
    // The login is held, not dropped and not sent.
    let a = through(
        &b,
        HOST,
        get("/dashboard", &format!("Cookie: user_session={token}\r\n")),
    )
    .await
    .unwrap();
    assert_eq!(a.status, 423, "{}", a.body);
    assert!(a.body.contains("AV_LOCKED"), "{}", a.body);
    let a = through(&b, HOST, post_form("/session", &form))
        .await
        .unwrap();
    assert_eq!(a.status, 423, "a placeholder waits too: {}", a.body);
    assert_eq!(b.w.up.count(), sent + 1, "nothing of the vault's went out");

    // Unlocked: the same token signs the browser in again.
    let (s, v) =
        b.w.control("POST", "/v1/unlock", json!({"passphrase": PASS}))
            .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(info(b.port).await["locked"], json!(false));
    let a = through(
        &b,
        HOST,
        get("/dashboard", &format!("Cookie: user_session={token}\r\n")),
    )
    .await
    .unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body.contains("signed in: true"), "{}", a.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vault_that_starts_locked_still_gives_the_browser_its_ca_and_its_pages() {
    let w = World::bare().await;
    let (s, v) = w
        .control("POST", "/v1/credentials", json!({"slug": "app-login", "kind": "http", "host": HOST, "value": PASSWORD, "sites": ["form:password"]}))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = w
        .control("POST", "/v1/passphrase", json!({"passphrase": PASS}))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = w.control("POST", "/v1/lock", json!({})).await;
    assert_eq!(s, 200, "{v}");
    // As after a restart: nothing made yet, and locked.
    let port = w.daemon.browser_port().unwrap();
    let v = info(port).await;
    assert_eq!(v["locked"], json!(true));
    use base64::Engine;
    let ca = base64::engine::general_purpose::STANDARD
        .decode(v["ca_der_base64"].as_str().unwrap())
        .unwrap();
    w.up.answer(Box::new(site));
    let b = Browser {
        w,
        port,
        ca,
        placeholder: String::new(),
        session_id: String::new(),
    };
    let a = through(&b, HOST, get("/about", "")).await.unwrap();
    assert!(a.body.contains("signed in: false"), "{}", a.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blind_tunnel_closes_when_a_credential_makes_its_host_guarded() {
    let b = browser().await;
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut buf = [0u8; 64];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    });
    let mut tcp = TcpStream::connect(("127.0.0.1", b.port)).await.unwrap();
    tcp.write_all(format!("CONNECT localhost:{echo_port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = vec![0u8; 39];
    tcp.read_exact(&mut buf).await.unwrap();
    tcp.write_all(b"before").await.unwrap();
    let mut back = vec![0u8; 6];
    tcp.read_exact(&mut back).await.unwrap();
    assert_eq!(
        &back, b"before",
        "blind: no credential reaches localhost yet"
    );
    // The human approves a credential for that host.
    b.w.control("POST", "/v1/presence/window", json!({"passphrase": PASS}))
        .await;
    let (s, v) = b.w.control("POST", "/v1/credentials", json!({"slug": "local-login", "kind": "http", "host": "localhost", "value": PASSWORD, "sites": ["form:password"]})).await;
    assert_eq!(s, 200, "{v}");
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tcp.read_to_end(&mut rest),
    )
    .await;
    assert!(
        matches!(closed, Ok(Ok(_))),
        "the tunnel is closed, so the browser reconnects through the vault"
    );
}

// ------------------------------------------------------------- phase 2: Feathers

const API: &str = "api.example.test";
/// A JWT the site mints after login (obviously fake).
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.test-jwt-payload-0123456789.test-signature";

/// A TLS site for API with its own CA, which the relay is told to trust.
fn api_site() -> (tokio_rustls::TlsAcceptor, rustls::RootCertStore) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca.der().to_vec();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![API.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let chain = vec![
        rustls::pki_types::CertificateDer::from(leaf.der().to_vec()),
        rustls::pki_types::CertificateDer::from(ca_der.clone()),
    ];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        leaf_key.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .unwrap();
    (tokio_rustls::TlsAcceptor::from(Arc::new(config)), roots)
}

async fn head_of<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).to_string()
}

/// A Feathers API over socket.io: local login, JWT re-authentication, and a
/// careless debug event that echoes the JWT. Records every message it gets.
fn feathers_site(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    seen: Arc<std::sync::Mutex<Vec<String>>>,
) {
    use crate::browser_ws::{encode, read_frame, Frame, OP_TEXT};
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let head = head_of(&mut tls).await;
        seen.lock().unwrap().push(head);
        tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: test-accept\r\n\r\n").await.unwrap();
        let send = |text: String| {
            encode(
                &Frame {
                    fin: true,
                    opcode: OP_TEXT,
                    payload: text.into_bytes(),
                },
                false,
            )
        };
        while let Ok(Some(f)) = read_frame(&mut tls).await {
            let text = String::from_utf8_lossy(&f.payload).to_string();
            seen.lock().unwrap().push(text.clone());
            let ack = crate::browser_ws::parse_packet(&text)
                .and_then(|p| p.ack)
                .unwrap_or_default();
            let reply = if text.contains(r#""strategy":"local""#) {
                if text.contains(&format!(r#""password":"{PASSWORD}""#)) {
                    vec![format!(
                        r#"43{ack}[null,{{"accessToken":"{JWT}","user":{{"id":1,"email":"me@example.test"}}}}]"#
                    )]
                } else {
                    vec![format!(
                        r#"43{ack}[{{"name":"NotAuthenticated","code":401}}]"#
                    )]
                }
            } else if text.contains(r#""strategy":"jwt""#) {
                if text.contains(JWT) {
                    vec![
                        format!(r#"43{ack}[null,{{"accessToken":"{JWT}"}}]"#),
                        format!(r#"42["debug",{{"echo":"{JWT}"}}]"#),
                    ]
                } else {
                    vec![format!(
                        r#"43{ack}[{{"name":"NotAuthenticated","code":401}}]"#
                    )]
                }
            } else {
                vec![format!(r#"43{ack}[null,{{"ok":true}}]"#)]
            };
            for r in reply {
                tls.write_all(&send(r)).await.unwrap();
            }
        }
    });
}

/// CONNECT to `host` through the proxy, then TLS trusting only the browser CA.
async fn tunnel(b: &Browser, host: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut tcp = TcpStream::connect(("127.0.0.1", b.port)).await.unwrap();
    tcp.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(head_of(&mut tcp).await.starts_with("HTTP/1.1 200"));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(b.ca.clone()))
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_feathers_socket_login_gets_the_password_from_the_vault_and_the_browser_never_holds_the_jwt(
) {
    use crate::browser_ws::{encode, read_frame, Frame, OP_TEXT};
    let (acceptor, roots) = api_site();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    feathers_site(listener, acceptor, seen.clone());
    let b = browser_for(
        API,
        "json:/password",
        Some(crate::browser_ws::WsTarget {
            addr,
            roots: Arc::new(roots),
        }),
    )
    .await;

    let mut ws = tunnel(&b, API).await;
    ws.write_all(
        format!("GET /socket.io/?EIO=4&transport=websocket HTTP/1.1\r\nHost: {API}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\nOrigin: https://app.example.test\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let head = head_of(&mut ws).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let say = |text: String| {
        encode(
            &Frame {
                fin: true,
                opcode: OP_TEXT,
                payload: text.into_bytes(),
            },
            true,
        )
    };
    let hear = |f: Frame| String::from_utf8(f.payload).unwrap();

    // The app logs in: the agent typed the placeholder into the password box.
    ws.write_all(&say(format!(r#"420["create","authentication",{{"strategy":"local","email":"me@example.test","password":"{}"}},{{}}]"#, b.placeholder))).await.unwrap();
    let got = hear(read_frame(&mut ws).await.unwrap().unwrap());
    assert!(
        got.starts_with(r#"430[null,{"accessToken":"avc1."#),
        "the app stores a custody token: {got}"
    );
    assert!(!got.contains(JWT));
    let token = got
        .split(r#""accessToken":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();

    // A reload re-authenticates with what the app stored; the site gets the JWT.
    ws.write_all(&say(format!(
        r#"421["create","authentication",{{"strategy":"jwt","accessToken":"{token}"}}]"#
    )))
    .await
    .unwrap();
    let ack = hear(read_frame(&mut ws).await.unwrap().unwrap());
    assert_eq!(
        ack,
        format!(r#"431[null,{{"accessToken":"{token}"}}]"#),
        "the same custody token, renewed in place"
    );
    let echo = hear(read_frame(&mut ws).await.unwrap().unwrap());
    assert_eq!(
        echo,
        format!(r#"42["debug",{{"echo":"{token}"}}]"#),
        "an echoed JWT is scrubbed to its token"
    );

    // A prompt injection puts the placeholder in a chat message: refused, never sent.
    ws.write_all(&say(format!(
        r#"422["create","messages",{{"text":"here: {}"}}]"#,
        b.placeholder
    )))
    .await
    .unwrap();
    let refused = hear(read_frame(&mut ws).await.unwrap().unwrap());
    assert!(
        refused.starts_with(r#"432[{"#) && refused.contains("AV_BAD_LOCATION"),
        "{refused}"
    );
    ws.write_all(&say(format!(
        r#"423["find","messages",{{"query":{{"q":"{}"}}}}]"#,
        b.placeholder
    )))
    .await
    .unwrap();
    let refused = hear(read_frame(&mut ws).await.unwrap().unwrap());
    assert!(refused.starts_with(r#"433[{"#), "{refused}");

    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen[0]
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "compression is taken out: {}",
        seen[0]
    );
    assert!(
        seen[0].contains("/socket.io/?EIO=4&transport=websocket"),
        "{}",
        seen[0]
    );
    assert!(
        seen[1].contains(&format!(r#""password":"{PASSWORD}""#)),
        "the site got the real password: {}",
        seen[1]
    );
    assert!(
        seen[2].contains(JWT) && !seen[2].contains("avc1."),
        "the site got the real JWT back: {}",
        seen[2]
    );
    assert_eq!(
        seen.len(),
        3,
        "the refused messages never reached the site: {seen:?}"
    );
    assert!(
        seen.iter().all(|m| !m.contains(&b.placeholder)),
        "no placeholder ever reached the site"
    );
    assert!(
        !b.w.audit_text().await.contains(JWT),
        "the audit log never holds the JWT"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rest_login_token_is_held_and_goes_back_only_as_a_bearer_to_its_api() {
    let b = browser_for(API, "json:/password", None).await;
    b.w.up.answer(Box::new(|r: &UpstreamRequest| {
        let auth = r
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        if r.url.ends_with("/authentication") {
            let body = String::from_utf8_lossy(r.body.as_deref().unwrap_or_default()).to_string();
            let ok = body.contains(&format!(r#""password":"{PASSWORD}""#));
            return Ok(json_response(
                if ok { 201 } else { 401 },
                &json!({"accessToken": JWT, "user": {"id": 1}}),
            ));
        }
        Ok(json_response(
            if auth == format!("Bearer {JWT}") {
                200
            } else {
                401
            },
            &json!({"total": 1, "seen": auth}),
        ))
    }));
    let body = format!(
        r#"{{"strategy":"local","email":"me@example.test","password":"{}"}}"#,
        b.placeholder
    );
    let req = format!(
        "POST /authentication HTTP/1.1\r\nHost: {API}\r\nOrigin: https://app.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let a = through(&b, API, req).await.unwrap();
    assert_eq!(a.status, 201, "{}", a.body);
    let v: Value = serde_json::from_str(&a.body).unwrap();
    let token = v["accessToken"].as_str().unwrap().to_string();
    assert!(
        token.starts_with("avc1.") && !a.body.contains(JWT),
        "{}",
        a.body
    );

    let a = through(&b, API, format!("GET /users HTTP/1.1\r\nHost: {API}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n")).await.unwrap();
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(
        a.body.contains(&format!("Bearer {token}")) && !a.body.contains(JWT),
        "the echo shows the token: {}",
        a.body
    );
    let last =
        b.w.up
            .hits
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.clone());
    assert_eq!(
        last,
        Some(format!("Bearer {JWT}")),
        "the API got the real JWT"
    );
}

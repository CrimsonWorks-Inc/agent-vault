//! Binding and serving: the loopback gateway, the control socket (mode,
//! group and ACL as in `#secureSocket`, plus a peer-credential check), and
//! configured listeners (`#bindListener`): TLS, surfaces, `allow_cidr` on
//! the raw connection before TLS or HTTP see a byte, and revocation that
//! drops every connection, mid-handshake ones included.

use std::future::Future;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;

use crate::http::{read_body, Resp};
use crate::pipeline::ListenerInfo;
use crate::server::{
    is_loopback_host, parse_address, parse_allow_cidr, Bound, Daemon, Incoming, MAX_BODY,
};
#[cfg(unix)] // Unix socket ownership failures are audited here.
use crate::state::VaultRef;

async fn incoming(req: hyper::Request<hyper::body::Incoming>) -> Result<Incoming, Box<Resp>> {
    let (parts, body) = req.into_parts();
    let target = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.to_string(), |p| p.as_str().to_string());
    let target = if parts.uri.scheme().is_some() {
        parts.uri.to_string()
    } else {
        target
    };
    let headers = crate::util::node_headers(&parts.headers);
    let body = read_body(body, MAX_BODY).await?;
    Ok(Incoming {
        method: parts.method.as_str().to_string(),
        target,
        headers,
        body,
    })
}

/// The future a guarded handler returns.
type Answer =
    std::pin::Pin<Box<dyn Future<Output = Result<Resp, std::convert::Infallible>> + Send>>;

/// Watches the connection a handler answers for the client going away.
pub trait ConnWatch: Send + Sync {
    /// Ready once the client's side of the connection has closed.
    fn poll_closed(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<()>;
}

tokio::task_local! {
    static CONN: Arc<dyn ConnWatch>;
}

/// Ready once the connection the current handler answers has closed; None
/// outside a served connection (in-process calls).
pub fn conn_closed() -> Option<crate::http::Closed> {
    let w = CONN.try_with(Clone::clone).ok()?;
    Some(Box::pin(std::future::poll_fn(move |cx| w.poll_closed(cx))))
}

/// The most a watcher stashes for hyper before it stops reading ahead.
const STASH_LIMIT: usize = 64 * 1024;

struct Conn<IO> {
    io: IO,
    /// Bytes read ahead by a watcher, handed to hyper first.
    stash: Vec<u8>,
    /// The client's side ended (end of input or a read error).
    ended: bool,
}

/// The connection's IO, shared between hyper and a stream that watches for
/// the client going away. hyper (with `half_close`, which a client that
/// half-closes before reading needs) does not read while it writes a
/// response, so an endless event stream reads ahead itself: what it reads
/// is kept for hyper, and the end of input closes the stream at once, as
/// `res.on('close')` does in Node.
struct Shared<IO>(Arc<std::sync::Mutex<Conn<IO>>>);

impl<IO> Shared<IO> {
    fn lock(&self) -> std::sync::MutexGuard<'_, Conn<IO>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl<IO: tokio::io::AsyncRead + Unpin + Send> ConnWatch for std::sync::Mutex<Conn<IO>> {
    fn poll_closed(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        let mut c = self.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if c.ended {
                return std::task::Poll::Ready(());
            }
            // A full stash still reads, so the end of input behind it is
            // seen (and a waker is registered). Bytes past the limit fail
            // closed: they are discarded and the client counts as gone.
            let full = c.stash.len() >= STASH_LIMIT;
            let mut chunk = [0u8; 4096];
            let mut buf = tokio::io::ReadBuf::new(&mut chunk);
            match std::pin::Pin::new(&mut c.io).poll_read(cx, &mut buf) {
                std::task::Poll::Ready(Ok(())) if buf.filled().is_empty() => c.ended = true,
                std::task::Poll::Ready(Ok(())) if full => c.ended = true,
                std::task::Poll::Ready(Ok(())) => {
                    let got = buf.filled().to_vec();
                    c.stash.extend_from_slice(&got);
                }
                std::task::Poll::Ready(Err(_)) => c.ended = true,
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl<IO: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Shared<IO> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut c = self.lock();
        if !c.stash.is_empty() {
            let n = c.stash.len().min(buf.remaining());
            buf.put_slice(&c.stash[..n]);
            c.stash.drain(..n);
            return std::task::Poll::Ready(Ok(()));
        }
        if c.ended {
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut c.io).poll_read(cx, buf)
    }
}

impl<IO: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Shared<IO> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.lock().io).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.lock().io).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.lock().io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.lock().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.lock().io.is_write_vectored()
    }
}

/// `#guard`: a handler that panics answers 500, never ends the daemon.
fn guarded<F, Fut>(
    f: F,
    conn: Arc<dyn ConnWatch>,
) -> impl Fn(hyper::Request<hyper::body::Incoming>) -> Answer + Clone
where
    F: Fn(Incoming) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    move |req| {
        let f = f.clone();
        let conn = conn.clone();
        Box::pin(async move {
            let inc = match incoming(req).await {
                Ok(i) => i,
                Err(r) => return Ok(*r),
            };
            let task = tokio::spawn(CONN.scope(conn, f(inc)));
            Ok(match task.await {
                Ok(r) => r,
                Err(_) => crate::http::response(
                    500,
                    &[("content-type".into(), "application/problem+json".into())],
                    crate::util::js_stringify(&json!({"code": "AV_INTERNAL", "detail": "the request could not be handled"})).into_bytes(),
                ),
            })
        })
    }
}

fn serve_conn<IO, F, Fut>(io: IO, handler: F) -> impl Future<Output = ()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    F: Fn(Incoming) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    let conn = Arc::new(std::sync::Mutex::new(Conn {
        io,
        stash: Vec::new(),
        ended: false,
    }));
    let svc = guarded(handler, conn.clone());
    let io = Shared(conn);
    async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .keep_alive(true)
            .half_close(true)
            .serve_connection(TokioIo::new(io), service_fn(svc))
            .await;
    }
}

/// Serve HTTP on a TCP listener.
pub async fn serve_tcp<F, Fut>(
    listener: tokio::net::TcpListener,
    _info: Option<ListenerInfo>,
    handler: F,
) where
    F: Fn(Incoming, Option<String>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let h = handler.clone();
        let peer_s = peer.ip().to_string();
        tokio::spawn(serve_conn(stream, move |inc| h(inc, Some(peer_s.clone()))));
    }
}

/// Bind the control socket with a narrow umask, so it is never connectable
/// by anyone else between the bind and the chmod.
#[cfg(unix)]
pub fn bind_unix(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    crate::peercred::with_umask(0o077, || tokio::net::UnixListener::bind(path))
}

/// Serve the control API. With an enrolled uid, a peer that is not this
/// process's uid, the enrolled uid or root is refused before a byte is read.
#[cfg(unix)]
pub fn serve_unix<F, Fut>(
    listener: tokio::net::UnixListener,
    enrolled: Option<u32>,
    handler: F,
) -> impl Future<Output = ()> + Send
where
    F: Fn(Incoming) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    let me = crate::peercred::effective_uid();
    async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            if let Some(uid) = enrolled {
                match crate::peercred::peer_cred(&stream) {
                    Ok(c) if c.uid == me || c.uid == uid || c.uid == 0 => {}
                    Ok(c) => {
                        eprintln!(
                            "agent-vault: refused a control connection from uid {}",
                            c.uid
                        );
                        continue;
                    }
                    Err(_) => continue,
                }
            }
            tokio::spawn(serve_conn(stream, handler.clone()));
        }
    }
}

/// Create the first instance of the control pipe with an explicit DACL
/// admitting the daemon and enrolled user only. `FILE_FLAG_FIRST_PIPE_INSTANCE` is
/// set, so a squatter that already owns the name makes this fail instead
/// of being replaced (docs/windows.md).
#[cfg(windows)]
pub fn bind_pipe(
    name: &str,
    sids: &[String],
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    crate::peercred::create_pipe(name, sids, true)
}

/// Serve the control API over the named pipe. The client token must match
/// the enrolled SID before HTTP parsing or handler dispatch.
#[cfg(windows)]
pub fn serve_pipe<F, Fut>(
    first: tokio::net::windows::named_pipe::NamedPipeServer,
    name: String,
    allowed_sids: Vec<String>,
    enrolled: String,
    handler: F,
) -> impl Future<Output = ()> + Send
where
    F: Fn(Incoming) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    use tokio::io::AsyncReadExt;
    async move {
        let mut server = first;
        let mut failures = 0;
        loop {
            let next = match server.connect().await {
                Ok(()) => crate::peercred::create_pipe(&name, &allowed_sids, false),
                Err(error) => Err(error),
            };
            let mut connected = match next {
                Ok(next) => std::mem::replace(&mut server, next),
                Err(error) => {
                    // Keep a live handle to the name while recovering.
                    let _ = server.disconnect();
                    failures += 1;
                    eprintln!("agent-vault-daemon: control pipe recovery {failures}: {error}");
                    if failures >= 8 {
                        // SCM treats unexpected process termination as failure.
                        std::process::exit(1);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100 * failures)).await;
                    continue;
                }
            };
            failures = 0;
            let enrolled = enrolled.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                // Windows binds impersonation to the last pipe read. Keep this
                // byte out of HTTP parsing until the client token is checked.
                let mut prefix = [0u8; 1];
                if !matches!(
                    tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        connected.read_exact(&mut prefix),
                    )
                    .await,
                    Ok(Ok(_))
                ) || !matches!(crate::peercred::pipe_client_sid(&connected), Ok(sid) if sid == enrolled)
                {
                    return;
                }
                let (read, write) = tokio::io::split(connected);
                serve_conn(
                    tokio::io::join(std::io::Cursor::new(prefix).chain(read), write),
                    handler,
                )
                .await;
            });
        }
    }
}

/// `#secureSocket()`.
#[cfg(unix)]
pub async fn secure_socket(
    shared: &VaultRef,
    path: &Path,
    group: Option<&str>,
    enrolled: Option<u32>,
) {
    let audit = |kind: &'static str, fields: serde_json::Value| {
        let s = shared.clone();
        async move {
            let _ = s.run(move |core| core.audit_opt(kind, fields)).await;
        }
    };
    let Some(group) = group else {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        return;
    };
    let gid = lookup_gid(group);
    let Some(gid) = gid else {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        audit(
            "daemon.socket_group_failed",
            json!({"group": group, "reason": "group not found"}),
        )
        .await;
        eprintln!("agent-vault: group {group} does not exist; the socket is 0600 and only this user can connect");
        return;
    };
    use std::os::unix::fs::MetadataExt;
    let current = std::fs::metadata(path).map(|m| m.gid()).unwrap_or(u32::MAX);
    if current != gid {
        if let Err(e) =
            std::os::unix::fs::chown(path, Some(crate::peercred::effective_uid()), Some(gid))
        {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            let code = e.raw_os_error().map(errno_name).unwrap_or("EPERM");
            audit(
                "daemon.socket_group_failed",
                json!({"group": group, "reason": code}),
            )
            .await;
            eprintln!("agent-vault: cannot set the socket group to {group} ({code}).\n  The socket is 0600, so the CLI cannot reach it. Re-run the installer to repair group membership.");
            return;
        }
    }
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    if let Some(uid) = enrolled {
        let p = path.display().to_string();
        let ok = if cfg!(target_os = "macos") {
            std::process::Command::new("chmod")
                .args(["+a", &format!("user:{uid} allow read,write"), &p])
                .status()
        } else {
            std::process::Command::new("setfacl")
                .args(["-m", &format!("u:{uid}:rw"), &p])
                .status()
        };
        if !ok.is_ok_and(|s| s.success()) {
            audit("daemon.socket_acl_failed", json!({"uid": uid})).await;
        }
    }
}

#[cfg(unix)]
fn errno_name(n: i32) -> &'static str {
    match n {
        1 => "EPERM",
        2 => "ENOENT",
        13 => "EACCES",
        _ => "EPERM",
    }
}

/// The group's gid, as `getent group` (or `dscl` on macOS) reports it.
#[cfg(unix)]
fn lookup_gid(group: &str) -> Option<u32> {
    let out = std::process::Command::new("getent")
        .args(["group", group])
        .output()
        .ok()
        .filter(|o| o.status.success());
    if let Some(o) = out {
        return String::from_utf8_lossy(&o.stdout)
            .split(':')
            .nth(2)
            .and_then(|g| g.trim().parse().ok());
    }
    let o = std::process::Command::new("dscl")
        .args([".", "-read", &format!("/Groups/{group}"), "PrimaryGroupID"])
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    String::from_utf8_lossy(&o.stdout)
        .split(':')
        .next_back()
        .and_then(|g| g.trim().parse().ok())
}

/// A bind failure: the system code for the audit log, and the message.
pub struct BindError(pub String, pub String);

fn tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<tokio_rustls::TlsAcceptor, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .filter_map(Result::ok)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("tls key: {e}"))?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| e.to_string())?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// `#bindListener(entry)`.
pub(crate) async fn bind_listener(
    daemon: &Arc<Daemon>,
    entry: &av_store::model::ListenerRecord,
) -> Result<Bound, BindError> {
    let other = |m: String| BindError("other".into(), m);
    let (host, port) = parse_address(&entry.address).map_err(other)?;
    let surfaces = entry.surfaces.clone();
    let remote = !is_loopback_host(&host);
    let allow_v = serde_json::to_value(&entry.allow_cidr)
        .ok()
        .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()));
    let allow = parse_allow_cidr(allow_v.as_ref()).map_err(other)?;
    let acceptor = match &entry.tls {
        Some(t) => {
            let material = if t.managed == Some(true) {
                let info = crate::tls::ensure_certificate(daemon.shared.dir(), false)
                    .map_err(|e| other(e.to_string()))?;
                crate::tls::load_material(&info.cert, &info.key)
            } else {
                crate::tls::load_material(
                    Path::new(t.cert.as_deref().unwrap_or("")),
                    Path::new(t.key.as_deref().unwrap_or("")),
                )
            }
            .map_err(|e| other(e.to_string()))?;
            use av_core::secret::ExposeSecret;
            Some(tls_acceptor(&material.cert, material.key.expose_secret()).map_err(other)?)
        }
        None => {
            if remote {
                return Err(other(
                    "a listener on a network address must configure TLS".into(),
                ));
            }
            None
        }
    };
    let bind_host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let listener = tokio::net::TcpListener::bind((bind_host.as_str(), port))
        .await
        .map_err(|e| {
            let code = match e.kind() {
                std::io::ErrorKind::AddrInUse => "EADDRINUSE",
                std::io::ErrorKind::PermissionDenied => "EACCES",
                std::io::ErrorKind::AddrNotAvailable => "EADDRNOTAVAIL",
                _ => "other",
            };
            BindError(code.into(), e.to_string())
        })?;
    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let info = ListenerInfo {
        id: entry.id.clone(),
        kind: if entry.tls.is_some() {
            "tls".into()
        } else {
            "tcp".into()
        },
        remote,
        advertise: entry.advertise.clone(),
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let d = daemon.clone();
    let id = entry.id.clone();
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        let mut stop = stop_rx.clone();
        loop {
            let accepted = tokio::select! {
                a = listener.accept() => a,
                _ = stop.changed() => break,
            };
            let Ok((stream, peer)) = accepted else {
                continue;
            };
            let addr = peer.ip().to_string();
            if let Some(allow) = &allow {
                if !allow.allows(&addr) {
                    let (d2, id2) = (d.clone(), id.clone());
                    tokio::spawn(async move { d2.peer_refused(&id2, &addr).await });
                    drop(stream);
                    continue;
                }
            }
            let (d2, info2, surfaces2, acceptor2) =
                (d.clone(), info.clone(), surfaces.clone(), acceptor.clone());
            let mut revoked = stop_rx.clone();
            conns.spawn(async move {
                let handler = move |inc: Incoming| {
                    let (d3, info3, surfaces3) = (d2.clone(), info2.clone(), surfaces2.clone());
                    async move { on_listener(&d3, inc, info3, &surfaces3).await }
                };
                let work = async move {
                    match acceptor2 {
                        Some(a) => {
                            if let Ok(tls) = a.accept(stream).await {
                                serve_conn(tls, handler).await;
                            }
                        }
                        None => serve_conn(stream, handler).await,
                    }
                };
                tokio::select! {
                    _ = work => {}
                    _ = revoked.changed() => {}
                }
            });
            while conns.try_join_next().is_some() {}
        }
        conns.abort_all();
    });
    let surf = entry.surfaces.clone();
    let (lid, tls, addr) = (
        entry.id.clone(),
        entry.tls.is_some(),
        format!("{host}:{bound_port}"),
    );
    let s2 = surf.clone();
    daemon
        .shared
        .run(move |core| {
            core.audit_opt(
                "listen.bound",
                json!({"listener_id": lid, "address": addr, "tls": tls, "surfaces": s2}),
            )
        })
        .await
        .ok();
    Ok(Bound {
        id: entry.id.clone(),
        host,
        port: bound_port,

        stop: stop_tx,
        task,
    })
}

/// The handler of a configured listener: only the surfaces it declares.
async fn on_listener(
    d: &Arc<Daemon>,
    inc: Incoming,
    info: ListenerInfo,
    surfaces: &[String],
) -> Resp {
    let path = crate::http::parse_target(&inc.target, "http://placeholder")
        .map(|(p, _)| p)
        .unwrap_or_default();
    let wanted = if path == "/mcp" { "mcp" } else { "gateway" };
    if !surfaces.iter().any(|s| s == wanted) {
        let list = if surfaces.is_empty() {
            "nothing".to_string()
        } else {
            surfaces.join(", ")
        };
        return crate::http::json_compact(
            404,
            &json!({"code": "AV_NOT_FOUND", "detail": format!("listener {} does not serve the {wanted} surface", info.id), "hint": format!("it serves: {list}")}),
        );
    }
    d.on_gateway(inc, Some(info), None).await
}

#[cfg(test)]
mod read_ahead_edges {
    //! Direct drives of `poll_closed` (adopted from the review-daemon-2
    //! probes). They stay in this module because `Conn` is private.
    use super::*;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use tokio::io::AsyncRead;

    enum Step {
        Bytes(Vec<u8>),
        Eof,
        Err,
        Wait,
    }

    struct StepIo {
        steps: VecDeque<Step>,
        /// Bytes from a scripted read that did not fit in the caller's buffer.
        rest: Vec<u8>,
        waker: Arc<Mutex<Option<Waker>>>,
    }

    impl tokio::io::AsyncRead for StepIo {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if !this.rest.is_empty() {
                let n = this.rest.len().min(buf.remaining());
                buf.put_slice(&this.rest[..n]);
                this.rest.drain(..n);
                return Poll::Ready(Ok(()));
            }
            match this.steps.pop_front() {
                None | Some(Step::Wait) => {
                    *this.waker.lock().unwrap() = Some(cx.waker().clone());
                    Poll::Pending
                }
                Some(Step::Eof) => Poll::Ready(Ok(())),
                Some(Step::Err) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "reset",
                ))),
                Some(Step::Bytes(b)) => {
                    let n = b.len().min(buf.remaining());
                    buf.put_slice(&b[..n]);
                    if n < b.len() {
                        this.rest = b[n..].to_vec();
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    type ConnRef<T> = Arc<Mutex<Conn<T>>>;
    type Slot = Arc<Mutex<Option<Waker>>>;

    fn conn(steps: Vec<Step>, stash: Vec<u8>) -> (ConnRef<StepIo>, Slot) {
        let waker = Arc::new(Mutex::new(None));
        let conn = Arc::new(Mutex::new(Conn {
            io: StepIo {
                steps: steps.into(),
                rest: Vec::new(),
                waker: waker.clone(),
            },
            stash,
            ended: false,
        }));
        (conn, waker)
    }

    fn once<T>(fut: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        fut.poll(&mut cx)
    }

    #[test]
    fn a_full_stash_still_registers_a_waker_and_then_sees_eof() {
        let (c, wakers) = conn(vec![Step::Wait], vec![0; STASH_LIMIT]);
        let closed = std::future::poll_fn({
            let c = c.clone();
            move |cx| c.poll_closed(cx)
        });
        let mut closed = std::pin::pin!(closed);
        assert!(once(closed.as_mut()).is_pending());
        assert!(
            wakers.lock().unwrap().is_some(),
            "a full stash returned Pending without a waker"
        );
        assert!(!c.lock().unwrap().ended);
        assert_eq!(c.lock().unwrap().stash.len(), STASH_LIMIT);
        c.lock().unwrap().io.steps.push_back(Step::Eof);
        assert!(once(closed.as_mut()).is_ready());
        let g = c.lock().unwrap();
        assert!(g.ended);
        assert_eq!(g.stash.len(), STASH_LIMIT, "eof grew the stash");
    }

    #[test]
    fn eof_error_and_extra_bytes_set_ended_without_growing_the_stash() {
        let cases = [
            ("eof", vec![Step::Eof], false),
            ("err", vec![Step::Err], false),
            ("extra", vec![Step::Bytes(vec![9, 9, 9])], true),
        ];
        for (name, steps, full) in cases {
            let stash = if full {
                vec![1; STASH_LIMIT]
            } else {
                vec![1, 2, 3]
            };
            let before = stash.len();
            let (c, _) = conn(steps, stash);
            let closed = std::future::poll_fn({
                let c = c.clone();
                move |cx| c.poll_closed(cx)
            });
            let mut closed = std::pin::pin!(closed);
            assert!(once(closed.as_mut()).is_ready(), "{name}");
            let g = c.lock().unwrap();
            assert!(g.ended, "{name}");
            assert_eq!(g.stash.len(), before, "{name}: stash grew");
        }
    }

    fn read_shared(io: &mut Shared<StepIo>) -> std::io::Result<Vec<u8>> {
        let mut chunk = [0u8; 128];
        let mut buf = tokio::io::ReadBuf::new(&mut chunk);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match Pin::new(io).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(())) => Ok(buf.filled().to_vec()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => panic!("shared read parked"),
        }
    }

    #[test]
    fn bytes_already_stashed_reach_hyper_and_a_discarded_tail_does_not() {
        let kept = b"GET /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        let (c, _) = conn(vec![Step::Bytes(kept.clone()), Step::Wait], Vec::new());
        let closed = std::future::poll_fn({
            let c = c.clone();
            move |cx| c.poll_closed(cx)
        });
        let mut closed = std::pin::pin!(closed);
        assert!(once(closed.as_mut()).is_pending());
        let mut io = Shared(c.clone());
        assert_eq!(read_shared(&mut io).unwrap(), kept);
        assert!(!c.lock().unwrap().ended);

        // One read fills the stash exactly; the next chunk is discarded and
        // the client counts as gone. hyper still receives the first chunk.
        let first = vec![b'A'; STASH_LIMIT];
        let (c, _) = conn(
            vec![
                Step::Bytes(first.clone()),
                Step::Bytes(b"TAIL-SHOULD-NOT-APPEAR".to_vec()),
            ],
            Vec::new(),
        );
        let closed = std::future::poll_fn({
            let c = c.clone();
            move |cx| c.poll_closed(cx)
        });
        let mut closed = std::pin::pin!(closed);
        assert!(once(closed.as_mut()).is_ready());
        let mut io = Shared(c.clone());
        let mut got = Vec::new();
        loop {
            let n = read_shared(&mut io).unwrap();
            if n.is_empty() {
                break;
            }
            got.extend_from_slice(&n);
        }
        assert_eq!(got, first);
        assert!(!got.windows(21).any(|w| w == b"TAIL-SHOULD-NOT-APPEAR"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_client_with_a_different_sid_does_not_reach_the_handler() {
        let name = format!(r"\\.\pipe\agent-vault-client-{}", std::process::id());
        let sid = crate::peercred::current_user_sid().unwrap();
        let sids = vec![sid.clone()];
        let server = bind_pipe(&name, &sids).unwrap();
        let task = tokio::spawn(serve_pipe(
            server,
            name.clone(),
            sids,
            "S-1-5-18".into(),
            |_| async { crate::http::response(200, &[], b"not reached".to_vec()) },
        ));
        let mut client = crate::peercred::connect_pipe_async(&name, &sid).unwrap();
        client
            .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_to_end(&mut reply),
        )
        .await
        .unwrap();
        assert!(reply.is_empty());
        task.abort();
    }
}

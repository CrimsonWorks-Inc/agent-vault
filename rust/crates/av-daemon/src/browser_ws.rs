//! ioLite Browser over WebSockets (docs/iolite-browser.md, phase 2).
//!
//! A guarded host's WebSocket is relayed here message by message, never
//! passed through unread. On the way to the site: custody tokens go back to
//! their real values for that host, and a placeholder is substituted only
//! where a Feathers call carries it as the REST request it stands for
//! (`["create","authentication",{...}]` is `POST /authentication` with that
//! JSON body), through the same pipeline checks as any gateway request. A
//! placeholder anywhere else is refused and the message never leaves. On the
//! way back: tokens the site mints (`accessToken`) are taken into custody, and
//! every held or stored secret is scrubbed.
//!
//! Compression (`permessage-deflate`) is taken out of the handshake, so every
//! message can be read.

use std::io;
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::browser::LISTENER_KIND;
use crate::pipeline::{GatewayRequest, ListenerInfo, Pipeline};

/// Largest message, reassembled, that is relayed.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// Opcodes (RFC 6455 5.2).
pub const OP_CONT: u8 = 0;
/// A text frame.
pub const OP_TEXT: u8 = 1;
/// A binary frame.
pub const OP_BINARY: u8 = 2;
/// Close.
pub const OP_CLOSE: u8 = 8;
/// Ping.
pub const OP_PING: u8 = 9;
/// Pong.
pub const OP_PONG: u8 = 10;

/// One frame, unmasked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Last frame of its message.
    pub fin: bool,
    /// Opcode.
    pub opcode: u8,
    /// Payload.
    pub payload: Vec<u8>,
}

/// Read one frame; `None` at a clean end of stream.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut h = [0u8; 2];
    match r.read_exact(&mut h).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    if h[0] & 0x70 != 0 {
        return Err(io::Error::other(
            "a reserved bit is set: an extension the vault did not agree to",
        ));
    }
    let fin = h[0] & 0x80 != 0;
    let opcode = h[0] & 0x0f;
    let masked = h[1] & 0x80 != 0;
    let mut len = u64::from(h[1] & 0x7f);
    if len == 126 {
        let mut b = [0u8; 2];
        r.read_exact(&mut b).await?;
        len = u64::from(u16::from_be_bytes(b));
    } else if len == 127 {
        let mut b = [0u8; 8];
        r.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len > MAX_MESSAGE as u64 {
        return Err(io::Error::other("frame too large"));
    }
    let mut key = [0u8; 4];
    if masked {
        r.read_exact(&mut key).await?;
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }
    Ok(Some(Frame {
        fin,
        opcode,
        payload,
    }))
}

/// One frame on the wire; `mask` for frames a client sends.
pub fn encode(f: &Frame, mask: bool) -> Vec<u8> {
    let n = f.payload.len();
    let mut out = Vec::with_capacity(n + 14);
    out.push(if f.fin { 0x80 } else { 0 } | (f.opcode & 0x0f));
    let m = if mask { 0x80 } else { 0 };
    if n < 126 {
        out.push(m | n as u8);
    } else if n <= 0xffff {
        out.push(m | 126);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(m | 127);
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    if mask {
        let key: [u8; 4] = rand::random();
        out.extend_from_slice(&key);
        out.extend(f.payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(&f.payload);
    }
    out
}

/// A socket.io event or ack carried in one text message: `4` (an engine.io
/// message), `2` (event) or `3` (ack), an optional `/namespace,`, an
/// optional ack id, then a JSON array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// `b'2'` an event, `b'3'` an ack.
    pub kind: u8,
    /// `/namespace,` or empty.
    pub ns: String,
    /// The ack id, if the sender wants an answer.
    pub ack: Option<String>,
    /// Everything before the JSON.
    pub head: String,
    /// The JSON array.
    pub json: String,
}

/// Read a socket.io event or ack; anything else is `None`.
pub fn parse_packet(text: &str) -> Option<Packet> {
    let b = text.as_bytes();
    if b.len() < 3 || b[0] != b'4' || !(b[1] == b'2' || b[1] == b'3') {
        return None;
    }
    let mut i = 2;
    let ns = if b[i] == b'/' {
        let comma = text[i..].find(',')?;
        let s = text[i..=i + comma].to_string();
        i += comma + 1;
        s
    } else {
        String::new()
    };
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let ack = (i > start).then(|| text[start..i].to_string());
    let json = &text[i..];
    if !json.starts_with('[') {
        return None;
    }
    Some(Packet {
        kind: b[1],
        ns,
        ack,
        head: text[..i].to_string(),
        json: json.to_string(),
    })
}

/// A Feathers call as the REST request it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// HTTP method.
    pub method: &'static str,
    /// Path, from `/`.
    pub path: String,
    /// Where the call's data (the request body) sits in the event array.
    pub data_index: Option<usize>,
}

/// `[method, service, ...args]` as Feathers' socket client sends it.
pub fn feathers_call(args: &[Value]) -> Option<Call> {
    let method = args.first()?.as_str()?;
    let service = args.get(1)?.as_str()?.trim_matches('/');
    if service.is_empty() {
        return None;
    }
    let with_id = |v: Option<&Value>| -> String {
        match v {
            None | Some(Value::Null) => format!("/{service}"),
            Some(Value::String(s)) => format!("/{service}/{}", seg(s)),
            Some(other) => format!("/{service}/{}", seg(&other.to_string())),
        }
    };
    Some(match method {
        "create" => Call {
            method: "POST",
            path: format!("/{service}"),
            data_index: Some(2),
        },
        "find" => Call {
            method: "GET",
            path: format!("/{service}"),
            data_index: None,
        },
        "get" => Call {
            method: "GET",
            path: with_id(args.get(2)),
            data_index: None,
        },
        "update" => Call {
            method: "PUT",
            path: with_id(args.get(2)),
            data_index: Some(3),
        },
        "patch" => Call {
            method: "PATCH",
            path: with_id(args.get(2)),
            data_index: Some(3),
        },
        "remove" => Call {
            method: "DELETE",
            path: with_id(args.get(2)),
            data_index: None,
        },
        _ => return None,
    })
}

fn seg(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Whether text carries anything shaped like a placeholder.
pub fn has_placeholder(text: &str) -> bool {
    !av_core::detect::detect_all(text).is_empty()
}

/// The upstream side for tests: where to connect and what to trust.
pub struct WsTarget {
    /// Address to dial instead of `<host>:443`.
    pub addr: std::net::SocketAddr,
    /// Roots to trust instead of the daemon's.
    pub roots: Arc<rustls::RootCertStore>,
}

/// Open the site's WebSocket: TLS to `host`, then the upgrade request with
/// the header lines the pipeline cleared. Returns the stream and the 101's
/// header lines.
pub async fn connect(
    host: &str,
    path_q: &str,
    headers: &[(String, String)],
    target: Option<&WsTarget>,
) -> io::Result<(
    tokio_rustls::client::TlsStream<TcpStream>,
    Vec<(String, String)>,
)> {
    let tcp = match target {
        Some(t) => TcpStream::connect(t.addr).await?,
        None => TcpStream::connect((host, 443)).await?,
    };
    let roots = match target {
        Some(t) => t.roots.clone(),
        None => Arc::new(rustls::RootCertStore {
            roots: crate::connectors::pinning::trust_anchors().to_vec(),
        }),
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(io::Error::other)?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?;
    let mut head = format!(
        "GET {path_q} HTTP/1.1\r\nhost: {host}\r\nupgrade: websocket\r\nconnection: Upgrade\r\n"
    );
    for (n, v) in headers {
        let l = n.to_ascii_lowercase();
        if [
            "host",
            "upgrade",
            "connection",
            "sec-websocket-extensions",
            "content-length",
            "accept-encoding",
            "transfer-encoding",
        ]
        .contains(&l.as_str())
        {
            continue;
        }
        if v.contains('\r') || v.contains('\n') {
            continue;
        }
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str("\r\n");
    tls.write_all(head.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 16 * 1024 || tls.read(&mut byte).await? == 0 {
            return Err(io::Error::other(
                "the site closed during the WebSocket handshake",
            ));
        }
        buf.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = text.lines();
    let status = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("");
    if status != "101" {
        return Err(io::Error::other(format!(
            "the site answered the WebSocket handshake with {status}"
        )));
    }
    let out = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Ok((tls, out))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    /// Browser to site.
    Up,
    /// Site to browser.
    Down,
}

/// What a relay knows about its socket.
pub struct WsCtx {
    /// The gateway pipeline.
    pub pipeline: Arc<Pipeline>,
    /// The guarded host.
    pub host: String,
    /// The session the socket last named: by its upgrade, or by a message
    /// carrying a placeholder or a custody token. A single-page app opens
    /// its socket before anyone logs in, so this starts empty and is set by
    /// the login call. Tokens in the site's replies go into its jar.
    pub session: std::sync::Mutex<Option<String>>,
}

impl WsCtx {
    fn session(&self) -> Option<String> {
        self.session.lock().ok().and_then(|g| g.clone())
    }
}

/// Relay a WebSocket between the browser and the site until either ends.
pub async fn relay<C, U>(client: C, upstream: U, ctx: Arc<WsCtx>)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let (to_client, mut rx_c) = mpsc::channel::<Vec<u8>>(64);
    let (to_up, mut rx_u) = mpsc::channel::<Vec<u8>>(64);
    let w1 = tokio::spawn(async move {
        while let Some(b) = rx_c.recv().await {
            if cw.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = cw.shutdown().await;
    });
    let w2 = tokio::spawn(async move {
        while let Some(b) = rx_u.recv().await {
            if uw.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = uw.shutdown().await;
    });
    let (c1, c2) = (ctx.clone(), ctx);
    let (tu, tc) = (to_up.clone(), to_client.clone());
    let mut up = tokio::spawn(async move { pump(&mut cr, Dir::Up, &c1, &tu, &tc).await });
    let mut down =
        tokio::spawn(async move { pump(&mut ur, Dir::Down, &c2, &to_client, &to_up).await });
    tokio::select! {
        _ = &mut up => { down.abort(); }
        _ = &mut down => { up.abort(); }
    }
    w1.abort();
    w2.abort();
}

async fn pump<R: AsyncRead + Unpin>(
    r: &mut R,
    dir: Dir,
    ctx: &WsCtx,
    forward: &mpsc::Sender<Vec<u8>>,
    back: &mpsc::Sender<Vec<u8>>,
) {
    let mask = dir == Dir::Up;
    let mut partial: Option<(u8, Vec<u8>)> = None;
    loop {
        let f = match read_frame(r).await {
            Ok(Some(f)) => f,
            _ => break,
        };
        match f.opcode {
            OP_CLOSE | OP_PING | OP_PONG => {
                let close = f.opcode == OP_CLOSE;
                let _ = forward.send(encode(&f, mask)).await;
                if close {
                    break;
                }
            }
            OP_TEXT | OP_BINARY | OP_CONT => {
                let (op, mut data) = if f.opcode == OP_CONT {
                    match partial.take() {
                        Some(m) => m,
                        None => break,
                    }
                } else {
                    (f.opcode, Vec::new())
                };
                data.extend_from_slice(&f.payload);
                if data.len() > MAX_MESSAGE {
                    break;
                }
                if !f.fin {
                    partial = Some((op, data));
                    continue;
                }
                let out = match dir {
                    Dir::Up => up(op, data, ctx, back).await,
                    Dir::Down => down(op, data, ctx).await,
                };
                if let Some(payload) = out {
                    let _ = forward
                        .send(encode(
                            &Frame {
                                fin: true,
                                opcode: op,
                                payload,
                            },
                            mask,
                        ))
                        .await;
                }
            }
            _ => break,
        }
    }
}

/// A message from the browser. `None`: refused, not sent.
async fn up(op: u8, data: Vec<u8>, ctx: &WsCtx, back: &mpsc::Sender<Vec<u8>>) -> Option<Vec<u8>> {
    if op == OP_BINARY {
        // Binary is passed as it is, unless it carries a placeholder.
        return (!has_placeholder(&String::from_utf8_lossy(&data))).then_some(data);
    }
    let Ok(text) = String::from_utf8(data.clone()) else {
        return Some(data);
    };
    let packet = parse_packet(&text);
    let refuse = |why: String| {
        let back = back.clone();
        let packet = packet.clone();
        async move {
            if let Some(pk) = packet
                .as_ref()
                .and_then(|pk| pk.ack.clone().map(|a| (pk.ns.clone(), a)))
            {
                let err = serde_json::json!([{"name": "Forbidden", "className": "forbidden", "code": 403, "message": why}]);
                let msg = format!("43{}{}{}", pk.0, pk.1, err);
                let _ = back
                    .send(encode(
                        &Frame {
                            fin: true,
                            opcode: OP_TEXT,
                            payload: msg.into_bytes(),
                        },
                        false,
                    ))
                    .await;
            }
            None
        }
    };
    // The session this message names, first: an ended session's jar is
    // dropped here, before anything could be restored from it.
    if has_placeholder(&text) || text.contains(crate::browser::CUSTODY_PREFIX) {
        match ctx
            .pipeline
            .browser_session_for(ctx.host.clone(), "/".into(), vec![text.clone()])
            .await
        {
            Ok(Some(sid)) => {
                if let Ok(mut g) = ctx.session.lock() {
                    *g = Some(sid);
                }
            }
            Ok(None) => {}
            Err(res) => {
                let why = res
                    .error
                    .map(|e| format!("{} ({})", e.detail, e.code.as_str()))
                    .unwrap_or_else(|| format!("refused with {}", res.status));
                return refuse(why).await;
            }
        }
    }
    let text = ctx.pipeline.browser_restore(ctx.host.clone(), text).await;
    if !has_placeholder(&text) {
        return Some(text.into_bytes());
    }
    let Some(sid) = ctx.session() else {
        return refuse(
            "The vault could not tell which session this placeholder belongs to.".into(),
        )
        .await;
    };
    // A placeholder: only as the data of a Feathers call, through the pipeline.
    let packet = parse_packet(&text);
    let Some(pk) = packet.clone().filter(|pk| pk.kind == b'2') else {
        return refuse(
            "A placeholder appeared somewhere it is never substituted (AV_BAD_LOCATION).".into(),
        )
        .await;
    };
    let Ok(Value::Array(mut args)) = serde_json::from_str::<Value>(&pk.json) else {
        return refuse(
            "A placeholder appeared somewhere it is never substituted (AV_BAD_LOCATION).".into(),
        )
        .await;
    };
    let Some(call) = feathers_call(&args) else {
        return refuse(
            "A placeholder appeared somewhere it is never substituted (AV_BAD_LOCATION).".into(),
        )
        .await;
    };
    let Some(i) = call.data_index.filter(|i| args.get(*i).is_some()) else {
        return refuse(
            "A placeholder appeared somewhere it is never substituted (AV_BAD_LOCATION).".into(),
        )
        .await;
    };
    // Only the call's data may carry it: the rest of the array is checked bare.
    let data_v = std::mem::replace(&mut args[i], Value::Null);
    if has_placeholder(&Value::Array(args.clone()).to_string()) {
        return refuse(
            "A placeholder appeared somewhere it is never substituted (AV_BAD_LOCATION).".into(),
        )
        .await;
    }
    let req = GatewayRequest {
        method: call.method.to_string(),
        path: format!("/t/https/{}{}", ctx.host, call.path),
        query: String::new(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: Some(data_v.to_string().into_bytes()),
        listener: Some(ListenerInfo {
            id: sid,
            kind: LISTENER_KIND.into(),
            remote: false,
            advertise: Vec::new(),
        }),
    };
    match ctx.pipeline.plan_virtual(req).await {
        Ok(planned) => {
            let Some(v) = planned
                .body
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            else {
                return refuse("The vault could not read the call back.".into()).await;
            };
            args[i] = v;
            Some(format!("{}{}", pk.head, Value::Array(args)).into_bytes())
        }
        Err(res) => {
            let why = res
                .error
                .map(|e| format!("{} ({})", e.detail, e.code.as_str()))
                .unwrap_or_else(|| format!("refused with {}", res.status));
            refuse(why).await
        }
    }
}

/// A message from the site: tokens into custody, secrets scrubbed. Before
/// the socket names a session, it is passed as it is: nothing of the
/// vault's has gone over it yet.
async fn down(op: u8, data: Vec<u8>, ctx: &WsCtx) -> Option<Vec<u8>> {
    if op == OP_BINARY {
        return Some(data);
    }
    let Some(sid) = ctx.session() else {
        return Some(data);
    };
    let Ok(text) = String::from_utf8(data.clone()) else {
        return Some(data);
    };
    ctx.pipeline
        .browser_frame_down(sid, ctx.host.clone(), text)
        .await
        .map(String::into_bytes)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_masked_and_not_at_every_length_form() {
        for n in [0usize, 5, 125, 126, 200, 65_535, 65_536, 70_000] {
            for mask in [false, true] {
                let f = Frame {
                    fin: true,
                    opcode: OP_TEXT,
                    payload: (0..n).map(|i| (i % 251) as u8).collect(),
                };
                let bytes = encode(&f, mask);
                let got = read_frame(&mut &bytes[..]).await.unwrap().unwrap();
                assert_eq!(got, f, "n={n} mask={mask}");
            }
        }
        assert!(
            read_frame(&mut &[0xC1u8, 0x00][..]).await.is_err(),
            "a compressed frame (RSV1) was never agreed to"
        );
    }

    #[test]
    fn socket_io_events_and_acks_are_read() {
        let p = parse_packet(r#"420["create","authentication",{"strategy":"local"}]"#).unwrap();
        assert_eq!(
            (p.kind, p.ns.as_str(), p.ack.as_deref(), p.head.as_str()),
            (b'2', "", Some("0"), "420")
        );
        let p = parse_packet(r#"4317[null,{"accessToken":"x"}]"#).unwrap();
        assert_eq!((p.kind, p.ack.as_deref()), (b'3', Some("17")));
        let p = parse_packet(r#"42/admin,5["find","users"]"#).unwrap();
        assert_eq!(
            (p.ns.as_str(), p.ack.as_deref(), p.head.as_str()),
            ("/admin,", Some("5"), "42/admin,5")
        );
        assert_eq!(parse_packet(r#"42["users created",{}]"#).unwrap().ack, None);
        for other in ["2", "3", "40", r#"0{"sid":"x"}"#, "41", "hello"] {
            assert!(parse_packet(other).is_none(), "{other}");
        }
    }

    #[test]
    fn feathers_calls_map_to_the_rest_requests_they_stand_for() {
        let c = |s: &str| feathers_call(serde_json::from_str::<Vec<Value>>(s).unwrap().as_slice());
        assert_eq!(
            c(r#"["create","authentication",{}]"#),
            Some(Call {
                method: "POST",
                path: "/authentication".into(),
                data_index: Some(2)
            })
        );
        assert_eq!(
            c(r#"["get","users",7]"#),
            Some(Call {
                method: "GET",
                path: "/users/7".into(),
                data_index: None
            })
        );
        assert_eq!(
            c(r#"["patch","users","a b",{}]"#),
            Some(Call {
                method: "PATCH",
                path: "/users/a%20b".into(),
                data_index: Some(3)
            })
        );
        assert_eq!(
            c(r#"["remove","users",null]"#),
            Some(Call {
                method: "DELETE",
                path: "/users".into(),
                data_index: None
            })
        );
        assert_eq!(
            c(r#"["find","/messages/"]"#),
            Some(Call {
                method: "GET",
                path: "/messages".into(),
                data_index: None
            })
        );
        assert_eq!(c(r#"["subscribe","x"]"#), None);
    }
}

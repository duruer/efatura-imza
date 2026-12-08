//! TLS listener on localhost:8543 serving the WebSocket endpoint (any path) and the
//! small local HTTP UI (spec section 2).

use crate::ui::{self, port};
use anyhow::{Context, Result};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tungstenite::{Message, WebSocket};

type Tls = StreamOwned<ServerConnection, TcpStream>;

pub enum BindError {
    InUse,
    Other(std::io::Error),
}

pub fn bind() -> Result<Vec<TcpListener>, BindError> {
    let port = port();
    let v4 = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse { BindError::InUse } else { BindError::Other(e) }
    })?;
    let mut out = vec![v4];
    match TcpListener::bind(("::1", port)) {
        Ok(l) => out.push(l),
        Err(e) => log::warn!("[::1]:{port} dinlenemedi: {e}"),
    }
    Ok(out)
}

pub fn serve(listeners: Vec<TcpListener>, tls: Arc<ServerConfig>) {
    let mut handles = Vec::new();
    for l in listeners {
        let tls = tls.clone();
        handles.push(std::thread::spawn(move || {
            for s in l.incoming() {
                match s {
                    Ok(s) => {
                        let tls = tls.clone();
                        std::thread::spawn(move || {
                            if let Err(e) = connection(s, tls) {
                                log::debug!("bağlantı: {e:#}");
                            }
                        });
                    }
                    Err(e) => log::warn!("accept: {e}"),
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn read_request(s: &mut Tls) -> Result<Option<Request>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("HTTP başlığı çok büyük");
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut hs);
    req.parse(&buf[..head_end])?;
    let method = req.method.unwrap_or("GET").to_string();
    let full = req.path.unwrap_or("/").to_string();
    let path = full.split_once('?').map(|(p, _)| p.to_string()).unwrap_or(full);
    let headers: Vec<(String, String)> =
        req.headers.iter().map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).into_owned())).collect();
    let mut body = buf[head_end..].to_vec();
    let len: usize = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(0);
    if len > 64 * 1024 * 1024 {
        anyhow::bail!("istek gövdesi çok büyük");
    }
    while body.len() < len {
        let n = s.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    // the body is read (and dropped) so the connection stays in sync; no route uses it
    drop(body);
    Ok(Some(Request { method, path, headers }))
}

fn respond(s: &mut Tls, status: u16, ctype: &str, body: &[u8]) -> Result<()> {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()?;
    s.conn.send_close_notify();
    let _ = s.flush();
    Ok(())
}

fn connection(tcp: TcpStream, tls: Arc<ServerConfig>) -> Result<()> {
    let peer: SocketAddr = tcp.peer_addr()?;
    if !peer.ip().is_loopback() {
        log::warn!("yerel olmayan bağlantı reddedildi: {peer}");
        return Ok(());
    }
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_nodelay(true)?;
    let conn = ServerConnection::new(tls).context("TLS")?;
    let mut s = StreamOwned::new(conn, tcp);
    let Some(req) = read_request(&mut s)? else { return Ok(()) };

    let upgrade = req.header("upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    if upgrade {
        return websocket(s, &req);
    }
    let html = "text/html;charset=utf-8";
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", _) | ("HEAD", _) => respond(&mut s, 200, html, &ui::welcome_page()),
        _ => respond(&mut s, 405, "text/plain", b"method not allowed"),
    }
}

fn websocket(mut s: Tls, req: &Request) -> Result<()> {
    let key = req.header("sec-websocket-key").context("Sec-WebSocket-Key yok")?.trim().to_string();
    let accept = {
        use base64::Engine;
        use sha1::{Digest, Sha1};
        let mut h = Sha1::new();
        h.update(key.as_bytes());
        h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        base64::engine::general_purpose::STANDARD.encode(h.finalize())
    };
    let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    s.write_all(resp.as_bytes())?;
    s.flush()?;
    s.sock.set_read_timeout(None)?;
    let cfg = WebSocketConfig::default().max_message_size(Some(64 << 20)).max_frame_size(Some(64 << 20));
    let mut ws = WebSocket::from_raw_socket(s, Role::Server, Some(cfg));

    let origin = req.header("origin");
    if !crate::urlcheck::origin_allowed(origin) && !dev_origin(origin) {
        log::warn!("izin verilmeyen Origin: {origin:?}");
        let _ = ws.close(Some(CloseFrame { code: CloseCode::Policy, reason: "Origin not allowed".into() }));
        let _ = ws.flush();
        return Ok(());
    }
    log::info!("WebSocket bağlandı (Origin {})", origin.unwrap_or("-"));
    ws.send(Message::text(r#"{"success":false,"firstconnect":true}"#))?;
    let mut conn = crate::dispatch::Conn::default();
    loop {
        match ws.read() {
            Ok(Message::Text(t)) => {
                let mut out: Vec<String> = Vec::new();
                let mut failed = false;
                {
                    let ws_ref = &mut ws;
                    let mut send = |m: String| {
                        if failed {
                            return;
                        }
                        log::info!("cevap: {}", truncate(&m, 300));
                        if let Err(e) = ws_ref.send(Message::text(m)) {
                            log::warn!("gönderilemedi: {e}");
                            failed = true;
                        }
                    };
                    conn.handle(t.as_str(), &mut send);
                }
                out.clear();
            }
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(tungstenite::Error::ConnectionClosed) | Err(tungstenite::Error::AlreadyClosed) => break,
            Err(e) => {
                log::debug!("ws okuma: {e}");
                break;
            }
        }
    }
    log::info!("WebSocket kapandı");
    Ok(())
}

/// Opt-in development override: EFATURA_WS_DEV_ORIGIN=<exact origin>.
fn dev_origin(origin: Option<&str>) -> bool {
    match (std::env::var("EFATURA_WS_DEV_ORIGIN"), origin) {
        (Ok(allowed), Some(o)) => !allowed.is_empty() && allowed == o,
        _ => false,
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

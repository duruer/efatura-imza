//! Outgoing HTTP(S): GİB back-end POSTs and AIA/CRL/OCSP downloads.

use anyhow::{Result, anyhow};
use std::io::Read;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Debug)]
pub enum NetError {
    /// HTTP 404 (Java's FileNotFoundException)
    NotFound,
    Status(u16),
    Io(String),
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::NotFound => write!(f, "HTTP 404"),
            NetError::Status(s) => write!(f, "HTTP {s}"),
            NetError::Io(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for NetError {}

/// ring is used instead of aws-lc-rs so the binary cross-compiles without a C/NASM
/// toolchain on every target (ARM64/x64 Windows, Linux, macOS). rustls marks ring's
/// provider deprecated only because it lacks post-quantum key exchange.
#[allow(deprecated)]
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn agent(timeout: Duration) -> ureq::Agent {
    let provider = Arc::new(provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .user_agent("Java/21.0.5")
        .build()
        .into()
}

fn backend_agent() -> &'static ureq::Agent {
    static A: OnceLock<ureq::Agent> = OnceLock::new();
    A.get_or_init(|| agent(Duration::from_secs(600)))
}

fn small_agent() -> &'static ureq::Agent {
    static A: OnceLock<ureq::Agent> = OnceLock::new();
    A.get_or_init(|| agent(Duration::from_secs(30)))
}

const MAX_BODY: u64 = 200 * 1024 * 1024;

fn read_body(resp: ureq::http::Response<ureq::Body>) -> std::result::Result<Vec<u8>, NetError> {
    let status = resp.status().as_u16();
    if status == 404 {
        return Err(NetError::NotFound);
    }
    if status >= 400 {
        return Err(NetError::Status(status));
    }
    let mut out = Vec::new();
    resp.into_body()
        .into_reader()
        .take(MAX_BODY)
        .read_to_end(&mut out)
        .map_err(|e| NetError::Io(e.to_string()))?;
    Ok(out)
}

/// POST a Java serialization stream to a validated GİB URL.
pub fn post_serialized(url: &str, body: &[u8]) -> std::result::Result<Vec<u8>, NetError> {
    log::info!("POST {url} ({} bayt)", body.len());
    let resp = backend_agent()
        .post(url)
        .header("Content-Type", "application/x-java-serialized-object")
        .header("Accept", "text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2")
        .header("Cache-Control", "no-cache")
        .header("Pragma", "no-cache")
        .send(body)
        .map_err(|e| NetError::Io(e.to_string()))?;
    read_body(resp)
}

pub fn http_get(url: &str) -> Result<Vec<u8>> {
    let resp = small_agent().get(url).call().map_err(|e| anyhow!("{e}"))?;
    read_body(resp).map_err(|e| anyhow!("{e}"))
}

pub fn http_post(url: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>> {
    let resp = small_agent().post(url).header("Content-Type", content_type).send(body).map_err(|e| anyhow!("{e}"))?;
    read_body(resp).map_err(|e| anyhow!("{e}"))
}

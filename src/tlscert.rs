//! Per-install TLS certificate for https://localhost:8543.
//!
//! A local CA is generated that is name-constrained to localhost / 127.0.0.0/8 / ::1,
//! signs one leaf certificate and is then thrown away (its private key is never
//! written to disk). Only the CA certificate is added to the user's trust store.

use anyhow::{Context, Result, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::path::PathBuf;
use std::process::Command;

const CA_NAME: &str = "EFatura WS Yerel Kok (localhost)";
const LEAF_DAYS: i64 = 800; // Apple: TLS server certificates must not exceed 825 days

fn p(name: &str) -> PathBuf {
    crate::paths::tls_dir().join(name)
}

pub struct Material {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub newly_created: bool,
}

fn pem_decode(s: &str, label: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let a = s.find(&begin)? + begin.len();
    let b = s[a..].find(&end)? + a;
    let body: String = s[a..b].chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

fn load() -> Option<Material> {
    let cert = pem_decode(&std::fs::read_to_string(p("localhost.pem")).ok()?, "CERTIFICATE")?;
    let key = pem_decode(&std::fs::read_to_string(p("localhost.key")).ok()?, "PRIVATE KEY")?;
    let c = crate::certs::Cert::parse(&cert).ok()?;
    if c.not_after < chrono::Utc::now() + chrono::Duration::days(30) {
        log::info!("yerel TLS sertifikasının süresi doluyor, yenisi üretilecek");
        return None;
    }
    Some(Material {
        chain: vec![CertificateDer::from(cert)],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        newly_created: false,
    })
}

macro_rules! date {
    ($t:expr) => {{
        use chrono::Datelike;
        let t = $t;
        rcgen::date_time_ymd(t.year(), t.month() as u8, t.day() as u8)
    }};
}

fn generate() -> Result<Material> {
    let now = chrono::Utc::now();
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_NAME);
    dn.push(DnType::OrganizationName, "efatura-ws");
    ca.distinguished_name = dn;
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![
            GeneralSubtree::DnsName("localhost".into()),
            GeneralSubtree::IpAddress(CidrSubnet::V4([127, 0, 0, 0], [255, 0, 0, 0])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], [0xFF; 16])),
        ],
        excluded_subtrees: vec![],
    });
    ca.not_before = date!(now - chrono::Duration::days(1));
    ca.not_after = date!(now + chrono::Duration::days(LEAF_DAYS + 30));
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key);

    let mut leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "localhost");
    leaf.distinguished_name = dn;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    leaf.not_before = date!(now - chrono::Duration::days(1));
    leaf.not_after = date!(now + chrono::Duration::days(LEAF_DAYS));
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer)?;
    drop(issuer); // CA private key is discarded here

    std::fs::create_dir_all(crate::paths::tls_dir())?;
    std::fs::write(p("ca.crt"), ca_cert.der().as_ref())?;
    std::fs::write(p("ca.pem"), ca_cert.pem())?;
    std::fs::write(p("localhost.pem"), leaf_cert.pem())?;
    write_private(&p("localhost.key"), leaf_key.serialize_pem().as_bytes())?;
    log::info!("yeni yerel TLS sertifikası üretildi: {}", crate::paths::tls_dir().display());
    Ok(Material {
        chain: vec![leaf_cert.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        newly_created: true,
    })
}

fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(data)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
        Ok(())
    }
}

pub fn ensure() -> Result<Material> {
    if let Some(m) = load() {
        return Ok(m);
    }
    let old_ca = std::fs::read(p("ca.crt")).ok();
    let m = generate()?;
    if let Some(old) = old_ca {
        let _ = uninstall_der(&old);
    }
    Ok(m)
}

pub fn server_config(m: Material) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    let cfg = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(crate::net::provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(m.chain, m.key)
        .context("TLS yapılandırması")?;
    Ok(std::sync::Arc::new(cfg))
}

fn sha1_hex(der: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    hex::encode(Sha1::digest(der))
}

#[cfg_attr(all(unix, not(target_os = "macos")), allow(dead_code))]
fn run(cmd: &mut Command) -> Result<()> {
    let st = cmd.status().with_context(|| format!("{cmd:?} çalıştırılamadı"))?;
    if !st.success() {
        bail!("{cmd:?} başarısız: {st}");
    }
    Ok(())
}

/// Adds the local CA to the current user's trust store.
pub fn install() -> Result<()> {
    let ca = p("ca.crt");
    if !ca.exists() {
        bail!("CA sertifikası yok: {}", ca.display());
    }
    #[cfg(windows)]
    {
        // shows the Windows security confirmation dialog
        run(Command::new("certutil").args(["-user", "-f", "-addstore", "Root"]).arg(&ca))?;
    }
    #[cfg(target_os = "macos")]
    {
        let kc = dirs::home_dir().unwrap_or_default().join("Library/Keychains/login.keychain-db");
        run(Command::new("security").args(["add-trusted-cert", "-r", "trustRoot", "-k"]).arg(kc).arg(&ca))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut done = 0;
        for db in nss_dbs() {
            let ok = Command::new("certutil")
                .args(["-d", &format!("sql:{}", db.display()), "-A", "-t", "C,,", "-n", CA_NAME, "-i"])
                .arg(&ca)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                done += 1;
            }
        }
        eprintln!(
            "NSS veritabanı güncellendi: {done}. Sistem geneli için (root gerekir):\n  sudo cp {} /usr/local/share/ca-certificates/efatura-ws.crt && sudo update-ca-certificates",
            p("ca.pem").display()
        );
        if done == 0 {
            bail!("certutil (libnss3-tools) bulunamadı veya NSS veritabanı yok");
        }
    }
    log::info!("yerel CA güvenilir köklere eklendi ({})", sha1_hex(&std::fs::read(&ca)?));
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn nss_dbs() -> Vec<PathBuf> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut v = vec![home.join(".pki/nssdb")];
    for base in [home.join(".mozilla/firefox"), home.join("snap/firefox/common/.mozilla/firefox")] {
        if let Ok(rd) = std::fs::read_dir(base) {
            v.extend(rd.flatten().map(|e| e.path()).filter(|p| p.join("cert9.db").exists()));
        }
    }
    v.into_iter().filter(|p| p.exists()).collect()
}

fn uninstall_der(der: &[u8]) -> Result<()> {
    let thumb = sha1_hex(der);
    #[cfg(windows)]
    {
        run(Command::new("certutil").args(["-user", "-delstore", "Root", &thumb]))?;
    }
    #[cfg(target_os = "macos")]
    {
        run(Command::new("security").args(["delete-certificate", "-Z", &thumb.to_uppercase()]))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for db in nss_dbs() {
            let _ = Command::new("certutil").args(["-d", &format!("sql:{}", db.display()), "-D", "-n", CA_NAME]).status();
        }
    }
    log::info!("yerel CA kaldırıldı ({thumb})");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let der = std::fs::read(p("ca.crt")).context("kurulu CA sertifikası bulunamadı")?;
    uninstall_der(&der)
}

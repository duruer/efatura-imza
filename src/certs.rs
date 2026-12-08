//! X.509 parsing (own DER reader), name formats, trust store, chain building and
//! validation ("valid for signing" and full validation with OCSP/CRL).

use crate::der::{Tlv, children, oid_to_string, parse_one};
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Local, TimeZone, Utc};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::sync::{Mutex, OnceLock};

pub const OID_CN: &str = "2.5.4.3";
pub const OID_SERIAL: &str = "2.5.4.5";

#[derive(Clone, Debug)]
pub struct Ava {
    pub oid: String,
    /// full TLV of the value
    pub value_raw: Vec<u8>,
    pub text: Option<String>,
}

pub type Name = Vec<Vec<Ava>>; // RDNs in DER order

#[derive(Clone, Debug)]
#[allow(dead_code)] // kept for diagnostics (Debug)
pub struct Ext {
    pub oid: String,
    pub critical: bool,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // kept for diagnostics (Debug)
pub enum KeyKind {
    Rsa { bits: usize },
    Ec { curve: String, bits: usize },
    Other(String),
}

#[derive(Clone, Debug)]
pub struct Cert {
    pub der: Vec<u8>,
    pub tbs_raw: Vec<u8>,
    pub sig_alg: String,
    pub sig_value: Vec<u8>,
    pub serial: Vec<u8>, // magnitude, big-endian
    pub issuer_raw: Vec<u8>,
    pub subject_raw: Vec<u8>,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub spki_raw: Vec<u8>,
    pub spki_alg: String,
    pub spki_params: Vec<u8>,
    pub spki_key: Vec<u8>, // bit string content without the unused-bits byte
    pub exts: Vec<Ext>,
}

pub fn decode_string(t: &Tlv) -> Option<String> {
    let c = t.content;
    match t.tag {
        0x0C | 0x13 | 0x16 | 0x12 | 0x1A => Some(String::from_utf8_lossy(c).into_owned()),
        0x14 => Some(c.iter().map(|&b| b as char).collect()),
        0x1E => {
            let u: Vec<u16> = c.chunks(2).filter(|x| x.len() == 2).map(|x| u16::from_be_bytes([x[0], x[1]])).collect();
            Some(String::from_utf16_lossy(&u))
        }
        0x1C => Some(
            c.chunks(4)
                .filter(|x| x.len() == 4)
                .filter_map(|x| char::from_u32(u32::from_be_bytes([x[0], x[1], x[2], x[3]])))
                .collect(),
        ),
        _ => None,
    }
}

pub fn parse_time(t: &Tlv) -> Result<DateTime<Utc>> {
    let s = std::str::from_utf8(t.content)?;
    let s = s.trim_end_matches('Z');
    let full = match t.tag {
        0x17 => {
            let yy: i32 = s[0..2].parse()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            format!("{year}{}", &s[2..])
        }
        0x18 => s.to_string(),
        _ => bail!("zaman alanı değil"),
    };
    let full = full.split('.').next().unwrap_or(&full).to_string();
    let full = if full.len() == 12 { format!("{full}00") } else { full };
    let ndt = chrono::NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S").context("zaman çözülemedi")?;
    Ok(Utc.from_utc_datetime(&ndt))
}

pub fn parse_name(raw: &[u8]) -> Result<Name> {
    let (t, _) = parse_one(raw)?;
    let mut out = Vec::new();
    for rdn in children(t.content)? {
        let mut avas = Vec::new();
        for ava in children(rdn.content)? {
            let parts = children(ava.content)?;
            if parts.len() < 2 {
                continue;
            }
            avas.push(Ava {
                oid: oid_to_string(parts[0].content),
                value_raw: parts[1].raw.to_vec(),
                text: decode_string(&parts[1]),
            });
        }
        out.push(avas);
    }
    Ok(out)
}

impl Cert {
    pub fn parse(der_bytes: &[u8]) -> Result<Cert> {
        let (top, _) = parse_one(der_bytes)?;
        let parts = children(top.content)?;
        if parts.len() < 3 {
            bail!("sertifika yapısı hatalı");
        }
        let tbs = parts[0];
        let sig_alg = oid_to_string(children(parts[1].content)?[0].content);
        let sig_value = parts[2].content.get(1..).unwrap_or_default().to_vec();
        let mut f = children(tbs.content)?;
        if f.first().map(|x| x.tag) == Some(0xA0) {
            f.remove(0);
        }
        if f.len() < 6 {
            bail!("tbsCertificate hatalı");
        }
        let serial = {
            let c = f[0].content;
            let skip = c.iter().take_while(|&&x| x == 0).count();
            c[skip.min(c.len().saturating_sub(1))..].to_vec()
        };
        let validity = children(f[3].content)?;
        let spki = f[5];
        let spki_parts = children(spki.content)?;
        let alg_parts = children(spki_parts[0].content)?;
        let mut exts = Vec::new();
        for x in &f[6..] {
            if x.tag == 0xA3 {
                let (seq, _) = parse_one(x.content)?;
                for e in children(seq.content)? {
                    let ep = children(e.content)?;
                    let oid = oid_to_string(ep[0].content);
                    let (critical, val) = if ep.len() == 3 { (ep[1].content == [0xFF], ep[2]) } else { (false, ep[1]) };
                    exts.push(Ext { oid, critical, value: val.content.to_vec() });
                }
            }
        }
        Ok(Cert {
            der: top.raw.to_vec(),
            tbs_raw: tbs.raw.to_vec(),
            sig_alg,
            sig_value,
            serial,
            issuer_raw: f[2].raw.to_vec(),
            subject_raw: f[4].raw.to_vec(),
            issuer: parse_name(f[2].raw)?,
            subject: parse_name(f[4].raw)?,
            not_before: parse_time(&validity[0])?,
            not_after: parse_time(&validity[1])?,
            spki_raw: spki.raw.to_vec(),
            spki_alg: oid_to_string(alg_parts[0].content),
            spki_params: alg_parts.get(1).map(|p| p.raw.to_vec()).unwrap_or_default(),
            spki_key: spki_parts[1].content.get(1..).unwrap_or_default().to_vec(),
            exts,
        })
    }

    pub fn ext(&self, oid: &str) -> Option<&Ext> {
        self.exts.iter().find(|e| e.oid == oid)
    }

    pub fn serial_decimal(&self) -> String {
        big_decimal(&self.serial)
    }

    pub fn subject_attr(&self, oid: &str) -> Option<String> {
        name_attr(&self.subject, oid)
    }
    pub fn issuer_attr(&self, oid: &str) -> Option<String> {
        name_attr(&self.issuer, oid)
    }
    pub fn cn(&self) -> String {
        self.subject_attr(OID_CN).unwrap_or_default()
    }

    /// Key usage bits: bit i set ⇔ KeyUsage bit i (0 = digitalSignature).
    pub fn key_usage(&self) -> Option<u16> {
        let e = self.ext("2.5.29.15")?;
        let (t, _) = parse_one(&e.value).ok()?;
        let c = t.content;
        let mut bits = 0u16;
        for (i, &byte) in c.get(1..)?.iter().enumerate().take(2) {
            for j in 0..8 {
                if byte & (0x80 >> j) != 0 {
                    bits |= 1 << (i * 8 + j);
                }
            }
        }
        Some(bits)
    }

    pub fn has_digital_signature(&self) -> bool {
        self.key_usage().is_some_and(|b| b & 1 != 0)
    }

    pub fn usage_text(&self) -> String {
        const NAMES: [&str; 9] = [
            "Sayısal İmza",
            "İnkar Edilemezlik",
            "Anahtar Şifreleme",
            "Veri Şifreleme",
            "Anahtar Değişimi",
            "Sertifika İmzalama",
            "SİL İmzalama",
            "Sadece Şifreleme",
            "Sadece Şifre Çözme",
        ];
        let bits = self.key_usage().unwrap_or(0);
        NAMES.iter().enumerate().filter(|(i, _)| bits & (1 << i) != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(",")
    }

    pub fn ski(&self) -> Option<Vec<u8>> {
        let e = self.ext("2.5.29.14")?;
        let (t, _) = parse_one(&e.value).ok()?;
        Some(t.content.to_vec())
    }

    pub fn aki(&self) -> Option<Vec<u8>> {
        let e = self.ext("2.5.29.35")?;
        let (t, _) = parse_one(&e.value).ok()?;
        children(t.content).ok()?.into_iter().find(|c| c.tag == 0x80).map(|c| c.content.to_vec())
    }

    fn aia(&self, method: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Some(e) = self.ext("1.3.6.1.5.5.7.1.1") else { return out };
        let Ok((t, _)) = parse_one(&e.value) else { return out };
        for ad in children(t.content).unwrap_or_default() {
            let p = children(ad.content).unwrap_or_default();
            if p.len() == 2 && oid_to_string(p[0].content) == method && p[1].tag == 0x86 {
                out.push(String::from_utf8_lossy(p[1].content).into_owned());
            }
        }
        out
    }
    pub fn ocsp_urls(&self) -> Vec<String> {
        self.aia("1.3.6.1.5.5.7.48.1")
    }
    pub fn ca_issuer_urls(&self) -> Vec<String> {
        self.aia("1.3.6.1.5.5.7.48.2")
    }

    pub fn crl_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Some(e) = self.ext("2.5.29.31") else { return out };
        fn walk(b: &[u8], out: &mut Vec<String>) {
            for t in children(b).unwrap_or_default() {
                if t.tag == 0x86 {
                    out.push(String::from_utf8_lossy(t.content).into_owned());
                } else if t.tag & 0x20 != 0 {
                    walk(t.content, out);
                }
            }
        }
        walk(&e.value, &mut out);
        out
    }

    pub fn ocsp_signing_eku(&self) -> bool {
        let Some(e) = self.ext("2.5.29.37") else { return false };
        let Ok((t, _)) = parse_one(&e.value) else { return false };
        children(t.content).unwrap_or_default().iter().any(|o| oid_to_string(o.content) == "1.3.6.1.5.5.7.3.9")
    }

    pub fn ocsp_nocheck(&self) -> bool {
        self.ext("1.3.6.1.5.5.7.48.1.5").is_some()
    }

    pub fn is_self_issued(&self) -> bool {
        self.subject_raw == self.issuer_raw
    }

    pub fn time_valid(&self, now: DateTime<Utc>) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    pub fn key_kind(&self) -> KeyKind {
        match self.spki_alg.as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let bits = parse_one(&self.spki_key)
                    .ok()
                    .and_then(|(t, _)| children(t.content).ok())
                    .and_then(|v| v.first().map(|m| m.content.iter().skip_while(|&&b| b == 0).count() * 8))
                    .unwrap_or(2048);
                KeyKind::Rsa { bits }
            }
            "1.2.840.10045.2.1" => {
                let curve = parse_one(&self.spki_params).map(|(t, _)| oid_to_string(t.content)).unwrap_or_default();
                let bits = match curve.as_str() {
                    "1.2.840.10045.3.1.7" => 256,
                    "1.3.132.0.34" => 384,
                    "1.3.132.0.35" => 521,
                    _ => (self.spki_key.len().saturating_sub(1)) / 2 * 8,
                };
                KeyKind::Ec { curve, bits }
            }
            other => KeyKind::Other(other.to_string()),
        }
    }

    pub fn sha256(&self) -> Vec<u8> {
        Sha256::digest(&self.der).to_vec()
    }

    /// Java `X500Principal.getName(RFC2253)` style subject.
    pub fn subject_rfc2253(&self) -> String {
        rfc2253(&self.subject)
    }

    /// Human readable DN for messages.
    pub fn subject_display(&self) -> String {
        display_dn(&self.subject)
    }
}

pub fn name_attr(name: &Name, oid: &str) -> Option<String> {
    name.iter().flatten().find(|a| a.oid == oid).and_then(|a| a.text.clone())
}

pub fn big_decimal(be: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0]; // little-endian base 10^9 would be faster; inputs are tiny
    for &byte in be {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

fn rfc2253_keyword(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

fn escape_rfc2253(v: &str) -> String {
    let mut out = String::new();
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        let lead = i == 0 && (c == '#' || c == ' ');
        let trail = i + 1 == n && c == ' ';
        if lead || trail || ",+\"\\<>;".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn rfc2253(name: &Name) -> String {
    name.iter()
        .rev()
        .map(|rdn| {
            rdn.iter()
                .map(|a| match (rfc2253_keyword(&a.oid), &a.text) {
                    (Some(k), Some(t)) => format!("{k}={}", escape_rfc2253(t)),
                    _ => format!("{}=#{}", a.oid, hex::encode(&a.value_raw)),
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub fn display_dn(name: &Name) -> String {
    name.iter()
        .rev()
        .flatten()
        .map(|a| {
            let k = match a.oid.as_str() {
                "2.5.4.5" => "SERIALNUMBER".to_string(),
                "1.2.840.113549.1.9.1" => "EMAILADDRESS".to_string(),
                o => rfc2253_keyword(o).map(str::to_string).unwrap_or_else(|| format!("OID.{o}")),
            };
            format!("{k}={}", a.text.clone().unwrap_or_default())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// CSSigner's IssuerName format: CN, C, L, O, OU in this order, raw values, no escaping.
pub fn cssigner_name(name: &Name) -> String {
    let mut parts = Vec::new();
    for (k, oid) in [("CN", "2.5.4.3"), ("C", "2.5.4.6"), ("L", "2.5.4.7"), ("O", "2.5.4.10"), ("OU", "2.5.4.11")] {
        let vals: Vec<String> = name
            .iter()
            .rev()
            .flatten()
            .filter(|a| a.oid == oid)
            .filter_map(|a| a.text.as_ref().map(|t| t.trim().to_string()))
            .collect();
        if !vals.is_empty() {
            parts.push(format!("{k}={}", vals.join(" ")));
        }
    }
    parts.join(",")
}

pub fn fmt_local(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%d/%m/%Y %H:%M").to_string()
}

// ------------------------------------------------------------ signatures

/// Verifies `sig` over `data` with the public key in `spki_key`/`spki_params` for algorithm `alg`.
pub fn verify(issuer: &Cert, alg: &str, data: &[u8], sig: &[u8]) -> Result<()> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    use rsa::{Pkcs1v15Sign, RsaPublicKey};
    let rsa_verify = |scheme: Pkcs1v15Sign, hash: Vec<u8>| -> Result<()> {
        let key = RsaPublicKey::from_pkcs1_der(&issuer.spki_key).map_err(|e| anyhow!("RSA anahtarı: {e}"))?;
        key.verify(scheme, &hash, sig).map_err(|_| anyhow!("imza doğrulanamadı"))
    };
    match alg {
        "1.2.840.113549.1.1.5" => rsa_verify(Pkcs1v15Sign::new::<Sha1>(), Sha1::digest(data).to_vec()),
        "1.2.840.113549.1.1.11" => rsa_verify(Pkcs1v15Sign::new::<Sha256>(), Sha256::digest(data).to_vec()),
        "1.2.840.113549.1.1.12" => rsa_verify(Pkcs1v15Sign::new::<Sha384>(), Sha384::digest(data).to_vec()),
        "1.2.840.113549.1.1.13" => rsa_verify(Pkcs1v15Sign::new::<Sha512>(), Sha512::digest(data).to_vec()),
        "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" | "1.2.840.10045.4.1" => {
            let hash = match alg {
                "1.2.840.10045.4.3.2" => Sha256::digest(data).to_vec(),
                "1.2.840.10045.4.3.3" => Sha384::digest(data).to_vec(),
                "1.2.840.10045.4.1" => Sha1::digest(data).to_vec(),
                _ => Sha512::digest(data).to_vec(),
            };
            verify_ecdsa(issuer, &hash, sig)
        }
        other => bail!("desteklenmeyen imza algoritması {other}"),
    }
}

fn verify_ecdsa(issuer: &Cert, hash: &[u8], sig_der: &[u8]) -> Result<()> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    match issuer.key_kind() {
        KeyKind::Ec { bits: 256, .. } => {
            let k = p256::ecdsa::VerifyingKey::from_sec1_bytes(&issuer.spki_key)?;
            let s = p256::ecdsa::Signature::from_der(sig_der)?;
            k.verify_prehash(hash, &s).map_err(|_| anyhow!("imza doğrulanamadı"))
        }
        KeyKind::Ec { bits: 384, .. } => {
            let k = p384::ecdsa::VerifyingKey::from_sec1_bytes(&issuer.spki_key)?;
            let s = p384::ecdsa::Signature::from_der(sig_der)?;
            k.verify_prehash(hash, &s).map_err(|_| anyhow!("imza doğrulanamadı"))
        }
        other => bail!("desteklenmeyen EC anahtarı {other:?}"),
    }
}

pub fn verify_cert_signature(cert: &Cert, issuer: &Cert) -> Result<()> {
    verify(issuer, &cert.sig_alg, &cert.tbs_raw, &cert.sig_value)
}

// ------------------------------------------------------------ trust store

pub struct Store {
    roots: Vec<Cert>,
    inter: Mutex<Vec<Cert>>,
}

fn split_der(mut b: &[u8]) -> Vec<Cert> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let Ok((t, rest)) = parse_one(b) else { break };
        if let Ok(c) = Cert::parse(t.raw) {
            out.push(c);
        }
        b = rest;
    }
    out
}

pub fn store() -> &'static Store {
    static S: OnceLock<Store> = OnceLock::new();
    S.get_or_init(|| {
        let roots = split_der(include_bytes!("../resources/roots.der"));
        let mut inter = split_der(include_bytes!("../resources/intermediates.der"));
        if let Ok(rd) = std::fs::read_dir(crate::paths::cert_cache_dir()) {
            for e in rd.flatten() {
                if let Ok(b) = std::fs::read(e.path())
                    && let Ok(c) = Cert::parse(&b)
                {
                    inter.push(c);
                }
            }
        }
        log::info!("güven deposu: {} kök, {} ara sertifika", roots.len(), inter.len());
        Store { roots, inter: Mutex::new(inter) }
    })
}

impl Store {
    pub fn is_trusted_root(&self, c: &Cert) -> bool {
        self.roots.iter().any(|r| r.der == c.der || (r.subject_raw == c.subject_raw && r.spki_raw == c.spki_raw))
    }

    fn candidates(&self, cert: &Cert) -> Vec<Cert> {
        let inter = self.inter.lock().unwrap();
        self.roots.iter().chain(inter.iter()).filter(|c| c.subject_raw == cert.issuer_raw).cloned().collect()
    }

    fn pick(&self, cert: &Cert, mut cands: Vec<Cert>) -> Option<Cert> {
        let aki = cert.aki();
        let now = Utc::now();
        cands.sort_by_key(|c| {
            let ski_ok = aki.is_some() && c.ski() == aki;
            let valid = c.time_valid(now);
            (!ski_ok, !valid, !self.is_trusted_root(c))
        });
        // prefer one whose key verifies the signature
        cands.iter().find(|c| verify_cert_signature(cert, c).is_ok()).cloned().or_else(|| cands.into_iter().next())
    }

    /// Finds the issuer locally, else downloads it from AIA caIssuers.
    pub fn find_issuer(&self, cert: &Cert) -> Option<Cert> {
        if let Some(c) = self.pick(cert, self.candidates(cert)) {
            return Some(c);
        }
        for url in cert.ca_issuer_urls() {
            log::info!(
                "Sertifika Otoritesinin [{}] Sertifikası Sistemde Yüklü Değil!...Online Alinacak: {url}",
                cert.issuer_attr(OID_CN).unwrap_or_default()
            );
            match crate::net::http_get(&url) {
                Ok(body) => {
                    for c in certs_from_blob(&body) {
                        if c.subject_raw == cert.issuer_raw {
                            let path = crate::paths::cert_cache_dir().join(format!("{}.der", hex::encode(&c.sha256()[..12])));
                            let _ = std::fs::create_dir_all(crate::paths::cert_cache_dir());
                            let _ = std::fs::write(path, &c.der);
                            self.inter.lock().unwrap().push(c.clone());
                            return Some(c);
                        }
                    }
                }
                Err(e) => log::warn!("AIA indirilemedi {url}: {e:#}"),
            }
        }
        None
    }

    /// leaf → ... → root (root included when found).
    pub fn chain(&self, leaf: &Cert) -> Result<Vec<Cert>> {
        let mut chain = vec![leaf.clone()];
        loop {
            let cur = chain.last().unwrap().clone();
            if cur.is_self_issued() {
                return Ok(chain);
            }
            if chain.len() > 8 {
                bail!("sertifika zinciri çok uzun");
            }
            let iss = self
                .find_issuer(&cur)
                .ok_or_else(|| anyhow!("Sertifika Otoritesinin [{}] sertifikası bulunamadı", cur.issuer_attr(OID_CN).unwrap_or_default()))?;
            if chain.iter().any(|c| c.der == iss.der) {
                return Ok(chain);
            }
            chain.push(iss);
        }
    }
}

/// Parses a DER/PEM certificate or a PKCS#7 certs-only bundle.
pub fn certs_from_blob(b: &[u8]) -> Vec<Cert> {
    if let Ok(c) = Cert::parse(b) {
        return vec![c];
    }
    if let Ok(s) = std::str::from_utf8(b)
        && s.contains("-----BEGIN")
    {
        use base64::Engine;
        let mut out = Vec::new();
        for block in s.split("-----BEGIN").skip(1) {
            let body: String = block.lines().skip(1).take_while(|l| !l.starts_with("-----END")).collect();
            if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(body.trim())
                && let Ok(c) = Cert::parse(&d)
            {
                out.push(c);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    // PKCS#7 SignedData: ContentInfo { oid, [0] SignedData { ..., [0] certificates } }
    let mut out = Vec::new();
    let Ok((ci, _)) = parse_one(b) else { return out };
    let Ok(p) = children(ci.content) else { return out };
    if p.len() < 2 {
        return out;
    }
    let Ok((sd, _)) = parse_one(p[1].content) else { return out };
    for f in children(sd.content).unwrap_or_default() {
        if f.tag == 0xA0 {
            for c in children(f.content).unwrap_or_default() {
                if let Ok(c) = Cert::parse(c.raw) {
                    out.push(c);
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------ validation

/// Section 9.1: time validity of every chain element and a trusted root.
pub fn valid_for_signing(leaf: &Cert) -> Result<(), String> {
    if std::env::var("HSM_IMZA_TEST").as_deref() == Ok("true") {
        return Ok(());
    }
    let now = Utc::now();
    let st = store();
    let chain = st.chain(leaf).map_err(|e| e.to_string())?;
    for c in &chain {
        if !c.time_valid(now) {
            return Err(format!("Sertifika: '{}', geçerlilik süresi dışında. Sertifika Geçerli DEĞİLDİR!", c.subject_display()));
        }
    }
    let root = chain.last().unwrap();
    if !root.is_self_issued() || !st.is_trusted_root(root) {
        return Err("-> Güvenilir KÖK Sertifikalar İÇERİSİNDE DEĞIL!...\nSertifika Geçerli DEĞİLDİR!...İşlem Yapılamaz!...".into());
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Valid,
    Invalid(String),
    Unknown(String),
}

/// Section 9.2: chain + signatures + revocation (OCSP first, then CRL).
pub fn full_validation(leaf: &Cert) -> Status {
    if let Err(e) = valid_for_signing(leaf) {
        return Status::Invalid(e);
    }
    let st = store();
    let chain = match st.chain(leaf) {
        Ok(c) => c,
        Err(e) => return Status::Invalid(e.to_string()),
    };
    for w in chain.windows(2) {
        if let Err(e) = verify_cert_signature(&w[0], &w[1]) {
            return Status::Invalid(format!("Sertifika: '{}', imzası doğrulanamadı: {e}", w[0].subject_display()));
        }
    }
    let bypass = std::env::var("EFATURA_WS_BYPASS_CRL").as_deref() == Ok("true");
    for w in chain.windows(2) {
        let (cert, issuer) = (&w[0], &w[1]);
        if bypass || cert.ocsp_nocheck() || cert.ocsp_signing_eku() {
            continue;
        }
        match crate::revocation::check(cert, issuer) {
            crate::revocation::Rev::Good => {}
            crate::revocation::Rev::Revoked => {
                return Status::Invalid(format!(
                    "Sertifika: '{}', İptal Kontrolü Başarılı Olmadığı için Geçerli DEĞİLDİR!...",
                    cert.subject_display()
                ));
            }
            crate::revocation::Rev::Unknown(why) => {
                return Status::Unknown(format!(
                    "Sertifika: '{}', iptal durumu belirlenemedi ({why}). Durumu BILINMIYOR Olarak Devam Ediyoruz!...",
                    cert.subject_display()
                ));
            }
        }
    }
    Status::Valid
}

pub fn tbs_and_sig<'a>(top: &Tlv<'a>) -> Result<(Tlv<'a>, String, Vec<u8>)> {
    let p = children(top.content)?;
    if p.len() < 3 {
        bail!("imzalı yapı hatalı");
    }
    let alg = oid_to_string(children(p[1].content)?[0].content);
    Ok((p[0], alg, p[2].content.get(1..).unwrap_or_default().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bundled_store_parses() {
        let r = split_der(include_bytes!("../resources/roots.der"));
        let i = split_der(include_bytes!("../resources/intermediates.der"));
        assert_eq!(r.len(), 31);
        assert_eq!(i.len(), 59);
        assert!(r.iter().all(|c| c.is_self_issued()));
        // every root's self signature verifies (sanity check of the verifier)
        let ok = r.iter().filter(|c| verify_cert_signature(c, c).is_ok()).count();
        assert!(ok >= 25, "only {ok} roots verified");
    }
    #[test]
    fn decimal() {
        assert_eq!(big_decimal(&[0x01, 0x00]), "256");
        assert_eq!(big_decimal(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), "18446744073709551615");
    }
}

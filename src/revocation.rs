//! Revocation checking: OCSP (RFC 6960) first, CRL (RFC 5280) as fallback.

use crate::certs::{Cert, parse_name, parse_time, tbs_and_sig, verify};
use crate::der::{self, children, oid_to_string, parse_one};
use anyhow::{Result, anyhow, bail};
use chrono::{Duration, Utc};
use sha1::{Digest, Sha1};

pub enum Rev {
    Good,
    Revoked,
    Unknown(String),
}

pub fn check(cert: &Cert, issuer: &Cert) -> Rev {
    let mut why = Vec::new();
    for url in cert.ocsp_urls() {
        match ocsp(cert, issuer, &url) {
            Ok(Some(true)) => return Rev::Good,
            Ok(Some(false)) => return Rev::Revoked,
            Ok(None) => why.push(format!("OCSP {url}: bilinmiyor")),
            Err(e) => {
                log::warn!("OCSP {url}: {e:#}");
                why.push(format!("OCSP {url}: {e}"));
            }
        }
    }
    for url in cert.crl_urls() {
        if !url.starts_with("http") {
            continue;
        }
        match crl(cert, issuer, &url) {
            Ok(true) => return Rev::Good,
            Ok(false) => return Rev::Revoked,
            Err(e) => {
                log::warn!("CRL {url}: {e:#}");
                why.push(format!("CRL {url}: {e}"));
            }
        }
    }
    if why.is_empty() {
        why.push("OCSP/CRL adresi yok".into());
    }
    Rev::Unknown(why.join("; "))
}

fn cert_id(cert: &Cert, issuer: &Cert) -> Vec<u8> {
    der::seq(&[
        der::alg("1.3.14.3.2.26", true),
        der::octet(&Sha1::digest(&cert.issuer_raw)),
        der::octet(&Sha1::digest(&issuer.spki_key)),
        der::uint(&cert.serial),
    ])
}

/// Some(true) = good, Some(false) = revoked, None = unknown.
fn ocsp(cert: &Cert, issuer: &Cert, url: &str) -> Result<Option<bool>> {
    let req = der::seq(&[der::seq(&[der::seq(&[der::seq(&[cert_id(cert, issuer)])])])]);
    let body = crate::net::http_post(url, "application/ocsp-request", &req)?;
    let (resp, _) = parse_one(&body)?;
    let p = children(resp.content)?;
    let status = p.first().ok_or_else(|| anyhow!("boş OCSP cevabı"))?;
    if status.content != [0] {
        bail!("OCSP durum kodu {:?}", status.content);
    }
    let rb = p.get(1).ok_or_else(|| anyhow!("responseBytes yok"))?;
    let (rb_seq, _) = parse_one(rb.content)?;
    let rbp = children(rb_seq.content)?;
    if oid_to_string(rbp[0].content) != "1.3.6.1.5.5.7.48.1.1" {
        bail!("BasicOCSPResponse değil");
    }
    let (basic, _) = parse_one(rbp[1].content)?;
    let (tbs, alg, sig) = tbs_and_sig(&basic)?;
    // signer: the issuer itself, or a delegated responder certificate signed by it
    let mut verified = verify(issuer, &alg, tbs.raw, &sig).is_ok();
    if !verified {
        for f in children(basic.content)? {
            if f.tag == 0xA0 {
                let (certs, _) = parse_one(f.content)?;
                for c in children(certs.content)? {
                    if let Ok(rc) = Cert::parse(c.raw)
                        && rc.ocsp_signing_eku()
                        && crate::certs::verify_cert_signature(&rc, issuer).is_ok()
                        && rc.time_valid(Utc::now())
                        && verify(&rc, &alg, tbs.raw, &sig).is_ok()
                    {
                        verified = true;
                    }
                }
            }
        }
    }
    if !verified {
        bail!("OCSP cevabının imzası doğrulanamadı");
    }
    let mut fields = children(tbs.content)?;
    if fields.first().map(|f| f.tag) == Some(0xA0) {
        fields.remove(0);
    }
    // responderID, producedAt, responses
    let responses = fields.get(2).ok_or_else(|| anyhow!("responses yok"))?;
    let now = Utc::now();
    for single in children(responses.content)? {
        let sp = children(single.content)?;
        let id = children(sp[0].content)?;
        if id.len() < 4 || id[3].content.iter().skip_while(|&&b| b == 0).ne(cert.serial.iter().skip_while(|&&b| b == 0)) {
            continue;
        }
        let this_update = parse_time(&sp[2])?;
        if this_update > now + Duration::minutes(10) {
            bail!("OCSP thisUpdate gelecekte");
        }
        if let Some(nu) = sp.iter().skip(3).find(|x| x.tag == 0xA0) {
            let (t, _) = parse_one(nu.content)?;
            if parse_time(&t)? < now {
                bail!("OCSP cevabı eski");
            }
        }
        return Ok(match sp[1].tag {
            0x80 => Some(true),
            0xA1 => {
                let rp = children(sp[1].content)?;
                let when = rp.first().map(parse_time).transpose()?.unwrap_or(now);
                if when <= now { Some(false) } else { Some(true) }
            }
            _ => None,
        });
    }
    bail!("OCSP cevabında sertifika yok")
}

fn crl_cache_path(url: &str) -> std::path::PathBuf {
    use sha2::Sha256;
    crate::paths::crl_cache_dir().join(format!("{}.crl", hex::encode(&<Sha256 as sha2::Digest>::digest(url.as_bytes())[..12])))
}

/// true = not revoked, false = revoked.
fn crl(cert: &Cert, issuer: &Cert, url: &str) -> Result<bool> {
    let path = crl_cache_path(url);
    let now = Utc::now();
    let mut data = std::fs::read(&path).ok();
    if let Some(d) = &data
        && !crl_fresh(d, now)
    {
        data = None;
    }
    let data = match data {
        Some(d) => d,
        None => {
            let d = crate::net::http_get(url)?;
            let _ = std::fs::create_dir_all(crate::paths::crl_cache_dir());
            let _ = std::fs::write(&path, &d);
            d
        }
    };
    let (top, _) = parse_one(&data)?;
    let (tbs, alg, sig) = tbs_and_sig(&top)?;
    verify(issuer, &alg, tbs.raw, &sig).map_err(|e| anyhow!("CRL imzası: {e}"))?;
    let mut f = children(tbs.content)?;
    if f.first().map(|x| x.tag) == Some(0x02) {
        f.remove(0);
    }
    // signature, issuer, thisUpdate, [nextUpdate], [revoked], [ext]
    let crl_issuer = parse_name(f[1].raw)?;
    if f[1].raw != cert.issuer_raw.as_slice() && crate::certs::rfc2253(&crl_issuer) != crate::certs::rfc2253(&cert.issuer) {
        bail!("CRL başka bir yayıncıya ait");
    }
    let mut idx = 3;
    if let Some(nu) = f.get(3)
        && (nu.tag == 0x17 || nu.tag == 0x18)
    {
        if parse_time(nu)? < now {
            bail!("CRL süresi dolmuş");
        }
        idx = 4;
    }
    if let Some(rev) = f.get(idx)
        && rev.tag == 0x30
    {
        for entry in children(rev.content)? {
            let e = children(entry.content)?;
            let serial = e[0].content.iter().skip_while(|&&b| b == 0);
            if serial.eq(cert.serial.iter().skip_while(|&&b| b == 0)) {
                let when = parse_time(&e[1])?;
                return Ok(when > now);
            }
        }
    }
    Ok(true)
}

fn crl_fresh(d: &[u8], now: chrono::DateTime<Utc>) -> bool {
    (|| -> Result<bool> {
        let (top, _) = parse_one(d)?;
        let (tbs, _, _) = tbs_and_sig(&top)?;
        let mut f = children(tbs.content)?;
        if f.first().map(|x| x.tag) == Some(0x02) {
            f.remove(0);
        }
        match f.get(3) {
            Some(nu) if nu.tag == 0x17 || nu.tag == 0x18 => Ok(parse_time(nu)? > now),
            _ => Ok(false),
        }
    })()
    .unwrap_or(false)
}

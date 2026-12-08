//! CMS SignedData: CAdES-BES attached (portal login / "veri imzala") and the
//! detached CMS used inside PAdES signatures.

use crate::certs::{Cert, KeyKind};
use crate::der::{self, explicit, octet, oid, seq, set_of, tlv};
use crate::token::{self, HashAlg, KeyAlg, SignError};
use chrono::{DateTime, Utc};

const ID_DATA: &str = "1.2.840.113549.1.7.1";
const ID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";

fn attr(type_oid: &str, value: Vec<u8>) -> Vec<u8> {
    seq(&[oid(type_oid), set_of(&[value])])
}

fn signing_certificate_v2(cert: &Cert) -> Vec<u8> {
    let issuer_serial = seq(&[seq(&[tlv(0xA4, &cert.issuer_raw)]), der::uint(&cert.serial)]);
    let ess_cert_id = seq(&[der::alg(HashAlg::Sha256.oid(), false), octet(&cert.sha256()), issuer_serial]);
    attr("1.2.840.113549.1.9.16.2.47", seq(&[seq(&[ess_cert_id])]))
}

fn sig_alg(cert: &Cert, hash: HashAlg, pades_rsa: bool) -> Vec<u8> {
    match cert.key_kind() {
        KeyKind::Ec { .. } => der::alg(
            match hash {
                HashAlg::Sha256 => "1.2.840.10045.4.3.2",
                HashAlg::Sha384 => "1.2.840.10045.4.3.3",
                HashAlg::Sha512 => "1.2.840.10045.4.3.4",
            },
            false,
        ),
        _ if pades_rsa => der::alg("1.2.840.113549.1.1.1", true),
        _ => der::alg(
            match hash {
                HashAlg::Sha256 => "1.2.840.113549.1.1.11",
                HashAlg::Sha384 => "1.2.840.113549.1.1.12",
                HashAlg::Sha512 => "1.2.840.113549.1.1.13",
            },
            true,
        ),
    }
}

struct Params<'a> {
    alias: Option<&'a str>,
    cert: Cert,
    content: Option<&'a [u8]>,
    content_digest: Vec<u8>,
    hash: HashAlg,
    chain: Vec<Cert>,
    use_ski: bool,
    pades: bool,
    time: DateTime<Utc>,
}

fn build(p: Params) -> Result<Vec<u8>, SignError> {
    let attrs = vec![
        attr("1.2.840.113549.1.9.3", oid(ID_DATA)),
        attr("1.2.840.113549.1.9.5", der::utc_time(p.time)),
        attr("1.2.840.113549.1.9.4", octet(&p.content_digest)),
        signing_certificate_v2(&p.cert),
    ];
    let signed_attrs_set = set_of(&attrs); // tag 0x31 — this is what gets signed
    let signed = token::sign(p.alias, &signed_attrs_set, p.hash)?;
    if signed.cert.der != p.cert.der {
        return Err(SignError::Other("imzalayan sertifika değişti".into()));
    }
    let mut signed_attrs_implicit = signed_attrs_set.clone();
    signed_attrs_implicit[0] = 0xA0;

    let ski = if p.use_ski { p.cert.ski() } else { None };
    let (version, sid) = match &ski {
        Some(k) => (3, tlv(0x80, k)),
        None => (1, seq(&[p.cert.issuer_raw.clone(), der::uint(&p.cert.serial)])),
    };
    let digest_alg = der::alg(p.hash.oid(), p.pades);
    let signer_info = seq(&[
        der::int_small(version),
        sid,
        digest_alg.clone(),
        signed_attrs_implicit,
        sig_alg(&p.cert, p.hash, p.pades && signed.alg == KeyAlg::Rsa),
        octet(&signed.cms_signature()),
    ]);
    let encap = match p.content {
        Some(c) => seq(&[oid(ID_DATA), explicit(0, &octet(c))]),
        None => seq(&[oid(ID_DATA)]),
    };
    let certs: Vec<u8> = p.chain.iter().flat_map(|c| c.der.clone()).collect();
    let signed_data = seq(&[
        der::int_small(version),
        set_of(&[digest_alg]),
        encap,
        tlv(0xA0, &certs),
        set_of(&[signer_info]),
    ]);
    Ok(seq(&[oid(ID_SIGNED_DATA), explicit(0, &signed_data)]))
}

fn resolve_cert(alias: Option<&str>) -> Result<Cert, SignError> {
    match alias {
        Some(a) => token::cert_of(a).ok_or(SignError::NoPair),
        None => token::selected_cert().ok_or(SignError::NoPair),
    }
}

/// Section 8.1: attached CAdES-BES over UTF-8 text; signer certificate only.
pub fn cades_attached(alias: Option<&str>, content: &[u8]) -> Result<Vec<u8>, SignError> {
    let cert = resolve_cert(alias)?;
    crate::certs::valid_for_signing(&cert).map_err(SignError::Invalid)?;
    let hash = token::hash_for(&cert);
    build(Params {
        alias,
        content_digest: hash.digest(content),
        chain: vec![cert.clone()],
        cert,
        content: Some(content),
        hash,
        use_ski: true,
        pades: false,
        time: Utc::now(),
    })
}

/// Section 8.3: detached CMS over the PDF ByteRange bytes with the selected pair.
pub fn pades_detached(data: &[u8], time: DateTime<Utc>) -> Result<Vec<u8>, SignError> {
    let cert = resolve_cert(None)?;
    let hash = token::hash_for(&cert);
    let chain: Vec<Cert> = match crate::certs::store().chain(&cert) {
        Ok(c) => c.into_iter().filter(|c| !c.is_self_issued() || c.der == cert.der).collect(),
        Err(_) => vec![cert.clone()],
    };
    build(Params {
        alias: None,
        content_digest: hash.digest(data),
        chain,
        cert,
        content: None,
        hash,
        use_ski: false,
        pades: true,
        time,
    })
}

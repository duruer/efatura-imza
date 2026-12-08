//! XAdES-BES enveloped signature inside a UBL document (spec section 8.2).
//!
//! The signature is inserted textually into the original document bytes (as the last
//! child of the first `ext:ExtensionContent`), so the rest of the document is kept
//! byte-for-byte. Digests are computed on the parsed final document.

use crate::certs::{Cert, KeyKind, cssigner_name};
use crate::token::{self, HashAlg, KeyAlg, SignError};
use crate::xml::{Doc, esc};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

const CBC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2";
const EXT: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N_WITH_COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

fn signature_method(cert: &Cert, hash: HashAlg) -> &'static str {
    match (cert.key_kind(), hash) {
        (KeyKind::Ec { .. }, HashAlg::Sha256) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        (KeyKind::Ec { .. }, HashAlg::Sha384) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        (KeyKind::Ec { .. }, HashAlg::Sha512) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        (_, HashAlg::Sha384) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        (_, HashAlg::Sha512) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        _ => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    }
}

fn signing_time() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
}

struct Parts {
    x: String,
    cert: Cert,
    hash: HashAlg,
    time: String,
}

fn signed_properties(p: &Parts) -> String {
    let d = HashAlg::Sha256; // certificate digest is always SHA-256
    format!(
        "<xades:SignedProperties Id=\"SignedProperties_{x}\"><xades:SignedSignatureProperties><xades:SigningTime>{t}</xades:SigningTime><xades:SigningCertificate><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{dm}\"/><ds:DigestValue>{cd}</ds:DigestValue></xades:CertDigest><xades:IssuerSerial><ds:X509IssuerName>{iss}</ds:X509IssuerName><ds:X509SerialNumber>{sn}</ds:X509SerialNumber></xades:IssuerSerial></xades:Cert></xades:SigningCertificate><xades:SignerRole><xades:ClaimedRoles><xades:ClaimedRole>Tedarikçi</xades:ClaimedRole></xades:ClaimedRoles></xades:SignerRole></xades:SignedSignatureProperties></xades:SignedProperties>",
        x = esc(&p.x),
        t = p.time,
        dm = d.xml_uri(),
        cd = B64.encode(p.cert.sha256()),
        iss = esc(&cssigner_name(&p.cert.issuer)),
        sn = p.cert.serial_decimal(),
    )
}

fn signed_info(p: &Parts, doc_digest: &str, sp_digest: &str) -> String {
    format!(
        "<ds:SignedInfo Id=\"SignedInfo_{x}\"><ds:CanonicalizationMethod Algorithm=\"{c14n}\"/><ds:SignatureMethod Algorithm=\"{sm}\"/><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{dm}\"/><ds:DigestValue>{dd}</ds:DigestValue></ds:Reference><ds:Reference Id=\"SignedProperties-Reference_{x}\" Type=\"http://uri.etsi.org/01903#SignedProperties\" URI=\"#SignedProperties_{x}\"><ds:DigestMethod Algorithm=\"{dm}\"/><ds:DigestValue>{sd}</ds:DigestValue></ds:Reference></ds:SignedInfo>",
        x = esc(&p.x),
        c14n = C14N_WITH_COMMENTS,
        sm = signature_method(&p.cert, p.hash),
        dm = p.hash.xml_uri(),
        dd = doc_digest,
        sd = sp_digest,
    )
}

fn signature(p: &Parts, doc_digest: &str, sp_digest: &str, sig_value: &str) -> String {
    format!(
        "<ds:Signature xmlns:ds=\"{DS}\" Id=\"Signature_{x}\">{si}<ds:SignatureValue Id=\"id{x}\">{sv}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509SubjectName>{subj}</ds:X509SubjectName><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\" Target=\"#Signature_{x}\">{sp}</xades:QualifyingProperties></ds:Object></ds:Signature>",
        x = esc(&p.x),
        si = signed_info(p, doc_digest, sp_digest),
        sv = sig_value,
        subj = esc(&p.cert.subject_rfc2253()),
        cert = B64.encode(&p.cert.der),
        sp = signed_properties(p),
    )
}

/// Signature id suffix from the last `cbc:URI` containing "Signature".
fn id_suffix(doc: &Doc) -> Result<String, SignError> {
    let uri = doc
        .find_all(CBC, "URI")
        .into_iter()
        .map(|id| doc.text(id))
        .filter(|t| t.contains("Signature"))
        .last()
        .ok_or_else(|| SignError::Other("UBL belgesinde imza referansı (cbc:URI) bulunamadı".into()))?;
    let cleaned = uri.replace('#', "");
    cleaned
        .split('_')
        .nth(1)
        .map(str::to_string)
        .ok_or_else(|| SignError::Other(format!("imza referansı beklenen biçimde değil: {uri}")))
}

/// Inserts `sig` as the last child of the first ext:ExtensionContent.
fn insert(src: &str, doc: &Doc, sig: &str) -> Result<String, SignError> {
    let target = *doc
        .find_all(EXT, "ExtensionContent")
        .first()
        .ok_or_else(|| SignError::Other("UBL belgesinde ext:ExtensionContent bulunamadı".into()))?;
    let e = doc.elem(target);
    let mut out = String::with_capacity(src.len() + sig.len() + 64);
    if e.empty {
        let tag = &src[e.start..e.start_tag_end];
        let open = tag.trim_end_matches('>').trim_end_matches('/').trim_end();
        out.push_str(&src[..e.start]);
        out.push_str(open);
        out.push('>');
        out.push_str(sig);
        out.push_str("</");
        out.push_str(&e.qname);
        out.push('>');
        out.push_str(&src[e.start_tag_end..]);
    } else {
        out.push_str(&src[..e.end_tag_start]);
        out.push_str(sig);
        out.push_str(&src[e.end_tag_start..]);
    }
    Ok(out)
}

fn parse(s: &str) -> Result<Doc, SignError> {
    Doc::parse(s).map_err(|e| SignError::Other(format!("XML işlenemedi: {e:#}")))
}

/// Signs a UBL document with the selected signing pair.
pub fn sign_ubl(xml: &[u8]) -> Result<Vec<u8>, SignError> {
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
    let src = std::str::from_utf8(xml).map_err(|_| SignError::Other("XML UTF-8 değil".into()))?;
    let doc = parse(src)?;
    let x = id_suffix(&doc)?;
    let cert = token::selected_cert().ok_or(SignError::NoPair)?;
    crate::certs::valid_for_signing(&cert).map_err(SignError::Invalid)?;
    let hash = token::hash_for(&cert);
    let p = Parts { x, cert, hash, time: signing_time() };

    // pass 1: digests
    let draft = insert(src, &doc, &signature(&p, "", "", ""))?;
    let d1 = parse(&draft)?;
    let sig_el = d1
        .find_all(DS, "Signature")
        .into_iter()
        .find(|&id| d1.elem(id).attrs.iter().any(|a| a.local == "Id" && a.value == format!("Signature_{}", p.x)))
        .ok_or_else(|| SignError::Other("imza elemanı bulunamadı".into()))?;
    let sp_el = d1.find_by_id_attr(&format!("SignedProperties_{}", p.x)).ok_or_else(|| SignError::Other("SignedProperties yok".into()))?;
    let doc_digest = B64.encode(hash.digest(d1.c14n_document(Some(sig_el), false).as_bytes()));
    let sp_digest = B64.encode(hash.digest(d1.c14n_subtree(sp_el, false).as_bytes()));

    // pass 2: SignedInfo with digests, then sign its canonical form
    let with_digests = insert(src, &doc, &signature(&p, &doc_digest, &sp_digest, ""))?;
    let d2 = parse(&with_digests)?;
    let si_el = d2.find_by_id_attr(&format!("SignedInfo_{}", p.x)).ok_or_else(|| SignError::Other("SignedInfo yok".into()))?;
    let si_c14n = d2.c14n_subtree(si_el, true);
    let signed = token::sign(None, si_c14n.as_bytes(), hash)?;
    if signed.cert.der != p.cert.der {
        return Err(SignError::Other("imzalayan sertifika değişti".into()));
    }
    let sig_value = match signed.alg {
        KeyAlg::Rsa | KeyAlg::Ec => B64.encode(&signed.sig), // XMLDSig ECDSA uses raw r‖s
    };
    let fin = insert(src, &doc, &signature(&p, &doc_digest, &sp_digest, &sig_value))?;
    Ok(fin.into_bytes())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2" xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2">
  <ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent/></ext:UBLExtension></ext:UBLExtensions>
  <cbc:UBLVersionID>2.1</cbc:UBLVersionID>
  <cac:Signature><cbc:ID schemeID="VKN_TCKN">1234567890</cbc:ID><cac:DigitalSignatureAttachment><cac:ExternalReference><cbc:URI>#Signature_ABC123</cbc:URI></cac:ExternalReference></cac:DigitalSignatureAttachment></cac:Signature>
</Invoice>"#;

    #[test]
    fn suffix_and_insert() {
        let doc = Doc::parse(SAMPLE).unwrap();
        assert_eq!(id_suffix(&doc).unwrap(), "ABC123");
        let out = insert(SAMPLE, &doc, "<x/>").unwrap();
        assert!(out.contains("<ext:ExtensionContent><x/></ext:ExtensionContent>"));
        let d2 = Doc::parse(&out).unwrap();
        // the enveloped canonical form equals the original's canonical form
        let x = d2.find_all("urn:oasis:names:specification:ubl:schema:xsd:Invoice-2", "x")[0];
        assert_eq!(d2.c14n_document(Some(x), false), doc.c14n_document(None, false));
    }
}

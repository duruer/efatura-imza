//! AKİS smart cards without the vendor driver: plain PC/SC (ISO 7816-4 + ISO 7816-15).
//! Written only from AKIS-SPEC.md (observed card traffic), not from the vendor's code.

use crate::certs::Cert;
use crate::token::{LoginError, SignError};
use pcsc::{Card, Context, Disposition, Protocols, Scope, ShareMode};
use std::ffi::CString;
use zeroize::Zeroizing;

const SELECT_MF: &[u8] = &[0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00, 0x00];
const SELECT_P15: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x07, b'P', b'K', b'C', b'S', b'-', b'1', b'5', 0x00];
const PIN_REF: u8 = 0x81;
const ALG_ECDSA_PREHASHED: u8 = 0x9B;
const READ_CHUNK: usize = 0xE6;

/// Path value the desktop dialog uses for this backend.
pub const NATIVE_PATH: &str = "native:akis";

/// One signing key on the card with its certificate.
pub struct Key {
    pub label: String,
    pub cert: Cert,
    /// MSE key reference byte (0x80 | keyReference)
    pub key_ref: u8,
}

pub struct Akis {
    _ctx: Context,
    card: Card,
    pub reader: String,
    pin: Option<Zeroizing<Vec<u8>>>,
}

fn sw(r: &[u8]) -> u16 {
    if r.len() < 2 { 0 } else { u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]]) }
}

fn transmit(card: &Card, apdu: &[u8]) -> Result<(Vec<u8>, u16), pcsc::Error> {
    let mut buf = [0u8; 512];
    let r = card.transmit(apdu, &mut buf)?;
    Ok((r[..r.len().saturating_sub(2)].to_vec(), sw(r)))
}

fn select_app(card: &Card) -> Result<bool, pcsc::Error> {
    Ok(transmit(card, SELECT_MF)?.1 == 0x9000 && transmit(card, SELECT_P15)?.1 == 0x9000)
}

/// Readers with a card that has the PKCS#15 application (no PIN involved).
pub fn detect() -> Option<String> {
    if std::env::var_os("EFATURA_WS_NO_NATIVE").is_some() {
        return None;
    }
    let ctx = Context::establish(Scope::User).ok()?;
    let readers = ctx.list_readers_owned().ok()?;
    readers.into_iter().find_map(|r| {
        let card = ctx.connect(&r, ShareMode::Shared, Protocols::T1 | Protocols::T0).ok()?;
        let ok = select_app(&card).unwrap_or(false);
        let _ = card.disconnect(Disposition::LeaveCard);
        ok.then(|| r.to_string_lossy().into_owned())
    })
}

fn other(e: impl std::fmt::Display) -> LoginError {
    LoginError::Other(format!("kart okunamadı: {e}"))
}

/// Reads a transparent EF under the PKCS#15 DF.
fn read_ef(card: &Card, fid: [u8; 2]) -> Result<Vec<u8>, LoginError> {
    let (fci, s) = transmit(card, &[0x00, 0xA4, 0x02, 0x00, 0x02, fid[0], fid[1], 0x00]).map_err(other)?;
    if s != 0x9000 {
        return Err(other(format!("EF {:02X}{:02X} seçilemedi ({s:04X})", fid[0], fid[1])));
    }
    // FCI: 62 L { 80 02 <size> … }
    let size = crate::der::parse_one(&fci)
        .ok()
        .and_then(|(t, _)| (t.tag == 0x62).then_some(t.content))
        .and_then(|c| crate::der::children(c).ok())
        .and_then(|ch| ch.into_iter().find(|t| t.tag == 0x80))
        .map(|t| t.content.iter().fold(0usize, |a, &b| (a << 8) | b as usize))
        .ok_or_else(|| other("FCI boyutu yok"))?;
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        let n = (size - out.len()).min(READ_CHUNK);
        let off = out.len();
        let (d, s) = transmit(card, &[0x00, 0xB0, (off >> 8) as u8, off as u8, n as u8]).map_err(other)?;
        if s != 0x9000 || d.is_empty() {
            return Err(other(format!("okuma hatası ({s:04X})")));
        }
        out.extend(d);
    }
    Ok(out)
}

/// Top-level records of a PKCS#15 directory file (stops at 00/FF padding).
fn records(b: &[u8]) -> Vec<crate::der::Tlv<'_>> {
    let mut out = Vec::new();
    let mut rest = b;
    while let Some(&t) = rest.first() {
        if t == 0x00 || t == 0xFF {
            break;
        }
        match crate::der::parse_one(rest) {
            Ok((tlv, r)) => {
                out.push(tlv);
                rest = r;
            }
            Err(_) => break,
        }
    }
    out
}

fn path_fid(path_seq: &crate::der::Tlv) -> Option<[u8; 2]> {
    let ch = crate::der::children(path_seq.content).ok()?;
    let p = ch.first().filter(|t| t.tag == 0x04)?.content;
    // a path may be absolute (3F00…) or relative; the EF id is its last two bytes
    (p.len() >= 2).then(|| [p[p.len() - 2], p[p.len() - 1]])
}

struct PrivKey {
    label: String,
    id: Vec<u8>,
    key_ref: u8,
}

fn parse_prkdf(b: &[u8]) -> Vec<PrivKey> {
    let mut out = Vec::new();
    for r in records(b) {
        // [0] privateECKey / publicECKey only; RSA keys stay with the vendor driver (not observed)
        if r.tag != 0xA0 {
            continue;
        }
        let Ok(ch) = crate::der::children(r.content) else { continue };
        let (Some(common), Some(key)) = (ch.first(), ch.get(1)) else { continue };
        let label = crate::der::children(common.content)
            .ok()
            .and_then(|c| c.into_iter().find(|t| t.tag == 0x0C))
            .map(|t| String::from_utf8_lossy(t.content).into_owned())
            .unwrap_or_default();
        let Ok(kc) = crate::der::children(key.content) else { continue };
        let id = kc.iter().find(|t| t.tag == 0x04).map(|t| t.content.to_vec());
        let kref = kc.iter().find(|t| t.tag == 0x02).and_then(|t| t.content.last().copied());
        if let (Some(id), Some(kref)) = (id, kref)
            && kref < 0x80
        {
            out.push(PrivKey { label, id, key_ref: 0x80 | kref });
        }
    }
    out
}

/// (iD, certificate EF) pairs from the CDF.
fn parse_cdf(b: &[u8]) -> Vec<(Vec<u8>, [u8; 2])> {
    let mut out = Vec::new();
    for r in records(b) {
        let Ok(ch) = crate::der::children(r.content) else { continue };
        let id = ch.get(1).and_then(|c| crate::der::children(c.content).ok()).and_then(|c| c.into_iter().find(|t| t.tag == 0x04)).map(|t| t.content.to_vec());
        let path = ch
            .iter()
            .find(|t| t.tag == 0xA1)
            .and_then(|t| crate::der::children(t.content).ok())
            .and_then(|c| c.into_iter().next())
            .and_then(|seq| crate::der::children(seq.content).ok())
            .and_then(|c| c.into_iter().find(|t| t.tag == 0x30))
            .and_then(|p| path_fid(&p));
        if let (Some(id), Some(p)) = (id, path) {
            out.push((id, p));
        }
    }
    out
}

/// ODF entry tag -> EF id.
fn parse_odf(b: &[u8]) -> Vec<(u8, [u8; 2])> {
    records(b)
        .into_iter()
        .filter_map(|r| {
            let seq = crate::der::children(r.content).ok()?.into_iter().find(|t| t.tag == 0x30)?;
            Some((r.tag, path_fid(&seq)?))
        })
        .collect()
}

/// Signing keys with their certificates (no PIN).
fn read_keys(card: &Card) -> Result<Vec<Key>, LoginError> {
    if !select_app(card).map_err(other)? {
        return Err(other("PKCS#15 uygulaması bulunamadı"));
    }
    let odf = parse_odf(&read_ef(card, [0x50, 0x31])?);
    let fid = |tag: u8| odf.iter().find(|(t, _)| *t == tag).map(|(_, f)| *f);
    // the PrKDF needs the PIN; the PuKDF carries the same label / iD / keyReference
    let prkdf = parse_prkdf(&read_ef(card, fid(0xA1).ok_or_else(|| other("PuKDF yok"))?)?);
    let cdf = parse_cdf(&read_ef(card, fid(0xA4).ok_or_else(|| other("CDF yok"))?)?);
    log::debug!("AKİS: {} EC anahtarı, {} sertifika kaydı", prkdf.len(), cdf.len());
    let mut keys = Vec::new();
    for k in prkdf {
        let Some((_, ef)) = cdf.iter().find(|(id, _)| *id == k.id) else { continue };
        let der = read_ef(card, *ef)?;
        match Cert::parse(&der) {
            Ok(cert) => keys.push(Key { label: k.label, cert, key_ref: k.key_ref }),
            Err(e) => log::warn!("AKİS sertifikası ayrıştırılamadı ({}): {e:#}", k.label),
        }
    }
    Ok(keys)
}

fn connect(reader: &str) -> Result<(Context, Card), LoginError> {
    let ctx = Context::establish(Scope::User).map_err(other)?;
    let name = CString::new(reader).map_err(other)?;
    let card = ctx.connect(&name, ShareMode::Shared, Protocols::T1 | Protocols::T0).map_err(other)?;
    Ok((ctx, card))
}

/// Reads the card's signing keys and certificates, then verifies the PIN once.
/// Nothing is sent with the PIN unless a usable EC key with its certificate was found.
pub fn open(reader: &str, pin: &str) -> Result<(Akis, Vec<Key>), LoginError> {
    let (ctx, mut card) = connect(reader)?;
    let keys = {
        let tx = card.transaction().map_err(other)?;
        let keys = read_keys(&tx)?;
        if keys.is_empty() {
            // e.g. RSA cards: leave them to the vendor driver; no PIN was sent
            return Err(LoginError::Other("kartta sürücüsüz kullanılabilen (EC) anahtar yok".into()));
        }
        // PIN: exactly one attempt
        let mut apdu = Zeroizing::new(vec![0x00, 0x20, 0x00, PIN_REF, pin.len() as u8]);
        apdu.extend_from_slice(pin.as_bytes());
        let (_, s) = transmit(&tx, &apdu).map_err(|e| LoginError::Access(format!("PIN gönderilirken bağlantı koptu: {e}")))?;
        check_verify(s)?;
        keys
    };
    log::info!("AKİS (sürücüsüz): {} anahtar, okuyucu {reader}", keys.len());
    let a = Akis { _ctx: ctx, card, reader: reader.to_string(), pin: Some(Zeroizing::new(pin.as_bytes().to_vec())) };
    Ok((a, keys))
}

fn check_verify(s: u16) -> Result<(), LoginError> {
    match s {
        0x9000 => Ok(()),
        0x6983 => Err(LoginError::Access("PIN kilitli (6983)".into())),
        s if s & 0xFFF0 == 0x63C0 => Err(LoginError::Access(format!("PIN hatalı, kalan deneme hakkı {}", s & 0x0F))),
        s => Err(LoginError::Access(format!("PIN doğrulanamadı ({s:04X})"))),
    }
}

fn sign_err(e: pcsc::Error) -> SignError {
    match e {
        pcsc::Error::RemovedCard | pcsc::Error::NoSmartcard | pcsc::Error::ReaderUnavailable | pcsc::Error::UnknownReader => SignError::Removed,
        e => SignError::Other(format!("kart imza hatası: {e}")),
    }
}

impl Akis {
    pub fn alive(&self) -> bool {
        self.card.status2_owned().is_ok()
    }

    /// Raw ECDSA (r‖s) over a precomputed digest.
    pub fn sign(&mut self, key_ref: u8, digest: &[u8]) -> Result<Vec<u8>, SignError> {
        match self.sign_once(key_ref, digest) {
            // another application reset the card: reconnect, then the PIN is needed again
            Err(pcsc::Error::ResetCard) => {
                self.card.reconnect(ShareMode::Shared, Protocols::T1 | Protocols::T0, Disposition::LeaveCard).map_err(sign_err)?;
                self.sign_once(key_ref, digest).map_err(sign_err)?
            }
            r => r.map_err(sign_err)?,
        }
    }

    fn sign_once(&mut self, key_ref: u8, digest: &[u8]) -> Result<Result<Vec<u8>, SignError>, pcsc::Error> {
        let tx = self.card.transaction()?;
        if !select_app(&tx)? {
            return Ok(Err(SignError::Removed));
        }
        let mse = [0x00, 0x22, 0x41, 0xB6, 0x06, 0x80, 0x01, ALG_ECDSA_PREHASHED, 0x84, 0x01, key_ref];
        let mut pso = vec![0x00, 0x2A, 0x9E, 0x9A, digest.len() as u8];
        pso.extend_from_slice(digest);
        pso.push(0x00);
        let attempt = |tx: &Card| -> Result<(Vec<u8>, u16), pcsc::Error> {
            let (_, s) = transmit(tx, &mse)?;
            if s != 0x9000 {
                return Ok((vec![], s));
            }
            transmit(tx, &pso)
        };
        let (mut sig, mut s) = attempt(&tx)?;
        if s == 0x6982 {
            // security status lost (other application, reset): one VERIFY with the stored PIN
            let Some(pin) = self.pin.as_ref() else {
                return Ok(Err(SignError::Other("kart oturumu kapanmış, yeniden giriş gerekiyor".into())));
            };
            let mut apdu = Zeroizing::new(vec![0x00, 0x20, 0x00, PIN_REF, pin.len() as u8]);
            apdu.extend_from_slice(pin);
            let (_, vs) = transmit(&tx, &apdu)?;
            if let Err(e) = check_verify(vs) {
                // never present this PIN again
                self.pin = None;
                return Ok(Err(SignError::Other(format!("kart PIN'i yeniden doğrulanamadı: {e}"))));
            }
            (sig, s) = attempt(&tx)?;
        }
        if s != 0x9000 {
            return Ok(Err(SignError::Other(format!("kart imzalamadı ({s:04X})"))));
        }
        Ok(Ok(sig))
    }
}

impl Drop for Akis {
    fn drop(&mut self) {
        self.pin = None;
        // reset clears the card's security state so the PIN is not left verified
        let _ = self.card.reconnect(ShareMode::Shared, Protocols::T1 | Protocols::T0, Disposition::ResetCard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_observed_layout() {
        use crate::der::{null, octet, seq, tlv};
        // shapes as in AKIS-SPEC.md, contents synthetic
        let path = |fid: &[u8]| seq(&[octet(fid)]);
        let mut odf = tlv(0xA0, &path(&[0x2F, 0x01]));
        odf.extend(tlv(0xA4, &path(&[0x2F, 0x04])));
        odf.extend([0, 0]);
        assert_eq!(parse_odf(&odf), vec![(0xA0, [0x2F, 0x01]), (0xA4, [0x2F, 0x04])]);

        let common = seq(&[tlv(0x0C, b"K"), tlv(0x03, &[0x06, 0x40])]);
        let key_attrs = seq(&[octet(&[1, 2]), tlv(0x03, &[0x07, 0x20, 0x00]), tlv(0x01, &[0xFF]), tlv(0x02, &[0x02])]);
        let mut prkdf = tlv(0xA0, &[common.clone(), key_attrs, tlv(0xA1, &[])].concat());
        // an RSA entry (SEQUENCE) must be skipped
        prkdf.extend(seq(&[common.clone()]));
        prkdf.extend([0xFF, 0xFF]);
        let k = parse_prkdf(&prkdf);
        assert_eq!(k.len(), 1);
        assert_eq!((k[0].label.as_str(), k[0].id.as_slice(), k[0].key_ref), ("K", &[1u8, 2][..], 0x82));

        let cert_attrs = seq(&[octet(&[1, 2]), tlv(0x01, &[0x00])]);
        let x509 = seq(&[path(&[0x2F, 0x11]), seq(&[])]);
        let cdf = seq(&[seq(&[tlv(0x0C, b"K")]), cert_attrs, tlv(0xA0, &null()), tlv(0xA1, &x509)]);
        assert_eq!(parse_cdf(&cdf), vec![(vec![1, 2], [0x2F, 0x11])]);
    }
}

#[cfg(test)]
mod probe {
    /// No PIN: detection and reading the directory files.
    #[test]
    #[ignore]
    fn read_only() {
        let r = super::detect();
        println!("detect: {r:?}");
        let ctx = pcsc::Context::establish(pcsc::Scope::User).unwrap();
        for rd in ctx.list_readers_owned().unwrap() {
            let c = ctx.connect(&rd, pcsc::ShareMode::Shared, pcsc::Protocols::T1 | pcsc::Protocols::T0);
            println!("{rd:?}: connect {:?}", c.as_ref().err());
            if let Ok(c) = c {
                println!("  MF {:?}", super::transmit(&c, super::SELECT_MF).map(|x| format!("{:04X}", x.1)));
                println!("  P15 {:?}", super::transmit(&c, super::SELECT_P15).map(|x| format!("{:04X}", x.1)));
                let odf = super::read_ef(&c, [0x50, 0x31]);
                println!("  ODF {:?}", odf.as_ref().map(|b| super::parse_odf(b)));
                let pr = super::read_ef(&c, [0x2F, 0x02]).unwrap();
                println!("  PuKDF ilk bayt {:02X}, kayıt {}", pr[0], super::parse_prkdf(&pr).len());
                let cd = super::read_ef(&c, [0x2F, 0x04]).unwrap();
                println!("  CDF kayıt {:?}", super::parse_cdf(&cd).iter().map(|x| x.1).collect::<Vec<_>>());
                match super::read_keys(&c) {
                    Ok(k) => println!("  anahtarlar: {:?}", k.iter().map(|k| (k.label.len(), k.key_ref, k.cert.has_digital_signature())).collect::<Vec<_>>()),
                    Err(e) => println!("  read_keys HATA: {e}"),
                }
            }
        }
    }
}

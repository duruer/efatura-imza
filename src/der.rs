//! Minimal DER writer and reader (enough for CMS, OCSP and ESS attributes).

use anyhow::{Result, bail};

pub fn len_bytes(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        let mut out = vec![0x80 | (b.len() - skip) as u8];
        out.extend_from_slice(&b[skip..]);
        out
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(len_bytes(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// DER SET OF: elements sorted by their encodings.
pub fn set_of(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v: Vec<&Vec<u8>> = parts.iter().collect();
    v.sort();
    tlv(0x31, &v.into_iter().flatten().copied().collect::<Vec<u8>>())
}

pub fn explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xA0 | n, inner)
}

pub fn octet(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn int_small(v: u32) -> Vec<u8> {
    uint(&v.to_be_bytes())
}

/// Non-negative INTEGER from big-endian magnitude bytes.
pub fn uint(be: &[u8]) -> Vec<u8> {
    let skip = be.iter().take_while(|&&x| x == 0).count();
    let mut c: Vec<u8> = be[skip..].to_vec();
    if c.is_empty() || c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|s| s.parse().expect("oid")).collect();
    let mut c = Vec::new();
    let mut push = |mut v: u64| {
        let mut tmp = vec![(v & 0x7F) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7F) as u8);
            v >>= 7;
        }
        tmp.reverse();
        c.extend(tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    tlv(0x06, &c)
}

pub fn alg(oid_s: &str, null_params: bool) -> Vec<u8> {
    if null_params { seq(&[oid(oid_s), null()]) } else { seq(&[oid(oid_s)]) }
}

pub fn utc_time(t: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    use chrono::Datelike;
    if (1950..2050).contains(&t.year()) {
        tlv(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
    } else {
        tlv(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}

// ----------------------------------------------------------------- reader

#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

pub fn parse_one(b: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    if b.len() < 2 {
        bail!("DER: kısa veri");
    }
    let tag = b[0];
    if tag & 0x1F == 0x1F {
        bail!("DER: çok baytlı etiket desteklenmiyor");
    }
    let (len, hl) = if b[1] & 0x80 == 0 {
        (b[1] as usize, 2)
    } else {
        let k = (b[1] & 0x7F) as usize;
        if k == 0 || k > 4 || b.len() < 2 + k {
            bail!("DER: geçersiz uzunluk");
        }
        let mut l = 0usize;
        for &x in &b[2..2 + k] {
            l = (l << 8) | x as usize;
        }
        (l, 2 + k)
    };
    if b.len() < hl + len {
        bail!("DER: veri kesik");
    }
    Ok((Tlv { tag, content: &b[hl..hl + len], raw: &b[..hl + len] }, &b[hl + len..]))
}

pub fn children(content: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (t, r) = parse_one(rest)?;
        out.push(t);
        rest = r;
    }
    Ok(out)
}

pub fn oid_to_string(content: &[u8]) -> String {
    let mut arcs = Vec::new();
    let mut v: u64 = 0;
    for &b in content {
        v = (v << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            arcs.push(v);
            v = 0;
        }
    }
    if arcs.is_empty() {
        return String::new();
    }
    let first = arcs[0];
    let (a, b) = if first < 40 { (0, first) } else if first < 80 { (1, first - 40) } else { (2, first - 80) };
    let mut s = format!("{a}.{b}");
    for x in &arcs[1..] {
        s.push('.');
        s.push_str(&x.to_string());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oid_roundtrip() {
        let o = oid("1.2.840.113549.1.9.16.2.47");
        let (t, _) = parse_one(&o).unwrap();
        assert_eq!(oid_to_string(t.content), "1.2.840.113549.1.9.16.2.47");
        assert_eq!(uint(&[0x80]), vec![2, 2, 0, 0x80]);
        assert_eq!(len_bytes(300), vec![0x82, 1, 44]);
    }
}

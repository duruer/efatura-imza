//! Java Object Serialization stream (protocol version 2) — only the subset the GİB
//! back end needs: a writer for String, byte[] and two "holder" classes, and a
//! general-purpose reader that understands default-serialized objects.

use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashMap;

const STREAM_MAGIC: u16 = 0xACED;
const STREAM_VERSION: u16 = 5;
const TC_NULL: u8 = 0x70;
const TC_REFERENCE: u8 = 0x71;
const TC_CLASSDESC: u8 = 0x72;
const TC_OBJECT: u8 = 0x73;
const TC_STRING: u8 = 0x74;
const TC_ARRAY: u8 = 0x75;
const TC_CLASS: u8 = 0x76;
const TC_BLOCKDATA: u8 = 0x77;
const TC_ENDBLOCKDATA: u8 = 0x78;
const TC_RESET: u8 = 0x79;
const TC_BLOCKDATALONG: u8 = 0x7A;
const TC_EXCEPTION: u8 = 0x7B;
const TC_LONGSTRING: u8 = 0x7C;
const TC_PROXYCLASSDESC: u8 = 0x7D;
const TC_ENUM: u8 = 0x7E;
const BASE_HANDLE: u32 = 0x7E0000;

const SC_WRITE_METHOD: u8 = 0x01;
const SC_SERIALIZABLE: u8 = 0x02;
const SC_EXTERNALIZABLE: u8 = 0x04;
const SC_BLOCK_DATA: u8 = 0x08;

pub const EYEKS_HOLDER: &str = "tr.com.cs.eyeks.security.esign.ObjectHolder";
pub const EYEKS_BYTEARRAY: &str = "tr.com.cs.eyeks.security.esign.ByteArray";
pub const BASVURU_HOLDER: &str = "tr.com.cs.basvuru.esign.ObjectHolder";
const BYTE_ARRAY_SUID: i64 = 0xACF317F8060854E0u64 as i64;

/// A value to be written.
pub enum Out<'a> {
    Str(&'a str),
    Bytes(&'a [u8]),
    /// `holder class` wrapping a String or null (field `object`, type Object).
    Holder(&'static str, Option<&'a str>),
    /// `ByteArray` wrapper (field `bytes`, type byte[]).
    ByteArray(&'a [u8]),
}

pub fn holder(s: &str) -> Out<'_> {
    Out::Holder(EYEKS_HOLDER, Some(s))
}
pub fn basvuru(s: &str) -> Out<'_> {
    Out::Holder(BASVURU_HOLDER, Some(s))
}

pub fn modified_utf8(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for unit in s.encode_utf16() {
        let c = unit as u32;
        if (1..=0x7F).contains(&c) {
            out.push(c as u8);
        } else if c <= 0x7FF {
            out.push(0xC0 | (c >> 6) as u8);
            out.push(0x80 | (c & 0x3F) as u8);
        } else {
            out.push(0xE0 | (c >> 12) as u8);
            out.push(0x80 | ((c >> 6) & 0x3F) as u8);
            out.push(0x80 | (c & 0x3F) as u8);
        }
    }
    out
}

pub fn decode_modified_utf8(b: &[u8]) -> Result<String> {
    let mut units: Vec<u16> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c & 0x80 == 0 {
            units.push(c as u16);
            i += 1;
        } else if c & 0xE0 == 0xC0 && i + 1 < b.len() {
            units.push((((c & 0x1F) as u16) << 6) | (b[i + 1] & 0x3F) as u16);
            i += 2;
        } else if c & 0xF0 == 0xE0 && i + 2 < b.len() {
            units.push(
                (((c & 0x0F) as u16) << 12) | (((b[i + 1] & 0x3F) as u16) << 6) | (b[i + 2] & 0x3F) as u16,
            );
            i += 3;
        } else {
            bail!("geçersiz modified UTF-8");
        }
    }
    Ok(String::from_utf16_lossy(&units))
}

/// Serializes the values back-to-back in one stream, sharing class descriptors the
/// way `ObjectOutputStream` does.
pub fn write_stream(values: &[Out]) -> Vec<u8> {
    let mut w = Writer { buf: Vec::new(), next: BASE_HANDLE, descs: HashMap::new(), strings: HashMap::new() };
    w.buf.extend_from_slice(&STREAM_MAGIC.to_be_bytes());
    w.buf.extend_from_slice(&STREAM_VERSION.to_be_bytes());
    for v in values {
        w.value(v);
    }
    w.buf
}

struct Writer {
    buf: Vec<u8>,
    next: u32,
    descs: HashMap<&'static str, u32>,
    /// type strings (field class names) are shared like the JDK does
    strings: HashMap<&'static str, u32>,
}

impl Writer {
    fn handle(&mut self) -> u32 {
        let h = self.next;
        self.next += 1;
        h
    }
    fn utf(&mut self, s: &str) {
        let b = modified_utf8(s);
        self.buf.extend_from_slice(&(b.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(&b);
    }
    fn reference(&mut self, h: u32) {
        self.buf.push(TC_REFERENCE);
        self.buf.extend_from_slice(&h.to_be_bytes());
    }
    fn string(&mut self, s: &str) {
        let b = modified_utf8(s);
        self.handle();
        if b.len() <= 0xFFFF {
            self.buf.push(TC_STRING);
            self.buf.extend_from_slice(&(b.len() as u16).to_be_bytes());
        } else {
            self.buf.push(TC_LONGSTRING);
            self.buf.extend_from_slice(&(b.len() as u64).to_be_bytes());
        }
        self.buf.extend_from_slice(&b);
    }
    fn type_string(&mut self, s: &'static str) {
        if let Some(&h) = self.strings.get(s) {
            self.reference(h);
        } else {
            let h = self.next;
            self.string(s);
            self.strings.insert(s, h);
        }
    }
    /// class descriptor with at most one object field
    fn class_desc(&mut self, name: &'static str, suid: i64, field: Option<(u8, &'static str, &'static str)>) {
        if let Some(&h) = self.descs.get(name) {
            self.reference(h);
            return;
        }
        self.buf.push(TC_CLASSDESC);
        self.utf(name);
        self.buf.extend_from_slice(&suid.to_be_bytes());
        let h = self.handle();
        self.descs.insert(name, h);
        self.buf.push(SC_SERIALIZABLE);
        match field {
            None => self.buf.extend_from_slice(&0u16.to_be_bytes()),
            Some((code, fname, ftype)) => {
                self.buf.extend_from_slice(&1u16.to_be_bytes());
                self.buf.push(code);
                self.utf(fname);
                self.type_string(ftype);
            }
        }
        self.buf.push(TC_ENDBLOCKDATA);
        self.buf.push(TC_NULL);
    }
    fn byte_array(&mut self, b: &[u8]) {
        self.buf.push(TC_ARRAY);
        self.class_desc("[B", BYTE_ARRAY_SUID, None);
        self.handle();
        self.buf.extend_from_slice(&(b.len() as i32).to_be_bytes());
        self.buf.extend_from_slice(b);
    }
    fn value(&mut self, v: &Out) {
        match v {
            Out::Str(s) => self.string(s),
            Out::Bytes(b) => self.byte_array(b),
            Out::Holder(class, inner) => {
                self.buf.push(TC_OBJECT);
                self.class_desc(class, 1, Some((b'L', "object", "Ljava/lang/Object;")));
                self.handle();
                match inner {
                    Some(s) => self.string(s),
                    None => self.buf.push(TC_NULL),
                }
            }
            Out::ByteArray(b) => {
                self.buf.push(TC_OBJECT);
                self.class_desc(EYEKS_BYTEARRAY, 1, Some((b'[', "bytes", "[B")));
                self.handle();
                self.byte_array(b);
            }
        }
    }
}

// ---------------------------------------------------------------- reader

#[derive(Debug, Clone)]
#[allow(dead_code)] // all variants/fields are decoded; only some are consumed
pub enum Value {
    Null,
    Str(String),
    Bytes(Vec<u8>),
    Object { class: String, fields: Vec<(String, Value)> },
    Array { class: String, items: Vec<Value> },
    Enum { class: String, name: String },
    Prim(String),
    Class(String),
}

impl Value {
    /// Java-like `toString()` for the types the server sends.
    pub fn to_java_string(&self) -> String {
        match self {
            Value::Null => "null".into(),
            Value::Str(s) => s.clone(),
            Value::Prim(p) => p.clone(),
            Value::Enum { name, .. } => name.clone(),
            Value::Bytes(_) => "[B@0".into(),
            Value::Class(c) => format!("class {c}"),
            Value::Array { class, .. } => format!("{class}@0"),
            Value::Object { class, fields } => {
                for key in ["object", "value"] {
                    if let Some((_, v)) = fields.iter().find(|(n, _)| n == key) {
                        return v.to_java_string();
                    }
                }
                format!("{class}@0")
            }
        }
    }
    pub fn as_str(&self) -> Option<String> {
        match self {
            Value::Null => None,
            Value::Str(s) => Some(s.clone()),
            other => Some(other.to_java_string()),
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            Value::Object { fields, .. } => fields.iter().find_map(|(_, v)| v.as_bytes()),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct ClassDesc {
    name: String,
    flags: u8,
    fields: Vec<(u8, String)>,
    sup: Option<Box<ClassDesc>>,
}

#[derive(Clone)]
enum Handle {
    Desc(ClassDesc),
    Val(Value),
}

pub struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    handles: Vec<Handle>,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Result<Self> {
        if b.len() < 4 || b[0..2] != STREAM_MAGIC.to_be_bytes() {
            bail!("Java serialization akışı değil");
        }
        Ok(Reader { b, pos: 4, handles: Vec::new() })
    }
    fn u8(&mut self) -> Result<u8> {
        let v = *self.b.get(self.pos).ok_or_else(|| anyhow!("akış beklenmedik şekilde bitti"))?;
        self.pos += 1;
        Ok(v)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.b.len() {
            bail!("akış beklenmedik şekilde bitti");
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into()?))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into()?))
    }
    fn utf(&mut self) -> Result<String> {
        let n = self.u16()? as usize;
        decode_modified_utf8(self.take(n)?)
    }
    fn new_handle(&mut self, h: Handle) -> usize {
        self.handles.push(h);
        self.handles.len() - 1
    }
    fn get_handle(&mut self) -> Result<Handle> {
        let h = self.i32()? as u32;
        let idx = h.checked_sub(BASE_HANDLE).ok_or_else(|| anyhow!("geçersiz handle"))? as usize;
        self.handles.get(idx).cloned().ok_or_else(|| anyhow!("geçersiz handle {h:#x}"))
    }

    #[cfg(test)]
    pub fn at_end(&self) -> bool {
        self.pos >= self.b.len()
    }

    /// Reads the next top-level object.
    pub fn read(&mut self) -> Result<Value> {
        loop {
            let tc = *self.b.get(self.pos).ok_or_else(|| anyhow!("sunucu cevabında beklenen nesne yok"))?;
            match tc {
                TC_RESET => {
                    self.pos += 1;
                    self.handles.clear();
                }
                TC_BLOCKDATA => {
                    self.pos += 1;
                    let n = self.u8()? as usize;
                    self.take(n)?;
                }
                TC_BLOCKDATALONG => {
                    self.pos += 1;
                    let n = self.i32()? as usize;
                    self.take(n)?;
                }
                _ => return self.content(),
            }
        }
    }

    fn content(&mut self) -> Result<Value> {
        let tc = self.u8()?;
        match tc {
            TC_NULL => Ok(Value::Null),
            TC_REFERENCE => match self.get_handle()? {
                Handle::Val(v) => Ok(v),
                Handle::Desc(d) => Ok(Value::Class(d.name)),
            },
            TC_STRING => {
                let s = self.utf()?;
                self.new_handle(Handle::Val(Value::Str(s.clone())));
                Ok(Value::Str(s))
            }
            TC_LONGSTRING => {
                let n = self.i64()? as usize;
                let s = decode_modified_utf8(self.take(n)?)?;
                self.new_handle(Handle::Val(Value::Str(s.clone())));
                Ok(Value::Str(s))
            }
            TC_ARRAY => self.array(),
            TC_OBJECT => self.object(),
            TC_ENUM => {
                let desc = self.class_desc_any()?.ok_or_else(|| anyhow!("enum sınıfı yok"))?;
                let idx = self.new_handle(Handle::Val(Value::Null));
                let name = self.content()?.to_java_string();
                let v = Value::Enum { class: desc.name, name };
                self.handles[idx] = Handle::Val(v.clone());
                Ok(v)
            }
            TC_CLASS => {
                let desc = self.class_desc_any()?.ok_or_else(|| anyhow!("sınıf yok"))?;
                let v = Value::Class(desc.name);
                self.new_handle(Handle::Val(v.clone()));
                Ok(v)
            }
            TC_CLASSDESC | TC_PROXYCLASSDESC => {
                self.pos -= 1;
                let d = self.class_desc_any()?;
                Ok(Value::Class(d.map(|d| d.name).unwrap_or_default()))
            }
            TC_EXCEPTION => bail!("sunucu akışında istisna nesnesi var"),
            other => bail!("desteklenmeyen serileştirme etiketi {other:#04x}"),
        }
    }

    fn class_desc_any(&mut self) -> Result<Option<ClassDesc>> {
        let tc = self.u8()?;
        match tc {
            TC_NULL => Ok(None),
            TC_REFERENCE => match self.get_handle()? {
                Handle::Desc(d) => Ok(Some(d)),
                _ => bail!("handle bir sınıf tanımı değil"),
            },
            TC_CLASSDESC => {
                let name = self.utf()?;
                let _suid = self.i64()?;
                let idx = self.new_handle(Handle::Desc(ClassDesc { name: name.clone(), flags: 0, fields: vec![], sup: None }));
                let flags = self.u8()?;
                let n = self.u16()?;
                let mut fields = Vec::new();
                for _ in 0..n {
                    let code = self.u8()?;
                    let fname = self.utf()?;
                    if code == b'L' || code == b'[' {
                        self.content()?; // type string
                    }
                    fields.push((code, fname));
                }
                self.skip_annotation()?;
                let sup = self.class_desc_any()?.map(Box::new);
                let d = ClassDesc { name, flags, fields, sup };
                self.handles[idx] = Handle::Desc(d.clone());
                Ok(Some(d))
            }
            TC_PROXYCLASSDESC => {
                let idx = self.new_handle(Handle::Desc(ClassDesc { name: "$Proxy".into(), flags: 0, fields: vec![], sup: None }));
                let n = self.i32()?;
                for _ in 0..n {
                    self.utf()?;
                }
                self.skip_annotation()?;
                let sup = self.class_desc_any()?.map(Box::new);
                let d = ClassDesc { name: "$Proxy".into(), flags: SC_SERIALIZABLE, fields: vec![], sup };
                self.handles[idx] = Handle::Desc(d.clone());
                Ok(Some(d))
            }
            other => bail!("sınıf tanımı bekleniyordu, {other:#04x} geldi"),
        }
    }

    fn skip_annotation(&mut self) -> Result<()> {
        loop {
            match *self.b.get(self.pos).ok_or_else(|| anyhow!("akış bitti"))? {
                TC_ENDBLOCKDATA => {
                    self.pos += 1;
                    return Ok(());
                }
                TC_BLOCKDATA => {
                    self.pos += 1;
                    let n = self.u8()? as usize;
                    self.take(n)?;
                }
                TC_BLOCKDATALONG => {
                    self.pos += 1;
                    let n = self.i32()? as usize;
                    self.take(n)?;
                }
                _ => {
                    self.content()?;
                }
            }
        }
    }

    fn prim(&mut self, code: u8) -> Result<String> {
        Ok(match code {
            b'B' => (self.u8()? as i8).to_string(),
            b'C' => char::from_u32(self.u16()? as u32).unwrap_or('?').to_string(),
            b'D' => f64::from_bits(self.i64()? as u64).to_string(),
            b'F' => f32::from_bits(self.i32()? as u32).to_string(),
            b'I' => self.i32()?.to_string(),
            b'J' => self.i64()?.to_string(),
            b'S' => (self.u16()? as i16).to_string(),
            b'Z' => (self.u8()? != 0).to_string(),
            other => bail!("bilinmeyen alan tipi {}", other as char),
        })
    }

    fn array(&mut self) -> Result<Value> {
        let desc = self.class_desc_any()?.ok_or_else(|| anyhow!("dizi sınıfı yok"))?;
        let idx = self.new_handle(Handle::Val(Value::Null));
        let n = self.i32()?;
        if n < 0 {
            bail!("negatif dizi boyu");
        }
        let n = n as usize;
        let elem = desc.name.as_bytes().get(1).copied().unwrap_or(b'L');
        let v = if elem == b'B' {
            Value::Bytes(self.take(n)?.to_vec())
        } else {
            let mut items = Vec::with_capacity(n.min(4096));
            for _ in 0..n {
                if elem == b'L' || elem == b'[' {
                    items.push(self.content()?);
                } else {
                    items.push(Value::Prim(self.prim(elem)?));
                }
            }
            Value::Array { class: desc.name.clone(), items }
        };
        self.handles[idx] = Handle::Val(v.clone());
        Ok(v)
    }

    fn object(&mut self) -> Result<Value> {
        let desc = self.class_desc_any()?.ok_or_else(|| anyhow!("nesne sınıfı yok"))?;
        let idx = self.new_handle(Handle::Val(Value::Null));
        // superclass data first
        let mut chain = Vec::new();
        let mut cur = Some(desc.clone());
        while let Some(d) = cur {
            cur = d.sup.as_deref().cloned();
            chain.push(d);
        }
        chain.reverse();
        let mut fields = Vec::new();
        for d in &chain {
            if d.flags & SC_EXTERNALIZABLE != 0 {
                if d.flags & SC_BLOCK_DATA != 0 {
                    self.skip_annotation()?;
                } else {
                    bail!("eski protokol externalizable nesne okunamaz: {}", d.name);
                }
                continue;
            }
            for (code, name) in &d.fields {
                let v = if *code == b'L' || *code == b'[' { self.content()? } else { Value::Prim(self.prim(*code)?) };
                fields.push((name.clone(), v));
            }
            if d.flags & SC_WRITE_METHOD != 0 {
                self.skip_annotation()?;
            }
        }
        let v = Value::Object { class: desc.name.clone(), fields };
        self.handles[idx] = Handle::Val(v.clone());
        Ok(v)
    }
}

/// Reads up to `n` objects; missing trailing objects are an error.
pub fn read_n(body: &[u8], n: usize) -> Result<Vec<Value>> {
    let mut r = Reader::new(body)?;
    let mut out = Vec::new();
    for i in 0..n {
        out.push(r.read().with_context(|| format!("{}. nesne okunamadı", i + 1))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = write_stream(&[
            Out::Str("signed-login"),
            Out::ByteArray(b"abc"),
            holder("12:00"),
            holder("ş"),
            Out::ByteArray(&[1, 2]),
            Out::Holder(EYEKS_HOLDER, None),
            Out::Bytes(&[9, 9, 9]),
        ]);
        // The well-known JDK encoding of the string "signed-login"
        assert_eq!(&s[..6], &[0xAC, 0xED, 0, 5, TC_STRING, 0]);
        let mut r = Reader::new(&s).unwrap();
        assert_eq!(r.read().unwrap().to_java_string(), "signed-login");
        assert_eq!(r.read().unwrap().as_bytes().unwrap(), b"abc");
        assert_eq!(r.read().unwrap().to_java_string(), "12:00");
        assert_eq!(r.read().unwrap().to_java_string(), "ş");
        assert_eq!(r.read().unwrap().as_bytes().unwrap(), &[1, 2]);
        assert!(matches!(r.read().unwrap(), Value::Object { .. }));
        assert_eq!(r.read().unwrap().as_bytes().unwrap(), &[9, 9, 9]);
        assert!(r.at_end());
    }

    #[test]
    fn integer_tostring() {
        // new Integer(1) as written by the JDK
        let hexs = "aced0005737200116a6176612e6c616e672e496e746567657212e2a0a4f781873802000149000576616c7565787200106a6176612e6c616e672e4e756d62657286ac951d0b94e08b02000078700000000a";
        let b = hex::decode(hexs).unwrap();
        let v = read_n(&b, 1).unwrap();
        assert_eq!(v[0].to_java_string(), "10");
    }
}

#[cfg(test)]
mod java_tests {
    /// EFWS_RESP=<file written by a JDK ObjectOutputStream> cargo test java_stream -- --ignored
    #[test]
    #[ignore]
    fn java_stream() {
        let body = std::fs::read(std::env::var("EFWS_RESP").unwrap()).unwrap();
        let v = super::read_n(&body, 7).unwrap();
        let s: Vec<String> = v.iter().map(|x| x.to_java_string()).collect();
        assert_eq!(s[0], "Başarılı ğüş");
        assert_eq!(s[1], "42");
        assert_eq!(v[2].as_bytes().unwrap(), &[9u8, 8, 7][..]);
        assert_eq!(s[3], "tutucu");
        assert_eq!(s[4], "basvuru-tutucu");
        assert_eq!(s[5], "tekrar");
        assert_eq!(s[6], "Başarılı ğüş");
    }
}

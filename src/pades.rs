//! PAdES (ETSI.CAdES.detached) invisible signature, written as a full rewrite of the
//! PDF like the original helper does (spec section 8.3).

use crate::token::SignError;
use chrono::{Local, Utc};
use lopdf::{Dictionary, Document, Object, ObjectId, StringFormat};

const RESERVED: usize = 16384;

fn pdf_err(e: impl std::fmt::Display) -> SignError {
    SignError::Other(format!("PDF işlenemedi: {e}"))
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

fn pdf_date(t: chrono::DateTime<Local>) -> String {
    let off = t.format("%z").to_string(); // +0300
    format!("D:{}{}'{}'", t.format("%Y%m%d%H%M%S"), &off[..3], &off[3..])
}

fn existing_field_names(doc: &Document, fields: &[Object]) -> Vec<Vec<u8>> {
    fields
        .iter()
        .filter_map(|f| f.as_reference().ok())
        .filter_map(|r| doc.get_dictionary(r).ok())
        .filter_map(|d| d.get(b"T").ok().and_then(|t| t.as_str().ok()).map(|s| s.to_vec()))
        .collect()
}

fn add_to_array(doc: &mut Document, holder: ObjectId, key: &[u8], item: Object) -> Result<(), SignError> {
    let current = doc.get_dictionary(holder).map_err(pdf_err)?.get(key).ok().cloned();
    match current {
        Some(Object::Reference(r)) => {
            if let Ok(Object::Array(a)) = doc.get_object_mut(r) {
                a.push(item);
                return Ok(());
            }
            doc.get_dictionary_mut(holder).map_err(pdf_err)?.set(key, Object::Array(vec![item]));
        }
        Some(Object::Array(mut a)) => {
            a.push(item);
            doc.get_dictionary_mut(holder).map_err(pdf_err)?.set(key, Object::Array(a));
        }
        _ => doc.get_dictionary_mut(holder).map_err(pdf_err)?.set(key, Object::Array(vec![item])),
    }
    Ok(())
}

/// Signs a PDF with the selected signing pair.
pub fn sign_pdf(input: &[u8]) -> Result<Vec<u8>, SignError> {
    let mut doc = Document::load_mem(input).map_err(pdf_err)?;
    if doc.is_encrypted() {
        return Err(SignError::Other("şifreli PDF imzalanamaz".into()));
    }
    let first_page = *doc.get_pages().values().next().ok_or_else(|| pdf_err("sayfa yok"))?;
    let now_local = Local::now();
    let now_utc = now_local.with_timezone(&Utc);

    let mut sig = Dictionary::new();
    sig.set("Type", Object::Name(b"Sig".to_vec()));
    sig.set("Filter", Object::Name(b"Adobe.PPKLite".to_vec()));
    sig.set("SubFilter", Object::Name(b"ETSI.CAdES.detached".to_vec()));
    sig.set("M", Object::String(pdf_date(now_local).into_bytes(), StringFormat::Literal));
    sig.set(
        "ByteRange",
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(1111111111),
            Object::Integer(2222222222),
            Object::Integer(3333333333),
        ]),
    );
    sig.set("Contents", Object::String(vec![0u8; RESERVED], StringFormat::Hexadecimal));
    let sig_id = doc.add_object(Object::Dictionary(sig));

    // AcroForm (inline or referenced)
    let catalog_id = doc.trailer.get(b"Root").and_then(|r| r.as_reference()).map_err(pdf_err)?;
    let acro_ref = doc.get_dictionary(catalog_id).map_err(pdf_err)?.get(b"AcroForm").ok().cloned();
    let acro_id = match acro_ref {
        Some(Object::Reference(r)) => r,
        Some(Object::Dictionary(d)) => {
            let id = doc.add_object(Object::Dictionary(d));
            doc.get_dictionary_mut(catalog_id).map_err(pdf_err)?.set("AcroForm", Object::Reference(id));
            id
        }
        _ => {
            let mut d = Dictionary::new();
            d.set("Fields", Object::Array(vec![]));
            let id = doc.add_object(Object::Dictionary(d));
            doc.get_dictionary_mut(catalog_id).map_err(pdf_err)?.set("AcroForm", Object::Reference(id));
            id
        }
    };
    let fields: Vec<Object> = match doc.get_dictionary(acro_id).map_err(pdf_err)?.get(b"Fields") {
        Ok(Object::Array(a)) => a.clone(),
        Ok(Object::Reference(r)) => doc.get_object(*r).ok().and_then(|o| o.as_array().ok().cloned()).unwrap_or_default(),
        _ => vec![],
    };
    let names = existing_field_names(&doc, &fields);
    let name = (1..).map(|i| format!("Signature{i}")).find(|n| !names.contains(&n.as_bytes().to_vec())).unwrap();

    let mut field = Dictionary::new();
    field.set("FT", Object::Name(b"Sig".to_vec()));
    field.set("T", Object::String(name.into_bytes(), StringFormat::Literal));
    field.set("V", Object::Reference(sig_id));
    field.set("Type", Object::Name(b"Annot".to_vec()));
    field.set("Subtype", Object::Name(b"Widget".to_vec()));
    field.set("Rect", Object::Array(vec![0.into(), 0.into(), 0.into(), 0.into()]));
    field.set("F", Object::Integer(132));
    field.set("P", Object::Reference(first_page));
    let field_id = doc.add_object(Object::Dictionary(field));

    add_to_array(&mut doc, acro_id, b"Fields", Object::Reference(field_id))?;
    doc.get_dictionary_mut(acro_id).map_err(pdf_err)?.set("SigFlags", Object::Integer(3));
    add_to_array(&mut doc, first_page, b"Annots", Object::Reference(field_id))?;

    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(pdf_err)?;

    // locate the signature dictionary in the output
    let header = format!("{} {} obj", sig_id.0, sig_id.1);
    let mut obj_start = None;
    let mut from = 0;
    while let Some(p) = find(&out, header.as_bytes(), from) {
        if p == 0 || out[p - 1] == b'\n' || out[p - 1] == b'\r' {
            obj_start = Some(p);
            break;
        }
        from = p + 1;
    }
    let obj_start = obj_start.ok_or_else(|| pdf_err("imza sözlüğü bulunamadı"))?;
    let br = find(&out, b"1111111111", obj_start).ok_or_else(|| pdf_err("ByteRange yer tutucusu yok"))?;
    let lt = find(&out, b"/Contents", obj_start).and_then(|p| find(&out, b"<", p)).ok_or_else(|| pdf_err("Contents yok"))?;
    let gt = lt + 1 + RESERVED * 2;
    if out.get(gt) != Some(&b'>') {
        return Err(pdf_err("Contents yer tutucusu beklenen biçimde değil"));
    }
    let (a, b) = (lt, gt + 1);
    let c = out.len() - b;
    for (ph, v) in [(b"1111111111", a), (b"2222222222", b), (b"3333333333", c)] {
        let p = find(&out, ph, br.saturating_sub(2)).ok_or_else(|| pdf_err("ByteRange"))?;
        let s = format!("{v:<10}");
        out[p..p + 10].copy_from_slice(s.as_bytes());
    }
    let mut signed_bytes = Vec::with_capacity(out.len() - (b - a));
    signed_bytes.extend_from_slice(&out[..a]);
    signed_bytes.extend_from_slice(&out[b..]);
    let cms = crate::cms::pades_detached(&signed_bytes, now_utc)?;
    if cms.len() > RESERVED {
        return Err(SignError::Other(format!("Ayrılan imza alanı yetersiz: {} > {RESERVED}", cms.len())));
    }
    let hexs = hex::encode_upper(&cms);
    out[a + 1..a + 1 + hexs.len()].copy_from_slice(hexs.as_bytes());
    Ok(out)
}

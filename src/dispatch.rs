//! WebSocket message handling (spec sections 4–5).

use crate::jser::{self, Out, Value as JVal, basvuru, holder};
use crate::net::NetError;
use crate::orgjson::{self, get_string};
use crate::token::{self, LoginError, SignError};
use crate::urlcheck;
use base64::Engine;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};

const HATA_IMZA: &str = "hataDialog('İmza atılması sırasında hata oluştu. İnternet bağlantı ayarlarınızı kontrol ediniz.')";
const HATA_METIN: &str = "hataDialog('İmzalamak istediğiniz sisteme giriş metni ile beklenen giriş metni farklı olduğu için işleminize devam edilmeyecek.<br/><br/>Bu durum işletim sisteminizin yada web tarayıcınızın UTF-8 kodlaması yapamamasından kaynaklanıyor olabilir. Sisteme giriş işlemini farklı bir bilgisayardan yada farklı bir web tarayıcıdan yeniden denemenizi tavsiye ederiz.')";

/// Per-connection state (5.0).
#[derive(Default)]
pub struct Conn {
    giris_metni: Option<String>,
    oturum_kodu: Option<String>,
    saat: Option<String>,
    imzali_veri: Option<Vec<u8>>,
    params: HashMap<String, String>,
}

/// JS-escape used inside single-quoted snippets.
pub fn js_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'").replace(['\r', '\n'], " ")
}

/// Escape for values placed in double-quoted JS string literals.
fn js_dq(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\r', "\\r").replace('\n', "\\n")
}

fn clean(s: &str) -> String {
    s.replace('\'', "").replace('"', "\\\"").replace(['\n', '\r'], " ")
}

fn hata_dialog(m: &str) -> String {
    format!("hataDialog('{m}')")
}

fn hata_goster(m: &str) -> String {
    format!("hataGoster('{}')", js_esc(m))
}

fn post(url: &str, objs: &[Out]) -> Result<Vec<u8>, NetError> {
    crate::net::post_serialized(url, &jser::write_stream(objs))
}

impl Conn {
    pub fn handle(&mut self, text: &str, send: &mut dyn FnMut(String)) {
        let Ok(Value::Object(m)) = serde_json::from_str::<Value>(text) else {
            log::warn!("JSON olmayan mesaj yok sayıldı");
            return;
        };
        let Some(method) = get_string(&m, "method") else { return };
        log::info!("istek: {method}");
        let g = |k: &str| get_string(&m, k);
        let reply: Option<String> = match method.as_str() {
            "signWsct" => Some("signWsctLoaded();".into()),
            "jsOturumKoduAl" => Some(self.oturum_kodu_al(g("serverBase"), g("pathEx"))),
            "jsKartaGiris" => Some(karta_giris(&g("anahtarTip").unwrap_or_default(), g("dll"), &g("sif").unwrap_or_default())),
            "jsKartGecerliMi" => g("etiket").map(|e| kart_gecerli_mi(&e)),
            "jsGirisMetniImzala" => match (g("metin"), g("saat"), g("oturumKod"), g("etiket")) {
                (Some(m1), Some(s), Some(o), Some(e)) => Some(self.giris_metni_imzala(&m1, &s, &o, &e)),
                _ => None,
            },
            "jsImzaliGiris" => match (g("metin"), g("saat"), g("oturumKod")) {
                (Some(m1), Some(s), Some(o)) => Some(self.imzali_giris(&m1, &s, &o, g("serverBase"), g("pathEx"))),
                _ => None,
            },
            "jsGirisMetniAssosImzala" => match (g("metin"), g("etiket")) {
                (Some(m1), Some(e)) => Some(match crate::cms::cades_attached(Some(&e), m1.as_bytes()) {
                    Ok(cms) => format!("applet_imzaAtildi('{}')", base64::engine::general_purpose::STANDARD.encode(cms)),
                    Err(err) => {
                        log::error!("imza: {err}");
                        HATA_IMZA.into()
                    }
                }),
                _ => None,
            },
            "setParameterFinished" | "setParameterFinishedPdf" => {
                for (k, v) in &m {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        Value::Null => continue,
                        other => orgjson::to_string(other),
                    };
                    self.params.insert(k.clone(), s);
                }
                let pdf = method == "setParameterFinishedPdf" || self.params.get("docType").map(String::as_str) == Some("3");
                self.batch(pdf, send);
                None
            }
            "jsVeriImzala" => Some(veri_imzala(&m)),
            "faturaItirazTalepKaydet"
            | "faturaItirazTalepListele"
            | "faturaItirazTalepReddet"
            | "faturaItirazTalepSil"
            | "faturaItirazTalepKabulEt"
            | "faturaIptalTalepKaydet"
            | "faturaIptalTalepListele"
            | "faturaIptalFaturaIptalEt"
            | "faturaIptalTalepReddet"
            | "faturaIptalTalepSil" => iptal_itiraz(&method, &m),
            "basvuruPdfGonder" | "basvuruBisPdfGonder" => Some(basvuru_gonder(&m)),
            other => {
                log::warn!("bilinmeyen metod yok sayıldı: {other}");
                None
            }
        };
        if let Some(r) = reply {
            send(r);
        }
    }

    // ------------------------------------------------------------ login

    fn oturum_kodu_al(&mut self, base: Option<String>, path_ex: Option<String>) -> String {
        let fail = "hataDialog('Oturum kodu alınamadı.<br/><br/>Lütfen bir süre sonra tekrar deneyiniz.')".to_string();
        let url = match urlcheck::target(base.as_deref(), path_ex.as_deref()) {
            Ok(u) => u,
            Err(e) => {
                log::error!("oturum kodu: {e}");
                return fail;
            }
        };
        let body = match post(&url, &[Out::Str("oturumkodu-al")]) {
            Ok(b) => b,
            Err(e) => {
                log::error!("oturum kodu: {e}");
                return fail;
            }
        };
        let r = (|| -> anyhow::Result<String> {
            let mut rd = jser::Reader::new(&body)?;
            let status = rd.read()?.as_str();
            Ok(match status.as_deref() {
                None | Some("HATA") => rd.read()?.to_java_string(),
                Some("OTURUMKODU") => {
                    let g = rd.read()?.to_java_string();
                    let o = rd.read()?.to_java_string();
                    let s = rd.read()?.to_java_string();
                    let reply = format!("applet_oturumkoduAlindi(\"{}\",\"{}\",\"{}\");", js_dq(&g), js_dq(&o), js_dq(&s));
                    self.giris_metni = Some(g);
                    self.oturum_kodu = Some(o);
                    self.saat = Some(s);
                    reply
                }
                Some(_) => "hataDialog('Sunucu ile iletişimde protokol sorunu oluştu.<br/><br/>Sayfayı yeniden yükleyip tekrar deneyiniz.')".into(),
            })
        })();
        r.unwrap_or_else(|e| {
            log::error!("oturum kodu cevabı: {e:#}");
            fail
        })
    }

    fn challenge_ok(&self, metin: &str, saat: &str, oturum: &str) -> bool {
        self.giris_metni.as_deref() == Some(metin) && self.oturum_kodu.as_deref() == Some(oturum) && self.saat.as_deref() == Some(saat)
    }

    fn giris_metni_imzala(&mut self, metin: &str, saat: &str, oturum: &str, etiket: &str) -> String {
        if !self.challenge_ok(metin, saat, oturum) {
            return HATA_METIN.into();
        }
        let data = format!("{metin}\n{saat}\n{oturum}");
        match crate::cms::cades_attached(Some(etiket), data.as_bytes()) {
            Ok(cms) => {
                self.imzali_veri = Some(cms);
                "applet_imzaAtildi()".into()
            }
            Err(e) => {
                log::error!("giriş imzası: {e}");
                HATA_IMZA.into()
            }
        }
    }

    fn imzali_giris(&mut self, metin: &str, saat: &str, oturum: &str, base: Option<String>, path_ex: Option<String>) -> String {
        if !self.challenge_ok(metin, saat, oturum) {
            return HATA_METIN.into();
        }
        let comm = "hataDialog('Sunucu ile iletişim sırasında hata oluştu, lütfen bir süre sonra tekrar deneyiniz.')".to_string();
        let Some(cms) = self.imzali_veri.clone() else {
            log::error!("imzalı giriş: önce jsGirisMetniImzala çağrılmalı");
            return comm;
        };
        let url = match urlcheck::target(base.as_deref(), path_ex.as_deref()) {
            Ok(u) => u,
            Err(e) => {
                log::error!("imzalı giriş: {e}");
                return comm;
            }
        };
        let body = match post(
            &url,
            &[Out::Str("signed-login"), Out::ByteArray(metin.as_bytes()), holder(saat), holder(oturum), Out::ByteArray(&cms)],
        ) {
            Ok(b) => b,
            Err(NetError::NotFound) => return "hataDialog('Sunucu\\'ya erişilemedi. Lütfen bir süre sonra tekrar deneyiniz.')".into(),
            Err(e) => {
                log::error!("imzalı giriş: {e}");
                return comm;
            }
        };
        let r = (|| -> anyhow::Result<String> {
            let mut rd = jser::Reader::new(&body)?;
            let status = rd.read()?.as_str();
            Ok(match status.as_deref() {
                None | Some("HATA") => hata_dialog(&rd.read()?.to_java_string()),
                Some("TOKEN") => {
                    let t = rd.read()?.to_java_string();
                    let enc: String = form_urlencoded::byte_serialize(t.as_bytes()).collect();
                    format!("applet_girisOnaylandi('{enc}')")
                }
                Some(_) => "hataDialog('Sunucu ile iletişimde problem var')".into(),
            })
        })();
        r.unwrap_or_else(|e| {
            log::error!("imzalı giriş cevabı: {e:#}");
            comm
        })
    }

    // ------------------------------------------------------------ batch signing

    fn batch(&mut self, pdf: bool, send: &mut dyn FnMut(String)) {
        let p = self.params.clone();
        let kind = if pdf { "PDF" } else { "XML" };
        let url = match urlcheck::target(p.get("serverBase").map(String::as_str), Some("esign")) {
            Ok(u) => u,
            Err(e) => {
                send(hata_goster(&e));
                return;
            }
        };
        let kullanici = p.get("kullaniciId").cloned().unwrap_or_default();
        let doc_type = p.get("docType").cloned();
        let count: usize = p.get("xmlCount").and_then(|c| c.trim().parse().ok()).unwrap_or(0);
        let mut descs = Vec::new();
        for i in 0..count {
            let d = p.get(&format!("xmlData{i}")).cloned().unwrap_or_default();
            let f: Vec<String> = d.split('&').map(str::to_string).collect();
            descs.push((f.get(1).cloned().unwrap_or_default(), f.get(2).cloned().unwrap_or_default()));
        }

        // 1. download
        let mut docs: Vec<Vec<u8>> = Vec::new();
        let mut result = if pdf { "pdfAlindi();" } else { "xmlAlindi();" }.to_string();
        for (f1, f2) in &descs {
            let cmd = if pdf { "pdfGetir" } else { "xmlGetir" };
            let objs = [holder(f1), holder(cmd), holder(&kullanici), holder(f2), Out::Holder(jser::EYEKS_HOLDER, doc_type.as_deref())];
            let body = match post(&url, &objs) {
                Ok(b) => b,
                Err(e) => {
                    log::error!("belge indirilemedi: {e}");
                    result = hata_goster("Sunucuya erişim sağlanamadı.");
                    break;
                }
            };
            let parsed = (|| -> anyhow::Result<Result<Vec<u8>, String>> {
                let mut rd = jser::Reader::new(&body)?;
                let s = rd.read()?.to_java_string();
                let second = rd.read()?;
                if s != "1" {
                    return Ok(Err(second.to_java_string()));
                }
                let bytes = second.as_bytes().ok_or_else(|| anyhow::anyhow!("byte[] bekleniyordu"))?.to_vec();
                Ok(Ok(if pdf { bytes } else { first_zip_entry(&bytes)? }))
            })();
            match parsed {
                Ok(Ok(d)) => docs.push(d),
                Ok(Err(js)) => {
                    result = js;
                    break;
                }
                Err(e) => {
                    log::error!("sunucu cevabı: {e:#}");
                    result = hata_goster("Sunucudan dosya alınamadı.");
                    break;
                }
            }
        }
        let ok_text = if pdf { "pdfAlindi();" } else { "xmlAlindi();" };
        let downloaded_ok = result == ok_text;
        send(result);
        if !downloaded_ok {
            return;
        }
        if docs.is_empty() {
            send(hata_goster(&format!("İmzalanacak {kind} bulunamadı.")));
            return;
        }

        // 2. signing pair
        if !token::has_selection() && !crate::ui::request_card_selection("Toplu belge imzalama") {
            send(hata_goster("İmzalama işlemi durduruldu!"));
            return;
        }
        if docs.len() < count {
            send(hata_goster(&format!(
                "İmzalanacak {kind} dosyalarının tamamı alınamadı. Beklenen:{count}, alınan:{}",
                docs.len()
            )));
            return;
        }

        // 3. sign + upload
        let mut all_ok = true;
        for (doc, (f1, f2)) in docs.iter().zip(&descs) {
            let signed = if pdf { crate::pades::sign_pdf(doc) } else { crate::xades::sign_ubl(doc) };
            let signed = match signed {
                Ok(s) => s,
                Err(SignError::Removed) => {
                    send(hata_goster(&SignError::Removed.to_string()));
                    return;
                }
                Err(SignError::NoPair) => {
                    send(hata_goster(&SignError::NoPair.to_string()));
                    return;
                }
                Err(e) => {
                    log::error!("imza: {e}");
                    send(hata_goster("Dosya onaylama işlemi sırasında bir hata oluştu."));
                    return;
                }
            };
            let payload = if pdf {
                signed
            } else {
                match zip_one(f2, &signed) {
                    Ok(z) => z,
                    Err(e) => {
                        log::error!("zip: {e:#}");
                        send(hata_goster("Dosya onaylama işlemi sırasında bir hata oluştu."));
                        return;
                    }
                }
            };
            let cmd = if pdf { "pdfKaydet" } else { "xmlKaydet" };
            let objs = [
                holder(f1),
                holder(cmd),
                holder(&kullanici),
                holder(f2),
                Out::Holder(jser::EYEKS_HOLDER, doc_type.as_deref()),
                Out::Bytes(&payload),
            ];
            let body = match post(&url, &objs) {
                Ok(b) => b,
                Err(e) => {
                    log::error!("yükleme: {e}");
                    send(hata_goster("Dosya onaylama sonrasında sunucuya erişim sağlanamadı."));
                    return;
                }
            };
            match jser::read_n(&body, 1) {
                Ok(v) => {
                    let r = v[0].to_java_string();
                    if r != "1" {
                        log::warn!("belge doğrulanamadı ({f2}): {r}");
                        all_ok = false;
                    }
                }
                Err(e) => {
                    log::error!("yükleme cevabı: {e:#}");
                    send(hata_goster("Dosya onaylama sonrasında sunucu cevabı alınamadı."));
                    return;
                }
            }
        }
        send(if all_ok { "islemBasarili();".into() } else { hata_goster("Dosya doğrulanamadı.") });
    }
}

fn first_zip_entry(b: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(b))?;
    let mut f = z.by_index(0)?;
    let mut out = Vec::new();
    f.read_to_end(&mut out)?;
    Ok(out)
}

fn zip_one(name: &str, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).compression_level(Some(9));
    w.start_file(name, opts)?;
    w.write_all(data)?;
    Ok(w.finish()?.into_inner())
}

// ------------------------------------------------------------ card

fn karta_giris(tip: &str, dll: Option<String>, pin: &str) -> String {
    match token::login(tip, dll.as_deref(), pin, true) {
        Ok(list) => {
            let items: Vec<String> = list
                .iter()
                .map(|c| {
                    format!(
                        "{{alias:'{}',cert:{{id:'{}',cn:'{}',issuer:'{}',start:'{}',finish:'{}',userId:'{}',usage:'{}'}}}}",
                        clean(&c.alias),
                        clean(&c.cert.serial_decimal()),
                        clean(&c.cert.cn()),
                        clean(&c.cert.issuer_attr(crate::certs::OID_CN).unwrap_or_default()),
                        clean(&crate::certs::fmt_local(c.cert.not_before)),
                        clean(&crate::certs::fmt_local(c.cert.not_after)),
                        clean(&c.cert.subject_attr(crate::certs::OID_SERIAL).unwrap_or_default()),
                        clean(&c.cert.usage_text()),
                    )
                })
                .collect();
            format!("applet_showCertificates(\"[{}]\");", items.join(","))
        }
        Err(e) => {
            log::error!("kart girişi: {e}");
            match e {
                LoginError::DriverNotFound => hata_dialog("Kullandığınız akıllı kart donanımı için sisteminizde sürücü dosyası bulunamadı.<br/><br/>Lütfen doğru akıllı kart işlemcisini seçtiğinizden ve akıllı kart donanım sürücülerini yüklediğinizden emin olunuz."),
                LoginError::WrongArch(_) => hata_dialog(&format!(
                    "Akıllı kart sürücüsü bu programın işlemci mimarisiyle ({}) uyumlu değil.<br/><br/>Sürücünüzün mimarisine uygun efatura-ws sürümünü (ör. x64) kullanınız.",
                    std::env::consts::ARCH
                )),
                LoginError::Access(_) => hata_dialog("Akıllı kartınızdaki sertifikalara erişilemedi.<br/><br/>Lütfen şifrenizi doğru girdiğinizden emin olunuz.<br/><br/>NOT: Şifrenizi birçok kez hatalı girmeniz akıllı kart donanımınızın kilitlenmesine neden olabilir."),
                LoginError::NoCertificates => hata_dialog("Akıllı kartınızda sayısal imza kullanım amaçlı sertifika bulunamadı.<br/><br/>Sayısal imza atabilmeniz için size ait bir sertifika almanız gerekmektedir."),
                LoginError::Other(_) => hata_dialog("Akıllı kartınıza giriş yapılamadı.<br/><br/>Kartınızı bilgisayarınıza bağladığınızdan, kartınızın sürücülerini yüklediğinizden ve kartınızı bilgisayarınızda kullanabilmek için gerekli yetkilere sahip olduğunuzdan emin olunuz."),
            }
        }
    }
}

fn kart_gecerli_mi(etiket: &str) -> String {
    let ok = token::select(etiket)
        && match token::selected_cert() {
            Some(c) => match crate::certs::valid_for_signing(&c) {
                Ok(()) => true,
                Err(e) => {
                    log::warn!("sertifika geçersiz: {e}");
                    false
                }
            },
            None => false,
        };
    format!("applet_kartKontrolEdildi(\"{ok}\");")
}

// ------------------------------------------------------------ veri imzala / iptal-itiraz

fn veri_imzala(m: &Map<String, Value>) -> String {
    let fail = "applet_veriImzalandi('Hata oluştu');".to_string();
    let g = |k: &str| get_string(m, k);
    let (Some(etiket), Some(no), Some(tutar)) = (g("etiket"), g("faturaNo"), g("odenecekTutar")) else { return fail };
    let r = (|| -> anyhow::Result<String> {
        let cms = crate::cms::cades_attached(Some(&etiket), format!("{no}\n{tutar}").as_bytes())?;
        let url = urlcheck::target(g("serverBase").as_deref(), Some("esign")).map_err(anyhow::Error::msg)?;
        let body = post(&url, &[basvuru("YOLCUBERABER_FATURA_IPTAL"), Out::Bytes(&cms)])?;
        Ok(format!("applet_veriImzalandi('{}')", jser::read_n(&body, 1)?[0].to_java_string()))
    })();
    r.unwrap_or_else(|e| {
        log::error!("veri imzala: {e:#}");
        fail
    })
}

fn yyyymmdd(days_back: i64) -> String {
    (chrono::Local::now() - chrono::Duration::days(days_back)).format("%Y%m%d").to_string()
}

fn ettn_text(m: &Map<String, Value>) -> Option<String> {
    match m.get("ettn")? {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(orgjson::to_string(other)),
    }
}

fn iptal_itiraz(method: &str, m: &Map<String, Value>) -> Option<String> {
    let g = |k: &str| get_string(m, k);
    let req = |k: &str| g(k);
    let (command, error, text): (&str, &str, Option<String>) = match method {
        "faturaItirazTalepKaydet" => (
            "FATURA_ITIRAZ_TALEP_KAYDET",
            "hataDialog('Fatura İtiraz Talebi Kaydedilemedi !');",
            (|| {
                Some(
                    [req("faturaNo")?, req("odenecekTutar")?, req("aliciSatici")?, req("belgeNo")?, req("belgeTarihi")?, req("itirazYontemi")?, req("saticiVknTckn")?]
                        .join("\n"),
                )
            })(),
        ),
        "faturaIptalTalepKaydet" => (
            "FATURA_IPTAL_TALEP_KAYDET",
            "hataDialog('Fatura İptal Talebi Kaydedilemedi !');",
            (|| Some([req("faturaNo")?, req("odenecekTutar")?, req("aliciSatici")?, req("saticiVknTckn")?].join("\n")))(),
        ),
        "faturaItirazTalepListele" | "faturaIptalTalepListele" => {
            let start = g("start").filter(|s| !s.is_empty()).unwrap_or_else(|| format!("{}000000", yyyymmdd(10)));
            let end = g("end").filter(|s| !s.is_empty()).unwrap_or_else(|| format!("{}999999", yyyymmdd(0)));
            let (cmd, intro) = if method == "faturaItirazTalepListele" {
                ("FATURA_ITIRAZ_TALEP_LISTELE", "Adıma gelen fatura itiraz taleplerini ve oluşturduğum itiraz taleplerimi listelemek istiyorum")
            } else {
                ("FATURA_IPTAL_TALEP_LISTELE", "Adıma gelen fatura iptal taleplerini ve oluşturduğum iptal taleplerimi listelemek istiyorum")
            };
            (cmd, "hataDialog('Fatura talepleri listelenemedi !');", Some(format!("{intro}\n{start}\n{end}")))
        }
        "faturaItirazTalepReddet" => ("FATURA_ITIRAZ_TALEP_REDDET", "hataDialog('Seçilen talepler silenemedi. !');", ettn_text(m)),
        "faturaItirazTalepSil" => ("FATURA_ITIRAZ_TALEP_SIL", "hataDialog('Seçilen talepler silenemedi. !');", ettn_text(m)),
        "faturaItirazTalepKabulEt" => ("FATURA_ITIRAZ_TALEP_KABUL_ET", "hataDialog('Seçilen faturaların itirazı kabul edilemedi. !');", ettn_text(m)),
        "faturaIptalFaturaIptalEt" | "faturaIptalTalepReddet" | "faturaIptalTalepSil" => {
            let (cmd, err) = match method {
                "faturaIptalFaturaIptalEt" => ("FATURA_IPTAL_FATURAIPTAL", "hataDialog('Seçilen faturalar iptal edilemedi. !');"),
                "faturaIptalTalepReddet" => ("FATURA_IPTAL_TALEP_REDDET", "hataDialog('Seçilen talepler silenemedi. !');"),
                _ => ("FATURA_IPTAL_TALEPSIL", "hataDialog('Seçilen talepler silenemedi. !');"),
            };
            (cmd, err, (|| Some(format!("{}\n{}", ettn_text(m)?, req("aliciSatici")?)))())
        }
        _ => return None,
    };
    let (Some(etiket), Some(text)) = (g("etiket"), text) else {
        log::warn!("{method}: eksik alan");
        return Some(error.into());
    };
    let r = (|| -> anyhow::Result<String> {
        let cms = crate::cms::cades_attached(Some(&etiket), text.as_bytes())?;
        let url = urlcheck::target(g("serverBase").as_deref(), Some("dispatch")).map_err(anyhow::Error::msg)?;
        let body = post(&url, &[basvuru(command), Out::Bytes(&cms)])?;
        Ok(jser::read_n(&body, 1)?[0].to_java_string())
    })();
    Some(r.unwrap_or_else(|e| {
        log::error!("{method}: {e:#}");
        error.into()
    }))
}

// ------------------------------------------------------------ application forms

fn basvuru_gonder(m: &Map<String, Value>) -> String {
    let fail = |msg: &str| json!({"success": false, "msg": msg}).to_string();
    let mut b = match crate::forms::Basvuru::from_json(m) {
        Ok(b) => b,
        Err(e) => return fail(&e.to_string()),
    };
    let bis_pdf = if b.kind == crate::forms::Kind::Bis {
        match crate::ui::request_pdf_file() {
            Some(p) => Some(p),
            None => return fail("Dosya Seçilmedi !"),
        }
    } else {
        None
    };
    if !token::has_selection() && !crate::ui::request_card_selection("Başvuru formu imzalama") {
        return fail("İmzalama işlemi durduruldu");
    }
    let Some(cert) = token::selected_cert() else { return fail("İmzalama işlemi durduruldu") };
    let serial = cert.subject_attr(crate::certs::OID_SERIAL).unwrap_or_default();
    let vkn = b.vkn.clone().unwrap_or_default();
    let tckn = b.tckn.clone().unwrap_or_default();
    if serial.is_empty() || (serial != vkn && serial != tckn) {
        let form_id = if vkn.is_empty() { tckn } else { vkn };
        return fail(&format!(
            "İmzalama işlemi durduruldu. Girilen bilgiler mali mühür ile uyumlu değil! Mali mühürdeki VKN/TCKN:{serial} Formda girilen VKN/TCKN:{form_id}"
        ));
    }
    match crate::certs::full_validation(&cert) {
        crate::certs::Status::Valid => {}
        other => {
            log::warn!("sertifika doğrulaması: {other:?}");
            return fail("İmzalama işlemi durduruldu. Sertifika GEÇERSİZ");
        }
    }
    b.fill_from_cert(&cert.cn(), cert.not_after);
    let uuid = uuid::Uuid::new_v4().to_string();
    let pdf = match bis_pdf {
        Some(p) => p,
        None => match b.pdf(&uuid) {
            Ok(p) => p,
            Err(e) => return hata_dialog(&js_esc(&e.to_string())),
        },
    };
    let signed = match crate::pades::sign_pdf(&pdf) {
        Ok(s) => s,
        Err(e) => {
            log::error!("başvuru imzası: {e}");
            return hata_dialog(&js_esc(&e.to_string()));
        }
    };
    let url = match urlcheck::target(get_string(m, "serverBase").as_deref(), Some("esign")) {
        Ok(u) => u,
        Err(e) => return hata_dialog(&js_esc(&e)),
    };
    let fields = b.upload_fields(&uuid);
    let mut objs: Vec<Out> = fields.iter().map(|s| basvuru(s)).collect();
    objs.push(Out::Bytes(&signed));
    let body = match post(&url, &objs) {
        Ok(b) => b,
        Err(e) => {
            log::error!("başvuru gönderimi: {e}");
            return fail("Sunucu ile iletişim sırasında hata oluştu, lütfen bir süre sonra tekrar deneyiniz.");
        }
    };
    let r = (|| -> anyhow::Result<String> {
        if b.kind == crate::forms::Kind::EDefter {
            // spec is ambiguous (one object vs. "second object"): use the second if present
            let mut rd = jser::Reader::new(&body)?;
            let first = rd.read()?;
            let msg = rd.read().unwrap_or(first).to_java_string();
            return Ok(json!({"success": true, "msg": msg}).to_string());
        }
        let v = jser::read_n(&body, 2)?;
        let (code, text) = (v[0].to_java_string(), v[1].to_java_string());
        Ok(if code == "1" {
            json!({"success": true, "redirect": format!("/success.html?evrak={text}"), "evrakno": text, "msg": text}).to_string()
        } else {
            json!({"success": false, "msg": text}).to_string()
        })
    })();
    r.unwrap_or_else(|e| {
        log::error!("başvuru cevabı: {e:#}");
        fail("Sunucu cevabı okunamadı.")
    })
}

#[allow(dead_code)]
fn _jval(_: JVal) {}

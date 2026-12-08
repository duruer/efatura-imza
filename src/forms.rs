//! Application forms ("başvuru"): request JSON → model, model JSON, generated PDFs and
//! the upload object sequence (spec section 5.14, 6.4, Appendix A).

use crate::orgjson::{self, get_string};
use crate::pdfgen::{Align, Cell, Pdf, TEXT_W, cell, font, header};
use anyhow::{Result, anyhow, bail};
use chrono::{Datelike, Local, NaiveDate};
use serde_json::{Map, Value};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    EFatura,
    Entegrasyon,
    Bis,
    EDefter,
    Okc,
    EaPortal,
}

#[derive(Clone, Debug)]
pub struct Kisi {
    pub ad: String,
    pub soyad: String,
    pub eposta: String,
    pub telefon: String,
}

#[derive(Debug)]
pub struct Basvuru {
    pub kind: Kind,
    pub vkn: Option<String>,
    pub tckn: Option<String>,
    pub unvan: String,
    pub ad: String,
    pub soyad: String,
    pub system: String,
    pub basvuru_tipi: i64,
    pub kisi_json: String,
    pub kisiler: Vec<Kisi>,
    /// other model fields by model field name
    pub f: HashMap<&'static str, String>,
}

fn req(m: &Map<String, Value>, k: &str) -> Result<String> {
    get_string(m, k).ok_or_else(|| anyhow!("Başvuru isteğinde '{k}' alanı eksik."))
}

fn parse_kisiler(raw: &str) -> Result<Vec<Kisi>> {
    let v: Value = serde_json::from_str(raw).map_err(|e| anyhow!("KISILER çözülemedi: {e}"))?;
    let arr = v.as_array().ok_or_else(|| anyhow!("KISILER bir dizi değil"))?;
    arr.iter()
        .map(|e| {
            let o = e.as_object().ok_or_else(|| anyhow!("KISILER öğesi nesne değil"))?;
            Ok(Kisi { ad: req(o, "ad")?, soyad: req(o, "soyad")?, eposta: req(o, "eposta")?, telefon: req(o, "telefon")? })
        })
        .collect()
}

impl Basvuru {
    pub fn from_json(m: &Map<String, Value>) -> Result<Basvuru> {
        let mut b = Basvuru {
            kind: Kind::EFatura,
            vkn: None,
            tckn: None,
            unvan: String::new(),
            ad: String::new(),
            soyad: String::new(),
            system: String::new(),
            basvuru_tipi: 0,
            kisi_json: String::new(),
            kisiler: vec![],
            f: HashMap::new(),
        };
        let map = |b: &mut Basvuru, pairs: &[(&str, &'static str)]| -> Result<()> {
            for (k, field) in pairs {
                b.f.insert(field, req(m, k)?);
            }
            Ok(())
        };
        if m.contains_key("B_TIP") {
            b.kind = Kind::EFatura;
            b.tckn = Some(req(m, "TCKN")?);
            map(
                &mut b,
                &[
                    ("K_MERKEZ", "kanuniMerkezi"),
                    ("WEB", "webSitesi"),
                    ("EPOSTA", "ePosta"),
                    ("FAX", "fax"),
                    ("TEL", "telNo"),
                    ("ADRES", "adres"),
                    ("S_TCKN", "sorumluTckn"),
                    ("S_AD", "sorumluAd"),
                    ("S_SOYAD", "sorumluSoyad"),
                    ("S_TEL", "sorumluCepTel"),
                    ("S_EPOSTA", "sorumluEPosta"),
                ],
            )?;
            b.basvuru_tipi = req(m, "B_TIP")?.trim().parse().map_err(|_| anyhow!("B_TIP sayı değil"))?;
        } else if m.contains_key("GB_WS") {
            b.kind = Kind::Entegrasyon;
            b.unvan = req(m, "UNVAN")?;
            map(
                &mut b,
                &[
                    ("GB_WS", "gbws"),
                    ("GB_S_IP", "gbSunucuIp"),
                    ("GB_I_IP", "gbIstemciIp"),
                    ("PK_WS", "pkWs"),
                    ("PK_S_IP", "pkSunucuIp"),
                    ("PK_I_IP", "pkIstemciIp"),
                ],
            )?;
            b.kisi_json = req(m, "KISILER")?;
            b.kisiler = parse_kisiler(&b.kisi_json)?;
        } else if m.contains_key("BIS_FILE") {
            b.kind = Kind::Bis;
            b.kisi_json = req(m, "KISILER")?;
            b.kisiler = parse_kisiler(&b.kisi_json)?;
        } else if m.contains_key("YAZILIM") {
            b.kind = Kind::EDefter;
            b.tckn = Some(req(m, "TCKN")?);
            map(
                &mut b,
                &[
                    ("UYG_BAS_TAR", "uygulamaBaslangicTarih"),
                    ("TIC_SICILNO", "ticaretSicilNo"),
                    ("TIC_SICIL_MEMUR", "ticaretSicilMemurlugu"),
                    ("K_MERKEZ", "kanuniMerkez"),
                    ("KURULUS_TARIH", "kurulusTarih"),
                    ("ADRES", "adresi"),
                    ("B_ODA", "bagliBulunduguOda"),
                    ("ODA_SICILNO", "odaSicilNo"),
                    ("M_TEL", "mukellefTelNo"),
                    ("FAX", "faxNo"),
                    ("M_EPOSTA", "mukellefEPosta"),
                    ("M_WEB", "webSite"),
                    ("IRT_AD", "irtibatAdi"),
                    ("IRT_SOYAD", "irtibatSoyadi"),
                    ("IRT_TEL", "irtibatTelNo"),
                    ("IRT_CEP", "irtibatCepNo"),
                    ("IRT_EPOSTA", "irtibatEPosta"),
                ],
            )?;
            let y = req(m, "YAZILIM")?;
            let mut parts: Vec<&str> = y.split("##").collect();
            while parts.last() == Some(&"") {
                parts.pop();
            }
            if parts.len() < 3 {
                bail!("YAZILIM alanı '<üretici>##<yazılım>##<sürüm>' biçiminde olmalı");
            }
            b.f.insert("yazilimUreticiAd", parts[0].into());
            b.f.insert("yazilimAd", parts[1].into());
            b.f.insert("versiyon_surum_no", parts[2].into());
            b.f.insert("eImzaGecerlilikTarih", String::new());
        } else if m.contains_key("OKC_FAALIYETTAR") {
            b.kind = Kind::Okc;
            b.unvan = req(m, "UNVAN")?;
            map(
                &mut b,
                &[
                    ("OKC_FAALIYETTAR", "faaliyetBasTar"),
                    ("ISTEL", "isTel"),
                    ("FAX", "fax"),
                    ("ADRES", "adres"),
                    ("EMAIL", "eposta"),
                    ("WEBADRES", "webadres"),
                    ("KMERKEZ", "kanuniMerkez"),
                    ("DONEM", "donem"),
                    ("STCKN", "sorumluTckn"),
                    ("SADSOYAD", "sorumluAdSoyad"),
                    ("SCEPTEL", "sorumluCepTel"),
                    ("SEMAIL", "sorumluEPosta"),
                ],
            )?;
        } else if m.contains_key("BELGETIP") {
            b.kind = Kind::EaPortal;
            map(
                &mut b,
                &[
                    ("SICILNO", "sicilNo"),
                    ("VD", "vd"),
                    ("ISTEL", "telefon"),
                    ("EMAIL", "eposta"),
                    ("KMERKEZ", "kmerkez"),
                    ("ILCE", "ilce"),
                    ("IL", "il"),
                    ("ULKE", "ulke"),
                    ("BELGETIP", "belgeTip"),
                    ("UYGZAMAN", "uygZaman"),
                ],
            )?;
            b.tckn = Some(req(m, "VKN")?);
        } else {
            bail!("Başvuru türü belirlenemedi.");
        }
        if let Some(v) = get_string(m, "VKN") {
            b.vkn = Some(v);
        }
        if let Some(t) = get_string(m, "TCKN") {
            b.tckn = Some(t);
        }
        b.system = get_string(m, "PLATFORM").unwrap_or_default();
        Ok(b)
    }

    pub fn fld(&self, k: &str) -> String {
        self.f.get(k).cloned().unwrap_or_default()
    }

    pub fn is_tuzel(&self) -> bool {
        self.vkn.as_deref().is_some_and(|v| !v.is_empty() && v.chars().count() != 11)
    }

    pub fn id(&self) -> String {
        if self.is_tuzel() { self.vkn.clone() } else { self.tckn.clone() }.unwrap_or_default()
    }

    pub fn name(&self) -> String {
        if self.is_tuzel() { self.unvan.clone() } else { format!("{} {}", self.ad, self.soyad) }
    }

    /// Fill identity fields from the signing certificate's CN (step 6).
    pub fn fill_from_cert(&mut self, cn: &str, not_after: chrono::DateTime<chrono::Utc>) {
        let cn = cn.split(',').next().unwrap_or("").to_string();
        if self.is_tuzel() {
            self.unvan = cn;
        } else if let Some(i) = cn.rfind(' ') {
            self.ad = cn[..i].to_string();
            self.soyad = cn[i + 1..].to_string();
        } else {
            self.ad = cn;
            self.soyad = String::new();
        }
        if self.kind == Kind::EDefter {
            self.f.insert("eImzaGecerlilikTarih", not_after.with_timezone(&Local).format("%m/%d/%Y").to_string());
        }
    }

    pub fn to_json(&self) -> Option<String> {
        let mut o = Map::new();
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                o.insert(k.to_string(), Value::String(v));
            }
        };
        let base = |put: &mut dyn FnMut(&str, Option<String>)| {
            put("vkn", self.vkn.clone());
            put("unvan", Some(self.unvan.clone()));
            put("tckn", self.tckn.clone());
            put("ad", Some(self.ad.clone()));
            put("soyad", Some(self.soyad.clone()));
        };
        let g = |k: &str| self.f.get(k).cloned();
        match self.kind {
            Kind::EFatura => {
                base(&mut put);
                for (k, f) in [
                    ("kanuniMerkezi", "kanuniMerkezi"),
                    ("wadres", "webSitesi"),
                    ("eposta", "ePosta"),
                    ("fax", "fax"),
                    ("adres", "adres"),
                    ("telNo", "telNo"),
                    ("sorumluTckn", "sorumluTckn"),
                    ("sorumluAd", "sorumluAd"),
                    ("sorumluSoyad", "sorumluSoyad"),
                    ("sorumluEPosta", "sorumluEPosta"),
                    ("sorumluCepTel", "sorumluCepTel"),
                ] {
                    put(k, g(f));
                }
                o.insert("basvuruTipi".into(), Value::from(self.basvuru_tipi));
                o.insert("system".into(), Value::String(self.system.clone()));
            }
            Kind::Entegrasyon | Kind::Bis => {
                put("unvan", Some(self.unvan.clone()));
                put("vkn", self.vkn.clone());
                if self.kind == Kind::Entegrasyon {
                    for k in ["gbws", "gbSunucuIp", "gbIstemciIp", "pkWs", "pkSunucuIp", "pkIstemciIp"] {
                        put(k, g(k));
                    }
                }
            }
            Kind::EDefter => return None,
            Kind::Okc => {
                base(&mut put);
                for k in ["faaliyetBasTar", "isTel", "fax", "adres", "eposta", "webadres"] {
                    put(k, g(k));
                }
                put("kanuniMerkezi", g("kanuniMerkez"));
                for k in ["donem", "sorumluTckn", "sorumluAdSoyad", "sorumluEPosta", "sorumluCepTel"] {
                    put(k, g(k));
                }
                put("system", Some(self.system.clone()));
            }
            Kind::EaPortal => {
                base(&mut put);
                for k in ["sicilNo", "vd", "telefon", "eposta", "kmerkez", "ilce", "il", "ulke", "belgeTip", "uygZaman"] {
                    put(k, g(k));
                }
                put("system", Some(self.system.clone()));
            }
        }
        Some(orgjson::to_string(&Value::Object(o)))
    }

    /// Objects to POST after the command, all wrapped in basvuru.ObjectHolder (6.4).
    pub fn upload_fields(&self, uuid: &str) -> Vec<String> {
        let json = self.to_json().unwrap_or_else(|| "null".into());
        match self.kind {
            Kind::EDefter => {
                let mut v = vec!["EDEFTER_KAYDET".to_string()];
                v.push(self.vkn.clone().unwrap_or_default());
                v.push(self.unvan.clone());
                v.push(self.tckn.clone().unwrap_or_default());
                v.push(self.ad.clone());
                v.push(self.soyad.clone());
                for k in [
                    "eImzaGecerlilikTarih",
                    "uygulamaBaslangicTarih",
                    "yazilimUreticiAd",
                    "yazilimAd",
                    "versiyon_surum_no",
                    "ticaretSicilNo",
                    "ticaretSicilMemurlugu",
                    "kanuniMerkez",
                    "kurulusTarih",
                    "ticaretSicilNo",
                    "adresi",
                    "bagliBulunduguOda",
                    "odaSicilNo",
                    "mukellefTelNo",
                    "faxNo",
                    "mukellefEPosta",
                    "webSite",
                    "irtibatAdi",
                    "irtibatSoyadi",
                    "irtibatTelNo",
                    "irtibatCepNo",
                    "irtibatEPosta",
                ] {
                    v.push(self.fld(k));
                }
                v
            }
            Kind::Bis => vec!["BIS_KAYDET".into(), self.id(), self.kisi_json.clone(), self.name()],
            Kind::Entegrasyon => vec!["BASVURU_KAYDET".into(), self.id(), json, self.kisi_json.clone(), self.name()],
            Kind::EFatura | Kind::Okc | Kind::EaPortal => vec!["BASVURU_KAYDET".into(), self.id(), json, uuid.to_string(), self.name()],
        }
    }

    // ------------------------------------------------------------ PDFs

    pub fn pdf(&self, uuid: &str) -> Result<Vec<u8>> {
        Ok(match self.kind {
            Kind::EFatura => self.pdf_efatura(uuid),
            Kind::Entegrasyon => self.pdf_entegrasyon(),
            Kind::EDefter => self.pdf_edefter(),
            Kind::Okc => self.pdf_okc(uuid)?,
            Kind::EaPortal => self.pdf_eaportal(uuid)?,
            Kind::Bis => bail!("BİS başvurusu için PDF üretilmez"),
        })
    }

    fn pdf_efatura(&self, uuid: &str) -> Vec<u8> {
        let (n, b) = (font(false, 12.0), font(true, 12.0));
        let mut p = Pdf::new(GIB);
        tarih_sayi(&mut p, uuid);
        p.empty_line();
        p.para("e-Fatura Uygulaması Başvuru Formu ve Taahhütnamesi", b, Align::Center);
        p.para(GIB, n, Align::Center);
        p.para(DAIRE, n, Align::Center);
        p.empty_line();
        p.para("e-Fatura Uygulamasından yararlanmak istiyorum. Talebimin değerlendirilmesi ve gerekli işlemlerin yapılarak kullanıcı hesabımın oluşturulması hususunda gereğini arz ederim. ", n, Align::Left);
        p.empty_line();
        let tuzel = self.vkn.as_deref().is_some_and(|v| !v.is_empty());
        let mut rows: Vec<Vec<Cell>> = vec![vec![header("Mükellef Kimlik/Adres Bilgileri ", b, 2, false)]];
        let r = |l: &str, v: String| vec![cell(l, n), cell(v, n)];
        let year = Local::now().year();
        let tip = match self.basvuru_tipi {
            0 => Some("GİB Portal".to_string()),
            1 => Some("Entegrasyon".into()),
            2 => Some("Özel Entegratör".into()),
            3 => Some("Portal - Sadece İrsaliye".into()),
            55 => Some(format!("Portal 01.01.{}", year + 1)),
            56 => Some(format!("Portal 01.07.{year}")),
            _ => None,
        };
        if let Some(t) = tip {
            rows.push(r("Başvuru Tipi :", t));
        }
        if tuzel {
            rows.push(r("Vergi Kimlik Numarası :", self.vkn.clone().unwrap_or_default()));
            rows.push(r("Unvanı :", self.unvan.clone()));
            rows.push(r("Ticaret Sicil No :", String::new()));
            rows.push(r("Ticaret Sicil Memurluğu :", String::new()));
            rows.push(r("Kanuni Merkezi :", self.fld("kanuniMerkezi")));
            rows.push(r("Kuruluş Tarihi :", String::new()));
        } else {
            rows.push(r("T.C. Kimlik Numarası :", self.tckn.clone().unwrap_or_default()));
            rows.push(r("Ad Soyad :", format!("{} {}", self.ad, self.soyad)));
        }
        rows.push(r("Adresi :", self.fld("adres")));
        if tuzel {
            rows.push(r("Bağlı Bulunduğu Oda :", String::new()));
            rows.push(r("Oda Sicil No :", String::new()));
        }
        rows.push(r("Telefon Numarası :", self.fld("telNo")));
        if !self.fld("fax").is_empty() {
            rows.push(r("Fax Numarası :", self.fld("fax")));
        }
        rows.push(r("Elektronik Posta Adresi :", self.fld("ePosta")));
        if !self.fld("webSitesi").is_empty() {
            rows.push(r("Web Sitesi :", self.fld("webSitesi")));
        }
        if tuzel {
            rows.push(vec![header("Sertifika Sorumlusunun", b, 2, false)]);
            rows.push(r("T.C. Kimlik Numarası :", self.fld("sorumluTckn")));
            rows.push(r("Adı Soyadı :", format!("{} {}", self.fld("sorumluAd"), self.fld("sorumluSoyad"))));
            rows.push(r("Cep Telefonu :", self.fld("sorumluCepTel")));
            rows.push(r("Elektronik Posta Adresi :", self.fld("sorumluEPosta")));
        }
        p.table(&[1.0, 2.0], TEXT_W * 0.9, rows);
        p.empty_line();
        p.para("Tarafıma e-Fatura Uygulamasından yararlanma izninin verilmesi halinde;", n, Align::Left);
        p.numbered(&EFATURA_MADDELER, n, false);
        p.para("kabul ve taahhüt ediyorum.", n, Align::Left);
        p.finish()
    }

    fn pdf_entegrasyon(&self) -> Vec<u8> {
        let (n, b) = (font(false, 12.0), font(true, 12.0));
        let mut p = Pdf::new(GIB);
        p.para(&Local::now().format("%d/%m/%Y").to_string(), n, Align::Right);
        let env = match self.system.as_str() {
            "PROD" => "CANLI",
            "TEST" => "TEST",
            _ => "GELİŞTİRME",
        };
        p.para(&format!("E-Fatura Entegrasyon {env} Tanım Formu"), b, Align::Center);
        p.empty_line();
        let r = |l: &str, v: String| vec![cell(l, n), cell(v, n)];
        let g = |t: &str| vec![header(t, b, 2, true)];
        p.table(
            &[1.0, 2.0],
            TEXT_W,
            vec![
                g("MüKELLEF BİLGİLERİ"),
                r("UNVANI :", self.unvan.clone()),
                r("VKN :", self.vkn.clone().unwrap_or_default()),
                g("GÖNDERİCİ BİRİM BİLGİLERİ"),
                r("Web Servis Uç Noktası :", self.fld("gbws")),
                r("Sunucu IP Adresi :", self.fld("gbSunucuIp")),
                r("İstemci IP Adresi :", self.fld("gbIstemciIp")),
                g("POSTA KUTUSU BİLGİLERİ"),
                r("Web Servis Uç Noktası :", self.fld("pkWs")),
                r("Sunucu IP Adresi :", self.fld("pkSunucuIp")),
                r("İstemci IP Adresi :", self.fld("pkIstemciIp")),
            ],
        );
        let mut rows = vec![
            vec![header("SİSTEM SORUMLULARI VE UYGULAMA GELİŞTİRİCİLERE AİT BİLGİLERİ", b, 3, true)],
            vec![cell("Adı ve Soyadı:", b), cell("e-Posta Adresi:", b), cell("Telefon No :", b)],
        ];
        for k in &self.kisiler {
            rows.push(vec![cell(format!("{} {}", k.ad, k.soyad), n), cell(k.eposta.clone(), n), cell(k.telefon.clone(), n)]);
        }
        p.table(&[1.0, 1.0, 1.0], TEXT_W, rows);
        p.empty_line();
        p.para("Bu belge elektronik ortamda oluşturulup, imzalanmıştır. ", b, Align::Left);
        p.finish()
    }

    fn pdf_edefter(&self) -> Vec<u8> {
        let (n, b, s) = (font(false, 10.0), font(true, 11.0), font(false, 9.0));
        let mut p = Pdf::new(GIB);
        p.para("E-DEFTER UYGULAMASI BAŞVURU FORMU VE TAAHHüTNAMESİ", b, Align::Center);
        p.para(GIB, b, Align::Center);
        p.para(DAIRE, b, Align::Center);
        p.empty_line();
        p.para_justified("Yevmiye defterim ile büyük defterimi 1 Sıra No.lu Elektronik Defter Genel Tebliği düzenlemelerine uygun biçimde e-Defter olarak tutmak istiyorum. Talebimin değerlendirilmesi ve gerekli işlemlerin yapılması hususunda gereğini arz ederim. ", s);
        p.empty_line();
        let r = |l: &str, v: String| vec![cell(l, n), cell(v, n)];
        let mut rows = vec![vec![header("MüKELLEF BİLGİLERİ", b, 2, true)]];
        if self.is_tuzel() {
            rows.push(r("VKN:", self.vkn.clone().unwrap_or_default()));
            rows.push(r("Unvanı:", self.unvan.clone()));
        } else {
            rows.push(r("TCKN:", self.tckn.clone().unwrap_or_default()));
            rows.push(r("Adı:", self.ad.clone()));
            rows.push(r("Soyadı:", self.soyad.clone()));
            rows.push(r("Elektronik İmza Geçerlilik Tarihi:", self.fld("eImzaGecerlilikTarih")));
        }
        for (l, k) in [
            ("Uygulama Başlangıç Tarihi:", "uygulamaBaslangicTarih"),
            ("Yazılım üreticisi Adı:", "yazilimUreticiAd"),
            ("Yazılım Adı:", "yazilimAd"),
            ("Versiyon/Sürüm No:", "versiyon_surum_no"),
            ("Ticaret Sicil No:", "ticaretSicilNo"),
            ("Ticaret Sicil Memurluğu:", "ticaretSicilMemurlugu"),
            ("Kanuni Merkezi:", "kanuniMerkez"),
            ("Kuruluş Tarihi:", "kurulusTarih"),
            ("Adresi:", "adresi"),
            ("Bağlı Bulunduğu Oda:", "bagliBulunduguOda"),
            ("Oda Sicil No:", "odaSicilNo"),
            ("Telefon Numarası:", "mukellefTelNo"),
            ("Fax Numarası:", "faxNo"),
            ("Elektronik Posta Adresi:", "mukellefEPosta"),
            ("Web Sitesi:", "webSite"),
        ] {
            rows.push(r(l, self.fld(k)));
        }
        rows.push(vec![header("İRTİBAT KURULACAK KİŞİYE AİT BİLGİLER", b, 2, true)]);
        for (l, k) in [
            ("Adı:", "irtibatAdi"),
            ("Soyadı:", "irtibatSoyadi"),
            ("Telefon Numarası:", "irtibatTelNo"),
            ("Cep Telefonu:", "irtibatCepNo"),
            ("Elektronik Posta Adresi:", "irtibatEPosta"),
        ] {
            rows.push(r(l, self.fld(k)));
        }
        p.table(&[1.0, 2.0], TEXT_W, rows);
        p.empty_line();
        p.para_justified("Tarafıma e-Defter Uygulamasından yararlanma izninin verilmesi halinde;", s);
        p.numbered(&EDEFTER_MADDELER, s, true);
        p.finish()
    }

    fn pdf_okc(&self, uuid: &str) -> Result<Vec<u8>> {
        let (n, b) = (font(false, 12.0), font(true, 12.0));
        let vkn = self.vkn.clone().ok_or_else(|| anyhow!("ÖKC başvurusunda VKN eksik"))?;
        let vkn_type = vkn.chars().count() == 10;
        let mut p = Pdf::new(GIB);
        tarih_sayi(&mut p, uuid);
        p.empty_line();
        p.para("Organize Perakende Sektöründe Faaliyet Gösteren ve Belli Büyüklüğe Sahip Mükelleflerin Eski Nesil ÖKC’lerin Mali Hafızaları Doluncaya Kadar Kullanmaya Devam Edilebilmesi İçin 483 No.lu VUK GT Uyarınca  Elektronik Ortamda Yapılacak Başvuru Formu", b, Align::Center);
        p.para(GIB, n, Align::Center);
        p.para(DAIRE, n, Align::Center);
        p.empty_lines(2);
        let r = |l: &str, v: String| vec![cell(l, n), cell(v, n)];
        let mut rows = vec![vec![header("MÜKELLEF KİMLİK/ADRES BİLGİLERİ", b, 2, true)]];
        rows.push(r(if vkn_type { "Vergi Kimlik Numarası :" } else { "TC Kimlik Numarası :" }, vkn.clone()));
        rows.push(r(if vkn_type { "Unvanı :" } else { "Ad Soyad :" }, self.unvan.clone()));
        rows.push(r("Faaliyet Başlama Tarihi:", self.fld("faaliyetBasTar")));
        rows.push(r("Telefon Numarası :", self.fld("isTel")));
        if !self.fld("fax").is_empty() {
            rows.push(r("Fax Numarası :", self.fld("fax")));
        }
        rows.push(r("Adresi :", self.fld("adres")));
        rows.push(r("Elektronik Posta Adresi :", self.fld("eposta")));
        if !self.fld("webadres").is_empty() {
            rows.push(r("Web Sitesi :", self.fld("webadres")));
        }
        rows.push(r("Kanuni Merkezi :", self.fld("kanuniMerkez")));
        let donem = match self.fld("donem").as_str() {
            "1" => "GÜNLÜK",
            "2" => "ON'AR GÜNLÜK",
            "3" => "AYLIK",
            _ => "",
        };
        rows.push(r("Mali Rapor Dönemi :", donem.into()));
        rows.push(vec![header("ŞİRKET SORUMLUSU BİLGİLERİ", b, 2, true)]);
        rows.push(r("TC Kimlik Numarası :", self.fld("sorumluTckn")));
        rows.push(r("Adı Soyadı :", self.fld("sorumluAdSoyad")));
        rows.push(r("Cep Telefonu :", self.fld("sorumluCepTel")));
        rows.push(r("Elektronik Posta Adresi :", self.fld("sorumluEPosta")));
        p.table(&[1.0, 2.0], TEXT_W * 0.9, rows);
        p.empty_line();
        p.para("483 Sıra No.lu Vergi Usul Kanunu Genel Tebliğinin 3'üncü maddesi kapsamında bulunduğunuzdan başvurunuz alınmıştır.", n, Align::Left);
        p.empty_line();
        p.para("483 Sıra No.lu Tebliğde öngörüldüğü üzere ayrıca; ", n, Align::Left);
        p.numbered(&[OKC_1, OKC_2, ""], n, false);
        p.empty_lines(3);
        p.para(OKC_3, n, Align::Left);
        p.empty_line();
        p.para(OKC_4, n, Align::Left);
        Ok(p.finish())
    }

    fn pdf_eaportal(&self, uuid: &str) -> Result<Vec<u8>> {
        let (n, b) = (font(false, 12.0), font(true, 12.0));
        let vkn = self.vkn.clone().or_else(|| self.tckn.clone()).unwrap_or_default();
        let vkn_type = vkn.chars().count() == 10;
        let mut p = Pdf::new(GIB);
        tarih_sayi(&mut p, uuid);
        p.empty_line();
        p.para("E-Arşiv Portal Başvuru Formu", b, Align::Center);
        p.para(GIB, n, Align::Center);
        p.para(DAIRE, n, Align::Center);
        p.empty_lines(2);
        let r = |l: &str, v: String| vec![cell(l, n), cell(v, n)];
        let mut rows = vec![vec![header("MÜKELLEF BİLGİLERİ", b, 2, true)]];
        rows.push(r(if vkn_type { "Vergi Kimlik Numarası :" } else { "TC Kimlik Numarası :" }, vkn.clone()));
        rows.push(r(
            if vkn_type { "Unvanı :" } else { "Ad Soyad :" },
            if vkn_type { self.unvan.clone() } else { format!("{} {}", self.ad, self.soyad) },
        ));
        for (l, k) in [
            ("Sicil No :", "sicilNo"),
            ("Vergi Dairesi :", "vd"),
            ("Telefon Numarası :", "telefon"),
            ("Elektronik Posta Adresi :", "eposta"),
            ("Kanuni Merkezi :", "kmerkez"),
            ("Mahalle/Semt/İlçe :", "ilce"),
            ("İl :", "il"),
            ("Ülke :", "ulke"),
        ] {
            rows.push(r(l, self.fld(k)));
        }
        let belge = match self.fld("belgeTip").as_str() {
            "1" => "E-Arşiv Fatura",
            "2" => "Müstahsil Makbuzu",
            "3" => "Serbest Meslek Makbuzu",
            "12" => "E-Arşiv Fatura ve Müstahsil Makbuzu",
            _ => "",
        };
        rows.push(r("Kesilecek Belge Türü :", belge.into()));
        let uz = self.fld("uygZaman");
        let start = if uz == "0" {
            Local::now().format("%d/%m/%Y").to_string()
        } else {
            NaiveDate::parse_from_str(&uz, "%Y%m%d")
                .map_err(|_| anyhow!("UYGZAMAN tarihi çözülemedi: {uz}"))?
                .format("%d/%m/%Y")
                .to_string()
        };
        rows.push(r("Uygulama Başlama Tarihi : ", start));
        p.table(&[1.0, 2.0], TEXT_W * 0.9, rows);
        p.empty_line();
        p.para("E-Arşiv Portal başvurunuz alınmıştır.", n, Align::Left);
        p.empty_line();
        Ok(p.finish())
    }
}

fn tarih_sayi(p: &mut Pdf, uuid: &str) {
    let n = font(false, 12.0);
    p.para(&format!("Tarih : {}", Local::now().format("%d/%m/%Y")), n, Align::Left);
    p.para(&format!("Sayı : {uuid}"), n, Align::Left);
}

const GIB: &str = "Gelir İdaresi Başkanlığı";
const DAIRE: &str = "Uygulama ve Veri Yönetimi Daire Başkanlığı (III)";

const EFATURA_MADDELER: [&str; 5] = [
    "Başkanlık tarafından e-Fatura Uygulaması ile ilgili yayımlanan genel tebliğ ve diğer ilgili düzenlemelerle getirilecek usul ve esasların tümüne uyacağımı, e-Fatura Uygulamasının, Mali Mühür ve Nitelikli Elektronik Sertifikanın kullanımı ile ilgili her türlü sorumluluğu kabul ettiğimi,",
    "Kullanıcı hesabımın yetkisiz ve ilgisiz kişilerce kullanımına izin vermeyeceğimi ve kullanıcı hesabı ile ilgili bilgilerimi kimseye devretmeyeceğimi, kiralamayacağımı, satmayacağımı ve maddi-gayrimaddi herhangi bir menfaate konu etmeyeceğimi, kullanıcı hesabım ile başkaları tarafından işlem yapıldığını öğrendiğim anda durumu Gelir İdaresi Başkanlığına bildireceğimi,",
    "e-Fatura Uygulamasını başka amaçlarla kullanmayacağımı, belirlenen kurallar dışında e-fatura göndermeyeceğimi ve almayacağımı, aksi durumda doğacak her türlü sorumluluğun tarafıma ait olduğunu,",
    "Kullanıcı hesabıma ulaştırılan fatura ile diğer tüm bilgi ve belgelerin, hesabıma ulaştırıldığı andan itibaren kurumumun bilgisi/bilgim dahiline girdiğini,",
    "Gerek e-Fatura Uygulaması gerekse yapılacak diğer düzenlemeler çerçevesinde kullanıcı hesabım aracılığı ile yapılan tüm işlemlerin tespit ve tevsikinde Gelir İdaresi Başkanlığına ait kayıtların esas alınacağını,",
];

const EDEFTER_MADDELER: [&str; 6] = [
    "e-Defter Uygulaması ile ilgili yayımlanan genel tebliğ ve diğer ilgili düzenlemelerle getirilecek usul ve esasların tümüne uyacağımı, e-Defter Uygulamasının kullanımı ile ilgili her türlü sorumluluğu kabul ettiğimi, ",
    "e-Defter Uygulamasında oluşturulan kullanıcı hesabımın yetkisiz ve ilgisiz kişilerce kullanımına izin vermeyeceğimi ve kullanıcı hesabı ile ilgili bilgilerimi kimseye devretmeyeceğimi, kiralamayacağımı, satmayacağımı ve maddi-gayrimaddi herhangi bir menfaate konu etmeyeceğimi, kullanıcı hesabım ile başkaları tarafından işlem yapıldığını öğrendiğim anda durumu Gelir İdaresi Başkanlığına bildireceğimi, ",
    "e-Defter oluşturma, imzalama/mühürleme, muhafaza etme işlemlerimi sadece başvuru formu ekinde bildirdiğim yazılımla yerine getireceğimi, bunlar dışında başka yazılım, program ve araçları kullanmayacağımı, bildirdiğim yazılımı/yazılımları değiştirmek istemem halinde başvurumu yenileyeceğimi, ",
    "e-Defter Uygulamasını başka amaçlarla kullanmayacağımı, belirlenen kurallar dışında e-Defter ve/veya e-Defter beratı göndermeyeceğimi aksi durumda doğacak her türlü sorumluluğun tarafıma ait olduğunu, ",
    "Kullanıcı hesabıma ulaştırılan defter beratı ve diğer tüm bilgi ve belgelerin, hesabıma ulaştırıldığı andan itibaren bilgim dahiline girdiğini, ",
    "Gerek e-Defter Uygulaması gerekse yapılacak diğer düzenlemeler çerçevesinde kullanıcı hesabım aracılığı ile yapılan tüm işlemlerin tespit ve tevsikinde Gelir İdaresi Başkanlığına ait kayıtların esas alınacağını, kabul ve taahhüt ediyorum.",
];

const OKC_1: &str = "1/1/2018 tarihine kadar ÖKC fişlerine ait günlük mali bilgileri GİB bilgi sistemine e-Arşiv uygulaması aracılığı ile elektronik ortamda bildirebilecek teknik alt yapıyı tesis etmeniz;";
const OKC_2: &str = "1/7/2018 tarihine kadar da perakende mal satışı ve hizmet ifalarına yönelik olarak ÖKC’lerden düzenlenen ÖKC günlük kapanış (Z) raporlarına ait ilgili bilgileri (www.efatura.gov.tr) internet adresinde yayınlanan “Perakende Mal Satışları ile Hizmet İfalarına İlişkin Mali Rapor Bildirim Kılavuzu”nda yapılan açıklamalara uygun olarak, güvenli veri depolama ve sorgulama sistemlerinde muhafaza ve GİB’in erişimine sunacak alt yapıyı tesis etmeniz  veya bir dış hizmet sağlayıcı tarafından bu niteliklere haiz olarak oluşturulan alt yapı hizmetinden yararlanmanız gerekmektedir.";
const OKC_3: &str = "Belirtilen bu şartların yerine getirilmemesi halinde; 483 No.lu Tebliğle getirilen imkandan (eski nesil ÖKC'lerinizi  ilk alış faturası tarihinden itibaren 10 yıl boyunca kullanabilme imkanından) yararlanabilmeniz mümkün olmayacak ve sahip olduğunuz eski nesil ÖKC'leri  426 Sıra No.lu Vergi Usul Kanunu Genel Tebliği (Güncel) ile belirlenen kademeli geçiş tarihlerinde Yeni Nesil ÖKC'lerle değiştirerek kullanmaya başlamanız söz konusu olacaktır.";
const OKC_4: &str = "Belirtilen şartların yerine getirilmesini müteakip; 1/7/2018 tarihinden itibaren ÖKC’lerden düzenlenen ÖKC günlük kapanış (Z) raporlarına ait ilgili bilgileri  bir mali rapor olarak (www.efatura.gov.tr) internet adresinde yayınlanan “Perakende Mal Satışları ile Hizmet İfalarına İlişkin Mali Rapor Bildirim Kılavuzu”nda yapılan açıklamalara uygun olarak e-Arşiv Uyguması üzerinden GİB'e göndermeniz gerekmektedir.";

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> Map<String, Value> {
        serde_json::from_str::<Value>(s).unwrap().as_object().unwrap().clone()
    }

    #[test]
    fn efatura_model_and_pdf() {
        let j = m(r#"{"method":"basvuruPdfGonder","VKN":"1234567890","TCKN":"","K_MERKEZ":"Ankara","WEB":"","EPOSTA":"a@b.c","FAX":"","TEL":"555","ADRES":"Adres","S_TCKN":"1","S_AD":"Ali","S_SOYAD":"Veli","S_TEL":"5","S_EPOSTA":"x@y.z","B_TIP":"1","PLATFORM":"LOCAL","serverBase":"https://ebelgebasvuru.gib.gov.tr/api/v1/basvuru"}"#);
        let mut b = Basvuru::from_json(&j).unwrap();
        assert_eq!(b.kind, Kind::EFatura);
        assert!(b.is_tuzel());
        b.fill_from_cert("ÖRNEK A.Ş.", chrono::Utc::now());
        let js = b.to_json().unwrap();
        assert!(js.contains("\"basvuruTipi\":1") && js.contains("\"wadres\":\"\""));
        let f = b.upload_fields("u");
        assert_eq!(f[0], "BASVURU_KAYDET");
        assert_eq!(f[1], "1234567890");
        assert_eq!(f[4], "ÖRNEK A.Ş.");
        let pdf = b.pdf("u-u-i-d").unwrap();
        lopdf::Document::load_mem(&pdf).unwrap();
    }

    #[test]
    fn entegrasyon_kisiler_array() {
        let j = m(r#"{"VKN":"1234567890","TCKN":"","UNVAN":"X","GB_WS":"a","GB_S_IP":"b","GB_I_IP":"c","PK_WS":"d","PK_S_IP":"e","PK_I_IP":"f","KISILER":[{"ad":"A","soyad":"B","eposta":"e","telefon":"t"}],"serverBase":"s"}"#);
        let b = Basvuru::from_json(&j).unwrap();
        assert_eq!(b.kisi_json, r#"[{"ad":"A","soyad":"B","eposta":"e","telefon":"t"}]"#);
        assert_eq!(b.kisiler.len(), 1);
        lopdf::Document::load_mem(&b.pdf("x").unwrap()).unwrap();
    }

    #[test]
    fn missing_field_is_error() {
        let j = m(r#"{"B_TIP":"1"}"#);
        assert!(Basvuru::from_json(&j).is_err());
    }
}

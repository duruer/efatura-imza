#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! efatura-ws: clean-room Rust reimplementation of GİB's "EFatura Web Socket"
//! signing helper. See SPEC.md.

mod certs;
mod cms;
mod der;
mod dispatch;
mod akis;
mod app;
mod forms;
mod jser;
mod logger;
mod net;
mod orgjson;
mod pades;
mod paths;
mod pdfgen;
mod revocation;
mod server;
mod tlscert;
mod token;
mod ui;
mod update;
mod urlcheck;
mod xades;
mod xml;

const USAGE: &str = "efatura-ws — GİB e-imza yardımcı uygulaması (clean-room Rust sürümü)

Kullanım:
  efatura-ws                 uygulamayı başlat (pencere + wss://localhost:8543/)
  efatura-ws sertifika-kur   yerel TLS kökünü kullanıcının güvenilir köklerine ekle
  efatura-ws sertifika-kaldir  yerel TLS kökünü kaldır
  efatura-ws --version

Ortam değişkenleri:
  EFATURA_WS_DATA            veri klasörü (varsayılan: yerel uygulama verisi/efatura-ws)
  EFATURA_WS_DEV_ORIGIN      test için ek izinli Origin (tam eşleşme)
  EFATURA_WS_DEBUG           ayrıntılı günlük
  EFATURA_WS_NO_TRUST_INSTALL  yeni TLS kökünü otomatik kurma (test)";

#[cfg(windows)]
fn attach_console() -> bool {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    // debug builds are console-subsystem programs and already have stderr
    cfg!(debug_assertions) || unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}
#[cfg(not(windows))]
fn attach_console() -> bool {
    true
}

fn alert(title: &str, msg: &str) {
    eprintln!("{title}: {msg}");
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let (t, m) = (w(title), w(msg));
        unsafe {
            MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }
}

fn main() {
    let console = attach_console();
    logger::init(console);
    let _ = net::provider().install_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |a: &str| args.iter().any(|x| x == a);

    if arg("--help") || arg("-h") {
        println!("{USAGE}");
        return;
    }
    if arg("--version") {
        println!("efatura-ws {} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::ARCH);
        return;
    }
    if arg("sertifika-kur") {
        let r = tlscert::ensure().and_then(|_| tlscert::install());
        match r {
            Ok(()) => println!("Yerel TLS kökü kuruldu."),
            Err(e) => {
                eprintln!("Hata: {e:#}");
                std::process::exit(1);
            }
        }
        return;
    }
    if arg("sertifika-kaldir") {
        if let Err(e) = tlscert::uninstall() {
            eprintln!("Hata: {e:#}");
            std::process::exit(1);
        }
        println!("Yerel TLS kökü kaldırıldı.");
        return;
    }

    log::info!(
        "efatura-ws {} başlıyor ({} {}, pid {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::process::id()
    );
    let listeners = match server::bind() {
        Ok(l) => l,
        Err(server::BindError::InUse) => {
            log::error!("port {} kullanımda", ui::port());
            alert("Hata", "EFatura imza uygulaması açık olduğu için tekrar çalıştırılamadı");
            std::process::exit(1);
        }
        Err(server::BindError::Other(e)) => {
            alert("Hata", &format!("Sunucu başlatılamadı: {e}"));
            std::process::exit(1);
        }
    };
    let material = match tlscert::ensure() {
        Ok(m) => m,
        Err(e) => {
            alert("Hata", &format!("TLS sertifikası hazırlanamadı: {e:#}"));
            std::process::exit(1);
        }
    };
    if material.newly_created
        && std::env::var_os("EFATURA_WS_NO_TRUST_INSTALL").is_none()
        && let Err(e) = tlscert::install()
    {
        log::warn!("yerel TLS kökü kurulamadı: {e:#} — `efatura-ws sertifika-kur` ile tekrar deneyin");
    }
    let tls = match tlscert::server_config(material) {
        Ok(c) => c,
        Err(e) => {
            alert("Hata", &format!("TLS yapılandırılamadı: {e:#}"));
            std::process::exit(1);
        }
    };
    // warm up the trust store in the background
    std::thread::spawn(|| {
        certs::store();
    });
    log::info!("dinleniyor: wss://localhost:{}/", ui::port());
    // test hook: open a dialog without the GİB back end (EFATURA_WS_DEV_UI=kart|dosya)
    if let Ok(kind) = std::env::var("EFATURA_WS_DEV_UI") {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            if kind == "dosya" {
                log::info!("(test) dosya sonucu: {:?}", ui::request_pdf_file().map(|b| b.len()));
            } else {
                log::info!("(test) kart seçimi sonucu: {}", ui::request_card_selection("Deneme"));
            }
        });
    }
    std::thread::spawn(move || server::serve(listeners, tls));
    // the UI event loop owns the main thread (required on macOS and by GTK)
    app::run();
}

/// End-to-end signing with a PKCS#12 file; outputs are verified with external tools.
/// EFWS_TEST_PFX=<p12> EFWS_TEST_PIN=<pin> EFWS_TEST_OUT=<dir> HSM_IMZA_TEST=true cargo test e2e -- --ignored
#[cfg(test)]
mod e2e {
    #[test]
    #[ignore]
    fn sign_everything() {
        let pfx = std::env::var("EFWS_TEST_PFX").unwrap();
        let pin = std::env::var("EFWS_TEST_PIN").unwrap();
        let out = std::path::PathBuf::from(std::env::var("EFWS_TEST_OUT").unwrap());
        std::fs::create_dir_all(&out).unwrap();
        let certs = crate::token::login("PKCS12", Some(&pfx), &pin, false).unwrap();
        assert_eq!(certs.len(), 1);
        let alias = certs[0].alias.clone();
        // CAdES attached
        let text = "Giriş metni ğüşıöç\n12:00\nOTURUM";
        let cms = crate::cms::cades_attached(Some(&alias), text.as_bytes()).unwrap();
        std::fs::write(out.join("cades.der"), &cms).unwrap();
        std::fs::write(out.join("cades.txt"), text).unwrap();
        assert!(crate::token::select(&alias));
        // XAdES on UBL
        let ubl = std::fs::read(out.join("ubl.xml")).unwrap();
        let signed = crate::xades::sign_ubl(&ubl).unwrap();
        std::fs::write(out.join("ubl-signed.xml"), &signed).unwrap();
        // application form PDF + PAdES
        let req: serde_json::Value = serde_json::from_str(r#"{"VKN":"","TCKN":"12345678901","K_MERKEZ":"Ankara","WEB":"www.ornek.com","EPOSTA":"a@b.c","FAX":"","TEL":"5551112233","ADRES":"Çankaya / ANKARA","S_TCKN":"1","S_AD":"Ali","S_SOYAD":"Veli","S_TEL":"5","S_EPOSTA":"x@y.z","B_TIP":"0","PLATFORM":"PROD"}"#).unwrap();
        let mut b = crate::forms::Basvuru::from_json(req.as_object().unwrap()).unwrap();
        let cert = crate::token::selected_cert().unwrap();
        b.fill_from_cert(&cert.cn(), cert.not_after);
        let pdf = b.pdf("0f8e1c2a-1111-4222-8333-944455556666").unwrap();
        std::fs::write(out.join("form.pdf"), &pdf).unwrap();
        let spdf = crate::pades::sign_pdf(&pdf).unwrap();
        std::fs::write(out.join("form-signed.pdf"), &spdf).unwrap();
        for kind in ["edefter", "okc", "eaportal", "entegrasyon"] {
            let j = match kind {
                "edefter" => r#"{"TCKN":"12345678901","YAZILIM":"Üretici A.Ş.##Defter Pro##3.2","UYG_BAS_TAR":"01/01/2027","TIC_SICILNO":"1","TIC_SICIL_MEMUR":"Ankara","K_MERKEZ":"Ankara","KURULUS_TARIH":"2000","ADRES":"Adres","B_ODA":"ATO","ODA_SICILNO":"2","M_TEL":"3","FAX":"4","M_EPOSTA":"e@e","M_WEB":"w","IRT_AD":"İrfan","IRT_SOYAD":"Şahin","IRT_TEL":"5","IRT_CEP":"6","IRT_EPOSTA":"i@s","PLATFORM":"PROD"}"#,
                "okc" => r#"{"VKN":"1234567890","UNVAN":"Örnek Perakende A.Ş.","OKC_FAALIYETTAR":"01/01/2010","ISTEL":"1","FAX":"","ADRES":"a","EMAIL":"e","WEBADRES":"","KMERKEZ":"k","DONEM":"2","STCKN":"1","SADSOYAD":"Ali Veli","SCEPTEL":"5","SEMAIL":"s","PLATFORM":"PROD"}"#,
                "eaportal" => r#"{"VKN":"1234567890","SICILNO":"1","VD":"Çankaya","ISTEL":"1","EMAIL":"e","KMERKEZ":"k","ILCE":"Çankaya","IL":"Ankara","ULKE":"Türkiye","BELGETIP":"12","UYGZAMAN":"20270101"}"#,
                _ => r#"{"VKN":"1234567890","TCKN":"","UNVAN":"Örnek A.Ş.","GB_WS":"https://gb.ornek.com/ws","GB_S_IP":"1.2.3.4","GB_I_IP":"5.6.7.8","PK_WS":"https://pk.ornek.com/ws","PK_S_IP":"1.1.1.1","PK_I_IP":"2.2.2.2","KISILER":"[{\"ad\":\"Ali\",\"soyad\":\"Veli\",\"eposta\":\"a@b.c\",\"telefon\":\"555\"},{\"ad\":\"Ayşe\",\"soyad\":\"Öz\",\"eposta\":\"x@y.z\",\"telefon\":\"666\"}]","PLATFORM":"TEST"}"#,
            };
            let v: serde_json::Value = serde_json::from_str(j).unwrap();
            let b = crate::forms::Basvuru::from_json(v.as_object().unwrap()).unwrap();
            std::fs::write(out.join(format!("form-{kind}.pdf")), b.pdf("0f8e1c2a-1111-4222-8333-944455556666").unwrap()).unwrap();
        }
        // Java serialization sample (verified by a JDK program)
        let s = crate::jser::write_stream(&[
            crate::jser::Out::Str("signed-login"),
            crate::jser::Out::ByteArray("ğüş".as_bytes()),
            crate::jser::holder("12:00"),
            crate::jser::holder("OTURUM"),
            crate::jser::Out::ByteArray(&cms),
            crate::jser::basvuru("BASVURU_KAYDET"),
            crate::jser::Out::Holder(crate::jser::EYEKS_HOLDER, None),
            crate::jser::Out::Bytes(&[1, 2, 3]),
        ]);
        std::fs::write(out.join("stream.ser"), s).unwrap();
    }
}

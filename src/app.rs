//! Desktop UI shell (Tauri 2). The pages live in `ui/` (HTML/CSS/JS, embedded in the
//! binary) and call the commands below over IPC.

use crate::token::{self, Snapshot};
use crate::ui;
use serde::Serialize;
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, RunEvent, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::DialogExt;

const PORTALS: &[(&str, &str, &str)] = &[
    ("efatura", "e-Fatura Portal", "https://portal.efatura.gov.tr/efatura/wsctgirisSSL.jsp"),
    ("earsiv", "e-Arşiv Portal", "https://earsivportal.efatura.gov.tr/"),
    ("edefter", "e-Defter Portal", "https://edefter.gib.gov.tr"),
    ("ebilet", "e-Bilet Portal", "https://portal.efatura.gov.tr/ebilet/wsctgirisSSL.jsp"),
    ("iptal", "e-Fatura İptal/İtiraz Portal", "https://ebelgebasvuru.gib.gov.tr/iptal-itiraz/sertifika-giris"),
];

#[derive(Serialize)]
struct CertRow {
    alias: String,
    cn: String,
    kimlik: String,
    saglayici: String,
    bitis: String,
    kullanim: String,
}

impl CertRow {
    fn from(c: &token::CertInfo) -> Self {
        use crate::certs::{OID_CN, OID_SERIAL, fmt_local};
        CertRow {
            alias: c.alias.clone(),
            cn: c.cert.cn(),
            kimlik: c.cert.subject_attr(OID_SERIAL).unwrap_or_default(),
            saglayici: c.cert.issuer_attr(OID_CN).unwrap_or_default(),
            bitis: fmt_local(c.cert.not_after),
            kullanim: c.cert.usage_text(),
        }
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

// ------------------------------------------------------------ main window

#[tauri::command]
fn durum() -> Value {
    let oturum = match token::snapshot() {
        Snapshot::Busy => json!({"durum": "mesgul"}),
        Snapshot::None => json!({"durum": "yok"}),
        Snapshot::Open { source, names } => json!({"durum": "acik", "kaynak": source, "adlar": names}),
    };
    json!({
        "surum": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "mimari": std::env::consts::ARCH,
        "port": ui::port(),
        "oturum": oturum,
        "portallar": PORTALS.iter().map(|(id, ad, url)| json!({"id": id, "ad": ad, "url": url})).collect::<Vec<_>>(),
    })
}

/// Opens a fixed target in the system browser / file manager (never an arbitrary URL).
#[tauri::command]
fn ac(hedef: String) -> Result<(), String> {
    let target = if hedef == "gunluk" {
        crate::paths::log_dir().display().to_string()
    } else {
        PORTALS.iter().find(|p| p.0 == hedef).map(|p| p.2.to_string()).ok_or("bilinmeyen hedef")?
    };
    open::that_detached(target).map_err(|e| e.to_string())
}

#[tauri::command]
fn oturumu_kapat() {
    std::thread::spawn(token::logout);
}

#[tauri::command]
fn uygulamayi_kapat(app: AppHandle) {
    log::info!("kullanıcı isteğiyle kapanıyor");
    std::thread::spawn(token::logout);
    app.exit(0);
}

// ------------------------------------------------------------ card dialog

#[tauri::command]
fn kart_bilgi(window: WebviewWindow) -> Value {
    let drivers: Vec<Value> = token::detected_libraries()
        .into_iter()
        .map(|(etiket, yol)| {
            let y = yol.display().to_string();
            let aciklama = if y == crate::akis::NATIVE_PATH { "Kart okuyucu üzerinden doğrudan, ek program gerekmez".to_string() } else { y.clone() };
            json!({"etiket": etiket, "yol": y, "aciklama": aciklama, "uyari": token::driver_arch_warning(&yol)})
        })
        .collect();
    json!({
        "neden": ui::card_reason(window.label()).unwrap_or_else(|| "İmzalama".into()),
        "suruculer": drivers,
        "mimari": std::env::consts::ARCH,
    })
}

#[tauri::command]
async fn oturum_sertifikalari() -> Result<Option<Vec<CertRow>>, String> {
    blocking(|| token::current_certs().map(|(_, c)| c.iter().map(CertRow::from).collect())).await
}

#[tauri::command]
async fn dosya_sec(app: AppHandle, pfx: bool) -> Result<Option<String>, String> {
    blocking(move || {
        let d = app.dialog().file();
        let d = if pfx {
            d.set_title("PFX / P12 dosyasını seçiniz").add_filter("PKCS#12", &["pfx", "p12"])
        } else {
            d.set_title("PKCS#11 sürücü dosyasını seçiniz").add_filter("Sürücü", &["dll", "so", "dylib"])
        };
        d.blocking_pick_file().and_then(|p| p.into_path().ok()).map(|p| p.display().to_string())
    })
    .await
}

#[tauri::command]
async fn kart_giris(tip: String, yol: String, pin: String) -> Result<Vec<CertRow>, String> {
    if let Some(w) = token::driver_arch_warning(std::path::Path::new(&yol)) {
        return Err(format!("Bu sürücü kullanılamaz: {w}."));
    }
    let tip = if tip == "PKCS12" { "PKCS12" } else { "PKCS11" };
    blocking(move || match token::login(tip, Some(&yol), &pin, false) {
        Ok(list) => Ok(list.iter().map(CertRow::from).collect()),
        Err(e) => {
            log::warn!("kart girişi (arayüz): {e}");
            Err(ui::login_error_text(&e))
        }
    })
    .await?
}

#[tauri::command]
async fn gecerli_mi(alias: String) -> Result<(bool, String), String> {
    blocking(move || match token::cert_of(&alias) {
        Some(c) => match crate::certs::valid_for_signing(&c) {
            Ok(()) => (true, "Sertifika durumu: Geçerli".to_string()),
            Err(e) => (false, format!("Sertifika durumu: Geçersiz. {e}")),
        },
        None => (false, "Sertifika bulunamadı; kart çıkarılmış olabilir.".to_string()),
    })
    .await
}

#[tauri::command]
async fn sertifika_sec(window: WebviewWindow, alias: String) -> Result<(), String> {
    let ok = blocking(move || token::select(&alias)).await?;
    if !ok {
        return Err("Sertifika veya özel anahtar alınamadı.".into());
    }
    ui::finish_card(window.label(), true);
    let _ = window.close();
    Ok(())
}

#[tauri::command]
fn kart_iptal(window: WebviewWindow) {
    ui::finish_card(window.label(), false);
    let _ = window.close();
}

// ------------------------------------------------------------ run

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            durum,
            ac,
            oturumu_kapat,
            uygulamayi_kapat,
            kart_bilgi,
            oturum_sertifikalari,
            dosya_sec,
            kart_giris,
            gecerli_mi,
            sertifika_sec,
            kart_iptal,
            crate::update::guncelleme_denetle,
            crate::update::guncelle
        ])
        .setup(|app| {
            ui::install(app.handle().clone());
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("EFatura İmza Uygulaması")
                .inner_size(640.0, 720.0)
                .min_inner_size(520.0, 560.0)
                .center()
                .browser_accelerator_keys(false)
                .zoom_hotkeys_enabled(false)
                .devtools(false)
                .build()?;
            crate::update::spawn_checker(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let label = window.label();
                if label == "main" {
                    // ask in the page first (as the original asked before quitting)
                    api.prevent_close();
                    let _ = window.emit_to(label, "kapat-sor", ());
                } else if label.starts_with(ui::CARD_PREFIX) {
                    ui::finish_card(label, false);
                }
            }
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(a) => a,
        Err(e) => {
            crate::alert("Hata", &format!("Arayüz başlatılamadı: {e}"));
            std::process::exit(1);
        }
    };
    app.run(|_, event| {
        if let RunEvent::ExitRequested { code: None, api, .. } = event {
            // closing a dialog window must not end the app; only `uygulamayi_kapat` does
            api.prevent_exit();
        }
    });
}

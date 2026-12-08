//! Bridge between the signing threads and the desktop UI (`app.rs`, Tauri).
//!
//! A WebSocket handler that needs the user (certificate choice for batch signing, PDF file
//! for the BİS application) opens a dialog window and blocks until the user answers or
//! ten minutes pass. The UI talks to Rust over Tauri IPC, not over HTTP: the only HTTP
//! response is the static welcome page the original helper also served on GET.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::DialogExt;

/// 8543 like the original; EFATURA_WS_PORT overrides it for testing only (the GİB
/// portals always connect to 8543).
pub fn port() -> u16 {
    static P: OnceLock<u16> = OnceLock::new();
    *P.get_or_init(|| std::env::var("EFATURA_WS_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8543))
}

static APP: OnceLock<AppHandle> = OnceLock::new();

pub fn install(app: AppHandle) {
    let _ = APP.set(app);
}

struct Pending {
    reason: String,
    reply: mpsc::Sender<bool>,
}

static PENDING: Mutex<Option<HashMap<u64, Pending>>> = Mutex::new(None);
static NEXT: AtomicU64 = AtomicU64::new(1);
const WAIT: Duration = Duration::from_secs(600);

pub const CARD_PREFIX: &str = "kart-";

/// Blocks until the user selected a signing certificate (true) or cancelled / timed out.
pub fn request_card_selection(reason: &str) -> bool {
    let Some(app) = APP.get() else {
        log::error!("arayüz yok, kullanıcıya sorulamadı");
        return false;
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let (reply, rx) = mpsc::channel();
    PENDING.lock().unwrap().get_or_insert_with(HashMap::new).insert(id, Pending { reason: reason.to_string(), reply });
    let label = format!("{CARD_PREFIX}{id}");
    let built = WebviewWindowBuilder::new(app, &label, WebviewUrl::App("kart.html".into()))
        .title("Kart Giriş")
        .inner_size(600.0, 720.0)
        .min_inner_size(480.0, 520.0)
        .center()
                .browser_accelerator_keys(false)
                .zoom_hotkeys_enabled(false)
                .devtools(false)
        .focused(true)
        .always_on_top(true)
        .build();
    match built {
        Ok(w) => {
            let _ = w.set_focus();
            // keep it above the browser only until the user has seen it
            let _ = w.set_always_on_top(false);
        }
        Err(e) => {
            log::error!("kart penceresi açılamadı: {e}");
            take(id);
            return false;
        }
    }
    let ok = rx.recv_timeout(WAIT).unwrap_or(false);
    take(id);
    if let Some(w) = app.get_webview_window(&label) {
        let _ = w.close();
    }
    ok && crate::token::has_selection()
}

fn take(id: u64) -> Option<Pending> {
    PENDING.lock().unwrap().as_mut().and_then(|m| m.remove(&id))
}

/// Reason text for a dialog window (by its label).
pub fn card_reason(label: &str) -> Option<String> {
    let id: u64 = label.strip_prefix(CARD_PREFIX)?.parse().ok()?;
    PENDING.lock().unwrap().as_ref()?.get(&id).map(|p| p.reason.clone())
}

/// Answers the request behind a dialog window (idempotent).
pub fn finish_card(label: &str, ok: bool) {
    if let Some(id) = label.strip_prefix(CARD_PREFIX).and_then(|s| s.parse().ok())
        && let Some(p) = take(id)
    {
        let _ = p.reply.send(ok);
    }
}

/// Blocks until the user picked a PDF file (its bytes) or cancelled.
pub fn request_pdf_file() -> Option<Vec<u8>> {
    let app = APP.get()?;
    let picked = app.dialog().file().set_title("BİS başvurusu için PDF seçiniz").add_filter("PDF Documents", &["pdf"]).blocking_pick_file()?;
    let path = picked.into_path().ok()?;
    match std::fs::read(&path) {
        Ok(b) if b.starts_with(b"%PDF") => Some(b),
        Ok(_) => {
            log::warn!("seçilen dosya PDF değil: {}", path.display());
            None
        }
        Err(e) => {
            log::warn!("dosya okunamadı {}: {e}", path.display());
            None
        }
    }
}

/// Static page returned for any plain GET (as the original did). Visiting it also lets a
/// browser confirm that it trusts the local TLS certificate.
pub fn welcome_page() -> Vec<u8> {
    format!(
        r#"<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><title>EFatura İmza Uygulaması</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 20px;color-scheme:light dark}}h1{{font-size:20px}}</style></head><body>
<h1>Gelir İdaresi Başkanlığı imzalama aracına hoşgeldiniz.</h1>
<p>efatura-ws {ver} ({os}/{arch}) çalışıyor. İmzalama aracı desteği gereken portalı bu tarayıcıda açabilirsiniz.</p>
<p>İşlemleriniz bitene kadar uygulamayı kapatmayınız.</p>
</body></html>"#,
        ver = env!("CARGO_PKG_VERSION"),
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
    )
    .into_bytes()
}

/// User-facing text for a card login failure.
pub fn login_error_text(e: &crate::token::LoginError) -> String {
    use crate::token::LoginError::*;
    match e {
        DriverNotFound => "Sürücü dosyası bulunamadı. Doğru sürücüyü seçtiğinizden emin olunuz.".into(),
        WrongArch(_) => format!(
            "Kart sürücüsü bu programın işlemci mimarisiyle ({}) uyumlu değil. Sürücünüzün mimarisine uygun efatura-ws sürümünü kullanınız.",
            std::env::consts::ARCH
        ),
        Access(_) => {
            "Şifre hatalı veya karta giriş yapılamadı. Şifrenizi birçok kez hatalı girmeniz kartınızın kilitlenmesine neden olabilir.".into()
        }
        NoCertificates => "Kartta imza amaçlı sertifika bulunamadı.".into(),
        Other(m) => format!("Karta bağlanılamadı. Kartın takılı olduğundan ve sürücünün kurulu olduğundan emin olunuz. ({m})"),
    }
}

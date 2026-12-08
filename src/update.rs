//! Update check and install (tauri-plugin-updater, GitHub Releases `latest.json`).
//!
//! Releases are signed with the project's updater key (minisign); the public key is in
//! `tauri.conf.json`. Installs: NSIS on Windows, AppImage on Linux, .app on macOS. A
//! .deb/.rpm install and the portable Windows exe cannot replace themselves, so the release
//! page is opened instead.

use serde::Serialize;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::UpdaterExt;

const RELEASES: &str = "https://github.com/duruer/efatura-imza/releases/latest";
const FIRST_CHECK: Duration = Duration::from_secs(10);
const INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Serialize, Clone)]
pub struct Info {
    surum: String,
    mevcut: String,
    notlar: Option<String>,
    /// false when this install cannot update itself (Linux package manager installs)
    kendisi: bool,
}

#[derive(Serialize, Clone)]
struct Progress {
    indirilen: u64,
    toplam: Option<u64>,
}

/// The `latest.json` platform key. ARM64EC builds are the Windows ARM release, but the
/// plugin does not know the arch, so it is named explicitly.
fn updater(app: &AppHandle) -> Result<tauri_plugin_updater::Updater, String> {
    let mut b = app.updater_builder();
    if cfg!(target_arch = "arm64ec") {
        b = b.target("windows-aarch64");
    }
    b.build().map_err(|e| e.to_string())
}

fn can_self_update() -> bool {
    if cfg!(target_os = "linux") {
        // only an AppImage can be replaced in place on Linux
        return std::env::var_os("APPIMAGE").is_some();
    }
    if cfg!(windows) {
        // the NSIS install has its uninstaller next to the exe; the portable exe does not,
        // and running the installer would install a second copy instead of updating it
        return std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("uninstall.exe").is_file())).unwrap_or(false);
    }
    true
}

async fn check(app: &AppHandle) -> Result<Option<tauri_plugin_updater::Update>, String> {
    updater(app)?.check().await.map_err(|e| e.to_string())
}

fn info(u: &tauri_plugin_updater::Update) -> Info {
    Info {
        surum: u.version.clone(),
        mevcut: u.current_version.clone(),
        notlar: u.body.clone().filter(|b| !b.trim().is_empty()),
        kendisi: can_self_update(),
    }
}

/// Manual check from the main window.
#[tauri::command]
pub async fn guncelleme_denetle(app: AppHandle) -> Result<Option<Info>, String> {
    match check(&app).await {
        Ok(u) => Ok(u.as_ref().map(info)),
        Err(e) => {
            log::warn!("güncelleme denetimi: {e}");
            Err("Güncelleme bilgisi alınamadı. İnternet bağlantınızı kontrol ediniz.".into())
        }
    }
}

/// Downloads, verifies and installs the update, then restarts. On Windows the installer
/// takes over and the process exits inside `download_and_install`.
#[tauri::command]
pub async fn guncelle(app: AppHandle) -> Result<(), String> {
    if !can_self_update() {
        let _ = open::that_detached(RELEASES);
        return Err("Bu kurulum kendini güncelleyemez. Yeni paketi indirme sayfası açıldı.".into());
    }
    if matches!(crate::token::snapshot(), crate::token::Snapshot::Busy) {
        return Err("Kart şu an bir işlemde kullanılıyor. İşlem bitince tekrar deneyiniz.".into());
    }
    let Some(u) = check(&app).await.map_err(|e| {
        log::warn!("güncelleme: {e}");
        "Güncelleme bilgisi alınamadı.".to_string()
    })?
    else {
        return Err("Zaten en güncel sürümü kullanıyorsunuz.".into());
    };
    log::info!("güncelleniyor: {} -> {}", u.current_version, u.version);
    let mut done: u64 = 0;
    let a = app.clone();
    u.download_and_install(
        move |chunk, total| {
            done += chunk as u64;
            let _ = a.emit_to("main", "guncelleme-ilerleme", Progress { indirilen: done, toplam: total });
        },
        || log::info!("güncelleme indirildi, kuruluyor"),
    )
    .await
    .map_err(|e| {
        log::error!("güncelleme kurulamadı: {e}");
        format!("Güncelleme kurulamadı: {e}")
    })?;
    // the card session holds the PKCS#11 module; close it before the new version starts
    crate::token::logout();
    app.restart();
}

/// Background check shortly after start and then periodically; tells the main window.
pub fn spawn_checker(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio_sleep(FIRST_CHECK).await;
        loop {
            match check(&app).await {
                Ok(Some(u)) => {
                    log::info!("yeni sürüm var: {}", u.version);
                    let _ = app.emit_to("main", "guncelleme-var", info(&u));
                }
                Ok(None) => {}
                Err(e) => log::warn!("otomatik güncelleme denetimi: {e}"),
            }
            tokio_sleep(INTERVAL).await;
        }
    });
}

async fn tokio_sleep(d: Duration) {
    tokio::time::sleep(d).await;
}

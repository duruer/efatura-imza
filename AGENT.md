# efatura-ws: GİB "EFatura Web Socket" imza aracının clean-room Rust sürümü

GİB portallarının (e-Fatura, e-Arşiv, e-Defter, e-Bilet, iptal/itiraz, başvuru) kullandığı Java Web Start
imza yardımcısının (`EFaturaWebSocket.jnlp`, ana sınıf `tr.com.cs.imz.websocket.ImzWebSocketMain`) yerine
geçen, Java gerektirmeyen program. Masaüstü arayüzü Tauri 2 (sistem WebView'i + `ui/` içindeki HTML/CSS/JS).
Hedefler: Windows x64 / x86 / ARM64, Linux x64 / ARM64, macOS ARM64 / x64. Durum için "Platformlar" bölümüne bakın.

## Clean-room

- `SPEC.md`: bir alt ajan orijinal jar'ları inceleyip yalnızca davranışı yazdı. Kod **sadece** SPEC.md'den yazıldı, Java kodundan değil.
- Orijinalin içindeki GİB TLS özel anahtarı ve keystore parolası kullanılmadı. Kurulum başına yerel CA üretilir (aşağıda).
- `resources/roots.der`, `resources/intermediates.der`: orijinalin güven deposundaki kamu sertifikaları, DER birleşik (31 kök, 59 ara).

## Kapsam

Bütün WebSocket metodları:
- e-imza ile giriş: `jsOturumKoduAl`, `jsKartaGiris`, `jsKartGecerliMi`, `jsGirisMetniImzala`, `jsImzaliGiris`, `jsGirisMetniAssosImzala`
- toplu UBL (XAdES-BES) ve PDF imza: `setParameterFinished*`
- `jsVeriImzala` ve 10 iptal/itiraz metodu (CAdES-BES)
- başvuru formları: `basvuruPdfGonder`, `basvuruBisPdfGonder`. Beş PDF düzeni vardır ve PAdES ile imzalanır.

## Mimari (src/)

| Dosya | İş |
|---|---|
| `server.rs` | `127.0.0.1:8543` + `[::1]:8543`, rustls (ring), bağlantı başına thread, kendi HTTP ayrıştırma + WS el sıkışma, tungstenite. Origin listesi dışı ise 1008 ile kapatır. Yerel olmayan bağlantıyı reddeder. |
| `dispatch.rs` | `method` → cevap (JS parçaları, orijinal metinle birebir). |
| `app.rs` | Tauri kabuğu: ana pencere, IPC komutları (`durum`, `kart_giris`, `sertifika_sec` …), kapatma onayı. Pencere kapanınca uygulama kapanmaz, yalnız "Uygulamayı kapat" kapatır. |
| `ui.rs` | İmza thread'leri ile arayüz arasındaki köprü. Toplu imza kullanıcı gerektirirse `kart-<n>` penceresini açar ve 10 dk cevap bekler. BİS PDF'i native dosya penceresiyle seçilir. HTTP'de yalnız statik karşılama sayfası kalır (orijinal de GET'e sayfa döner). Yerel web arayüzü veya `/api` **yok**. |
| `ui/` | `app.js` tarayıcı davranışlarını kapatır: sağ tık menüsü, yenileme/bul/yazdır/zoom kısayolları, sürükle-bırak, metin seçimi. Windows'ta ayrıca `browser_accelerator_keys(false)`. `index.html` (ana pencere: durum, portallar, kart oturumu; "Uygulamayı kapat" düğmesi yok, kapatma X + onay ile), `kart.html` (sürücü/PFX, PIN, sertifika seçimi, "Geçerli mi?", "İmzala"). Dış kaynak yok, CSP sıkı. Açık/koyu tema sistemi izler. |
| `token.rs` | PKCS#11 (cryptoki) + PKCS#12 (p12-keystore). Yalnız digitalSignature KU taşıyan ve özel anahtarı olan sertifikalar listelenir. |
| `cms.rs`, `xades.rs`, `pades.rs` | CAdES-BES attached, XAdES-BES (UBL `ext:ExtensionContent`), PAdES (`ETSI.CAdES.detached`, görünmez alan). |
| `xml.rs` | quick-xml üstüne küçük DOM + C14N 1.0 (W3C örnekleriyle test edildi). |
| `certs.rs`, `revocation.rs` | Kendi X.509 ayrıştırıcısı, zincir kurma (AIA ile indirme), OCSP, sonra CRL. |
| `jser.rs` | Java serileştirme yazıcı ve okuyucu (GİB arka ucu `application/octet-stream` Java nesneleri bekler). |
| `forms.rs`, `pdfgen.rs` | Başvuru JSON → model → PDF (Helvetica + CP1254 Türkçe). |
| `tlscert.rs` | Yerel TLS. |

## Platformlar (2026-12-08)

| Hedef | Derleme | Çalıştırma |
|---|---|---|
| Windows ARM64EC | yerel, test 19/19 | 8543'te asıl sürüm. x64 AKİS yükleniyor, TLS çalışıyor |
| Windows ARM64 | yerel, test 19/19 | arayüz + PFX ile imza seçimi denendi. Yalnız ARM64 sürücülerle kullanılabilir |
| Windows x64 | yerel | Gerçek AKİS kartıyla önceki sürüm denendi |
| Windows x86 | yerel | ana pencere açıldı (ARM64'te emülasyon) |
| Linux ARM64 | Docker (`rust:1-bookworm`), test 19/19 | Xvfb + WebKitGTK altında kart penceresi çizildi |
| Linux x64 | yalnız CI | yerelde olmadı: qemu altında rustc SIGSEGV veriyor. bookworm multiarch'ta webkit `-dev:amd64` kurulamıyor (`python3:amd64`) |
| macOS ARM64 / x64 | yalnız CI | Windows'tan `cargo check` olmuyor: `objc2-exception-helper` macOS SDK istiyor |

## Repo, sürüm ve güncelleme

- Repo: https://github.com/duruer/efatura-imza (public, GPL-3.0-only). 2026-12-08'de açıldı.
  Önce `efatura-ws` adıyla açıldı, aynı gün `efatura-imza` olarak yeniden adlandırıldı (yerel klasör de `personal/efatura-imza`). Uygulama/paket adı `efatura-ws` kaldı.
- `release.yml`: `main`'e her push'ta testler çalışır, sonra semantic-release (`.releaserc.json`, Conventional Commits) sürüm kararı verir. Sürüm varsa:
  - `scripts/set-version.sh` Cargo.toml/Cargo.lock'u günceller, `chore(release)` commit'i ve `vX.Y.Z` tag'i atılır, **taslak** release açılır.
  - 7 hedef derlenir, `tauri bundle` ile paketlenip imzalanır. `scripts/collect.sh` dosyaları `efatura-ws_<v>_<os>-<arch>…` adıyla yükler.
  - `scripts/latest-json.mjs` `.sig` dosyalarından `latest.json` üretir, release en son yayınlanır.
- `ci.yml`: diğer dallar ve PR'lar için derleme + test (8 hedef).
- Updater (`src/update.rs`, tauri-plugin-updater):
  - Açılıştan 10 sn sonra ve 6 saatte bir `releases/latest/download/latest.json` denetlenir. Elle denetim footer'dan yapılır.
  - Ana pencerede "Yeni sürüm hazır" bandı ve ilerleme çubuğu var.
  - Windows'ta NSIS passive kurulum yapılır. Linux'ta yalnız AppImage kendini günceller, deb/rpm'de indirme sayfası açılır. macOS'ta .app.tar.gz.
  - Kart işlemdeyken güncelleme reddedilir.
  - ARM64EC exe updater'a `windows-aarch64` hedefini kendisi bildirir (eklenti `arm64ec`'i tanımıyor).
  - Taşınabilir exe güncellenirse NSIS sürümü `%LOCALAPPDATA%`'ya kurulur.
- **Updater imza anahtarı:** `~/.tauri/efatura-ws.key` (+ `.key.password`, `.key.pub`). Repo dışındadır. GitHub secret'ları `TAURI_SIGNING_PRIVATE_KEY` ve `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`. Açık anahtar `tauri.conf.json` içinde. **Anahtar kaybolursa kurulu uygulamalar bir daha güncellenemez.** 1Password'e yedeklenmeli.
- Windows ARM paketi şöyle üretilir: ARM64EC exe `target/aarch64-pc-windows-msvc/release/`'e kopyalanır, `tauri bundle --target aarch64-pc-windows-msvc` ile paketlenir (yerelde denendi).

## Yerel TLS sertifikası

- İlk çalıştırmada CA üretilir. CA isim kısıtlamalıdır: yalnız `localhost`, `127.0.0.0/8`, `::1`. Bu CA tek bir leaf (`localhost`, 800 gün) imzalar.
- **CA özel anahtarı hemen atılır, diske yazılmaz.** Kısıtlama sayesinde kök başka bir site için kullanılamaz.
- Dosyalar: `%LOCALAPPDATA%\efatura-ws\tls\` (`ca.crt`, `ca.pem`, `localhost.pem`, `localhost.key`).
- Kurulum: CA, kullanıcının `Root` deposuna `certutil -user -addstore Root` ile eklenir. Windows onay penceresi açar. İlk çalıştırmada otomatik yapılır, elle de yapılabilir: `efatura-ws sertifika-kur` / `sertifika-kaldir`.
- Leaf'in süresine 30 günden az kalınca yeni CA ve leaf üretilir, eski CA depodan silinir.
- Firefox kendi deposunu kullanır. Windows'ta `security.enterprise_roots.enabled` açıksa (varsayılan) sorun olmaz.

## Derleme

```
cargo build --release --target aarch64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc
cargo build --release --target arm64ec-pc-windows-msvc   # Windows ARM'de önerilen
```

**ARM64EC (Windows ARM için asıl sürüm):** Süreç ARM64'te native çalışır, ama x64 ABI kullanır. Bu yüzden **x64 kart sürücülerini (AKİS `akisp11.dll`) aynı süreçte yükler**. Saf ARM64 DLL'leri yüklemez, onlar için `aarch64` exe var. Arayüzde "Windows ARM64" görünür, günlükte `arm64ec` yazar. 2026-12-08: AKİS PIN'siz denendi (`init_fallback`): 1 kart, 2 sertifika. 8543'teki asıl sürüm budur.
- ring 0.17.14 ARM64EC'yi desteklemiyor. C tarafı onu AArch64 sanıp asm bekliyor, build.rs asm derlemiyor, link `p256_*` / `bn_mul_mont_nohw` ile düşüyor. `vendor/ring` + `[patch.crates-io]` ile iki yama yapıldı (ara: `efatura-ws patch`):
  - `include/ring-core/target.h`: `_M_ARM64EC` genel 64-bit sayılır.
  - `crypto/fipsmodule/bn/internal.h`: `bn_umult_lohi` için `__umulh` (MSVC'de 128-bit tamsayı yok).
  - ring yükseltilirse yama yeniden uygulanmalı, sonra `cargo test --target arm64ec-pc-windows-msvc` ve TLS denenmeli.

- Tek exe, arayüz dosyaları gömülü (`custom-protocol` özelliği açık, dev sunucusu yok). Windows'ta WebView2 gerekir. Windows 11'de kurulu gelir.
- Linux: `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libayatana-appindicator3-dev libxdo-dev libssl-dev`. Çalışırken `libwebkit2gtk-4.1-0` + kart için `libpcsclite1`.
- Paketler (NSIS, deb/rpm/AppImage, app/dmg): `npx @tauri-apps/cli@2 build --target <triple>`.
- `.github/workflows/build.yml`: 7 hedefin hepsini derler, native olanlarda `cargo test` çalıştırır. macOS yalnız orada derlenebilir.
- 2026-12-08: önce GPUI Kit ile native arayüz denendi. Kullanıcı görünümü beğenmedi, Tauri'ye geçildi. GPUI Rust 1.100 istiyordu, artık o şart yok.

Release sürümü GUI alt sisteminde çalışır, konsol açmaz. Terminalden çalıştırılırsa `AttachConsole` ile çıktı verir. ring kullanılıyor (aws-lc değil), C/NASM araç zinciri gerekmez. ureq `rustls-no-provider` ile kullanılıyor.

**Updater ARM64EC yaması (`vendor/tauri-plugin-updater`, 2.14.1):** Eklentinin `updater_arch()` fonksiyonu `arm64ec`'i tanımıyor. `UpdaterBuilder::build()` bu yüzden `target` verilse de `UnsupportedArch` döndürüyordu. Yama `arm64ec` için `aarch64` döndürür. `[patch.crates-io]` ile bağlı. Eklentiyi yükseltirken yamayı yeniden uygula.

**AKİS sürücüsüz (`src/akis.rs`, 2026-12-08):** AKİS kart doğrudan PC/SC ile kullanılır, Akia / `akisp11.dll` gerekmez, her mimaride çalışır. Tek kaynak `AKIS-SPEC.md`. Spec, sürücü ile kart arasındaki APDU trafiğinden çıkarıldı (WinSCard proxy, PIN maskeli); DLL'in içi incelenmedi.
- Anahtar listesi PIN'siz PuKDF'ten (`2F02`) okunur. PrKDF VERIFY'dan önce `6982` verir. Sertifikalar CDF'ten okunur.
- PIN: `00 20 00 81 Lc <ASCII>`. İmza: MSE `00 22 41 B6 … 84 01 <80|keyRef>`, PSO `00 2A 9E 9A`. Cevap ham r‖s.
- `token::login`: DLL adında `akis` geçiyorsa (portal `akisp11.dll` gönderir) veya yol `native:akis` ise önce sürücüsüz yol denenir. PIN gönderildikten sonraki hatada DLL'e düşülmez. PIN öncesi hatada PKCS#11'e düşer. `EFATURA_WS_NO_NATIVE=1` sürücüsüz yolu kapatır.
- Kart penceresinde ilk seçenek "AKİS akıllı kart (sürücü gerekmez)". Oturum kapanınca kart resetlenir (güvenlik durumu silinir).
- Saf `aarch64` exe ile gerçek kartta doğrulandı: giriş + 2 imza, imzalar sertifikayla doğrulandı. PIN'li test: `EFWS_PIN_FILE=<dosya> cargo test native_login_sign -- --ignored --nocapture`. PIN'siz: `cargo test akis::probe::read_only -- --ignored --nocapture`.
- RSA AKİS kartlar gözlenmedi, onlar PKCS#11'e kalır.

**Kart sürücüsü mimarisi:** PKCS#11 kütüphanesi ile program aynı mimaride olmalı (ARM64EC → x64 sürücü). `lib_archs` PE, ELF ve Mach-O (universal dahil) başlığını okur. Uymayan sürücü kart penceresinde kırmızı uyarıyla gösterilir, PIN istenmez. Sürücü yalnız x64 ise (çoğu AKİS/Safenet kurulumu) **x64 exe** kullan. ARM64'te emülasyonla çalışır. Bu makinedeki `C:\Windows\System32\akisp11.dll` x64 (PE machine `0x8664`), yani burada x64 exe kullanılmalı. Program DLL'i yüklemeden önce PE başlığını okur. Mimari uymazsa "mimarisiyle uyumlu değil" mesajı verir (`WrongArch`). Yüklenemeyen sürücü "şifre yanlış" mesajına düşmez. 2026-12-08: ilk denemede ARM64 exe bu yüzden yanlışlıkla şifre mesajı vermişti, PIN karta gitmemişti.

**AKİS `C_Initialize`:** `akisp11.dll` (PKCS#11 2.40, `C_GetInterface` yok) yalnız `C_Initialize(NULL)` kabul eder. Bayraksız olsa bile herhangi bir `CK_C_INITIALIZE_ARGS` için `CKR_ARGUMENTS_BAD` (0x7) döner. cryptoki hep struct gönderir. Bu yüzden `ArgumentsBad` gelince `initialize_null()` DLL'in dışa açtığı `C_Initialize`'ı NULL ile çağırır. Aynı DLL örneği olduğu için cryptoki de başlatılmış olur. `get_token_info` AKİS'te `ParseInt` hatası verir, kullanılmamalı. PIN'siz deneme: `EFWS_PROBE_LIB=<dll> cargo test --target x86_64-pc-windows-msvc init_fallback -- --ignored --nocapture`.

## Çalıştırma

- `efatura-ws`: ana pencere açılır. Port 8543 doluysa (ör. orijinal Java uygulaması açık) "EFatura imza uygulaması açık olduğu için tekrar çalıştırılamadı" uyarısı çıkar.
- Günlük: `%TEMP%\EFaturaWebSocketLog\Log_yyyyMMdd.txt`. Orijinal uygulamayla aynı dosyaya yazılır. PIN yazılmaz.
- Ortam değişkenleri:
  - `EFATURA_WS_DATA`: veri klasörü.
  - `EFATURA_WS_PORT`: yalnız test içindir, portallar hep 8543'e bağlanır.
  - `EFATURA_WS_DEV_ORIGIN`: ek Origin.
  - `EFATURA_WS_DEBUG`
  - `EFATURA_WS_NO_TRUST_INSTALL`: test sırasında kökü kurmaz.
  - `HSM_IMZA_TEST=true`: imza öncesi geçerlilik kontrolünü atlar. Orijinalde de var.
  - `EFATURA_WS_BYPASS_CRL`

## Test

- `cargo test`: 19 birim testi (C14N W3C örnekleri, Java serileştirme, PDF, form, URL/Origin).
- `cargo test e2e -- --ignored` (env: `EFWS_TEST_PFX`, `EFWS_TEST_PIN`, `EFWS_TEST_OUT`, `HSM_IMZA_TEST=true`): PFX ile CAdES, XAdES, form PDF ve PAdES üretir.
- 2026-12-08 tarihinde RSA-2048 ve P-256 test PFX'leriyle bağımsız doğrulama yapıldı:
  - CAdES ve PAdES: `openssl cms -verify` geçti.
  - XAdES: JDK `javax.xml.crypto` çekirdek doğrulaması geçti, iki referans da doğru.
  - Java serileştirme: JDK `ObjectInputStream` okudu. Ters yönde (`cargo test java_stream -- --ignored`, `EFWS_RESP`) Rust okudu.
- Canlı sunucu Node istemcisiyle ARM64 ve x64 (emülasyon) üzerinde test edildi: karşılama sayfası, `/api` ve `/ui` Host/Origin reddi (403), kötü Origin için WS 1008, `firstconnect`, PFX girişi, yanlış PIN mesajı.

## Gerçek kartla doğrulananlar (2026-12-08, AKİS, x64 exe)

- e-Arşiv portalına kartla giriş çalıştı: `jsKartaGiris` + `jsGirisMetniAssosImzala`.
- Kart: 2 sertifika, ikisi de EC P-384 (Mali Mühür ESHS Sürüm 3 → KamuSM Kurumsal Kök Sürüm 2).
  - `SIGN0`: Sayısal İmza, listelenir.
  - `SIGN1`: yalnız Anahtar Değişimi, KU filtresiyle elenir. Doğru davranış.
- Zincir kurma ve OCSP/CRL doğrulaması `Valid`. Kart `CKM_ECDSA` ve `CKM_RSA_PKCS` destekler, `*_SHAxxx` birleşik mekanizmaları desteklemez. Kod ham ECDSA + ön özet kullanıyor.
- PIN'siz kart denetimi: `EFWS_PROBE_LIB=<dll> cargo test --target x86_64-pc-windows-msvc card_audit -- --ignored --nocapture`.
- P-384 PFX ile CAdES, PAdES (`ecdsa-with-SHA384`) ve XAdES (`ecdsa-sha384`) bağımsız araçlarla doğrulandı.

## PIN güvenliği

- `LoginError::Access` yalnız PIN gerçekten karta (`C_Login`) veya PFX'e verilip reddedildiğinde kullanılır. Giriş döngüsü bu durumda hemen durur, PIN ikinci kez gönderilmez. PIN öncesi hatalar `Other` olur ve portalda "kartınızı bağladığınızdan emin olunuz" mesajını verir.
- `find_library` aynı fiziksel dosyayı tek kez döndürür (canonicalize + küçük harf). Eskiden `system32` ve `System32` iki ayrı aday sayılıyordu.

## Diyalog test kancası

`EFATURA_WS_DEV_UI=kart` başlangıçtan 1,5 sn sonra bir kart seçimi isteği başlatır. `EFATURA_WS_DEV_UI=dosya` ise PDF seçimini başlatır. Sonuç günlüğe yazılır (`(test) kart seçimi sonucu: true`). 2026-12-08'de Windows ARM64'te denendi: PFX seçimi (native dosya penceresi), giriş, sertifika listesi, İmzala → `true`, pencerenin kapanması ve ana pencerede oturumun görünmesi. X'e basınca kapatma onayı çıkıyor.

## Denenmemiş (gerçek kart + GİB portalı gerekir)

- Kart çıkarılınca oturumun düşmesi (PKCS#11 ve sürücüsüz AKİS).
- Sürücüsüz AKİS: Linux/macOS (`pcscd` / CryptoTokenKit PC/SC), yanlış PIN cevabı (`63Cx`, kasıtlı denenmedi).
- GİB arka ucuyla tam akışlar: oturum kodu, imzalı giriş, toplu imza indirme/yükleme, iptal/itiraz, başvuru yükleme.
- Spec'teki belirsizlikler: toplu imzada `docType` / `doc-type` parametre adı; XAdES `X509IssuerName` biçimi; e-Defter yanıtında 1 mi 2 mi nesne döndüğü (kod ikincisi varsa onu, yoksa birinciyi kullanır); sadece nonRepudiation KU taşıyan NES sertifikaları KU filtresinde elenebilir.
- Toplu imza ve BİS'te açılan kart penceresi ve PDF seçimi gerçek portal akışından açılarak denenmedi. Test kancasıyla denendi.

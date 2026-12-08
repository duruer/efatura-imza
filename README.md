<p align="center">
  <img src="docs/images/banner.svg" alt="efatura-imza: GİB portalları için e-imza aracı" width="100%">
</p>

<p align="center">
  <a href="https://github.com/duruer/efatura-imza/releases/latest"><img src="https://img.shields.io/github/v/release/duruer/efatura-imza?style=for-the-badge&logo=github&label=s%C3%BCr%C3%BCm&color=5a3caa" alt="Son sürüm"></a>
  <a href="https://github.com/duruer/efatura-imza/releases"><img src="https://img.shields.io/github/downloads/duruer/efatura-imza/total?style=for-the-badge&logo=github&label=indirme&color=2a2f78" alt="İndirme"></a>
  <a href="https://github.com/duruer/efatura-imza/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/duruer/efatura-imza/release.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=derleme" alt="Derleme"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisans-GPL--3.0-c8102e?style=for-the-badge" alt="GPL-3.0"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-x64%20%C2%B7%20x86%20%C2%B7%20ARM64-0078D4?style=flat-square&logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/Linux-x64%20%C2%B7%20ARM64-FCC624?style=flat-square&logo=linux&logoColor=black" alt="Linux">
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20%C2%B7%20Intel-000000?style=flat-square&logo=apple&logoColor=white" alt="macOS">
  <img src="https://img.shields.io/badge/Rust-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/Tauri%202-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri 2">
</p>

<p align="center">
  <b>GİB portallarındaki e-imza işlemleri için Java'ya ve kart sürücüsü kurulumuna gerek bırakmayan, açık kaynak imzalama aracı.</b><br>
  e-Fatura · e-Arşiv · e-Defter · e-Bilet · İptal/İtiraz · e-Belge başvuruları
</p>

<p align="center">
  <a href="#-i̇ndir"><b>İndir</b></a> ·
  <a href="#-özellikler"><b>Özellikler</b></a> ·
  <a href="#-nasıl-çalışır"><b>Nasıl çalışır?</b></a> ·
  <a href="#-sss"><b>SSS</b></a> ·
  <a href="#️-derleme"><b>Derleme</b></a>
</p>

<p align="center">
  <img src="docs/images/showcase.png" alt="Ana pencere ve kart giriş penceresi" width="100%">
</p>

> [!NOTE]
> Gelir İdaresi Başkanlığı ile bir ilişkisi yoktur, resmî bir yazılım değildir. Kod, GİB'in Java "EFatura Web Socket"
> aracının yalnızca dışarıdan gözlenen davranışını tarif eden bir şartnameden ([`SPEC.md`](SPEC.md)) clean-room olarak
> yazılmıştır. Portallarda hiçbir değişiklik gerekmez: uygulama, orijinal araçla aynı adresten (`wss://localhost:8543`)
> hizmet verir.

## ✨ Özellikler

<table>
<tr>
<td width="50%" valign="top">

### ☕ Java yok
Java kurmanız, sürüm uyumsuzluğuyla ya da `.jnlp` dosyalarıyla uğraşmanız gerekmez. Tek ve küçük bir uygulama,
açılır açılmaz portallara hizmet verir.

### 💳 Sürücüsüz AKİS
AKİS akıllı kartlar (Mali Mühür vb.) **Akia veya başka bir sürücü kurmadan** doğrudan kart okuyucu üzerinden
kullanılır. Bu yüzden Windows ARM, Linux ARM ve macOS'ta da çalışır.

### 🖊️ Tüm imza türleri
E-imza ile giriş, toplu UBL imzası (XAdES), PDF imzası (PAdES), iptal/itiraz (CAdES) ve e-Belge başvuru formları.

</td>
<td width="50%" valign="top">

### 🖥️ Her platform, her işlemci
Windows x64 / x86 / ARM64, Linux x64 / ARM64, macOS Apple Silicon / Intel. Hepsi yerel olarak derlenir, emülasyon
gerekmez.

### 🔄 Kendini günceller
Yeni sürüm çıkınca uygulama haber verir ve tek tıkla güncellenir. Güncellemeler imzalıdır. İmzası tutmayan bir
paket kurulmaz.

### 🔐 Güvenli varsayılanlar
Yerel TLS sertifikası yalnız `localhost` için geçerlidir. Üreten CA'nın anahtarı hemen silinir. Yalnız GİB
portallarından gelen bağlantılar kabul edilir.

</td>
</tr>
</table>

## 📥 İndir

[**Son sürümü**](https://github.com/duruer/efatura-imza/releases/latest) açıp işletim sisteminize uygun dosyayı indirin.
Her sistem için hem kurulum paketi hem de kurulum gerektirmeyen (portable) sürüm vardır.

| Sistem | Kurulum | Kurulumsuz (portable) |
|---|---|---|
| **Windows x64** | `…_windows-x64-setup.exe` | `…_windows-x64-portable.exe` |
| **Windows ARM** (Surface, Snapdragon) | `…_windows-arm64-setup.exe` | `…_windows-arm64-portable.exe` |
| **Windows 32-bit** | `…_windows-x86-setup.exe` | `…_windows-x86-portable.exe` |
| **Linux** x64 / ARM64 | `.deb`, `.rpm` | `.AppImage` |
| **macOS** Apple Silicon / Intel | `…_macos-arm64.dmg` / `…_macos-x64.dmg` | `….app.tar.gz` |

Kendini güncelleyenler: Windows kurulumu, AppImage ve macOS uygulaması. Windows portable, `.deb` ve `.rpm` sürümleri
yeni sürüm çıkınca indirme sayfasını açar.

> [!TIP]
> Paketler kod imzası (Authenticode / Apple notarization) taşımaz.
> - **Windows:** SmartScreen uyarısında "Ek bilgi → Yine de çalıştır".
> - **macOS:** İlk açılışta sağ tık → Aç, ya da `xattr -dr com.apple.quarantine /Applications/efatura-ws.app`.
> - **Linux:** Akıllı kart için `pcscd` servisi çalışıyor olmalıdır (`sudo systemctl enable --now pcscd`).

## 🚀 Kullanım

1. Uygulamayı açın. Pencerede **"Uygulama çalışıyor"** yazısını görün.
2. Tarayıcıda GİB portalını açın (pencerede kısayolları var) ve **e-imza ile giriş** ya da imzalama işlemini başlatın.
3. Açılan pencerede kartınızı (veya PFX dosyanızı) seçin, şifrenizi girin, sertifikanızı seçip **İmzala**'ya basın.

<p align="center">
  <img src="docs/images/kart-surucusuz.png" alt="Kart seçimi: sürücüsüz AKİS" width="45%">
  &nbsp;
  <img src="docs/images/kart-sertifika.png" alt="Sertifika seçimi" width="45%">
</p>

Kart oturumu siz kapatana kadar açık kalır. Sonraki imzalarda şifre yeniden sorulmaz.

## 🧩 Nasıl çalışır?

<p align="center">
  <img src="docs/images/nasil-calisir.svg" alt="GİB portalı, wss://localhost:8543 üzerinden efatura-imza'ya bağlanır; uygulama AKİS karta PC/SC ile, diğer kartlara PKCS#11 ile, PFX dosyasına ve OCSP/CRL doğrulamasına gider" width="100%">
</p>

- Portal, tarayıcıdan yerel bilgisayardaki uygulamaya güvenli WebSocket ile bağlanır. Orijinal Java aracıyla aynı
  protokol kullanılır.
- İmza kartta atılır. Özel anahtar karttan hiçbir zaman çıkmaz.
- AKİS kartların protokolü [`AKIS-SPEC.md`](AKIS-SPEC.md)'de belgelenmiştir. Diğer kartlar üreticinin PKCS#11
  sürücüsüyle kullanılır.

## ❓ SSS

<details>
<summary><b>Orijinal Java aracından farkı ne?</b></summary>

Aynı işi yapar, portallar farkı anlamaz. Java ve kart sürücüsü kurulumu gerekmez. Yerel olarak derlendiği için ARM
işlemcili bilgisayarlarda da hızlı çalışır. Kendini günceller.
</details>

<details>
<summary><b>Akia / AKİS sürücüsünü kaldırabilir miyim?</b></summary>

EC (P-384) anahtarlı AKİS kartlar (ör. Mali Mühür) için evet. Uygulama karta doğrudan bağlanır. Kart şifresini
değiştirmek veya bloke şifreyi açmak için yine resmî araç gerekir. RSA anahtarlı AKİS kartlar sürücüyle çalışmaya
devam eder.
</details>

<details>
<summary><b>Başka bir kart (SafeNet, Gemalto…) kullanıyorum.</b></summary>

Kart penceresinde listeden sürücünüzü seçin veya "Başka PKCS#11 sürücüsü" ile sürücü dosyasını gösterin. Sürücü ile
uygulamanın işlemci mimarisi aynı olmalıdır. Windows ARM sürümü x64 sürücüleri de yükleyebilir.
</details>

<details>
<summary><b>Şifrem başka bir yere gönderiliyor mu?</b></summary>

Hayır. Şifre yalnız karta (veya PFX dosyasını açmak için) kullanılır, diske ve günlüklere yazılmaz. Kart şifreyi
reddederse uygulama aynı şifreyi ikinci kez denemez. Böylece yanlış şifre yüzünden kartınız kilitlenmez.
</details>

<details>
<summary><b>"EFatura imza uygulaması açık olduğu için tekrar çalıştırılamadı" hatası alıyorum.</b></summary>

Orijinal Java aracı veya bu uygulamanın başka bir kopyası açıktır. Onu kapatıp yeniden deneyin.
</details>

## 🛠️ Derleme

```bash
cargo build --release                     # uygulama
npx @tauri-apps/cli@2 bundle              # kurulum paketleri
```

Linux bağımlılıkları: `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libayatana-appindicator3-dev libxdo-dev
libssl-dev libpcsclite-dev`. Ayrıntılar: [AGENT.md](AGENT.md).

## 🤝 Katkı ve sürümler

Sürümler [semantic-release](https://semantic-release.gitbook.io/) ile `main` dalına her push'ta otomatik çıkar.
Commit mesajları [Conventional Commits](https://www.conventionalcommits.org/) biçiminde olmalıdır:
`fix: …` yama, `feat: …` küçük sürüm, `feat!: …` / `BREAKING CHANGE:` büyük sürüm.

Hata bildirimi ve önerileriniz için [issue](https://github.com/duruer/efatura-imza/issues) açabilirsiniz.

## 📜 Lisans

[GPL-3.0](LICENSE). `vendor/ring` (Apache-2.0 AND ISC) ve `vendor/tauri-plugin-updater` (Apache-2.0 OR MIT) kendi
lisanslarıyla dağıtılır.

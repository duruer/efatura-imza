# efatura-ws

GİB portallarının (e-Fatura, e-Arşiv, e-Defter, e-Bilet, iptal/itiraz, e-belge başvuru) e-imza için kullandığı
Java "EFatura Web Socket" imzalama aracının yerine geçen, **Java gerektirmeyen** açık kaynak bir uygulama.

> Gelir İdaresi Başkanlığı ile bir ilişkisi yoktur, resmî bir yazılım değildir. Kod, orijinal programın yalnızca
> dışarıdan gözlenen davranışını tarif eden bir şartnameden (`SPEC.md`) clean-room olarak yazılmıştır.

- `wss://localhost:8543` üzerinden portallara hizmet verir, portallarda hiçbir değişiklik gerekmez.
- E-imza ile giriş, toplu UBL (XAdES) ve PDF (PAdES) imza, iptal/itiraz (CAdES) ve başvuru formları.
- AKİS akıllı kart **ek program kurmadan** (doğrudan kart okuyucu, PC/SC), diğer kartlar PKCS#11 sürücüsüyle
  (SafeNet…), ya da PFX/P12 dosyası.
- Uygulama içinden otomatik güncelleme (imzalı paketler).

## İndirme

[Son sürüm](https://github.com/duruer/efatura-ws/releases/latest) sayfasından işletim sisteminize uygun dosyayı indirin:

| Sistem | Dosya |
|---|---|
| Windows x64 | `…_windows-x64-setup.exe` |
| Windows ARM (Surface, Snapdragon) | `…_windows-arm64-setup.exe` |
| Windows 32-bit | `…_windows-x86-setup.exe` |
| Linux x64 / ARM64 | `.AppImage` (kendini günceller), `.deb`, `.rpm` |
| macOS Apple Silicon / Intel | `…_macos-arm64.dmg` / `…_macos-x64.dmg` |

Paketler kod imzası (Authenticode / Apple notarization) taşımaz:
- Windows SmartScreen "Ek bilgi → Yine de çalıştır" isteyebilir.
- macOS'ta ilk açılışta sağ tık → Aç, ya da `xattr -dr com.apple.quarantine /Applications/efatura-ws.app`.

Güncellemeler ayrıca kendi anahtarımızla imzalanır. Uygulama imzası tutmayan bir güncellemeyi kurmaz.

**AKİS:** EC (P-384) anahtarlı AKİS kartlar (ör. Mali Mühür) TÜBİTAK sürücüsü (Akia) kurulmadan, her işletim sistemi
ve işlemcide doğrudan kart okuyucu üzerinden kullanılır. Protokol notları: [`AKIS-SPEC.md`](AKIS-SPEC.md). Linux'ta
`pcscd` çalışıyor olmalıdır. RSA anahtarlı kartlar için sürücü gerekir.

**Kart sürücüsü (diğer kartlar):** PKCS#11 sürücüsü ile uygulama aynı mimaride olmalıdır. Windows ARM sürümü ARM64EC
olarak derlenir ve x64 kart sürücülerini doğrudan kullanabilir.

**Yerel sertifika:** İlk açılışta yalnız `localhost` için geçerli (isim kısıtlamalı) bir yerel CA üretilip
kullanıcının güvenilen köklerine eklenir. CA'nın özel anahtarı hemen silinir, diske yazılmaz.

## Derleme

```
cargo build --release
```

Linux'ta: `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libayatana-appindicator3-dev libxdo-dev libssl-dev`.
Paketler: `npx @tauri-apps/cli@2 bundle`. Ayrıntılar: [AGENT.md](AGENT.md).

## Katkı ve sürümler

Sürümler [semantic-release](https://semantic-release.gitbook.io/) ile `main` dalına her push'ta otomatik çıkar.
Commit mesajları [Conventional Commits](https://www.conventionalcommits.org/) biçiminde olmalıdır:
`fix: …` yama, `feat: …` küçük sürüm, `feat!: …` / `BREAKING CHANGE:` büyük sürüm.

## Lisans

[GPL-3.0](LICENSE). `vendor/ring` kendi lisansıyla (Apache-2.0 AND ISC) dağıtılır.

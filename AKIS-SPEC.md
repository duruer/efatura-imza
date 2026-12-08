# AKİS akıllı kart: sürücüsüz (PC/SC) erişim için gözlemlenen protokol

Bu belge, `src/akis.rs`'in tek kaynağıdır (clean-room). Bilgiler TÜBİTAK sürücüsünün (`akisp11.dll`) **içi incelenerek
değil**, sürücü ile kart arasındaki PC/SC trafiğinin (`SCardTransmit`) kaydedilmesiyle elde edildi (2026-12-08).
Kayıt, kart sahibinin kendi kartı ve kendi PIN'iyle yapıldı. PIN verisi kayıtlarda maskelendi.

Gözlenen kart: AKİS (Mali Mühür), ATR `3B9F978131FE4580655443D3230231C073F62180810552`, T=1. Okuyucu sıradan bir CCID
okuyucu ve işletim sisteminin kendi sürücüsüyle çalışıyor. Komutların hepsi ISO 7816-4. CLA `00`, secure messaging yok.

## Dosya sistemi (ISO 7816-15 / PKCS#15)

| Adım | APDU | Cevap |
|---|---|---|
| MF seç | `00 A4 00 00 02 3F00 00` | FCI `62 …`, `9000` |
| PKCS#15 uygulamasını seç (AID `"PKCS-15"`) | `00 A4 04 00 07 504B43532D3135 00` | FCI, `9000` |
| EF seç (geçerli DF altında) | `00 A4 02 00 02 <FID> 00` | FCI: `62 L 80 02 <boyut> 82 01 01 83 02 <FID> 88 00 A1 …` |
| Oku | `00 B0 <ofs hi> <ofs lo> <n>` | veri + `9000`. Sürücü en fazla `E6` (230) bayt okuyor. |

- EF boyutu FCI'daki `80` etiketinden alınır. Boyutu 0 olan EF olabilir (`2F05`).
- **ODF** `5031`: `[n] { Path { OCTET STRING <FID> } }` listesi. Gözlenen:
  - `A0` → `2F01` (PrKDF)
  - `A1` → `2F02` (PuKDF)
  - `A3` → `2F03`
  - `A4` → `2F04` (CDF)
  - `A7` → `2F05` (DODF, boş)
  - AODF (`A8`) yok. PIN bilgisi dosya sisteminde tanımlı değil.
- **PrKDF** girdisi `[0]` (privateECKey):
  - `CommonObjectAttributes { label UTF8String, flags BIT STRING }`
  - `CommonKeyAttributes { iD OCTET STRING, usage BIT STRING, native BOOLEAN, keyReference INTEGER }`
  - `[1] { Path(boş), açık eğri parametreleri … }`
  - Gözlenen `keyReference` değerleri: 1, 2.
- **PrKDF PIN ister:** VERIFY'dan önce `00 B0` → `6982`. Sürücü PIN'den önce **PuKDF**'i (`2F02`) okur. PuKDF girdisi
  `[0]` (publicECKey) aynı `CommonObjectAttributes` / `CommonKeyAttributes` yapısındadır: aynı etiket, iD ve
  `keyReference`. Ardından `[1] { [0] { açık anahtar … }, eğri parametreleri }` gelir. Anahtar listesi PIN'siz buradan
  çıkarılır.
- **CDF** girdisi `SEQUENCE` (x509Certificate):
  - `CommonObjectAttributes { label }`
  - `CommonCertificateAttributes { iD, authority BOOLEAN, … }`
  - `[0] NULL`
  - `[1] { Path { OCTET STRING <FID> }, subject, [0] issuer, serialNumber }`
- Sertifika ile anahtar `iD` üzerinden eşleşir. Sertifika DER olarak ilgili EF'te durur (gözlenen `2F11`, `2F12`).
- Dosyaların sonunda dolgu olabilir. `00` ya da `FF` etiketi görülünce okumayı bırak.

## PIN

- `00 20 00 81 <Lc> <PIN>`: PIN'in ASCII rakamları; dolgu yok, `Lc` = PIN uzunluğu. Başarılıysa `9000`.
- Doğru PIN'li her VERIFY'dan sonra sürücünün kartın deneme bayraklarını temiz gösterdiği görüldü
  (`CKF_USER_PIN_COUNT_LOW` = 0).
- Verisiz VERIFY (`00 20 00 81`) **desteklenmiyor**, `6700` döner. Kalan hak bununla okunamaz.
  `6700` cevabından sonra sayacın düşmediği görüldü.
- Yanlış PIN için ISO cevabı `63Cx` (x = kalan hak), kilitli PIN için `6983` beklenir. Bunlar gözlenmedi, kasıtlı
  olarak denenmedi.
- Sürücü her işlemden önce VERIFY'ı yeniden gönderiyor (PIN'i bellekte tutuyor).
- `00 CA 01 04 00` (GET DATA) sürücünün token bilgisini okurken kullandığı tescilli bir sorgu. Biçimi bilinmiyor,
  kullanılmıyor.

## İmza (EC, P-384)

1. VERIFY (yukarıda)
2. MSE SET (DST): `00 22 41 B6 06 80 01 9B 84 01 <80 | keyReference>`
   - `80 01 9B`: algoritma (önceden hesaplanmış özet üzerinde ECDSA)
   - `84 01 81`: `keyReference` 1, `84 01 82`: `keyReference` 2
3. PSO COMPUTE DIGITAL SIGNATURE: `00 2A 9E 9A <Lc> <özet> 00`. Gözlenen: Lc = `30`, SHA-384 özeti.
   - Cevap: ham `r ‖ s` (96 bayt) + `9000`.
   - İmza, karttaki sertifikanın açık anahtarıyla doğrulandı.

RSA anahtarlı AKİS kartlar gözlenmedi; onlar için PKCS#11 sürücüsü kullanılmaya devam edilir.

## Uygulamadaki güvenlik kuralları

- Kart PKCS#15 yapısıyla tanınmadan, anahtar ve sertifika eşleşmeden PIN gönderilmez.
- PIN yalnız `9000` sonrası bellekte tutulur, oturum kapanınca silinir. `63Cx` / `6983` / başka bir cevap gelirse
  PIN silinir, aynı PIN ikinci kez gönderilmez.
- İmza öncesi önce doğrudan MSE + PSO denenir. Kart güvenlik durumunu düşürmüşse (`6982`) tek VERIFY + tekrar yapılır.

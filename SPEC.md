# EFatura Web Socket: behavioral specification (clean-room)

Target of this document: an interoperable reimplementation (planned in Rust) of GİB's Java Web Start
signing helper "EFatura Web Socket" (JNLP main class `tr.com.cs.imz.websocket.ImzWebSocketMain`,
window title version `v20260923`). The author of the reimplementation must not need the Java code.

This spec describes behavior, protocol and data formats only. Identifiers in backticks
(class names, JSON keys, message names, error strings, OIDs, URIs) are interface facts.

Source analysed (2026-12-08): `EfaturaWebSocket.jar`, `lib/CSSigner.jar` (CSSigner API 1.0.101, build 03.08.2026),
`lib/pades.jar`, `lib/IAIKPKCS11Wrapper.jar` (not used by the analysed code paths), JNLP from
`https://ebelge.gib.gov.tr/EFaturaWebSocket/EFaturaWebSocket.jnlp`. Third-party libraries (Jetty 9.0.4,
BouncyCastle 1.79, OpenPDF 1.3.41, Apache Santuario inside CSSigner, org.json) were treated as black boxes
with their documented public behavior.

Conventions:
- "MUST" = needed for the portal or the GİB servers to accept the result.
- "Original:" = what the Java app does, where a reimplementation may choose to differ.
- "UNCERTAIN:" = could not be settled from bytecode.

---

## 0. Architecture in one page

```
Browser (GİB portal page, JS) --wss://localhost:8543/ (JSON text frames)--> helper
helper --> PKCS#11 smart card / HSM (Turkish e-imza card or "mali mühür")
helper --HTTPS POST, Java-serialized objects--> GİB server (<serverBase>/esign, /dispatch, or <serverBase>/<pathEx>)
helper --text frame containing a JavaScript snippet or JSON--> browser
```

Key facts:
1. One TLS listener on `localhost:8543`. It serves both a tiny HTML page (`GET /`) and the WebSocket upgrade
   (any path; the portal uses `/`).
2. The browser sends JSON objects with a `"method"` key. Most replies are **JavaScript source strings**
   (e.g. `applet_oturumkoduAlindi("..","..","..");`) that the portal page `eval`s. Application-form flows
   reply with JSON objects instead.
3. The helper itself talks to GİB back-end servlets with **Java Object Serialization** over HTTPS POST
   (`Content-Type: application/x-java-serialized-object`). A reimplementation MUST write and read that
   stream format for a small set of classes (section 6).
4. Signatures produced:
   - CMS/CAdES-BES attached SignedData over UTF-8 text (portal login and "veri imzala" flows).
   - XAdES-BES enveloped signature placed inside a UBL document's `ext:ExtensionContent` (invoice and
     other UBL documents).
   - PAdES (`ETSI.CAdES.detached`) invisible signature on PDFs (generated application forms, user-chosen
     PDFs, server-provided PDFs).
5. One process-wide signing session: a PKCS#11 login and a chosen certificate are cached across WebSocket
   connections until logout, card removal or app exit.

---

## 1. Startup, process, GUI, shutdown

### 1.1 Process start

Order of actions at start:

1. Set the internal flag "add signature-policy attribute to CMS" to **false** (Java system property
   `addPolicyForEPES=false`). Effect: no signature-policy attribute in CMS (section 8.1).
2. Redirect stdout and stderr (UTF-8, append) to a daily log file:
   `<java.io.tmpdir>/EFaturaWebSocketLog/Log_<yyyyMMdd>.txt`. The directory is created if missing.
   On Windows `java.io.tmpdir` is normally `%TEMP%`.
3. Log Java version, vendor, home, VM name, OS arch, data model.
4. Install a process-wide HTTPS hostname verifier that accepts every host name. (Certificate chain
   validation of outgoing HTTPS still uses the JVM default trust store; only the host-name check is off.)
   A reimplementation SHOULD do normal host-name verification; the target hosts are restricted anyway
   (section 3.2).
5. Start the server (section 2).
6. If the server fails to start (in practice: port 8543 already in use, i.e. another instance runs), show
   a modal error dialog and exit with code 1:
   - title `Hata`, message `EFatura imza uygulaması açık olduğu için tekrar çalıştırılamadı`
   This is the only single-instance mechanism (no lock file, no IPC).
7. On success, build and show the main window, then open the default browser at
   `https://localhost:8543/` (so the user can accept the self-signed certificate and sees the welcome page).
8. Block until the server stops.

### 1.2 Main window

- Title: `EFatura İmza Uygulaması v20260923`.
- Size 601 x 300 px, not resizable. Content: one image (`gib.jpg`, GİB logo banner).
- Menu bar with one menu `Menü`:
  - `Log Dizini` (folder icon): opens `<java.io.tmpdir>/EFaturaWebSocketLog` in the OS file manager.
  - `Kapat` (mnemonic B): confirmation dialog (below); "Yes" exits with code 0.
- Window close button: does not close directly. It shows the same confirmation:
  - title `Uyarı`, Yes/No/Cancel dialog, message
    `Uygulamayı kapatırsanız imzalama aracı desteği gereken işlemleri yapamayacaksınız.\nUygulamayı kapatmak istediğinizden emin misiniz?`
  - On "Yes" (window close path): log out of the PKCS#11 session (section 7.6), then exit 0.
    (Original: the menu path exits without the explicit logout.)
- No system-tray icon.
- Window state changes driven by signing flows:
  - "bring to front" = minimize then restore the main window, so dialogs appear on top.
  - "minimize" = iconify the window after a flow ends.

### 1.3 Shutdown

Only through the GUI (section 1.2) or process kill. There is no shutdown message over the socket.

---

## 2. Network listener

### 2.1 Socket and TLS

| Item | Value |
|---|---|
| Bind host | `localhost` (Original: Jetty resolves it; on typical Windows this binds the first resolved address, usually `127.0.0.1`; UNCERTAIN whether `::1` is also bound). A reimplementation SHOULD bind both `127.0.0.1` and `::1`. |
| Port | `8543` |
| Protocol | TLS only (no plain `ws://` / `http://` listener), HTTP/1.1. |
| ALPN / HTTP2 | none |
| Client auth | none |

Server certificate (bundled JKS keystore `resources/certs/keystore.jks`, alias `wsscert`, protected by a
password hard-coded in the jar; the private key is therefore public knowledge and gives no security):

| Field | Value |
|---|---|
| Subject = Issuer (self-signed) | `C=TR, ST=TR, L=Ankara, O=Gelir İdaresi Başkanlığı, OU=Gelir İdaresi Başkanlığı, CN=localhost` |
| Serial | `20ae8cde701b56300df5c04deee90d4db9bc717c` |
| Validity | 2026-10-13 16:31:19 +03:00 to 2036-10-10 16:31:19 +03:00 |
| Key | RSA 2048, signature SHA256withRSA |
| Basic constraints | critical, CA:true, pathLen 0 |
| Key usage | critical: digitalSignature, keyEncipherment, keyCertSign, cRLSign |
| EKU | serverAuth |
| SAN | DNS `localhost`, IP `127.0.0.1`, IP `::1` |
| SHA-256 fingerprint | `DE:A9:63:FF:CE:0D:8A:ED:11:5F:76:AE:14:90:E2:B2:4B:30:01:29:C6:99:C9:9A:A1:6F:B7:FE:F2:D4:AA:20` |

Implications for a replacement:
- The browser must trust the server certificate. With the original, users either click through the
  warning on `https://localhost:8543/` (opened automatically at start) or import `localhost.cer`.
- A replacement SHOULD generate its own per-install key pair and certificate with the same SAN set
  (`localhost`, `127.0.0.1`, `::1`) and install it into the OS / browser trust store. It does not need
  the GİB key. The portal does not pin the certificate (UNCERTAIN, verify against portal JS: no pinning
  is possible from page JS anyway).

### 2.2 HTTP endpoints

Request routing: every incoming request is first offered to the WebSocket upgrade handler. If it is a
valid WebSocket upgrade, it is accepted on **any path**. Otherwise it falls through to a servlet mapped to
`/` (Jetty "default servlet" mapping, so it answers every path and every GET).

`GET <any path>` (non-upgrade):
- Status 200, `Content-Type: text/html;charset=utf-8`.
- Body: a fixed welcome page (HTML fragment, no `<html>` wrapper). Exact text is not protocol-relevant;
  content summary:
  - red H1: `Gelir İdaresi Başkanlığı imzalama aracına hoşgeldiniz.`
  - bullets telling the user to open the portal in this browser and keep the tool running;
  - heading `İmzalama Aracı Desteği ile;` and links:
    - e-Fatura Portal: `https://portal.efatura.gov.tr/efatura/wsctgirisSSL.jsp`
    - e-Defter Portal: `https://edefter.gib.gov.tr`
    - e-Bilet Portal: `https://portal.efatura.gov.tr/ebilet/wsctgirisSSL.jsp`
    - e-Arşiv Portal: `https://earsivportal.efatura.gov.tr/`
    - e-Fatura İptal/İtiraz Portal: `https://ebelgebasvuru.gib.gov.tr/iptal-itiraz/sertifika-giris`
- Other methods (POST etc.): Original returns the servlet container default (405). Not used by the portal.
- No CORS headers are sent. The portal does not use XHR/fetch to the helper (UNCERTAIN; see section 13).

### 2.3 WebSocket endpoint

- URL used by the portal: `wss://localhost:8543/` (path is not checked by the helper).
- Text frames only. Each client frame is one JSON object (UTF-8).
- Origin and peer checks at connect time: section 3.1.
- After a successful connect the server immediately sends:
  `{"success":false,"firstconnect":true}` (key order not guaranteed; org.json HashMap).
- Each connection gets its own dispatcher state (section 5.0). The PKCS#11 session/certificate state is
  shared by all connections (section 7).
- Messages are processed synchronously, one at a time per connection. Long operations (signing with
  dialogs, server round trips) block that connection; card operations are serialized process-wide.
- Close / error: only logged.
- Frame size limit: Jetty 9.0.4 default max text message size (64 KiB, UNCERTAIN exact default in that
  version). A replacement SHOULD accept at least several MiB, because `setParameterFinished*` can carry
  large parameter maps (in practice the XML/PDF payloads are fetched from the server, not sent over the
  socket, so messages stay small).

---

## 3. Request validation (`RequestValidator`)

### 3.1 WebSocket connect checks

Performed on every new WebSocket connection, in this order:

1. **Local peer only.** The remote socket address must be a loopback address (`127.0.0.0/8` or `::1`).
   Otherwise close with WebSocket status `1008` and reason `Local connections only`.
2. **Origin allow-list.** The `Origin` request header must satisfy all of:
   - present and not blank;
   - contains no comma (rejects multi-valued headers);
   - parses as a URI;
   - scheme `https` (case-insensitive);
   - no user-info;
   - port absent or `443`;
   - no query and no fragment;
   - path empty or exactly `/`;
   - host (lower-cased with the ROOT locale, trailing dots stripped, must be non-empty) is one of:
     `gib.gov.tr`, `efatura.gov.tr`, `edefter.gov.tr`, or ends with `.gib.gov.tr`, `.efatura.gov.tr`,
     `.edefter.gov.tr`.
   Otherwise close with status `1008`, reason `Origin not allowed`.
3. On success: send the `firstconnect` JSON (section 2.3).

Notes:
- `http://` origins, `localhost` origins and `file://` pages are rejected. Development or testing against
  a local page therefore needs a reimplementation-specific override (recommended: an opt-in config flag,
  off by default).
- No check of `Host`, cookies, or a token. Any page from an allowed GİB domain can drive the helper.

### 3.2 Outgoing server target validation

Every HTTP call to a GİB back end uses a URL built from client-supplied `serverBase` (and optionally
`pathEx`). The helper validates it before connecting. Error texts below are the exception messages; where
a flow surfaces the message to the page it is embedded in `hataDialog('...')`/`hataGoster('...')`.

Base URL (`serverBase`) rules:
- not null/blank, else `serverBase boş olamaz.`
- parses as URI, else `serverBase geçerli bir URI değil.`
- absolute, else `Hedef URI mutlak olmalıdır.`
- scheme `https`, else `Yalnızca HTTPS protokolüne izin verilir.`
- no user-info, else `Hedef URI user-info içeremez.`
- has a host, else `Hedef URI geçerli bir host içermiyor.`
- host in the same allow-list as 3.1, else `İzin verilmeyen hedef host: <host>`
- port absent or 443, else `Yalnızca standart HTTPS portuna izin verilir.`
- no fragment, else `Hedef URI fragment içeremez.`
- (missing/invalid URI: `Hedef URI bulunamadı.`)
- Query strings ARE allowed in `serverBase`.

Path extension (`pathEx`) rules (only when `pathEx` is non-empty after trim):
- must not contain `\` → `pathEx ters slash içeremez.`
- must not contain `%5c` (any case) → `pathEx encode edilmiş ters slash içeremez.`
- must parse as a URI reference → `pathEx geçerli bir URI yolu değil.`
- must not be absolute (no scheme) → `pathEx mutlak URL olamaz.`
- must not have an authority and must not start with `//` → `pathEx farklı bir host içeremez.`
- no fragment → `pathEx fragment içeremez.`

Target URL construction:
- If `pathEx` is null/blank: target = normalized `serverBase`.
- Else: ensure the base ends with `/`; strip all leading `/` from `pathEx`; if nothing remains,
  target = normalized base; otherwise target = RFC 3986 resolution of `pathEx` against the base, then
  normalized (dot segments removed).
- The final target is validated again with the base rules, and must have the same scheme, host
  (normalized) and effective port (443) as `serverBase`, else
  `Nihai hedef serverBase adresinden farklı olamaz.`

Fixed-suffix variants (used by most flows): the "pathEx" is the constant `/esign` or `/dispatch`. With the
algorithm above that means: `<serverBase with trailing slash>esign` / `.../dispatch`, i.e. relative to
the base's last path segment directory. Example: base `https://portal.efatura.gov.tr/efatura` gives
`https://portal.efatura.gov.tr/efatura/esign`.

---

## 4. Message envelope and reply conventions

Client → helper: JSON object, required key `method` (string). Other keys depend on the method. All
values are read as strings (org.json `getString`, which also accepts numbers and returns their text form).
A missing required key raises an exception that is only logged: **no reply is sent** (the page will wait).

Helper → client replies are one of:
- **JS snippet** (most methods): a string of JavaScript that calls a global function on the portal page.
  Functions used:
  | Function | Meaning |
  |---|---|
  | `applet_oturumkoduAlindi("<girisMetni>","<oturumKodu>","<saat>");` | login challenge received |
  | `applet_showCertificates("<certListLiteral>");` | certificate list after card login |
  | `applet_showCertificates();` | (only in an unused code path) |
  | `applet_imzaAtildi()` / `applet_imzaAtildi('<base64>')` | data signed |
  | `applet_girisOnaylandi('<urlEncodedToken>')` | server accepted signed login |
  | `applet_kartKontrolEdildi("true"|"false");` | certificate selection / validity result |
  | `applet_veriImzalandi('<serverReply>')` / `applet_veriImzalandi('Hata oluştu');` | "veri imzala" result |
  | `hataDialog('<html message>')` | error dialog (message may contain `<br/>`) |
  | `hataGoster('<message>')` | error message in batch-signing pages |
  | `islemBasarili();` | batch signing finished OK |
  | `xmlAlindi();` / `pdfAlindi();` | batch download step finished |
  | `signWsctLoaded();` | handshake / "helper is present" |
  Some snippets end with `;`, some do not; reproduce exactly (section 5 lists each).
  Quoting: the original does **not** escape values inside these snippets except where stated. Values
  come from the server or card; a replacement SHOULD escape them safely for a JS string literal
  (backslash, quotes, CR/LF, `</script>` is irrelevant here because the page evals the string) without
  changing the decoded value.
- **Server-provided JS**: in several flows the helper forwards a string received from the GİB server
  verbatim as the reply (the server produces the JS). See sections 5.12-5.20 and 5.11.
- **JSON** (application-form flow, section 5.21): `{"success":bool,"msg":"...", ...}`.

General error escape function used where noted ("JS-escape"): replace `\` with `\\`, `'` with `\'`,
CR and LF with a single space each.

---

## 5. WebSocket methods

### 5.0 Per-connection state

Each WebSocket connection has:
- `girisMetni`, `oturumKodu`, `saat`: login challenge values from 5.1.
- `imzalanacakVeri`: last login text to sign; `imzaliVeri`: last CMS signature bytes.
- `signInvParameters`: string map filled by `setParameterFinished*`.
- `kullaniciId`; `xmlDataList`, `pdfDataList`: downloaded documents (byte arrays).

Process-wide (shared by all connections, see section 7): PKCS#11 keystore session, PIN, map
alias → certificate of the card, current (certificate, private key) pair = "selected signing pair".

Recommended portal sequence for login (portal pages such as `wsctgirisSSL.jsp`):

```
connect                         <- {"success":false,"firstconnect":true}
{"method":"signWsct"}           <- signWsctLoaded();
{"method":"jsOturumKoduAl",...} <- applet_oturumkoduAlindi("..","..","..");
{"method":"jsKartaGiris",...}   <- applet_showCertificates("[...]");   (PIN entered in the web page)
{"method":"jsKartGecerliMi",...}<- applet_kartKontrolEdildi("true");   (selects cert by alias)
{"method":"jsGirisMetniImzala"} <- applet_imzaAtildi()
{"method":"jsImzaliGiris",...}  <- applet_girisOnaylandi('<token>')    (page then navigates)
```

UNCERTAIN: the exact order used by each portal page (whether `jsKartGecerliMi` is called before signing)
must be confirmed from the portal JS (section 13).

### 5.1 `signWsct`

Request: `{"method":"signWsct"}` (other keys ignored).
Reply: the text `signWsctLoaded();`. No state change. Used by pages to detect the helper.

### 5.2 `jsOturumKoduAl` (get login challenge)

Request keys: `serverBase`, `pathEx`.

Behavior:
1. Target URL = `serverBase` + `pathEx` (section 3.2, general form).
2. HTTPS POST (section 6.1) whose body is a Java serialization stream containing one object:
   the `java.lang.String` `oturumkodu-al`.
3. Read the response as a Java serialization stream. First object → string `status`:
   - `null` or `HATA`: read a second object (string) and reply with it **verbatim** (the server sends a
     ready JS snippet).
   - `OTURUMKODU`: read three more strings: `girisMetni`, `oturumKodu`, `saat`. Store them in the
     connection state. Reply: `applet_oturumkoduAlindi("<girisMetni>","<oturumKodu>","<saat>");`
     (values inserted raw between double quotes).
   - anything else: reply
     `hataDialog('Sunucu ile iletişimde protokol sorunu oluştu.<br/><br/>Sayfayı yeniden yükleyip tekrar deneyiniz.')`
4. Any exception (validation, network, deserialization): reply
   `hataDialog('Oturum kodu alınamadı.<br/><br/>Lütfen bir süre sonra tekrar deneyiniz.')`

### 5.3 `jsKartaGiris` (card login, list certificates)

Request keys: `anahtarTip`, `sif` (PIN), `dll`.
- `anahtarTip`: keystore type. `PKCS11` for smart cards. `PKCS12` means "`dll` is a .pfx/.p12 file path"
  (software keystore). Any other value is treated as PKCS#11 (only `PKCS12` is special-cased).
- `dll`: either a bare library file name (e.g. `akisp11.dll`) or a full path (detected by containing `/`
  or `\`).
- `sif`: PIN (characters). Stored in memory for the session (needed for later key access).

Behavior (process-wide, serialized):
1. **Session reuse:** if a keystore session already exists and its certificate map is not empty, the PIN
   and `dll` are ignored, and the reply is the certificate list of the existing session (step 6).
   The log line is `Mevcut PKCS#11 oturumu kullanılıyor.`
2. Store a copy of the PIN; clear the certificate map.
3. Library candidates:
   - full path given: just that path (existence not checked here);
   - bare name: search section 7.1. If no file is found, reply
     `hataDialog('Kullandığınız akıllı kart donanımı için sisteminizde sürücü dosyası bulunamadı.<br/><br/>Lütfen doğru akıllı kart işlemcisini seçtiğinizden ve akıllı kart donanım sürücülerini yüklediğinizden emin olunuz.')`
4. Try each candidate in order until a keystore opens with the PIN (section 7.2). If none opens, reply
   `hataDialog('Akıllı kartınızdaki sertifikalara erişilemedi.<br/><br/>Lütfen şifrenizi doğru girdiğinizden emin olunuz.<br/><br/>NOT: Şifrenizi birçok kez hatalı girmeniz akıllı kart donanımınızın kilitlenmesine neden olabilir.')`
5. Enumerate certificates (section 7.3). If the token has no certificates at all, reply
   `hataDialog('Akıllı kartınızda sayısal imza kullanım amaçlı sertifika bulunamadı.<br/><br/>Sayısal imza atabilmeniz için size ait bir sertifika almanız gerekmektedir.')`
   Keep only certificates whose KeyUsage has the **digitalSignature** bit (section 7.3); put them in the
   alias → certificate map.
   (Original: if all certificates are filtered out, the reply is an empty list `[]`, not an error.)
6. Reply `applet_showCertificates("<list>");` where `<list>` is a JavaScript array literal (not JSON),
   built as:
   ```
   [{alias:'<alias>',cert:{id:'<serial>',cn:'<subjectCN>',issuer:'<issuerCN>',start:'<notBefore>',finish:'<notAfter>',userId:'<subjectSerialNumber>',usage:'<keyUsageText>'}},{...}]
   ```
   - Elements separated by `,`, no spaces anywhere except inside values.
   - Every value passes through a cleaner: remove all `'`, replace `"` with `\"`, replace LF and CR with
     a single space each. (The `\"` keeps the outer `"..."` string literal valid.)
   - `alias`: PKCS#11 keystore alias (section 7.3).
   - `id`: certificate serial number as a **decimal** integer string.
   - `cn`: subject CN (OID 2.5.4.3), empty string if absent. `issuer`: issuer CN.
   - `start`/`finish`: validity bounds formatted `dd/MM/yyyy HH:mm` in the local time zone.
   - `userId`: subject `serialNumber` attribute (OID 2.5.4.5). For Turkish certificates this is the TCKN
     (NES) or VKN (mali mühür). Empty if absent (UNCERTAIN: absent may render as `null`).
   - `usage`: KeyUsage bits that are set, in bit order, Turkish names joined with `,` (no space):
     bit0 `Sayısal İmza`, bit1 `İnkar Edilemezlik`, bit2 `Anahtar Şifreleme`, bit3 `Veri Şifreleme`,
     bit4 `Anahtar Değişimi`, bit5 `Sertifika İmzalama`, bit6 `SİL İmzalama`, bit7 `Sadece Şifreleme`,
     bit8 `Sadece Şifre Çözme`.
   - Order of elements: alias enumeration order of the keystore (fresh login) or map iteration order
     (session reuse; UNCERTAIN, effectively unordered). The portal should not depend on order.
7. Errors:
   - Java security exception (sandbox/permission): reply
     `hataDialog('Güvenlik gerekçesiyle kartınıza giriş yapılamadı.<br/><br/>Lütfen E-İmza uygulamasının bilgisayarınıza erişiminin engellenmesi sorulduğunda \'Hayır\' butonunu tıklayarak E-İmza uygulamasının akıllı kartınıza erişmesine izin veriniz.<br/><br/>NOT: Bu işlem için web tarayıcınızı kapatıp yeniden açmanız gerekebilir.')`
   - any other exception: reply
     `hataDialog('Akıllı kartınıza giriş yapılamadı.<br/><br/>Kartınızı bilgisayarınıza bağladığınızdan, kartınızın sürücülerini yüklediğinizden ve kartınızı bilgisayarınızda kullanabilmek için gerekli yetkilere sahip olduğunuzdan emin olunuz.')`

Example:
```
-> {"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":"123456","dll":"akisp11.dll"}
<- applet_showCertificates("[{alias:'Ahmet Yilmaz',cert:{id:'1234567890123456',cn:'AHMET YILMAZ',issuer:'Mali Mühür Elektronik Sertifika Hizmet Sağlayıcısı - Sürüm 1',start:'01/02/2025 10:00',finish:'01/02/2028 10:00',userId:'1234567890',usage:'Sayısal İmza,İnkar Edilemezlik'}}]");
```

### 5.4 `jsKartGecerliMi` (select certificate, check validity)

Request keys: `etiket` (certificate alias from the list).

Behavior:
1. Get the private key for `etiket` from the keystore using the stored PIN, and the certificate for
   `etiket` from the alias map.
2. If both exist, this (certificate, key) pair becomes the **selected signing pair** (process-wide).
3. Result is `true` if the selected pair exists and the certificate is "valid for signing" at the
   current time (section 9.1: time validity + chain to a trusted Turkish root; no revocation check).
4. Reply `applet_kartKontrolEdildi("true");` or `applet_kartKontrolEdildi("false");`.
5. Key-store exceptions reply `applet_kartKontrolEdildi("false");`. (Original: a null keystore, i.e. no
   prior `jsKartaGiris`, throws an unhandled exception and sends nothing. A replacement SHOULD reply
   `"false"`.)

### 5.5 `jsGirisMetniImzala` (sign login text)

Request keys: `metin`, `saat`, `oturumKod`, `etiket`.

Behavior:
1. Compare the request with the stored challenge from 5.2: `metin` must equal `girisMetni`, `oturumKod`
   must equal `oturumKodu`, `saat` must equal `saat`. If a stored value is null or a request value is null
   or any differs, reply:
   `hataDialog('İmzalamak istediğiniz sisteme giriş metni ile beklenen giriş metni farklı olduğu için işleminize devam edilmeyecek.<br/><br/>Bu durum işletim sisteminizin yada web tarayıcınızın UTF-8 kodlaması yapamamasından kaynaklanıyor olabilir. Sisteme giriş işlemini farklı bir bilgisayardan yada farklı bir web tarayıcıdan yeniden denemenizi tavsiye ederiz.')`
2. Data to sign: `metin + "\n" + saat + "\n" + oturumKod` (LF separators, no trailing LF).
3. Sign it with certificate `etiket` (section 8.1, CMS). On success the signature bytes are stored as
   `imzaliVeri` and the reply is `applet_imzaAtildi()` (no semicolon, no argument).
4. On signing failure: `hataDialog('İmza atılması sırasında hata oluştu. İnternet bağlantı ayarlarınızı kontrol ediniz.')`

### 5.6 `jsImzaliGiris` (send signed login)

Request keys: `metin`, `saat`, `oturumKod`, `etiket`, `serverBase`, `pathEx`.

Behavior:
1. Same challenge comparison as 5.5 (same error reply).
2. Target URL = `serverBase` + `pathEx`.
3. POST a serialization stream with five objects, in order:
   1. `java.lang.String` `signed-login`
   2. `tr.com.cs.eyeks.security.esign.ByteArray` wrapping the bytes of `metin` (platform default
      charset; with the JNLP's `-Dfile.encoding=UTF-8` this is **UTF-8**)
   3. `tr.com.cs.eyeks.security.esign.ObjectHolder` wrapping the String `saat`
   4. `tr.com.cs.eyeks.security.esign.ObjectHolder` wrapping the String `oturumKod`
   5. `tr.com.cs.eyeks.security.esign.ByteArray` wrapping `imzaliVeri` (the CMS from 5.5; it must
      exist, i.e. 5.5 must have run on this connection)
4. Response: first object → string `status`:
   - `null` or `HATA`: second object (string) `m`, reply `hataDialog('<m>')`.
   - `TOKEN`: second object (string) `t`, reply `applet_girisOnaylandi('<URL-encoded t>')`
     (`application/x-www-form-urlencoded` encoding, UTF-8: space → `+`).
   - other: `hataDialog('Sunucu ile iletişimde problem var')`
5. Errors: HTTP 404 / "file not found" →
   `hataDialog('Sunucu\'ya erişilemedi. Lütfen bir süre sonra tekrar deneyiniz.')`; any other →
   `hataDialog('Sunucu ile iletişim sırasında hata oluştu, lütfen bir süre sonra tekrar deneyiniz.')`

Note: `etiket` is not used in this step.

### 5.7 `jsGirisMetniAssosImzala` (sign arbitrary text, return signature)

Request keys: `metin`, `etiket`.
- Signs `metin` exactly (no challenge check) with certificate `etiket` (CMS, section 8.1).
- Success: `applet_imzaAtildi('<base64 of CMS DER>')` (standard Base64, no line breaks).
- Failure: `hataDialog('İmza atılması sırasında hata oluştu. İnternet bağlantı ayarlarınızı kontrol ediniz.')`

### 5.8 `setParameterFinished` (batch UBL/PDF signing)

Request: a JSON object whose every key (including `method`) is copied as a string into
`signInvParameters` (the map persists for the connection; later messages add/overwrite keys).
Keys used:

| Key | Meaning |
|---|---|
| `serverBase` | GİB base URL; documents are fetched from and posted to `<serverBase>/esign` |
| `kullaniciId` | user id echoed to the server |
| `xmlCount` | number of documents N (decimal) |
| `xmlData0` .. `xmlData<N-1>` | descriptor per document, `&`-separated fields; field index 1 = document key sent to server, index 2 = file name (used as ZIP entry name); field 0 is not used by the helper (UNCERTAIN meaning; see section 13) |
| `docType` | document type code forwarded to the server; `3` means PDF documents |

Dispatch: if `docType` equals `3` → PDF flow (5.10), else → XML flow (5.9).
Nothing is sent back directly; the flows below send their own frames.

### 5.9 XML batch flow (docType ≠ 3)

1. **Download** (for i in 0..N-1), each a separate POST to `<serverBase>/esign` with five objects, all
   `tr.com.cs.eyeks.security.esign.ObjectHolder` wrapping Strings:
   `[field1(xmlData_i), "xmlGetir", kullaniciId, field2(xmlData_i), docType]`.
   Response: first object String `s`. If `s` ≠ `1`: second object String is a ready JS snippet; send it
   to the page and stop the flow (see step 2). If `1`: second object is a `byte[]` = ZIP archive; the
   first entry's bytes are the UBL XML. Append to `xmlDataList`.
   Errors: malformed URL / I/O → `hataGoster('Sunucuya erişim sağlanamadı.')`;
   class-not-found → `hataGoster('Sunucudan dosya alınamadı.')`; validation (`serverBase`) →
   `hataGoster('<message>')` (raw message, JS-escaped, see section 4).
   After all downloads: `xmlAlindi();`
2. Send the download result string to the page. If it is not `xmlAlindi();`, minimize the window and
   stop. If the list is empty: send `hataGoster('İmzalanacak XML bulunamadı.')`, minimize, stop.
3. Bring the window to front. **Ensure a selected signing pair** (section 7.5): if none is selected yet,
   show the desktop card-login dialog. If the user cancels or it fails: send
   `hataGoster('İmzalama işlemi durduruldu!')` and stop. Errors from this step with a message are sent
   as `hataGoster('<JS-escaped message>')`.
4. **Sign and upload** each document i: first, check `xmlCount` against the list size: if fewer documents
   than `xmlCount` were downloaded:
   `hataGoster('İmzalanacak XML dosyalarının tamamı alınamadı. Beklenen:<N>, alınan:<k>')` (no space
   after the colons).
   For each i: POST to `<serverBase>/esign`:
   `[ObjectHolder(field1), ObjectHolder("xmlKaydet"), ObjectHolder(kullaniciId), ObjectHolder(field2), ObjectHolder(docType), byte[] zip]`
   where `zip` = a ZIP archive (deflate, level 9) with one entry named `field2` containing the signed XML
   (XAdES, section 8.2). Response: first object toString; `1` = verified OK; anything else = failure for
   that document (logged; flow continues with the next document).
   - Signing exception: stop immediately with `hataGoster('Dosya onaylama işlemi sırasında bir hata oluştu.')`
   - Network: `hataGoster('Dosya onaylama sonrasında sunucuya erişim sağlanamadı.')`;
     deserialization: `hataGoster('Dosya onaylama sonrasında sunucu cevabı alınamadı.')`;
     validation: `hataGoster('<message>')`.
5. Final reply: `islemBasarili();` if every upload returned `1`, else `hataGoster('Dosya doğrulanamadı.')`.
6. Minimize the window.

### 5.10 PDF batch flow (docType = 3, or `setParameterFinishedPdf`)

Same as 5.9 with these differences:
- Download command `pdfGetir`; response `byte[]` is the raw PDF (not zipped). Success reply `pdfAlindi();`.
- Empty list: `hataGoster('İmzalanacak PDF bulunamadı.')`.
- Count check message: `hataGoster('İmzalanacak PDF dosyalarının tamamı alınamadı. Beklenen:<N>, alınan:<k>')`.
- Upload command `pdfKaydet`; the last object is the signed PDF `byte[]` (PAdES, section 8.3), not zipped.
- Same final replies (`islemBasarili();` / `hataGoster('Dosya doğrulanamadı.')`).

### 5.11 `setParameterFinishedPdf`

Same parameter copy as 5.8, then always the PDF flow (5.10), regardless of `docType`.

### 5.12 `jsVeriImzala` (passenger-ticket invoice cancel; "YOLCUBERABER")

Request keys: `etiket`, `faturaNo`, `odenecekTutar`, `serverBase`.
1. CMS-sign (section 8.1) the text `faturaNo + "\n" + odenecekTutar` with certificate `etiket`.
2. POST to `<serverBase>/esign` (section 6.3 framing): `[basvuru.ObjectHolder("YOLCUBERABER_FATURA_IPTAL"), byte[] cms]`.
3. Read one object; reply `applet_veriImzalandi('<object.toString()>')`.
4. Any failure (including signing failure): `applet_veriImzalandi('Hata oluştu');`

### 5.13 Invoice objection / cancellation requests ("İptal/İtiraz" portal)

All of these: CMS-sign a text (section 8.1) with certificate `etiket`, POST to `<serverBase>/dispatch`
(section 6.3 framing) the two objects `[basvuru.ObjectHolder(<COMMAND>), byte[] cms]`, read one object and
reply with its `toString()` **verbatim** (the server returns the JS). If the signature is null or any
exception occurs, reply with the listed error snippet.

| method | request keys | signed text (LF = `\n`) | COMMAND | error reply |
|---|---|---|---|---|
| `faturaItirazTalepKaydet` | `etiket`, `faturaNo`, `odenecekTutar`, `aliciSatici`, `serverBase`, `belgeNo`, `belgeTarihi`, `itirazYontemi`, `saticiVknTckn` | `faturaNo LF odenecekTutar LF aliciSatici LF belgeNo LF belgeTarihi LF itirazYontemi LF saticiVknTckn` | `FATURA_ITIRAZ_TALEP_KAYDET` | `hataDialog('Fatura İtiraz Talebi Kaydedilemedi !');` |
| `faturaItirazTalepListele` | `etiket`, `serverBase`, `start`, `end` | `Adıma gelen fatura itiraz taleplerini ve oluşturduğum itiraz taleplerimi listelemek istiyorum` LF `start` LF `end` | `FATURA_ITIRAZ_TALEP_LISTELE` | `hataDialog('Fatura talepleri listelenemedi !');` |
| `faturaItirazTalepReddet` | `etiket`, `ettn` (JSON array), `serverBase` | compact JSON text of `ettn` | `FATURA_ITIRAZ_TALEP_REDDET` | `hataDialog('Seçilen talepler silenemedi. !');` |
| `faturaItirazTalepSil` | same | same | `FATURA_ITIRAZ_TALEP_SIL` | `hataDialog('Seçilen talepler silenemedi. !');` |
| `faturaItirazTalepKabulEt` | same | same | `FATURA_ITIRAZ_TALEP_KABUL_ET` | `hataDialog('Seçilen faturaların itirazı kabul edilemedi. !');` |
| `faturaIptalTalepKaydet` | `etiket`, `faturaNo`, `odenecekTutar`, `aliciSatici`, `saticiVknTckn`, `serverBase` | `faturaNo LF odenecekTutar LF aliciSatici LF saticiVknTckn` | `FATURA_IPTAL_TALEP_KAYDET` | `hataDialog('Fatura İptal Talebi Kaydedilemedi !');` |
| `faturaIptalTalepListele` | `etiket`, `serverBase`, `start`, `end`, `aliciSatici` (read but unused) | `Adıma gelen fatura iptal taleplerini ve oluşturduğum iptal taleplerimi listelemek istiyorum` LF `start` LF `end` | `FATURA_IPTAL_TALEP_LISTELE` | `hataDialog('Fatura talepleri listelenemedi !');` |
| `faturaIptalFaturaIptalEt` | `etiket`, `ettn`, `serverBase`, `aliciSatici` | JSON text of `ettn` LF `aliciSatici` | `FATURA_IPTAL_FATURAIPTAL` | `hataDialog('Seçilen faturalar iptal edilemedi. !');` |
| `faturaIptalTalepReddet` | `etiket`, `ettn`, `serverBase`, `aliciSatici` | JSON text of `ettn` LF `aliciSatici` | `FATURA_IPTAL_TALEP_REDDET` | `hataDialog('Seçilen talepler silenemedi. !');` |
| `faturaIptalTalepSil` | `etiket`, `ettn`, `serverBase`, `aliciSatici` | JSON text of `ettn` LF `aliciSatici` | `FATURA_IPTAL_TALEPSIL` | `hataDialog('Seçilen talepler silenemedi. !');` |

Details:
- Listing date defaults: if `end` is the empty string it becomes `<today yyyyMMdd>999999`; if `start` is
  empty it becomes `<today−10 days yyyyMMdd>000000` (local date). Non-empty values are used as given.
- The listing intro sentences end with the LF shown; then `start`, LF, `end`.
- `ettn` JSON text = org.json compact serialization of the received array: `["a","b"]`, no spaces,
  strings JSON-escaped. MUST byte-match what the server reconstructs (UNCERTAIN: the server probably
  verifies the CMS and then parses the signed content, so any valid JSON may work; safest is to re-serialize
  exactly as org.json would: compact, `"` and `\` escaped, control chars as `\b \t \n \f \r` or `\u00XX`,
  `/` escaped as `\/` only when it follows `<`).
- The `faturaIptalTalepListele` path sends to the server even if signing failed (null signature), then
  fails server-side; other paths check for null first.
- `aliciSatici` value `alici` adds `saticiVknTckn` to the log only; the signed text always contains it
  where listed.

### 5.14 `basvuruPdfGonder` / `basvuruBisPdfGonder` (application forms)

Both method names run the same flow. The **whole request JSON object** is the application data.

Request keys:
- `serverBase` (target `<serverBase>/esign`);
- the form fields, which select the form type (section 11 and Appendix A: discriminators `B_TIP`,
  `GB_WS`, `BIS_FILE`, `YAZILIM`, `OKC_FAALIYETTAR`, `BELGETIP`, plus `VKN`, `TCKN`, `PLATFORM`).

Behavior:
1. Build the application model from the JSON (Appendix A §1). Missing required keys → exception → no
   reply (Original).
2. BİS variant (`BIS_FILE` present): open a native file-open dialog (section 10) filtered to PDF
   (`PDF Documents (*.pdf)`). If cancelled: show a modal message `Dosya Seçilmedi !` (title `Uyarı`,
   button `Tamam`) and continue (the later file read then fails → generic error, Original quirk).
3. Ensure a selected signing pair (section 7.5, desktop dialog if none). If not available: show modal
   `İmzalama işlemi Durduruldu!` (title `Uyarı`, button `Tamam`) and reply
   `{"success":false,"msg":"İmzalama işlemi durduruldu"}`.
4. Minimize the window. Identity check: the selected certificate's subject `serialNumber` (2.5.4.5) must
   equal the form's `VKN` or the form's `TCKN`. If not:
   - reply `{"success":false,"msg":"İmzalama işlemi durduruldu. Girilen bilgiler mali mühür ile uyumlu değil! Mali mühürdeki VKN/TCKN:<certSerial> Formda girilen VKN/TCKN:<VKN>"}`
   - and show modal (title `Uyarı`): `İmzalama işlemi durduruldu.\nGirilen bilgiler mali mühür ile uyumlu değil!\nMali mühürdeki VKN/TCKN (<certSerial>) ile formda girilen VKN/TCKN (<VKN, or TCKN if VKN empty>) uyuşmuyor.`
5. Full certificate validation (section 9.2, with revocation). If the result is not VALID:
   - reply `{"success":false,"msg":"İmzalama işlemi durduruldu. Sertifika GEÇERSİZ"}`
   - modal: `İmzalama işlemi durduruldu.\nSertifika GEÇERSİZ!\nSertifika (<subject DN string>)` (title `Uyarı`).
6. Fill identity fields from the certificate:
   - "unvan source" = subject CN (the first comma-separated element of the helper's name string, which
     starts with the CN).
   - legal entity (`isTuzel`: VKN non-empty and VKN length ≠ 11): `unvan` = that CN.
   - otherwise: `ad` = CN up to the last space, `soyad` = text after the last space.
   - e-Defter form: `eImzaGecerlilikTarih` = certificate notAfter as `MM/dd/yyyy`.
7. `uuid` = random UUID v4 string (lowercase, with dashes).
8. Produce the PDF: BİS variant → the user-chosen file; others → generated form PDF (Appendix A §3)
   with `uuid`. PAdES-sign it (section 8.3).
9. POST to `<serverBase>/esign` (section 6.4 framing; objects depend on form type), read the response.
10. Reply depends on the form family:
    - e-Defter: `{"success":true,"msg":"<second object toString>"}`
    - others ("efatura" family): read two objects `code`, `text`:
      - `code` = `1`: `{"success":true,"redirect":"/success.html?evrak=<text>","evrakno":"<text>","msg":"<text>"}`
      - `code` = `-1`: `{"success":false,"msg":"<text>"}`
      - other codes: no reply (Original; page waits). A replacement SHOULD reply `{"success":false,"msg":"<text>"}`.
    - (A third branch for an unknown family shows a modal with the last string; unreachable.)
11. Errors: an EFatura-type error with a message → reply `hataDialog('<message>')` (not escaped); other
    exceptions are only logged (no reply).

### 5.15 Methods that do not exist

Unknown `method` values: ignored silently (no reply). There is no logout, version, ping or
certificate-list-without-PIN method. `jsKarttanCikisYap` exists internally but is not reachable from the socket.

---

## 6. Back-end HTTP protocol (helper → GİB)

### 6.1 Transport

- HTTPS POST to the validated target URL (section 3.2). Java `URLConnection` defaults:
  `Content-Type: application/x-java-serialized-object`, no caching, `User-Agent: Java/<version>`
  (UNCERTAIN whether servers care; SHOULD send a similar UA), `Accept: text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2` (Java default).
- Connect and read timeouts 600 s (10 min).
- Cookies: none are attached (no cookie handler installed; the browser session is not shared).
  Authentication to the server is purely by the CMS signatures inside the payload and the
  server-issued values (`oturumKodu`, `kullaniciId`, document keys).
- Request body: one Java Object Serialization stream (magic `AC ED`, version `00 05`), objects written
  back-to-back with a single `ObjectOutputStream`, so handles/back-references may occur (e.g. the class
  descriptor of `ObjectHolder` is written once, later objects reference it with `TC_REFERENCE`).
  Requests are not chunked/compressed (Java uses fixed length or chunked when streaming;
  the original buffers and sends with `Content-Length`).
- Response body: one serialization stream; the helper reads only the objects it needs and ignores the rest.
- HTTP error status: treated as I/O error (see per-flow errors).

### 6.2 Serializable classes (wire format)

A replacement MUST emit these class descriptors exactly (name, serialVersionUID, flags, field list):

| Class | serialVersionUID | flags | fields (type code, name, declared type) |
|---|---|---|---|
| `tr.com.cs.eyeks.security.esign.ObjectHolder` | `1` | `SC_SERIALIZABLE` (0x02) | `L object` of type `Ljava/lang/Object;` |
| `tr.com.cs.eyeks.security.esign.ByteArray` | `1` | `SC_SERIALIZABLE` | `[ bytes` of type `[B` |
| `tr.com.cs.basvuru.esign.ObjectHolder` | `1` | `SC_SERIALIZABLE` | `L object` of type `Ljava/lang/Object;` |
| `java.lang.String` | written as `TC_STRING` / `TC_LONGSTRING` (modified UTF-8) | | |
| `byte[]` | class `[B`, serialVersionUID `0xACF317F8060854E0` (−5984413125824719648), flags 0x02, no fields | | |

- None of them has custom `writeObject`; superclass is `java.lang.Object` (no superclass descriptor:
  `TC_NULL`). The two `ObjectHolder` classes differ only in package and field visibility; visibility
  is not in the stream.
- Wrapped values are always `java.lang.String` (or `null`) in the analysed flows.
- `ObjectHolder.toString()` = wrapped object's `toString()`. Server responses may contain Strings,
  `byte[]`, or possibly ObjectHolder-type objects (the helper calls `toString()` on them). A replacement's
  reader MUST at least handle: `TC_STRING`, `TC_LONGSTRING`, `TC_NULL`, `TC_REFERENCE`, `TC_ARRAY` of `[B`,
  `TC_OBJECT` of the ObjectHolder/ByteArray classes (and SHOULD tolerate `java.lang.Integer`/`Boolean`
  by rendering their value as text). UNCERTAIN: exact server response object types; only `String` and
  `byte[]` are confirmed by casts in the helper.

### 6.3 Request object sequences (summary)

| Flow | Target | Objects |
|---|---|---|
| login challenge | `serverBase`+`pathEx` | `"oturumkodu-al"` |
| signed login | `serverBase`+`pathEx` | `"signed-login"`, `ByteArray(metin UTF-8)`, `eyeks.ObjectHolder(saat)`, `eyeks.ObjectHolder(oturumKod)`, `ByteArray(cms)` |
| download XML/PDF | `serverBase/esign` | `eyeks.ObjectHolder(f1)`, `eyeks.ObjectHolder("xmlGetir"|"pdfGetir")`, `eyeks.ObjectHolder(kullaniciId)`, `eyeks.ObjectHolder(f2)`, `eyeks.ObjectHolder(docType)` |
| upload XML/PDF | `serverBase/esign` | same five with `"xmlKaydet"`/`"pdfKaydet"`, then raw `byte[]` (ZIP for XML, PDF for PDF) |
| veri imzala | `serverBase/esign` | `basvuru.ObjectHolder("YOLCUBERABER_FATURA_IPTAL")`, `byte[] cms` |
| iptal/itiraz | `serverBase/dispatch` | `basvuru.ObjectHolder(<COMMAND>)`, `byte[] cms` |
| application form | `serverBase/esign` | section 6.4 |

`docType` may be null in the map; then `ObjectHolder(null)` is written (`TC_NULL` inside).

Response sequences:
| Flow | Response objects |
|---|---|
| login challenge | `String status` then `OTURUMKODU`: 3 Strings; `HATA`/null: 1 String (JS) |
| signed login | `String status` then `TOKEN`: 1 String; `HATA`/null: 1 String (message) |
| download | `String "1"` + `byte[]`; or other String + String (JS) |
| upload | 1 object; toString `1` = OK |
| veri imzala / iptal-itiraz | 1 object (toString = JS or text) |
| application form | e-Defter: 1 object; others: 2 objects (code, text) |

### 6.4 Application form upload framing

Objects in order, all wrapped in `tr.com.cs.basvuru.esign.ObjectHolder` except the final `byte[]`:

| Form type | Objects |
|---|---|
| e-Defter (`EDefterBasvuru`) | `"EDEFTER_KAYDET"`, then 25 field strings: `vkn`, `unvan`, `tckn`, `ad`, `soyad`, `eImzaGecerlilikTarih`, `uygulamaBaslangicTarih`, `yazilimUreticiAd`, `yazilimAd`, `versiyon_surum_no`, `ticaretSicilNo`, `ticaretSicilMemurlugu`, `kanuniMerkez`, `kurulusTarih`, `ticaretSicilNo` (again, Original duplicate), `adresi`, `bagliBulunduguOda`, `odaSicilNo`, `mukellefTelNo`, `faxNo`, `mukellefEPosta`, `webSite`, `irtibatAdi`, `irtibatSoyadi`, `irtibatTelNo`, `irtibatCepNo`, `irtibatEPosta`; then `byte[]` signed PDF |
| BİS (`EntegrasyonBasvuruBis`) | `"BIS_KAYDET"`, id, kişi-list JSON string, name, `byte[]` |
| e-Fatura (`EFaturaBasvuruFormIstek`) | `"BASVURU_KAYDET"`, id, `toJSON()` string, `uuid`, name, `byte[]` |
| Entegrasyon (`EntegrasyonBasvuru`) | `"BASVURU_KAYDET"`, id, `toJSON()` string, kişi-list JSON string, name, `byte[]` |
| ÖKC (`OKCBasvuru`) | `"BASVURU_KAYDET"`, id, `toJSON()` string, `uuid`, name, `byte[]` |
| e-Arşiv Portal (`EAPortalBasvuru`) | `"BASVURU_KAYDET"`, id, `toJSON()` string, `uuid`, name, `byte[]` |

- id = `vkn` if legal entity (`isTuzel`) else `tckn`.
- name = `unvan` if legal entity else `ad + " " + soyad`.
- (Count note: the e-Defter row lists 27 field items because `ticaretSicilNo` repeats; the exact order
  above is the wire order.)
- JSON strings: see Appendix A §2 for `toJSON()` and the kişi list.

Response: e-Defter → read one object; others → read two (see 5.14 step 10).

---

## 7. Card access (PKCS#11)

### 7.1 Library search (bare file name in `dll`)

1. Split the `PATH` environment variable by the platform path separator (`;` on Windows). For each
   directory in order, candidate = directory + (file separator if the directory does not already end
   with one) + `dll`. The **first existing** file is taken (at most one from PATH).
2. Same for the Java system property `java.library.path` (one more candidate at most).
3. Candidate list = [PATH hit, java.library.path hit] (each optional). On Windows both normally include
   `C:\Windows\System32`, so usually the same path appears twice; trying it twice is harmless.

A replacement SHOULD search: PATH, the executable's directory, `%SystemRoot%\System32` (and on 64-bit
Windows the matching-bitness `SysWOW64`/`System32`), and on Linux/macOS the usual library dirs
(`/usr/lib`, `/usr/local/lib`, `/usr/lib/x86_64-linux-gnu`, `/Library/...`). The DLL names come from the
portal (section 13). Known names that appear in the analysed jars (tests/defaults):
`akisp11.dll` / `libakisp11.so` (TÜBİTAK AKİS), `etpkcs11.dll` (SafeNet eToken), `aetpkss1.dll`
(SafeNet/Gemalto IDPrime "AET"), `siecap11.dll` (Siemens CardOS), `gclib.dll` (Gemplus), `cknfast.dll`
(nCipher HSM).

Architecture note: the PKCS#11 library must match the process bitness/architecture (x64 vs ARM64 vs x86).

### 7.2 Opening the token

For each candidate library path until one succeeds:
- `anahtarTip` = `PKCS12`: open the file at the path as a PKCS#12 keystore with the PIN as password.
- otherwise PKCS#11:
  - Reuse: if a PKCS#11 provider from an earlier successful login is still registered for the process,
    reuse it (and its library), even if the new request names a different `dll`. The provider is dropped
    when the session is invalidated (7.6).
  - Else create a SunPKCS11 provider with this configuration (text form):
    ```
    name=<dll value with spaces removed>
    library=<candidate path>
    slotListIndex=<n>
    showInfo=true
    ```
    `n` = 0, except libraries whose path ends with `cknfast.dll` → 1, and `etpkcs11.dll` → 2.
    SunPKCS11 semantics: `slotListIndex` indexes `C_GetSlotList(CK_TRUE)` (slots with a token present).
    **Effect: only one token is ever used** (the first, or for SafeNet eToken the third slot!).
    UNCERTAIN why eToken uses index 2; a replacement SHOULD instead enumerate all slots with a token and
    collect certificates from all of them (or keep the original index as a fallback).
  - Login: `C_Login(CKU_USER, PIN)` via KeyStore load. Wrong PIN / locked → exception → next candidate,
    finally the 5.3 "erişilemedi" error. (A replacement SHOULD surface `CKR_PIN_INCORRECT` /
    `CKR_PIN_LOCKED` distinctly but keep the same reply text.)
- The opened keystore and PIN are kept process-wide (7.6).

### 7.3 Enumerating certificates and aliases

SunPKCS11 KeyStore semantics (what aliases look like and which objects appear):
- Entries are built from private keys paired with certificates (matched by `CKA_ID`), plus certificates
  without keys (trusted-cert entries).
- Alias = `CKA_LABEL` of the certificate/key if present and unique; otherwise a generated name
  (UNCERTAIN exact generation rule; SunPKCS11 uses the label, else the hex of `CKA_ID`, and disambiguates
  duplicates). The portal only echoes aliases back as `etiket`, so any stable unique string works as
  long as the same string is used consistently within the session.
- The helper walks the aliases (1..count), loads the certificate for each and keeps it if the
  certificate's **KeyUsage extension exists and has bit 0 (digitalSignature) set**. Certificates without
  a KeyUsage extension are dropped. Certificates with only nonRepudiation are dropped.
  (Original behavior; note that some Turkish qualified (NES) certificates carry only nonRepudiation;
  those would not be offered. Replicate unless deliberately changing it.)
- Certificates whose alias has no private key still pass the filter and are listed; selecting one then
  fails (no key → `"false"` in 5.4). A replacement MAY list only certificates with a matching private key.

### 7.4 PIN handling

- Web flow: the PIN is typed into the portal page and sent in `jsKartaGiris.sif`. No PIN UI in the helper
  for that flow.
- Desktop flow (7.5): PIN field in the helper's own dialog.
- PIN is kept in memory (char array) until session invalidation; it is wiped then.
- Reused for `getKey` calls (SunPKCS11 needs it only formally; the token is already logged in).

### 7.5 Selected signing pair and desktop card-login dialog

The XML/PDF batch flows and the application-form flow need a "selected signing pair" (certificate +
private key). If one exists (set by 5.4 `jsKartGecerliMi` or by any CMS signing call in 5.5/5.7/5.12/5.13,
which select the pair they used), it is reused without asking. Otherwise the helper opens its own modal
dialog (CSSigner "Kart Giriş"):

- Window title `Kart Giris`, size 50% x 70% of the screen, centered.
- Top: `Tanimli Kartlar` (defined cards combo; definitions come from a per-user properties file
  `cssign.properties` key `smart.cards`, format `name,libraryPath,name,libraryPath,...`; entries whose
  library file does not exist are skipped), `Kart Şifresi` (password field), buttons `Giriş`, `Tanimla`,
  `Yenile`, `Çıkış`; `Sertifika Seçiniz` combo listing the card's certificates
  (`Kartta Bulunan Sertifikalar Bu ComboBox ta Gosterilecektir.`), a details panel.
- `Tanimla` opens "Kart Tanimlama": `Kütüphane Dosyası:` (file chooser `Seç..`, filter
  `Karta erisim icin kullanilacak .dll, .so, .pfx dosyalari`), `Kart Adı:`, button `Ekle`
  (error `Kart Adi Daha Once Eklenmis!...`).
- Bottom buttons: `Gecerli?` (validate the selected certificate and show `Sertifika Durumu : Gecerli/Gecersiz`
  in a log window `Sertifika Gecerlilik Log Ekrani`) and `imzala` (accept). Messages
  `1.Lutfen Karta Giris Yapiniz ve Sertifika Seciniz` / `3.Lutfen Karta Giris Yapiniz ve Sertifika Seciniz`
  when nothing is selected. `Kartta HICBIR Sertifika Bulunamadi` when the token is empty.
- Result accepted only if the user pressed `imzala` and a certificate + key were obtained; otherwise
  error `Sertifika veya özel anahtar alınamadı.` (session invalidated) or the flow's "durduruldu" message.
- The login made in this dialog replaces the process-wide keystore.
- Card errors here → `E-İmza kartına erişilemedi. Kartınızı yeniden takıp sertifika seçimini tekrar yapınız.`

A replacement may implement this dialog differently (e.g. a native window listing tokens and
certificates with a PIN field), but MUST: let the user pick the token/library, enter the PIN, pick one
certificate with a private key, and cancel.

### 7.6 Session invalidation

The process-wide session (keystore, provider, alias map, selected pair, PIN) is discarded when:
- a card operation raises an error whose message chain contains (upper-cased) any of
  `TOKEN HAS BEEN REMOVED`, `CKR_DEVICE_REMOVED`, `CKR_TOKEN_NOT_PRESENT`, `CKR_KEY_HANDLE_INVALID`,
  `CKR_USER_NOT_LOGGED_IN`;
- the desktop dialog fails to deliver a pair;
- explicit logout (app close via the window close button): `C_Logout`, then discard.
On invalidation the PKCS#11 provider is unregistered and the PIN wiped. In XML/PDF signing a card-removal
error becomes `Akıllı kart çıkarılmış veya kart oturumu geçersizleşmiştir. Kartınızı yeniden takıp sertifika seçimini tekrar yapınız.`
(sent as `hataGoster('...')`). Missing pair: `İmzalama sertifikası seçilmemiştir.`

---

## 8. Signature formats

### 8.1 CMS / CAdES-BES (login and text signing)

Used by: 5.5, 5.7, 5.12, 5.13. Input: the text, encoded as **UTF-8**.

Before signing: the certificate must pass "valid for signing" (section 9.1); failure aborts (null result).

Structure (DER):
- `ContentInfo { contentType id-signedData (1.2.840.113549.1.7.2), content SignedData }`
- `SignedData`:
  - `version`: UNCERTAIN (CSSigner computes it; with SubjectKeyIdentifier signer id RFC 5652 requires 3,
    with issuerAndSerialNumber 1). A replacement SHOULD follow RFC 5652.
  - `digestAlgorithms`: `{ sha256 (2.16.840.1.101.3.4.2.1) }` (UNCERTAIN whether parameters are absent
    or NULL; SHOULD be absent).
  - `encapContentInfo`: `eContentType id-data (1.2.840.113549.1.7.1)`, **eContent present** (attached)
    = the UTF-8 bytes.
  - `certificates`: the signer certificate only (no chain).
  - `crls`: absent.
  - one `SignerInfo`:
    - `sid`: `subjectKeyIdentifier` (from the certificate's SKI extension) if the certificate has one,
      else `issuerAndSerialNumber`.
    - `digestAlgorithm`: sha256.
    - `signedAttrs`, in this order:
      1. `contentType` (1.2.840.113549.1.9.3) = id-data
      2. `signingTime` (1.2.840.113549.1.9.5) = current time (UTCTime, UNCERTAIN local vs UTC; SHOULD be
         UTC per X.680)
      3. `messageDigest` (1.2.840.113549.1.9.4) = SHA-256(content)
      4. `signingCertificateV2` (1.2.840.113549.1.9.16.2.47) = `SigningCertificateV2 { certs: [ ESSCertIDv2 { hashAlgorithm sha256 (explicitly encoded, OID 2.16.840.1.101.3.4.2.1), certHash SHA-256(signer cert DER), issuerSerial (UNCERTAIN: present or not; SHOULD include { issuer GeneralNames [directoryName], serial }) } ] }`
      No signature-policy attribute (disabled at startup). No timestamp.
      Encoding: the attributes are encoded in insertion order inside the SET (Original does not DER-sort);
      the signature is computed over that exact encoding with the SET tag 0x31. A replacement SHOULD
      emit DER-sorted SET OF and sign exactly what it emits.
    - `signatureAlgorithm`: `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) for RSA keys;
      for EC keys: ecdsa-with-SHA256/384/512 according to the curve size (UNCERTAIN exact rule; CSSigner
      picks "convenient" EC algorithm from the certificate).
    - `signature`: PKCS#1 v1.5 (RSA) over DER(signedAttrs as SET).
    - no unsigned attributes.

Mechanism on the card: `CKM_SHA256_RSA_PKCS` or, equivalently, hash locally and `CKM_RSA_PKCS` with a
DigestInfo prefix. Some Turkish cards (AKİS) support both; prefer `CKM_RSA_PKCS` + local hashing for
widest compatibility (UNCERTAIN which the original used; SunPKCS11 uses `CKM_SHA256_RSA_PKCS` when the
token advertises it).

### 8.2 XAdES-BES on UBL (XML batch flow, 5.9)

Input: one UBL XML document (invoice, despatch advice, application response, etc.) as bytes.

1. Parse namespace-aware (whitespace preserved, no DTD processing assumed).
2. Signature id suffix `X`:
   - Find all elements `cbc:URI` (namespace `urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2`,
     local name `URI`) anywhere in the document.
   - Take the **last** one whose text contains `Signature`; remove all `#` characters; split on `_`;
     `X` = the second piece. Example: `#Signature_ABC123` → `X` = `ABC123`. (Typical UBL:
     `cac:Signature/cac:DigitalSignatureAttachment/cac:ExternalReference/cbc:URI`.)
   - If none is found or there is no `_`: Original fails (index error → "Dosya onaylama işlemi sırasında
     bir hata oluştu."). Replicate the failure.
3. Insertion point: the **first** element `ext:ExtensionContent` (namespace
   `urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2`) in document order.
   The `ds:Signature` element is appended as its **last child**. (Original fails if there is none.)
4. Before signing: "valid for signing" check of the certificate (section 9.1); failure aborts.
5. Signature parameters:

| Item | Value |
|---|---|
| `ds:Signature/@Id` | `Signature_X` |
| `ds:SignedInfo/@Id` | `SignedInfo_X` |
| `ds:SignatureValue/@Id` | `idX` (literal `id` + X, no separator) |
| CanonicalizationMethod (SignedInfo) | `http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments` |
| SignatureMethod | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSA). For EC certificates: `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` / `-sha384` / `-sha512` |
| Namespace prefixes | `ds` for `http://www.w3.org/2000/09/xmldsig#`, `xades` for `http://uri.etsi.org/01903/v1.3.2#` |
| Signature type | XAdES-BES (no timestamp, no revocation data) |

6. `ds:SignedInfo` contains two `ds:Reference` elements, in this order:
   1. Document reference: `URI=""`, no `Id`, no `Type`; `ds:Transforms` with one
      `ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"`;
      `ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"`; DigestValue = Base64(SHA-256
      of the canonicalized document with the signature removed). With no explicit C14N transform the
      XMLDSig default applies: inclusive C14N 1.0 **without** comments (URI="" also excludes comments).
   2. SignedProperties reference: `Id="SignedProperties-Reference_X"`,
      `Type="http://uri.etsi.org/01903#SignedProperties"`, `URI="#SignedProperties_X"`, **no Transforms**,
      DigestMethod sha256; digest over the `xades:SignedProperties` element canonicalized with inclusive
      C14N 1.0 without comments (default for same-document references), including inherited namespace
      declarations in scope (inclusive c14n rules).
7. `ds:KeyInfo` (no Id) contains one `ds:X509Data` with, in order:
   - `ds:X509SubjectName`: signer certificate subject as RFC 2253 string (Java `X500Principal.getName()`
     default format: RFC 2253, most-specific RDN first, e.g. `SERIALNUMBER=1234567890,CN=...,C=TR`;
     UNCERTAIN: Java prints unknown attribute types as `OID=#hex`; for `serialNumber` (2.5.4.5) Java's
     RFC 2253 output uses `2.5.4.5=#1308...` hex form. A replacement SHOULD reproduce Java's
     `X500Principal.getName(RFC2253)` exactly, or accept that this element is informational only).
   - `ds:X509Certificate`: Base64 DER of the signer certificate (only the signer; no chain).
   (No `ds:KeyValue`.)
8. `ds:Object` (no Id, no MimeType/Encoding) containing:
   ```
   <xades:QualifyingProperties Target="#Signature_X">
     <xades:SignedProperties Id="SignedProperties_X">
       <xades:SignedSignatureProperties>
         <xades:SigningTime>2026-12-08T18:50:12.345+03:00</xades:SigningTime>
         <xades:SigningCertificate>
           <xades:Cert>
             <xades:CertDigest>
               <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
               <ds:DigestValue>BASE64(SHA-256(signer cert DER))</ds:DigestValue>
             </xades:CertDigest>
             <xades:IssuerSerial>
               <ds:X509IssuerName>CN=...,C=TR,L=...,O=...,OU=...</ds:X509IssuerName>
               <ds:X509SerialNumber>DECIMAL SERIAL</ds:X509SerialNumber>
             </xades:IssuerSerial>
           </xades:Cert>
         </xades:SigningCertificate>
         <xades:SignerRole>
           <xades:ClaimedRoles>
             <xades:ClaimedRole>Tedarikçi</xades:ClaimedRole>
           </xades:ClaimedRoles>
         </xades:SignerRole>
       </xades:SignedSignatureProperties>
     </xades:SignedProperties>
   </xades:QualifyingProperties>
   ```
   (Layout shown indented for reading only; the real output has **no whitespace text nodes** between
   these elements.) Details:
   - `SigningTime`: local wall-clock time with milliseconds and numeric offset with a colon
     (`yyyy-MM-dd'T'HH:mm:ss.SSS±HH:MM`).
   - `ClaimedRole` is always `Tedarikçi` (supplier), whatever the document.
   - No `SignaturePolicyIdentifier`, no `SignedDataObjectProperties`, no `DataObjectFormat`.
   - `X509IssuerName` is CSSigner's own format, NOT RFC 2253: components in the fixed order
     `CN`, `C`, `L`, `O`, `OU`, each written `TYPE=value` only if present, separated by `,` (no space),
     no escaping of special characters, values trimmed; multiple values of the same type joined with a
     single space. Other attributes (serialNumber, ST, E, ...) are omitted. Example:
     `CN=Mali Mühür Elektronik Sertifika Hizmet Sağlayıcısı - Sürüm 1,C=TR,L=Ankara,O=Kamu Sertifikasyon Merkezi,OU=Kamu Sertifikasyon Merkezi`
     (UNCERTAIN whether GİB verifiers compare this string; a replacement MUST copy the format to be safe).
   - `X509SerialNumber`: decimal.
   - Namespace declarations: the original creates the elements with prefixed qualified names via the DOM
     and relies on the XMLDSig library/serializer to declare namespaces. In the final document
     `xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"` appears on `xades:QualifyingProperties` and
     `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"` on `ds:Signature` (UNCERTAIN exact placement;
     a replacement MUST ensure the canonical form used for the SignedProperties digest matches the
     serialized output, i.e. compute digests on the final tree).
9. SignatureValue: RSA PKCS#1 v1.5 over SHA-256 of the canonicalized SignedInfo (C14N with comments
   — no comments exist in SignedInfo, so the result equals plain inclusive C14N). Base64 with no line
   breaks (UNCERTAIN: the Java XMLDSig RI may insert line breaks every 76 chars in SignatureValue and
   X509Certificate on some versions; GİB accepts both because Base64 whitespace is ignored).
10. Order of children in `ds:Signature`: `SignedInfo`, `SignatureValue`, `KeyInfo`, `Object`.
11. Output: the full document serialized as XML, **without** an XML declaration, UTF-8 (Java identity
    transformer: `method=xml`, `omit-xml-declaration=yes`, default encoding UTF-8, no indentation).
    Because the document is re-serialized from a DOM, original formatting details may change (attribute
    quote style, `&#13;`/entity forms, empty-element form) but its canonical form does not.
12. Then zipped (one entry, name = descriptor field 2, deflate level 9) for upload.

Sanity rules a replacement MUST keep: the document digest is computed after the ds:Signature is placed
(enveloped transform removes it), and the enveloped transform removes only that ds:Signature element.

### 8.3 PAdES (PDF signing)

Used for: generated application-form PDFs, the user-chosen BİS PDF, server-provided PDFs (5.10).

PDF processing:
- Read the PDF and write a **new full revision rewrite**, not an incremental update (OpenPDF
  `PdfStamper.createSignature(reader, out, '\0', null, append=false)`). Consequence: existing signatures
  in the input would be invalidated. UNCERTAIN whether GİB requires this; an incremental update is the
  normal PAdES practice and SHOULD be acceptable, but if the server compares structure, match the original.
- One new signature field, **invisible** (no widget rectangle on a page; OpenPDF default name `Signature1`,
  UNCERTAIN), no appearance stream text.
- Signature dictionary: `/Type /Sig` (OpenPDF), `/Filter /Adobe.PPKLite`, `/SubFilter /ETSI.CAdES.detached`,
  `/M` = signing time (PDF date string, local time with offset), no `/Reason`, `/Location`, `/ContactInfo`,
  `/Name` (the appearance object leaves them null). `/ByteRange` covers the whole file except `/Contents`.
- `/Contents` placeholder: 16384 bytes reserved → hex string of 32768 hex digits (+2 for `<` `>`),
  zero-padded after the CMS. If the CMS is larger: error `Ayrılan imza alanı yetersiz: <len> > 16384`.

Digest choice: SHA-256 for RSA keys; for EC keys SHA-384 if the key/curve order is ≥ 384 bits, else
SHA-256.

CMS (detached, DER) for RSA keys (OpenPDF `PdfPKCS7` behavior):
- `SignedData` with `digestAlgorithms {sha256}`, `encapContentInfo { id-data }` without content,
  `certificates` = signing chain (below), one SignerInfo with `issuerAndSerialNumber`.
- Signed attributes (OpenPDF `getAuthenticatedAttributeBytes(hash, signingTime, ocsp=null)`):
  `contentType` (id-data), `signingTime` (= the PDF /M time), `messageDigest` (= digest of the ByteRange
  bytes). UNCERTAIN: whether OpenPDF 1.3.41 adds an ESS signing-certificate(-v2) attribute; to be checked
  against OpenPDF source. No CRL/OCSP (adbe-revocationInfoArchival) since none is supplied.
- Signature algorithm field: `rsaEncryption` (OpenPDF sets digest-encryption algorithm "RSA";
  UNCERTAIN whether encoded as 1.2.840.113549.1.1.1 or sha256WithRSAEncryption).
- Signature value: `SHA256withRSA` over the DER of the signed attributes; computed by the PKCS#11
  provider of the key.

CMS for EC keys (BouncyCastle generator):
- Detached `CMSSignedData`, default signed attributes from BouncyCastle `DefaultSignedAttributeTableGenerator`
  (contentType, signingTime, messageDigest, cmsAlgorithmProtection), signature algorithm
  `ecdsa-with-SHA256` (1.2.840.10045.4.3.2) or `-SHA384` (1.2.840.10045.4.3.3); certificates = chain.

Signing chain (`certificates` field): the signer certificate, then issuers found by walking up via the
helper's certificate store (section 9.3), stopping before a self-signed root. The root is **not**
included. Duplicates removed, order leaf → intermediate(s).

No document timestamp, no DSS/VRI (PAdES-B-B level).

---

## 9. Certificate validation, trust store, network calls

### 9.1 "Valid for signing" (used before CMS/XAdES signing and in `jsKartGecerliMi`)

Recursive check of the chain:
- certificate within its validity period at the current time;
- if self-signed (root): must be in the trusted-roots store (9.3), else invalid with message
  `-> Güvenilir KÖK Sertifikalar İÇERİSİNDE DEĞIL!...\nSertifika Geçerli DEĞİLDİR!...İşlem Yapılamaz!...`;
- else: find the issuer certificate (local store, else download, 9.3) and check it recursively.
- No signature verification of the chain links and no revocation check in this mode (UNCERTAIN: the
  issuer lookup may match by name/key id only).
- Test switch: Java system property `HSM_IMZA_TEST=true` bypasses the check (always valid). Not set by
  the JNLP.

### 9.2 Full validation (application forms, 5.14 step 5)

Same chain walk plus, per certificate:
- signature of each certificate verified with its issuer's key;
- revocation: first look for an OCSP response (OCSP request `Content-Type: application/ocsp-request`,
  POST to the OCSP URL from the certificate's Authority Information Access extension; UNCERTAIN: also
  GET form); if OCSP status good → valid at that level; revoked before now → invalid; else fall back to
  the CRL from the certificate's CRL Distribution Points (HTTP download, cached locally); revoked →
  `Sertifika: '<subject>', İptal Kontrolü Başarılı Olmadığı için Geçerli DEĞİLDİR!...`.
  Certificates with OCSP-signing EKU or id-pkix-ocsp-nocheck skip revocation; property
  `bypass.CRL.check=true` skips it (default false).
- If revocation status cannot be determined: result UNKNOWN (`Durumu BILINMIYOR Olarak Devam Ediyoruz!...`).
- The application flow requires VALID; UNKNOWN is treated as invalid there.
- Network endpoints are taken only from the certificates (AIA/CDP); there are no hard-coded OCSP/CRL/TSA
  URLs. No timestamp authority is contacted by any flow.

### 9.3 Certificate store and trust anchors

CSSigner keeps a per-user store under the user's home directory (default sub-folders
`trustedRoots/`, `certificates/`, `crls/`, `ocsps/`, overridable via `cssign.properties`
keys `roots.location`, `certs.location`, `crls.location`, `ocsps.location`; the properties file location
can be set by Java property `cssign.prop.path`), and an embedded SQLite cache. It is seeded from
resources inside `CSSigner.jar`:
- `trustedRoots.zip`: 31 Turkish root certificates (Kamu SM roots, E-Güven, e-imzaTR, E-Tuğra,
  TürkTrust, Ayyıldız, etc.). These are the ONLY trust anchors for 9.1/9.2.
- `certificates.zip`: intermediate CA certificates (Turkish NES / mali mühür sub-CAs).
- `crls.zip`: one CRL (`mmeshs-s1.crl`, mali mühür CA).
- Test variants (`trustedRootsTest.zip`, `certificatesTest.zip`, `CSSignerCertStoreTest.db`) used only
  when the property `CSSigner.test.sertifikalari.gecerli` is true (not set).
- Missing issuers are downloaded from the AIA `caIssuers` URL over HTTP and added to the store
  (`Sertifika Otoritesinin [<CN>] Sertifikası Sistemde Yüklü Değil!...Online Alinacak`).

A replacement SHOULD ship the same trust anchors and intermediates (they are public certificates;
extract them from the jar resources or from the CAs' public repositories) and SHOULD implement AIA
issuer download. Cached files: CRL lifetime 2 (units UNCERTAIN, likely days), content files 15.

Other CSSigner properties with defaults relevant to behavior: `hash.algorithm` = `SHA-256`,
`addSigningTime` = true, `validate.before.sign` = true, `maxNumberOfSigner` = 0 (unlimited),
`next.crl.validation.active` = false, `useNonQualifiedCertificate` (UNCERTAIN default).

---

## 10. Local file operations

- Log file: `<tmp>/EFaturaWebSocketLog/Log_<yyyyMMdd>.txt` (append). Contents include message
  parameters and, in the original, may include challenge texts, but NOT the PIN (the PIN is never
  logged). A replacement SHOULD keep logging similar diagnostics, never PINs.
- File-open dialog (BİS application only): native open dialog starting in the user's default directory,
  filter description `PDF Documents (*.pdf)`, accepts directories and files ending in `.pdf`
  (case-insensitive). Returns the full path; the file is read as the PDF to sign. No save dialogs;
  signed files are never written to disk (they are uploaded).
- CSSigner store files under the user home (section 9.3) and `cssign.properties`.
- No registry use, no autostart. (Java Web Start handled installation and desktop shortcuts.)

---

## 11. Application forms (summary; full detail in Appendix A)

| Discriminator key present (first match) | Form | Server command | PDF |
|---|---|---|---|
| `B_TIP` | e-Fatura başvuru (`EFaturaBasvuruFormIstek`) | `BASVURU_KAYDET` | "e-Fatura Uygulaması Başvuru Formu ve Taahhütnamesi" |
| `GB_WS` | Entegrasyon tanım formu (`EntegrasyonBasvuru`) | `BASVURU_KAYDET` | "E-Fatura Entegrasyon <ortam> Tanım Formu" |
| `BIS_FILE` | Entegrasyon BİS (`EntegrasyonBasvuruBis`) | `BIS_KAYDET` | none; user-chosen PDF |
| `YAZILIM` | e-Defter başvuru (`EDefterBasvuru`) | `EDEFTER_KAYDET` | "E-DEFTER UYGULAMASI BAŞVURU FORMU VE TAAHHüTNAMESİ" |
| `OKC_FAALIYETTAR` | ÖKC (483 VUK GT) başvuru (`OKCBasvuru`) | `BASVURU_KAYDET` | ÖKC form |
| `BELGETIP` | e-Arşiv Portal başvuru (`EAPortalBasvuru`) | `BASVURU_KAYDET` | "E-Arşiv Portal Başvuru Formu" |

Common keys: `VKN` (optional), `TCKN` (optional), `PLATFORM` (required: `PROD`, `TEST`, other).

---

## 12. Compatibility checklist for a drop-in replacement

1. Listen on `wss://localhost:8543/` and `https://localhost:8543/` with a browser-trusted certificate.
2. Enforce loopback peer and the Origin allow-list exactly (3.1); send the `firstconnect` JSON.
3. Implement every method in section 5 with byte-identical reply strings (JS snippets and JSON keys).
4. Implement Java serialization for the 3 custom classes + String + byte[] (6.2), including back-references.
5. Validate `serverBase`/`pathEx` (3.2) and use the same URL resolution.
6. PKCS#11: library search, PIN login, certificate filter (digitalSignature), alias stability, session
   reuse and invalidation on card removal.
7. CMS: attached, SHA-256, signed attributes contentType/signingTime/messageDigest/signingCertificateV2,
   signer cert only.
8. XAdES-BES: ids derived from the UBL `cbc:URI`, insertion in the first `ext:ExtensionContent`,
   C14N-with-comments for SignedInfo, two references, KeyInfo layout, SignedProperties layout with
   `Tedarikçi`, CSSigner-style `X509IssuerName`.
9. PAdES: `ETSI.CAdES.detached`, invisible field, 16 KiB reservation, chain without root.
10. Trust store with the Turkish roots; chain validation; OCSP/CRL for application forms.
11. Desktop dialog for certificate/PIN when no pair is selected; minimize/restore behavior is cosmetic.
12. Application-form PDFs (Appendix A §3) with the same texts; the server stores them, and humans read them.

---

## 13. Risks and unknowns

- **Portal JavaScript** decides message order, `dll` names, `anahtarTip` values, `xmlData` descriptor
  field meanings and how replies are evaluated. See section 14 (portal research) for what could be
  verified from public pages. Everything behind login was not inspected.
- **Server-side expectations** for the Java-serialized payloads (exact class names and SUIDs above are
  certain; whether the server checks additional details, e.g. `User-Agent`, is unknown).
- **XAdES canonical details**: namespace declaration placement and the non-standard `X509IssuerName`
  format. Test against GİB with real documents before release.
- **SunPKCS11 alias naming and slot choice** (`slotListIndex` 0/1/2). A replacement that enumerates all
  tokens will list more certificates than the original; harmless for the portal.
- **KeyUsage filter** (digitalSignature only) may hide NES certificates that only have nonRepudiation.
- **OpenPDF PdfPKCS7 attribute set** for PAdES (signing-certificate attribute present or not) and
  full-rewrite vs incremental save.
- **Bundled TLS private key** is public; a replacement must not reuse it.
- No message carries a version number; the portal cannot detect a replacement, so behavioral fidelity
  is the only compatibility contract.

---

## 14. Portal-side observations

Source: public pages and bundles fetched 2026-12-08 (no login). Pages: `portal.efatura.gov.tr/efatura/wsctgirisSSL.jsp`,
`portal.efatura.gov.tr/ebilet/wsctgirisSSL.jsp`, `earsivportal.efatura.gov.tr/` (e-imza login), the
`ebelgebasvuru.gib.gov.tr` Angular app (iptal/itiraz, satış iptal, e-fatura / e-arşiv / entegrasyon başvuru),
`edefter.gib.gov.tr` Angular app, and archived copies of an older ExtJS başvuru script and forum post 5005.

### 14.1 Connection and detection

- URL `wss://localhost:8543/` everywhere (the Angular apps read `"webSocketURL":"wss://localhost:8543/"` from
  `/assets/environments/environment_docker.json`). The e-Arşiv login page uses `ws://localhost:8543/` when
  the page itself is served over plain http; the original helper has no plain listener, so that case fails
  with the original too. A replacement MAY add a plain `ws://127.0.0.1:8543`-style listener only if it
  decides to support that page variant (it cannot share the port with TLS without protocol sniffing).
- Detection is `onopen` only (calls the page's `applet_loaded()`); `onerror` shows a "run the tool" message
  with a link to the JNLP. e-Fatura and e-Bilet pages also have a 5-minute timeout.
- No page reads the `{"success":false,"firstconnect":true}` frame. Old pages `eval` only frames that start with
  `applet_` (e-Arşiv also accepts frames starting with `hataDialog`); the Angular apps dispatch on
  `data.includes("<function name>")` and parse the text themselves. **Reply strings must therefore match
  textually**, not only semantically.

### 14.2 Login (e-Fatura, e-Bilet, e-Defter)

| Step | Request sent by page | Reply used |
|---|---|---|
| card login | `{"method":"jsKartaGiris","anahtarTip":"PKCS11"` (or `"PKCS12"` when card type is `pfx`, then `dll` = .pfx path)`,"sif":"<PIN>","dll":"<lib name or full path>"}` | `applet_showCertificates("[...]")` evaluated; `alias` fills a dropdown; `userId` used by e-Arşiv/e-Defter |
| challenge | `{"method":"jsOturumKoduAl","serverBase":"https://portal.efatura.gov.tr:443/efatura","pathEx":"eyeks-esign"}` (e-Bilet: `.../ebilet`; e-Defter: `"serverBase":"https://edefter.gib.gov.tr/esign","pathEx":"get_token"`) | `applet_oturumkoduAlindi(...)` |
| sign | `{"method":"jsGirisMetniImzala","metin":..,"saat":..,"oturumKod":..,"etiket":"<alias>"}` | `applet_imzaAtildi()` |
| send | `{"method":"jsImzaliGiris", same 4 keys, "serverBase":..,"pathEx":..}` | `applet_girisOnaylandi('<token>')`; e-Fatura then redirects to `index.jsp?cmd=EFATURA_WELLCOME_PAGE&TOKEN=<token>`; e-Defter strips the quotes and logs in with the token |

- Explicit `:443` appears in `serverBase`; the validator accepts it (port 443).
- e-Defter parses the raw challenge frame text and expects server-provided strings (`Oturum Kodu: X`,
  `Sunucu Saati: Y`) inside the three arguments; these come from the server, the helper just forwards them.
- Error frames seen handled: `hataDialog('...')` and `applet_hataGoster(...)` (the latter is server-provided).
- e-Arşiv (ASSOS) login: the page gets the data to sign itself (`POST /earsiv-services/assos-login?assoscmd=esigndata`),
  then sends `{"method":"jsGirisMetniAssosImzala","metin":<data>,"etiket":<alias>,"serverBase":..,"pathEx":"eyeks-esign"}`
  (extra keys ignored by the helper) and posts the Base64 from `applet_imzaAtildi('<b64>')` back to the server
  (`assoscmd=verifysign`).

### 14.3 PKCS#11 library names sent as `dll`

Same map on every page:

| Card type (page value) | Windows | Linux | macOS |
|---|---|---|---|
| `akis` (TÜBİTAK AKİS) | `akisp11.dll` | `libakisp11.so` | `libakisp11.dylib` (e-Arşiv page only) |
| `gemsafe` (Gemalto GemSafe) | `gclib.dll` | – | – |
| `seimens` (Siemens CardOS) | `siecap11.dll` | – | – |
| `starcos` (StarCOS / Safesign) | `aetpkss1.dll` | – | – |
| `aladdin` (SafeNet eToken) | `eTPKCS11.dll` | – | – |
| `gelismis` (advanced) | user-typed full driver path | | |
| `pfx` | `anahtarTip` `PKCS12`, `dll` = .pfx path | | |

Notes:
- The page sends `eTPKCS11.dll` (mixed case) while the slot-index special case checks a path ending in
  lower-case `etpkcs11.dll` (case-sensitive). On Windows the search returns `<dir>\eTPKCS11.dll`, so the
  special case (slot index 2) does **not** fire for the portal's value; slot index 0 is used. File lookup
  itself is case-insensitive on Windows.
- Bug in the ebelgebasvuru and e-Defter apps: dropdown values `gemSafe`, `siemens`, `starCOS` do not match
  the map keys, so `dll` is `undefined` and the key is absent from the JSON. The original helper then throws
  on the missing key and sends **no reply**. A replacement SHOULD reply with the "sürücü dosyası bulunamadı"
  `hataDialog` (or auto-probe known libraries) instead of hanging.

### 14.4 Invoice cancel / objection (ebelgebasvuru)

- `serverBase` = `https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal` → helper posts to `.../faturaIptal/dispatch`.
- All requests carry `etiket` = alias and an extra key `dispacthEnable:"false"` (sic; ignored by the helper).
  `ettn` arrays hold invoice UUIDs. `aliciSatici` is `"alici"` or `"satici"`; in listing it is `""`.
  `itirazYontemi` values: `Noter Aracılığıyla`, `Taahhütlü Mektup`, `Telgraf`, `KEP`.
- The page calls `{"method":"jsKartGecerliMi","etiket":<whole selected-certificate object>}` (likely a page bug).
  The original reads `etiket` as text (the JSON text of the object), finds no such alias and answers
  `applet_kartKontrolEdildi("false");` or nothing; no page handler for it was found.
- Replies are server-generated JS forwarded verbatim; the page looks for: `applet_talepKayitBasarili('msg')`,
  `applet_talepListe_iptal(...)` / `applet_talepListe_itiraz(...)` (the page extracts `{...}` and converts a
  Java `toString`-like `key=value` text with fields `incomingCompletedReq`, `incomingReq`, `outgoingReq`),
  `applet_faturaIptalEtBasarili`, `applet_faturaIptalTalepReddetBasarili`, `applet_IptalTalepSilBasarili`,
  `applet_faturaItirazKabulEtBasarili`, `applet_ItirazTalepSilBasarili`, `applet_faturaItirazTalepReddetBasarili`
  (format `name('msg')`), and `hataDialog('...')` possibly containing `KontrolSonuc{text='...',...}`.
  The helper's own error snippets (5.13) end with `;` and use the same `hataDialog('...')` shape.

### 14.5 Satış iptal (`jsVeriImzala`)

`{"method":"jsVeriImzala","etiket":<alias>,"faturaNo":..,"odenecekTutar":..,"serverBase":"https://ebelgebasvuru.gib.gov.tr/api/v1/efaturabasvuru/basvuru"}`
→ helper posts to `.../efaturabasvuru/basvuru/esign`. Reply `applet_veriImzalandi('<server text>')`; the page
extracts a JSON object `{STATUS:"1"|"0", MSG}` from the text, or shows the text as an error.

### 14.6 Application forms

| Form | method | keys sent by page |
|---|---|---|
| e-Fatura | `basvuruPdfGonder` | `VKN, TCKN, K_MERKEZ, WEB, EPOSTA, FAX, TEL, ADRES, S_TCKN, S_AD, S_SOYAD, S_TEL, S_EPOSTA, B_TIP, PLATFORM, serverBase` (`.../api/v1/basvuru`) |
| e-Arşiv Portal | `basvuruPdfGonder` | `VKN, SICILNO, VD, ISTEL, EMAIL, KMERKEZ, ILCE, IL, ULKE, BELGETIP, UYGZAMAN, serverBase` (`.../api/v1/basvuru/kaydet`) |
| Entegrasyon | `basvuruPdfGonder` | `VKN, TCKN, UNVAN, GB_WS, GB_S_IP, GB_I_IP, PK_WS, PK_S_IP, PK_I_IP, KISILER` (JSON array of `{ad,soyad,eposta,telefon}`), `serverBase` (`https://ebelgebasvuru.gib.gov.tr/api/v1/`) |
| BİS | `basvuruBisPdfGonder` | `VKN, TCKN, PLATFORM, BIS_FILE:"", KISILER, serverBase` |

- `PLATFORM` value seen: `"LOCAL"`. Note the e-Arşiv page as captured sends no `PLATFORM`; the original
  helper requires it (`getString`) and would fail silently. UNCERTAIN whether a hidden field adds it;
  a replacement SHOULD treat a missing `PLATFORM` as empty.
- `KISILER` arrives as a JSON array; the original reads it with `getString`, which yields the array's
  compact JSON text. Use that text wherever Appendix A says "KISILER string".
- Reply is parsed with `JSON.parse`: on `success:false` the page shows `msg`, on success `evrakno`.
- The ÖKC başvuru uses username/password and no WebSocket; e-Defter başvuru not inspected (behind login).

### 14.7 Batch signing parameters (not public)

No public page sends `setParameterFinished`, `setParameterFinishedPdf` or `signWsct`; the callers are inside
the logged-in e-Fatura portal. Only indirect evidence (a log of the earlier Java applet, forum post 5005):
target `https://portal.efatura.gov.tr/efatura/esign`, parameters `kullaniciId` = a TCKN, `testSign` = null,
`doc-type` = `bapr`, `xmlCount` = `1`,
`xmlData0` = `efatura&EFATURA_FATURA_XML_IMZALA&<document UUID>`.

Interpretation for this helper (consistent with section 5.9): field 0 = web application context (unused),
field 1 = server command / document class sent as the first ObjectHolder, field 2 = document UUID (sent as
the fourth ObjectHolder and used as the ZIP entry name). The helper reads the key `docType`; whether the
portal sends `docType` or the applet-era `doc-type` is UNCERTAIN. If the portal sends only `doc-type`, the
original sends `ObjectHolder(null)` for docType and always takes the XML path; a replacement SHOULD accept
both spellings but forward exactly the value the original would (i.e. `docType` only) unless tests show
otherwise.

---

# Appendix A. Application forms: JSON mapping, model JSON, generated PDFs

## Başvuru (application) requests: JSON-to-model mapping, model JSON output, application PDFs

Scope: `tr.com.cs.imz.websocket.factory.BasvuruFactory`, `tr.com.cs.imz.websocket.model.*`,
`tr.com.cs.imz.websocket.PDFUtil`, plus the small helpers `ChooseFile`, `UnicodeXMLInputStream`,
`tr.com.cs.eyeks.security.esign.components.ComboModel`.

Callers in other classes are noted only where they matter: `factory.PdfFactory` picks the `createPdf`
variant by model type. `WSCTDispatch` and `impl.ServletURLImpl` call the factory, `isTuzel()`, `toJSON()`
and `getKisiListJSon()`. Those flows belong to other sections of the spec.

Note on the JSON library: the bundled `org.json` is an old version.
- Objects are backed by a `HashMap`, so key order in serialized output is **unspecified**. Treat it as unordered.
- `getString(k)` throws `JSONException` ("JSONObject[\"k\"] not found.") when the key is absent.
  It does **not** check the type: it returns `value.toString()`. A number gives its decimal text,
  a JSON `null` gives the text `"null"`, a nested object gives its JSON text.
- `put(k, null)` **removes** the key. So a model field that is `null` is **omitted** from `toJSON()` output, not written as `null`.
- `toString()` output is compact, with no whitespace.

---

### 1. Request JSON to model (`BasvuruFactory.getBasvuru(JSONObject)`)

#### 1.1 Discriminator

There is no single "type" field. The model class is chosen by **which key is present**, tested in this
order. The first match wins.

| Order | Key tested with `has()` | Model created |
|---|---|---|
| 1 | `B_TIP` | `EFaturaBasvuruFormIstek` (e-Fatura application) |
| 2 | `GB_WS` | `EntegrasyonBasvuru` (e-Fatura integration definition) |
| 3 | `BIS_FILE` | `EntegrasyonBasvuruBis` (integration application with an attached BİS file) |
| 4 | `YAZILIM` | `EDefterBasvuru` (e-Defter application) |
| 5 | `OKC_FAALIYETTAR` | `OKCBasvuru` (old-generation ÖKC / VUK GT 483 application) |
| 6 | `BELGETIP` | `EAPortalBasvuru` (e-Arşiv Portal application) |
| none | none of the above | no model is created; the common step then fails (see 1.8) |

The value of `B_TIP` matters too: it is the e-Fatura application sub-type (see 1.2 and 3.2).

All per-model keys below use `getString`, so **all are required**. A missing key aborts the whole
request with a `JSONException`. No `optString` or `opt*` is used anywhere, and there are no defaults
except the ones listed.

#### 1.2 `B_TIP` to `EFaturaBasvuruFormIstek`

| JSON key | Model field | Notes |
|---|---|---|
| `TCKN` | `tckn` | required in this branch |
| `K_MERKEZ` | `kanuniMerkezi` | |
| `WEB` | `webSitesi` | |
| `EPOSTA` | `ePosta` | |
| `FAX` | `fax` | |
| `TEL` | `telNo` | |
| `ADRES` | `adres` | |
| `S_TCKN` | `sorumluTckn` | |
| `S_AD` | `sorumluAd` | |
| `S_SOYAD` | `sorumluSoyad` | |
| `S_TEL` | `sorumluCepTel` | |
| `S_EPOSTA` | `sorumluEPosta` | |
| `B_TIP` | `basvuruTipi` (int) | read with `getInt`: a JSON number or a numeric string |
| (constant) | `maliMuhurIstedi` = 0 | |

These fields are never set from the request, so they stay at their defaults:
- null: `ticaretSicilNo`, `ticaretSicilMemurlugu`, `kurulusTarihi`, `bagliBulunduguOda`, `odaSicilNo`, `basvuruBelgeNo`, `form`, `dosyaIsmi`.
- `""`: `unvan`, `ad`, `soyad`.

#### 1.3 `GB_WS` to `EntegrasyonBasvuru`

| JSON key | Model field |
|---|---|
| `UNVAN` | `unvan` |
| `GB_WS` | `gbws` |
| `GB_S_IP` | `gbSunucuIp` |
| `GB_I_IP` | `gbIstemciIp` |
| `PK_WS` | `pkWs` |
| `PK_S_IP` | `pkSunucuIp` |
| `PK_I_IP` | `pkIstemciIp` |
| `KISILER` | person list (see 1.4) |

#### 1.4 `KISILER` (responsible persons list), shared by both integration models

- `KISILER` is read with `getString`. Its value is a **string that contains a JSON array**, not a nested array.
  If the client sends a real nested array, the old `getString` returns its JSON text, which then parses
  the same way. So both forms work.
- The raw string is stored unchanged as `kisiListJSon`. `getKisiListJSon()` returns exactly that string.
- The string is parsed as a JSON array. Each element must be an object with the required string keys
  `ad`, `soyad`, `eposta`, `telefon`. Each element becomes a `SorumluKisi(ad, soyad, eposta, telefon)`,
  appended in array order.
- A missing key in an element, or an element that is not an object, raises an exception (`JSONException` or `ClassCastException`).

Example value: `"[{\"ad\":\"Ali\",\"soyad\":\"Veli\",\"eposta\":\"a@b.c\",\"telefon\":\"555\"}]"`.

#### 1.5 `BIS_FILE` to `EntegrasyonBasvuruBis`

- Only `KISILER` is read, as in 1.4.
- The `BIS_FILE` value itself is **not** read by the factory. `bisFile` is set later by `WSCTDispatch`, outside this scope.
- `unvan` is not set, so it stays `""`.

#### 1.6 `YAZILIM` to `EDefterBasvuru`

| JSON key | Model field |
|---|---|
| `TCKN` | `tckn` (required in this branch) |
| `UYG_BAS_TAR` | `uygulamaBaslangicTarih` |
| `TIC_SICILNO` | `ticaretSicilNo` |
| `TIC_SICIL_MEMUR` | `ticaretSicilMemurlugu` |
| `K_MERKEZ` | `kanuniMerkez` |
| `KURULUS_TARIH` | `kurulusTarih` |
| `ADRES` | `adresi` |
| `B_ODA` | `bagliBulunduguOda` |
| `ODA_SICILNO` | `odaSicilNo` |
| `M_TEL` | `mukellefTelNo` |
| `FAX` | `faxNo` |
| `M_EPOSTA` | `mukellefEPosta` |
| `M_WEB` | `webSite` |
| `IRT_AD` | `irtibatAdi` |
| `IRT_SOYAD` | `irtibatSoyadi` |
| `IRT_TEL` | `irtibatTelNo` |
| `IRT_CEP` | `irtibatCepNo` |
| `IRT_EPOSTA` | `irtibatEPosta` |
| `YAZILIM` | split, see below |
| (constant) | `eImzaGecerlilikTarih` = `""` |

`YAZILIM` format is `"<üretici adı>##<yazılım adı>##<versiyon>"`.
- The value is split on the literal `##`, which is a regex with no special characters.
- Part 0 goes to `yazilimUreticiAd`, part 1 to `yazilimAd`, part 2 to `versiyon_surum_no`.
- Extra parts are ignored.
- Fewer than 3 parts throws an index error. Java's split drops trailing empty parts, so `"a##b##"` also fails.

These fields are never set: `unvan`, `ad`, `soyad` stay `""`; `oid`, `islemZaman`, `islemDurum`, `keysId`, `keysPath` stay null.

#### 1.7 `OKC_FAALIYETTAR` to `OKCBasvuru`

| JSON key | Model field |
|---|---|
| `OKC_FAALIYETTAR` | `faaliyetBasTar` |
| `UNVAN` | `unvan` |
| `ISTEL` | `isTel` |
| `FAX` | `fax` |
| `ADRES` | `adres` |
| `EMAIL` | `eposta` |
| `WEBADRES` | `webadres` |
| `KMERKEZ` | `kanuniMerkez` |
| `DONEM` | `donem` (expected `"1"`, `"2"` or `"3"`, see 3.5) |
| `STCKN` | `sorumluTckn` |
| `SADSOYAD` | `sorumluAdSoyad` |
| `SCEPTEL` | `sorumluCepTel` |
| `SEMAIL` | `sorumluEPosta` |

#### 1.8 `BELGETIP` to `EAPortalBasvuru`

| JSON key | Model field |
|---|---|
| `SICILNO` | `sicilNo` |
| `VD` | `vd` |
| `ISTEL` | `telefon` |
| `EMAIL` | `eposta` |
| `KMERKEZ` | `kmerkez` |
| `ILCE` | `ilce` |
| `IL` | `il` |
| `ULKE` | `ulke` |
| `BELGETIP` | `belgeTip` (expected `"1"`, `"2"`, `"3"` or `"12"`) |
| `VKN` | **`tckn`** (required here; the VKN value is copied into `tckn`) |
| `UYGZAMAN` | `uygZaman` (`"0"` or a `yyyyMMdd` date, see 3.6) |

`unvan`, `ad`, `soyad` are never set and stay `""`.

#### 1.9 Common step, run after every branch

1. If `VKN` is present, `vkn` is set to `getString("VKN")`.
2. If `TCKN` is present, `tckn` is set to `getString("TCKN")`. This overwrites the EAPortal copy from step 1.8.
3. `PLATFORM` is **required** (`getString`) and goes to `system`. Values seen in PDF logic: `"PROD"`, `"TEST"`, anything else.
4. The model is returned.

If no discriminator matched, the model is null. Step 1 or 3 then throws a NullPointerException,
or a `JSONException` if `PLATFORM` is missing. A reimplementation should reject such a request with an error.

---

### 2. Model classes

**None of the model classes implement `Serializable`.** No `serialVersionUID`, no Java serialization.
All fields are private and have plain getters and setters.

#### 2.1 `BasvuruTemel` (abstract base)

- Fields (all `String`): `vkn`, `unvan`, `tckn`, `ad`, `soyad`, `system`.
- Constructor defaults: `unvan = ""`, `ad = ""`, `soyad = ""`. `vkn`, `tckn` and `system` start as null.
- `isTuzel()` (legal entity, as opposed to a real person):
  - false if `vkn` is null or `""`;
  - false if `vkn.length() == 11`;
  - otherwise true.
  So any non-empty VKN whose length is not 11 counts as a legal entity, not only exactly 10.
- Abstract method `toJSON()` returns a String.

#### 2.2 `EFaturaBasvuruFormIstek` extends `BasvuruTemel`

Fields:
- `String`: `ticaretSicilNo`, `ticaretSicilMemurlugu`, `kanuniMerkezi`, `kurulusTarihi`, `bagliBulunduguOda`, `odaSicilNo`, `webSitesi`, `ePosta`, `fax`, `adres`, `telNo`, `sorumluTckn`, `sorumluAd`, `sorumluSoyad`, `sorumluCepTel`, `sorumluEPosta`, `basvuruBelgeNo`, `dosyaIsmi`.
- `int`: `basvuruTipi`, `maliMuhurIstedi`.
- `javax.activation.DataHandler form`.

`toJSON()` returns a JSON object string with these keys (field in parentheses when the name differs):

| Key | Source |
|---|---|
| `vkn` | `vkn` |
| `unvan` | `unvan` |
| `tckn` | `tckn` |
| `ad` | `ad` |
| `soyad` | `soyad` |
| `ticaretSicilNo` | `ticaretSicilNo` |
| `ticaretSicilMemurlugu` | `ticaretSicilMemurlugu` |
| `kanuniMerkezi` | `kanuniMerkezi` |
| `kurulusTarihi` | `kurulusTarihi` |
| `bagliBulunduguOda` | `bagliBulunduguOda` |
| `odaSicilNo` | `odaSicilNo` |
| `wadres` | **`webSitesi`** |
| `eposta` | **`ePosta`** |
| `fax` | `fax` |
| `adres` | `adres` |
| `telNo` | `telNo` |
| `sorumluTckn` | `sorumluTckn` |
| `sorumluAd` | `sorumluAd` |
| `sorumluSoyad` | `sorumluSoyad` |
| `sorumluEPosta` | `sorumluEPosta` |
| `sorumluCepTel` | `sorumluCepTel` |
| `basvuruTipi` | `basvuruTipi` (JSON **number**) |
| `system` | `system` |

- Null fields are omitted. With factory input, `ticaretSicilNo`, `ticaretSicilMemurlugu`, `kurulusTarihi`, `bagliBulunduguOda` and `odaSicilNo` are always absent, and `vkn` is absent when the request has no `VKN`.
- Not serialized: `basvuruBelgeNo`, `form`, `dosyaIsmi`, `maliMuhurIstedi`.
- On a `JSONException` the method prints the stack trace and throws a wrapping `Exception`.

#### 2.3 `EntegrasyonBasvuruTemel` extends `BasvuruTemel`

- Fields: `String kisiListJSon`; `ArrayList<SorumluKisi> kisiList`, initialised to an empty list.
- `setKisiList(String)` stores the raw string and parses it as described in 1.4.
  The parsed persons are **appended** to the existing list, so calling it twice accumulates entries.
  There is also a `setKisiList(ArrayList)` overload that replaces the list.
- `getKisiListJSon()` returns the raw string unchanged. No re-serialization happens: its "shape" is exactly what the client sent in `KISILER`.
- `toJSON()` returns `{"unvan":…, "vkn":…}` (null omitted).

#### 2.4 `EntegrasyonBasvuru` extends `EntegrasyonBasvuruTemel`

- Fields (String): `gbws`, `gbSunucuIp`, `gbIstemciIp`, `pkWs`, `pkSunucuIp`, `pkIstemciIp`.
- `toJSON()` keys: `unvan`, `vkn`, `gbws`, `gbSunucuIp`, `gbIstemciIp`, `pkWs`, `pkSunucuIp`, `pkIstemciIp`.
- No `system` key and no person list in the output. The caller sends the list separately through `getKisiListJSon()`.

#### 2.5 `EntegrasyonBasvuruBis` extends `EntegrasyonBasvuruTemel`

- One extra field: `String bisFile`.
- It does not override `toJSON()`, so the output is the parent's `{"unvan","vkn"}`.
- No PDF is generated for this type: `PdfFactory` has no branch for it.

#### 2.6 `EDefterBasvuru` extends `BasvuruTemel`

- Fields (String): `eImzaGecerlilikTarih`, `yazilimUreticiAd`, `yazilimAd`, `versiyon_surum_no`, `uygulamaBaslangicTarih`, `ticaretSicilNo`, `ticaretSicilMemurlugu`, `kanuniMerkez`, `kurulusTarih`, `adresi`, `bagliBulunduguOda`, `odaSicilNo`, `mukellefTelNo`, `faxNo`, `mukellefEPosta`, `webSite`, `irtibatAdi`, `irtibatSoyadi`, `irtibatTelNo`, `irtibatCepNo`, `irtibatEPosta`, `oid`, `islemZaman`, `islemDurum`, `keysId`, `keysPath`.
- `toJSON()` **returns null**. It is not implemented.

#### 2.7 `OKCBasvuru` extends `BasvuruTemel`

- Fields (String): `faaliyetBasTar`, `isTel`, `fax`, `adres`, `eposta`, `webadres`, `kanuniMerkez`, `donem`, `sorumluTckn`, `sorumluAdSoyad`, `sorumluCepTel`, `sorumluEPosta`.
- `toJSON()` keys:
  - from the base: `vkn`, `unvan`, `tckn`, `ad`, `soyad`;
  - then: `faaliyetBasTar`, `isTel`, `fax`, `adres`, `eposta`, `webadres`;
  - **`kanuniMerkezi`**, sourced from field `kanuniMerkez`;
  - then: `donem`, `sorumluTckn`, `sorumluAdSoyad`, `sorumluEPosta`, `sorumluCepTel`, `system`.
- All values are strings. Null values are omitted.

#### 2.8 `EAPortalBasvuru` extends `BasvuruTemel`

- Fields (String): `sicilNo`, `vd`, `telefon`, `eposta`, `kmerkez`, `ilce`, `il`, `ulke`, `belgeTip`, `uygZaman`.
- `toJSON()` keys: `vkn`, `unvan`, `tckn`, `ad`, `soyad`, `sicilNo`, `vd`, `telefon`, `eposta`, `kmerkez`, `ilce`, `il`, `ulke`, `belgeTip`, `uygZaman`, `system`.

#### 2.9 `SorumluKisi`

- Plain value class. Fields (String): `ad`, `soyad`, `eposta`, `telefon`.
- Constructor takes them in that order. It has no `toJSON`.

#### 2.10 `Pair<T>`

- Generic key/value holder: `String key`, `T value`, constructor `(key, value)`.
- Not used by the factory, PDF or model code. It is used only inside `ImzaIslemleri` (signing code, another section of the spec).

---

### 3. PDF generation (`PDFUtil.createPdf(model, uuid)`, returns PDF bytes)

#### 3.1 Common properties (all five variants)

**Library.** The code uses `com.lowagie.text` (iText 2.x or an early OpenPDF; the jar is not in the extracted set).

**Page.** The document is created with defaults: **A4 portrait (595 × 842 pt), margins 36 pt on every side**.
- No header, footer or page numbers.
- No images.
- No encryption and no signature fields. Signing happens later, elsewhere.
- Content flows over more pages if needed.

**Font.**
- One base font: standard Type-1 **Helvetica**, encoding **`CP1254`** (Windows Turkish), **not embedded** (`embedded = false`).
- No font files are bundled.
- A reimplementation needs a font that renders the Turkish characters ı İ ş Ş ğ Ğ ü Ü ö Ö ç Ç, and also ’ “ ” in the ÖKC text. The closest match is Helvetica with a WinAnsi/Cp1254 differences encoding, or an embedded Helvetica-metric font such as Liberation Sans or Arimo.

**Font sizes per variant:**

| Variant | "normal" | "bold" | "smaller" |
|---|---|---|---|
| e-Fatura, Entegrasyon, ÖKC, e-Arşiv Portal | 12 pt regular | 12 pt bold | none |
| e-Defter | 10 pt regular | 11 pt bold | 9 pt regular |

- "Bold" is made from the same non-bold Helvetica base font with style BOLD. In iText 2.x/OpenPDF this gives *simulated* bold: text render mode fill+stroke, stroke width about size/30. It is not the Helvetica-Bold font. Visually it is close to Helvetica-Bold, and either is acceptable for a look-alike.
- An unused instance field `smallBold` (Times-Roman 12 bold) exists. It is never used.

**Document metadata.** Title, Subject, Author and Creator are all set to `Gelir İdaresi Başkanlığı`.
Producer and the creation/modification dates are filled in automatically by the library.

**"Empty line".** One empty line is a paragraph holding a single space `" "` in the library default
font (Helvetica 12, about 18 pt line height). "N empty lines" means N such paragraphs.

**Paragraph line height.** The library default is 1.5 × font size: 18 pt for 12 pt text, 15 pt for 10 pt, 13.5 pt for 9 pt.

**Alignment codes used:** left, center, right, justified.

**Tables.**
- Every table uses the library defaults: each cell has a 0.5 pt black box border, 2 pt padding, left/top alignment, and no spacing before or after the table.
- Each value cell holds a paragraph in the "normal" font. A null value gives an empty cell.
- "Section header row" means one cell that spans all columns, holds bold text, and has background **RGB(204,204,204) = #CCCCCC**. The e-Fatura variant does *not* use the grey background (see 3.2).
- `90%` tables are left-aligned within the 523 pt text width: 470.7 pt wide, columns 1:2, about 156.9 + 313.8 pt.
- `100%` tables are 523 pt wide.

**Numbered lists.** Labels are `1.`, `2.`, …, in the same font as the item, with automatic hanging indent.

**Dates.**
- `nowShort()` is the current local date as `dd/MM/yyyy`.
- `now()` is `yyyyMMddHHmmss`.
- `formatDate(s)`: if `s` is null or `""` it returns `01/03/2010`; otherwise it returns `s[6..8] + "/" + s[4..6] + "/" + s[0..4]`, which turns `yyyyMMdd…` into `dd/MM/yyyy`.

**Where the UUID appears.** The UUID (second argument) is printed only in the e-Fatura, ÖKC and e-Arşiv
Portal PDFs, on the line `Sayı : <uuid>`. The Entegrasyon and e-Defter PDFs **ignore** the uuid argument.

**Errors.**
- The Entegrasyon and e-Defter variants catch library errors and rethrow an Exception whose message is the prefix plus the cause message:
  - DocumentException: `Pdf oluşturulurken bir hata oluştu. ` + message;
  - IOException: `Input output işlemleri sırasında bir hata oluştu.` + message;
  - any other error: `Bir hata oluştu. ` + message.
- The other three variants let exceptions propagate unchanged.

**Labels.** All label strings are listed verbatim, with exact whitespace, in the appendix. In the tables
below, a trailing space or padding is noted where it exists. Visually the padding only matters if a
reimplementation measures text width.

#### 3.2 e-Fatura application (`EFaturaBasvuruFormIstek`)

`tuzel` here means `vkn` is not null and not `""`. There is **no** length check, unlike `isTuzel()`.

Content, in order (fonts: N = normal 12, B = bold 12):

1. `Tarih : ` + today `dd/MM/yyyy`. N, left.
2. `Sayı : ` + uuid. N, left.
3. 1 empty line.
4. `e-Fatura Uygulaması Başvuru Formu ve Taahhütnamesi`. B, centered.
5. `Gelir İdaresi Başkanlığı`. N, centered.
6. `Uygulama ve Veri Yönetimi Daire Başkanlığı (III)`. N, centered.
7. 1 empty line.
8. Intro paragraph, N, default (left) alignment, ends with a trailing space:
   `e-Fatura Uygulamasından yararlanmak istiyorum. Talebimin değerlendirilmesi ve gerekli işlemlerin yapılarak kullanıcı hesabımın oluşturulması hususunda gereğini arz ederim. `
9. 1 empty line.
10. **Table**: 2 columns, widths 1:2, 90% width, left-aligned. Rows:
    - Header cell spanning both columns: `Mükellef Kimlik/Adres Bilgileri ` (B). **No background colour.**
    - Application type row. The label is always `Başvuru Tipi :` and the value depends on `basvuruTipi`:

      | `basvuruTipi` | Value text |
      |---|---|
      | 0 | `GİB Portal` |
      | 1 | `Entegrasyon` |
      | 2 | `Özel Entegratör` |
      | 3 | `Portal - Sadece İrsaliye` |
      | 55 | `Portal 01.01.` + (current year + 1), for example `Portal 01.01.2027` |
      | 56 | `Portal 01.07.` + current year, for example `Portal 01.07.2026` |
      | any other | **the whole row is omitted** |

    - If tuzel:

      | Label | Value |
      |---|---|
      | `Vergi Kimlik Numarası :` | vkn |
      | `Unvanı :` | unvan |
      | `Ticaret Sicil No :` | ticaretSicilNo |
      | `Ticaret Sicil Memurluğu :` | ticaretSicilMemurlugu |
      | `Kanuni Merkezi :` | kanuniMerkezi |
      | `Kuruluş Tarihi :` | kurulusTarihi |

    - Else:

      | Label | Value |
      |---|---|
      | `T.C. Kimlik Numarası :` | tckn |
      | `Ad Soyad :` | ad + " " + soyad |

    - Always: `Adresi :` with adres.
    - If tuzel: `Bağlı Bulunduğu Oda :` with bagliBulunduguOda, then `Oda Sicil No :` with odaSicilNo.
    - Always: `Telefon Numarası :` with telNo.
    - Only if fax is non-null and non-empty: `Fax Numarası :` with fax.
    - Always: `Elektronik Posta Adresi :` with ePosta.
    - Only if webSitesi is non-null and non-empty: `Web Sitesi :` with webSitesi.
    - If tuzel, a certificate-responsible block:
      - Header cell spanning 2 columns: `Sertifika Sorumlusunun` (B, no background).
      - Rows:

        | Label | Value |
        |---|---|
        | `T.C. Kimlik Numarası :` | sorumluTckn |
        | `Adı Soyadı :` | sorumluAd + " " + sorumluSoyad |
        | `Cep Telefonu :` | sorumluCepTel |
        | `Elektronik Posta Adresi :` | sorumluEPosta |

11. 1 empty line.
12. `Tarafıma e-Fatura Uygulamasından yararlanma izninin verilmesi halinde;`. N.
13. Numbered list, N, items 1–5. The full texts are in the appendix (#112, #115, #116, #117, #118):
    1. `Başkanlık tarafından e-Fatura Uygulaması ile ilgili …`
    2. `Kullanıcı hesabımın yetkisiz ve ilgisiz kişilerce …`
    3. `e-Fatura Uygulamasını başka amaçlarla kullanmayacağımı, …`
    4. `Kullanıcı hesabıma ulaştırılan fatura ile …`
    5. `Gerek e-Fatura Uygulaması gerekse …`
14. `kabul ve taahhüt ediyorum.`. N, left.

With factory-produced input:
- the tuzel-only fields ticaretSicilNo, ticaretSicilMemurlugu, kurulusTarihi, bagliBulunduguOda and odaSicilNo are always empty cells;
- `Unvanı :` shows `""`;
- `Ad Soyad :` shows a single space, because ad and soyad are never set.

#### 3.3 Integration definition form (`EntegrasyonBasvuru`)

Fonts: N = normal 12, B = bold 12. The uuid is ignored.

1. Today's date as `dd/MM/yyyy`, computed as `formatDate(now())`. The paragraph uses the library default font (Helvetica 12, standard encoding) and is **right**-aligned.
2. The title is built from three parts: `"E-Fatura Entegrasyon "` + ENV + `" Tanım Formu"`. B, centered. ENV is chosen from `system`:
   - `"PROD"` gives `CANLI`;
   - `"TEST"` gives `TEST`;
   - anything else gives `GELİŞTİRME`.

   Result: `E-Fatura Entegrasyon CANLI Tanım Formu`, with a single space on each side of ENV.
3. 1 empty line.
4. **Table 1**: 2 columns, widths 1:2, 100% width. Rows:
   - Grey header: `MüKELLEF BİLGİLERİ` (lowercase `ü` is in the original).
   - `UNVANI :` with unvan.
   - `VKN :` with vkn.
   - Grey header: `GÖNDERİCİ BİRİM BİLGİLERİ`.
   - `Web Servis Uç Noktası :` with gbws.
   - `Sunucu IP Adresi :` with gbSunucuIp.
   - `İstemci IP Adresi :` with gbIstemciIp.
   - Grey header: `POSTA KUTUSU BİLGİLERİ`.
   - `Web Servis Uç Noktası :` with pkWs.
   - `Sunucu IP Adresi :` with pkSunucuIp.
   - `İstemci IP Adresi :` with pkIstemciIp.
5. **Table 2**: 3 equal columns (1:1:1), 100% width, placed directly after table 1 with no gap. Rows:
   - Grey header spanning all 3 columns: `SİSTEM SORUMLULARI VE UYGULAMA GELİŞTİRİCİLERE AİT BİLGİLERİ`.
   - Column-title row in **bold** (B): `Adı ve Soyadı:` | `e-Posta Adresi:` | `Telefon No :`.
   - One row per `SorumluKisi`, in list order: `ad + " " + soyad` | `eposta` | `telefon`. All N.
6. 1 empty line.
7. `Bu belge elektronik ortamda oluşturulup, imzalanmıştır. ` (with a trailing space). B, left.

#### 3.4 e-Defter application (`EDefterBasvuru`)

Fonts: N = 10 pt, B = 11 pt bold, S = 9 pt. The uuid is ignored. There are **no** Tarih/Sayı lines.
The legal-entity test is `isTuzel()`: VKN non-empty and length not equal to 11.

1. `E-DEFTER UYGULAMASI BAŞVURU FORMU VE TAAHHüTNAMESİ` (lowercase `ü` as in the original). B, centered.
2. `Gelir İdaresi Başkanlığı`. B, centered.
3. `Uygulama ve Veri Yönetimi Daire Başkanlığı (III)`. B, centered.
4. 1 empty line.
5. Intro paragraph (appendix #183), S, **justified**: `Yevmiye defterim ile büyük defterimi 1 Sıra No.lu Elektronik Defter Genel Tebliği … gereğini arz ederim.`
6. 1 empty line.
7. **Table**: 2 columns, widths 1:2, 100% width. Labels carry trailing space padding; see the appendix for exact strings.
   - Grey header: `MüKELLEF BİLGİLERİ`.
   - If `isTuzel()`:

     | Label | Value |
     |---|---|
     | `VKN:` | vkn |
     | `Unvanı:` | unvan |

   - Else:

     | Label | Value |
     |---|---|
     | `TCKN:` | tckn |
     | `Adı:` | ad |
     | `Soyadı:` | soyad |
     | `Elektronik İmza Geçerlilik Tarihi:` | eImzaGecerlilikTarih (always `""` from the factory) |

   - Always, in this order:

     | Label | Value |
     |---|---|
     | `Uygulama Başlangıç Tarihi:` | uygulamaBaslangicTarih |
     | `Yazılım üreticisi Adı:` | yazilimUreticiAd |
     | `Yazılım Adı:` | yazilimAd |
     | `Versiyon/Sürüm No:` | versiyon_surum_no |
     | `Ticaret Sicil No:` | ticaretSicilNo |
     | `Ticaret Sicil Memurluğu:` | ticaretSicilMemurlugu |
     | `Kanuni Merkezi:` | kanuniMerkez |
     | `Kuruluş Tarihi:` | kurulusTarih |
     | `Adresi:` | adresi |
     | `Bağlı Bulunduğu Oda:` | bagliBulunduguOda |
     | `Oda Sicil No:` | odaSicilNo |
     | `Telefon Numarası:` | mukellefTelNo |
     | `Fax Numarası:` | faxNo |
     | `Elektronik Posta Adresi:` | mukellefEPosta |
     | `Web Sitesi:` | webSite |

     These rows are always printed, even when the value is empty.

   - Grey header: `İRTİBAT KURULACAK KİŞİYE AİT BİLGİLER`. Then:

     | Label | Value |
     |---|---|
     | `Adı:` | irtibatAdi |
     | `Soyadı:` | irtibatSoyadi |
     | `Telefon Numarası:` | irtibatTelNo |
     | `Cep Telefonu:` | irtibatCepNo |
     | `Elektronik Posta Adresi:` | irtibatEPosta |

   - Label and value cells are both N (10 pt).
8. 1 empty line.
9. `Tarafıma e-Defter Uygulamasından yararlanma izninin verilmesi halinde;`. S, justified.
10. Numbered list with **left indentation 0**. Items are S and justified. Six items (appendix #236–#241); the last one ends with `…esas alınacağını, kabul ve taahhüt ediyorum.`

#### 3.5 ÖKC application (`OKCBasvuru`)

Fonts: N = 12, B = 12 bold. Here "VKN-type" means `vkn.length() == 10`. A null vkn causes a NullPointerException; the factory's `VKN` key is optional, so a missing `VKN` makes PDF generation fail.

1. `Tarih : ` + today `dd/MM/yyyy`. N, left.
2. `Sayı : ` + uuid. N, left.
3. 1 empty line.
4. Title (appendix #252), B, centered: `Organize Perakende Sektöründe Faaliyet Gösteren ve Belli Büyüklüğe Sahip Mükelleflerin Eski Nesil ÖKC’lerin Mali Hafızaları Doluncaya Kadar Kullanmaya Devam Edilebilmesi İçin 483 No.lu VUK GT Uyarınca  Elektronik Ortamda Yapılacak Başvuru Formu`. Note the double space before `Elektronik` and the typographic apostrophe `’`.
5. `Gelir İdaresi Başkanlığı`. N, centered.
6. `Uygulama ve Veri Yönetimi Daire Başkanlığı (III)`. N, centered.
7. 2 empty lines.
8. **Table**: 2 columns, widths 1:2, 90% width, left-aligned.
   - Grey header: `MÜKELLEF KİMLİK/ADRES BİLGİLERİ`.
   - First identity row: label `Vergi Kimlik Numarası :` if VKN-type, else `TC Kimlik Numarası :`. The value is vkn in both cases.
   - Second identity row: label `Unvanı :` if VKN-type, else `Ad Soyad :`. The value is **unvan** in both cases.
   - Then:

     | Label | Value |
     |---|---|
     | `Faaliyet Başlama Tarihi:` | faaliyetBasTar |
     | `Telefon Numarası :` | isTel |

   - Only if fax is non-empty: `Fax Numarası :` with fax.
   - Then: `Adresi :` with adres, then `Elektronik Posta Adresi :` with eposta.
   - Only if webadres is non-empty: `Web Sitesi :` with webadres.
   - Then: `Kanuni Merkezi :` with kanuniMerkez.
   - Report period row, label `Mali Rapor Dönemi :`:

     | `donem` | Value text |
     |---|---|
     | `"1"` | `GÜNLÜK` |
     | `"2"` | `ON'AR GÜNLÜK` |
     | `"3"` | `AYLIK` |
     | any other | **no value cell is added**. The row is left one cell short, so every following cell shifts left by one column. This is an original bug. A null donem throws. |

   - Grey header: `ŞİRKET SORUMLUSU BİLGİLERİ`. Then:

     | Label | Value |
     |---|---|
     | `TC Kimlik Numarası :` | sorumluTckn |
     | `Adı Soyadı :` | sorumluAdSoyad |
     | `Cep Telefonu :` | sorumluCepTel |
     | `Elektronik Posta Adresi :` | sorumluEPosta |

9. 1 empty line.
10. `483 Sıra No.lu Vergi Usul Kanunu Genel Tebliğinin 3'üncü maddesi kapsamında bulunduğunuzdan başvurunuz alınmıştır.`. N.
11. 1 empty line.
12. `483 Sıra No.lu Tebliğde öngörüldüğü üzere ayrıca; ` (with a trailing space). N.
13. Numbered list, N, **3 items**:
    1. appendix #281 (`1/1/2018 tarihine kadar ÖKC fişlerine …`);
    2. appendix #282 (`1/7/2018 tarihine kadar da …`);
    3. an **empty string**, so a bare label `3.` is printed. This is original behaviour.
14. 3 empty lines.
15. Appendix #283 (`Belirtilen bu şartların yerine getirilmemesi halinde; …`). N.
16. 1 empty line.
17. Appendix #284 (`Belirtilen şartların yerine getirilmesini müteakip; …`). N.

#### 3.6 e-Arşiv Portal application (`EAPortalBasvuru`)

Fonts: N = 12, B = 12 bold. "VKN-type" means `vkn.length() == 10`. A null vkn throws, but the factory always sets `VKN` here.

1. `Tarih : ` + today `dd/MM/yyyy`. N, left.
2. `Sayı : ` + uuid. N, left.
3. 1 empty line.
4. `E-Arşiv Portal Başvuru Formu`. B, centered.
5. `Gelir İdaresi Başkanlığı`. N, centered.
6. `Uygulama ve Veri Yönetimi Daire Başkanlığı (III)`. N, centered.
7. 2 empty lines.
8. **Table**: 2 columns, widths 1:2, 90% width, left-aligned.
   - Grey header: `MÜKELLEF BİLGİLERİ`.
   - Identity rows:

     | Label | Value |
     |---|---|
     | `Vergi Kimlik Numarası :` if VKN-type, else `TC Kimlik Numarası :` | vkn |
     | `Unvanı :` if VKN-type, else `Ad Soyad :` | unvan if VKN-type, else ad + " " + soyad |

     From the factory, unvan is always `""` and ad + " " + soyad is always `" "`, so this value cell is effectively blank.
   - Then:

     | Label | Value |
     |---|---|
     | `Sicil No :` | sicilNo |
     | `Vergi Dairesi :` | vd |
     | `Telefon Numarası :` | telefon |
     | `Elektronik Posta Adresi :` | eposta |
     | `Kanuni Merkezi :` | kmerkez |
     | `Mahalle/Semt/İlçe :` | ilce |
     | `İl :` | il |
     | `Ülke :` | ulke |

   - Document type row, label `Kesilecek Belge Türü :`:

     | `belgeTip` | Value text |
     |---|---|
     | `"1"` | `E-Arşiv Fatura` |
     | `"2"` | `Müstahsil Makbuzu` |
     | `"3"` | `Serbest Meslek Makbuzu` |
     | `"12"` | `E-Arşiv Fatura ve Müstahsil Makbuzu` |
     | any other | no value cell, so the same column-shift bug as ÖKC applies |

   - Start date row, label `Uygulama Başlama Tarihi : ` (with a trailing space):
     - if uygZaman is `"0"`, the value is today as `dd/MM/yyyy`;
     - otherwise uygZaman is parsed as `yyyyMMdd` and printed as `dd/MM/yyyy`.

     The parsing is lenient Java `SimpleDateFormat`: out-of-range parts roll over. An unparsable value throws, and the whole PDF fails.
9. 1 empty line.
10. `E-Arşiv Portal başvurunuz alınmıştır.`. N.
11. 1 empty line.

#### 3.7 Dispatch (`PdfFactory`, for context)

The PDF variant is chosen by model type:
- `EFaturaBasvuruFormIstek` uses 3.2;
- `EntegrasyonBasvuru` uses 3.3;
- `EDefterBasvuru` uses 3.4;
- `OKCBasvuru` uses 3.5;
- `EAPortalBasvuru` uses 3.6.

`EntegrasyonBasvuruBis` matches no branch, so no PDF is produced.

---

### 4. Helper classes

| Class | Purpose | Used? |
|---|---|---|
| `ChooseFile` (+ `ChooseFile$1`) | Swing helper. It opens a `JFrame`, brings it to the front by toggling its extended state, and shows a `JFileChooser` "Open" dialog filtered to directories and `*.pdf` (description `PDF Documents (*.pdf)`). It returns the selected `File`, or null after printing `Next time select a file.` to stdout and closing the frame. | **Unused.** No other class references it. Can be dropped. |
| `UnicodeXMLInputStream` | InputStream wrapper with 256-byte pushback. It detects encoding from a BOM: EF BB BF gives UTF-8, FE FF gives UTF-16BE, FF FE gives UTF-16LE, 00 00 FE FF gives UTF-32BE, FF FE 00 00 gives UTF-32LE. UTF-32LE can never be detected because the UTF-16LE test comes first. Without a BOM it sniffs `encoding="…"` / `encoding='…'` in the XML declaration, falling back to a default encoding given to the constructor. The BOM is consumed; other bytes are pushed back. | **Unused.** No other class references it. Can be dropped. |
| `eyeks.security.esign.components.ComboModel` | Swing combo-box item: `String text`, `Object id`; `toString()` returns text. | **Unused.** No other class references it. Can be dropped. |

---

### 5. Behaviours a reimplementation should decide on

These quirks come from the original code. Reproduce them only if byte or visual fidelity matters.

- **Two legal-entity tests.**
  - e-Fatura PDF: non-empty VKN.
  - e-Defter PDF and callers' `isTuzel()`: non-empty VKN whose length is not 11.
  - ÖKC and e-Arşiv PDFs: length == 10.
- **Column shift.** An unknown `DONEM` or `BELGETIP` value leaves a table row one cell short.
- **Empty third item** in the ÖKC numbered list.
- **Values never filled by the factory:** e-Fatura `unvan`, `ticaretSicilNo`, `ticaretSicilMemurlugu`, `kurulusTarihi`, `bagliBulunduguOda`, `odaSicilNo`, `ad`, `soyad`; e-Defter `ad`, `soyad`, `unvan`; e-Arşiv `unvan`, `ad`, `soyad`. They render as empty cells (or `" "`).
- **e-Defter `toJSON()` returns null.**
- **Key order** in `toJSON()` output is unspecified (HashMap).

---

### Appendix A: every string literal in `PDFUtil`, verbatim

JSON-escaped, so leading and trailing spaces are visible. `#n` is the constant-pool index that the section references above use.

```
#7: ""
#9: "Helvetica"
#10: "CP1254"
#23: "Gelir İdaresi Başkanlığı"
#32: "Tarih : "
#40: "Sayı : "
#42: "e-Fatura Uygulaması Başvuru Formu ve Taahhütnamesi"
#43: "Uygulama ve Veri Yönetimi Daire Başkanlığı (III)"
#44: "e-Fatura Uygulamasından yararlanmak istiyorum. Talebimin değerlendirilmesi ve gerekli işlemlerin yapılarak kullanıcı hesabımın oluşturulması hususunda gereğini arz ederim. "
#51: "Mükellef Kimlik/Adres Bilgileri "
#56: "Başvuru Tipi :"
#58: "GİB Portal"
#59: "Entegrasyon"
#60: "Özel Entegratör"
#61: "Portal - Sadece İrsaliye"
#62: "Portal 01.01."
#67: "Portal 01.07."
#68: "Vergi Kimlik Numarası :"
#69: "Unvanı :"
#71: "Ticaret Sicil No :"
#73: "Ticaret Sicil Memurluğu :"
#75: "Kanuni Merkezi :"
#77: "Kuruluş Tarihi :"
#79: "T.C. Kimlik Numarası :"
#81: "Ad Soyad :"
#83: " "
#85: "Adresi :"
#87: "Bağlı Bulunduğu Oda :"
#89: "Oda Sicil No :"
#91: "Telefon Numarası :"
#94: "Fax Numarası :"
#95: "Elektronik Posta Adresi :"
#98: "Web Sitesi :"
#99: "Sertifika Sorumlusunun"
#101: "Adı Soyadı :"
#104: "Cep Telefonu :"
#107: "Tarafıma e-Fatura Uygulamasından yararlanma izninin verilmesi halinde;"
#112: "Başkanlık tarafından e-Fatura Uygulaması ile ilgili yayımlanan genel tebliğ ve diğer ilgili düzenlemelerle getirilecek usul ve esasların tümüne uyacağımı, e-Fatura Uygulamasının, Mali Mühür ve Nitelikli Elektronik Sertifikanın kullanımı ile ilgili her türlü sorumluluğu kabul ettiğimi,"
#115: "Kullanıcı hesabımın yetkisiz ve ilgisiz kişilerce kullanımına izin vermeyeceğimi ve kullanıcı hesabı ile ilgili bilgilerimi kimseye devretmeyeceğimi, kiralamayacağımı, satmayacağımı ve maddi-gayrimaddi herhangi bir menfaate konu etmeyeceğimi, kullanıcı hesabım ile başkaları tarafından işlem yapıldığını öğrendiğim anda durumu Gelir İdaresi Başkanlığına bildireceğimi,"
#116: "e-Fatura Uygulamasını başka amaçlarla kullanmayacağımı, belirlenen kurallar dışında e-fatura göndermeyeceğimi ve almayacağımı, aksi durumda doğacak her türlü sorumluluğun tarafıma ait olduğunu,"
#117: "Kullanıcı hesabıma ulaştırılan fatura ile diğer tüm bilgi ve belgelerin, hesabıma ulaştırıldığı andan itibaren kurumumun bilgisi/bilgim dahiline girdiğini,"
#118: "Gerek e-Fatura Uygulaması gerekse yapılacak diğer düzenlemeler çerçevesinde kullanıcı hesabım aracılığı ile yapılan tüm işlemlerin tespit ve tevsikinde Gelir İdaresi Başkanlığına ait kayıtların esas alınacağını,"
#119: "kabul ve taahhüt ediyorum."
#126: "GELİŞTİRME"
#128: "PROD"
#129: "CANLI"
#130: "TEST"
#131: "E-Fatura Entegrasyon "
#132: " Tanım Formu"
#134: "MüKELLEF BİLGİLERİ"
#137: "UNVANI :"
#139: "VKN :"
#141: "GÖNDERİCİ BİRİM BİLGİLERİ"
#142: "Web Servis Uç Noktası :"
#144: "Sunucu IP Adresi :"
#146: "İstemci IP Adresi :"
#148: "POSTA KUTUSU BİLGİLERİ"
#152: "SİSTEM SORUMLULARI VE UYGULAMA GELİŞTİRİCİLERE AİT BİLGİLERİ"
#153: "Adı ve Soyadı:"
#154: "e-Posta Adresi:"
#155: "Telefon No :"
#164: "Bu belge elektronik ortamda oluşturulup, imzalanmıştır. "
#168: "Pdf oluşturulurken bir hata oluştu. "
#173: "Input output işlemleri sırasında bir hata oluştu."
#176: "Bir hata oluştu. "
#182: "E-DEFTER UYGULAMASI BAŞVURU FORMU VE TAAHHüTNAMESİ"
#183: "Yevmiye defterim ile büyük defterimi 1 Sıra No.lu Elektronik Defter Genel Tebliği düzenlemelerine uygun biçimde e-Defter olarak tutmak istiyorum. Talebimin değerlendirilmesi ve gerekli işlemlerin yapılması hususunda gereğini arz ederim. "
#185: "VKN:                              "
#187: "Unvanı:                           "
#189: "TCKN:                             "
#191: "Adı:                              "
#193: "Soyadı:                           "
#195: "Elektronik İmza Geçerlilik Tarihi:"
#197: "Uygulama Başlangıç Tarihi:                "
#199: "Yazılım üreticisi Adı:            "
#201: "Yazılım Adı:               "
#203: "Versiyon/Sürüm No:                "
#205: "Ticaret Sicil No:                 "
#207: "Ticaret Sicil Memurluğu:          "
#209: "Kanuni Merkezi:                   "
#211: "Kuruluş Tarihi:                   "
#213: "Adresi:                           "
#215: "Bağlı Bulunduğu Oda:              "
#217: "Oda Sicil No:                     "
#219: "Telefon Numarası:                 "
#221: "Fax Numarası:                     "
#223: "Elektronik Posta Adresi:          "
#225: "Web Sitesi:                       "
#227: "İRTİBAT KURULACAK KİŞİYE AİT BİLGİLER"
#231: "Cep Telefonu:                     "
#234: "Tarafıma e-Defter Uygulamasından yararlanma izninin verilmesi halinde;"
#236: "e-Defter Uygulaması ile ilgili yayımlanan genel tebliğ ve diğer ilgili düzenlemelerle getirilecek usul ve esasların tümüne uyacağımı, e-Defter Uygulamasının kullanımı ile ilgili her türlü sorumluluğu kabul ettiğimi, "
#237: "e-Defter Uygulamasında oluşturulan kullanıcı hesabımın yetkisiz ve ilgisiz kişilerce kullanımına izin vermeyeceğimi ve kullanıcı hesabı ile ilgili bilgilerimi kimseye devretmeyeceğimi, kiralamayacağımı, satmayacağımı ve maddi-gayrimaddi herhangi bir menfaate konu etmeyeceğimi, kullanıcı hesabım ile başkaları tarafından işlem yapıldığını öğrendiğim anda durumu Gelir İdaresi Başkanlığına bildireceğimi, "
#238: "e-Defter oluşturma, imzalama/mühürleme, muhafaza etme işlemlerimi sadece başvuru formu ekinde bildirdiğim yazılımla yerine getireceğimi, bunlar dışında başka yazılım, program ve araçları kullanmayacağımı, bildirdiğim yazılımı/yazılımları değiştirmek istemem halinde başvurumu yenileyeceğimi, "
#239: "e-Defter Uygulamasını başka amaçlarla kullanmayacağımı, belirlenen kurallar dışında e-Defter ve/veya e-Defter beratı göndermeyeceğimi aksi durumda doğacak her türlü sorumluluğun tarafıma ait olduğunu, "
#240: "Kullanıcı hesabıma ulaştırılan defter beratı ve diğer tüm bilgi ve belgelerin, hesabıma ulaştırıldığı andan itibaren bilgim dahiline girdiğini, "
#241: "Gerek e-Defter Uygulaması gerekse yapılacak diğer düzenlemeler çerçevesinde kullanıcı hesabım aracılığı ile yapılan tüm işlemlerin tespit ve tevsikinde Gelir İdaresi Başkanlığına ait kayıtların esas alınacağını, kabul ve taahhüt ediyorum."
#243: "dd/MM/yyyy"
#247: "yyyyMMddHHmmss"
#248: "01/03/2010"
#250: "/"
#252: "Organize Perakende Sektöründe Faaliyet Gösteren ve Belli Büyüklüğe Sahip Mükelleflerin Eski Nesil ÖKC’lerin Mali Hafızaları Doluncaya Kadar Kullanmaya Devam Edilebilmesi İçin 483 No.lu VUK GT Uyarınca  Elektronik Ortamda Yapılacak Başvuru Formu"
#253: "MÜKELLEF KİMLİK/ADRES BİLGİLERİ"
#255: "TC Kimlik Numarası :"
#257: "Faaliyet Başlama Tarihi:"
#265: "Mali Rapor Dönemi :"
#268: "1"
#269: "2"
#270: "3"
#271: "GÜNLÜK"
#272: "ON'AR GÜNLÜK"
#273: "AYLIK"
#274: "ŞİRKET SORUMLUSU BİLGİLERİ"
#279: "483 Sıra No.lu Vergi Usul Kanunu Genel Tebliğinin 3'üncü maddesi kapsamında bulunduğunuzdan başvurunuz alınmıştır."
#280: "483 Sıra No.lu Tebliğde öngörüldüğü üzere ayrıca; "
#281: "1/1/2018 tarihine kadar ÖKC fişlerine ait günlük mali bilgileri GİB bilgi sistemine e-Arşiv uygulaması aracılığı ile elektronik ortamda bildirebilecek teknik alt yapıyı tesis etmeniz;"
#282: "1/7/2018 tarihine kadar da perakende mal satışı ve hizmet ifalarına yönelik olarak ÖKC’lerden düzenlenen ÖKC günlük kapanış (Z) raporlarına ait ilgili bilgileri (www.efatura.gov.tr) internet adresinde yayınlanan “Perakende Mal Satışları ile Hizmet İfalarına İlişkin Mali Rapor Bildirim Kılavuzu”nda yapılan açıklamalara uygun olarak, güvenli veri depolama ve sorgulama sistemlerinde muhafaza ve GİB’in erişimine sunacak alt yapıyı tesis etmeniz  veya bir dış hizmet sağlayıcı tarafından bu niteliklere haiz olarak oluşturulan alt yapı hizmetinden yararlanmanız gerekmektedir."
#283: "Belirtilen bu şartların yerine getirilmemesi halinde; 483 No.lu Tebliğle getirilen imkandan (eski nesil ÖKC'lerinizi  ilk alış faturası tarihinden itibaren 10 yıl boyunca kullanabilme imkanından) yararlanabilmeniz mümkün olmayacak ve sahip olduğunuz eski nesil ÖKC'leri  426 Sıra No.lu Vergi Usul Kanunu Genel Tebliği (Güncel) ile belirlenen kademeli geçiş tarihlerinde Yeni Nesil ÖKC'lerle değiştirerek kullanmaya başlamanız söz konusu olacaktır."
#284: "Belirtilen şartların yerine getirilmesini müteakip; 1/7/2018 tarihinden itibaren ÖKC’lerden düzenlenen ÖKC günlük kapanış (Z) raporlarına ait ilgili bilgileri  bir mali rapor olarak (www.efatura.gov.tr) internet adresinde yayınlanan “Perakende Mal Satışları ile Hizmet İfalarına İlişkin Mali Rapor Bildirim Kılavuzu”nda yapılan açıklamalara uygun olarak e-Arşiv Uyguması üzerinden GİB'e göndermeniz gerekmektedir."
#286: "E-Arşiv Portal Başvuru Formu"
#287: "MÜKELLEF BİLGİLERİ"
#291: "Sicil No :"
#293: "Vergi Dairesi :"
#298: "Mahalle/Semt/İlçe :"
#300: "İl :"
#302: "Ülke :"
#304: "Kesilecek Belge Türü :"
#306: "12"
#307: "E-Arşiv Fatura"
#308: "Müstahsil Makbuzu"
#309: "Serbest Meslek Makbuzu"
#310: "E-Arşiv Fatura ve Müstahsil Makbuzu"
#311: "Uygulama Başlama Tarihi : "
#312: "yyyyMMdd"
#316: "0"
#318: "E-Arşiv Portal başvurunuz alınmıştır."
```

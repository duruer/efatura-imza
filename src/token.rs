//! Smart card (PKCS#11) and software keystore (PKCS#12) access, the process-wide
//! signing session and the "selected signing pair".

use crate::certs::Cert;
use anyhow::Result;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    #[allow(dead_code)] // supported by the signing paths, not chosen by hash_for() yet
    Sha512,
}

impl HashAlg {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
    pub fn oid(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "2.16.840.1.101.3.4.2.1",
            HashAlg::Sha384 => "2.16.840.1.101.3.4.2.2",
            HashAlg::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }
    pub fn xml_uri(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            HashAlg::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            HashAlg::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        }
    }
    fn digest_info(self, hash: &[u8]) -> Vec<u8> {
        let mut p: Vec<u8> = match self {
            HashAlg::Sha256 => hex::decode("3031300d060960864801650304020105000420").unwrap(),
            HashAlg::Sha384 => hex::decode("3041300d060960864801650304020205000430").unwrap(),
            HashAlg::Sha512 => hex::decode("3051300d060960864801650304020305000440").unwrap(),
        };
        p.extend_from_slice(hash);
        p
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    Rsa,
    Ec,
}

/// A signature as produced by the key: PKCS#1 v1.5 for RSA, raw r‖s for ECDSA.
pub struct Signed {
    pub cert: Cert,
    pub alg: KeyAlg,
    pub sig: Vec<u8>,
}

impl Signed {
    /// DER form for CMS (ECDSA r‖s → Ecdsa-Sig-Value).
    pub fn cms_signature(&self) -> Vec<u8> {
        match self.alg {
            KeyAlg::Rsa => self.sig.clone(),
            KeyAlg::Ec => {
                let half = self.sig.len() / 2;
                crate::der::seq(&[crate::der::uint(&self.sig[..half]), crate::der::uint(&self.sig[half..])])
            }
        }
    }
}

enum SoftKey {
    Rsa(rsa::RsaPrivateKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

enum KeyRef {
    P11(ObjectHandle),
    /// AKİS without the vendor driver: MSE key reference byte
    Akis(u8),
    Soft(SoftKey),
}

struct Entry {
    alias: String,
    cert: Cert,
    key: KeyRef,
}

enum Backend {
    P11 { _ctx: Pkcs11, session: Session },
    Akis(crate::akis::Akis),
    Soft,
}

struct Card {
    backend: Backend,
    entries: Vec<Entry>,
    selected: Option<usize>,
    source: String,
}

static CARD: Mutex<Option<Card>> = Mutex::new(None);

/// Public certificate info for lists.
#[derive(Clone)]
pub struct CertInfo {
    pub alias: String,
    pub cert: Cert,
}

#[derive(Debug)]
pub enum LoginError {
    DriverNotFound,
    WrongArch(String),
    /// The PIN was presented to the token (or PFX) and login failed.
    Access(String),
    NoCertificates,
    Other(String),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::DriverNotFound => write!(f, "sürücü dosyası bulunamadı"),
            LoginError::WrongArch(p) => write!(f, "sürücü bu işlemcinin mimarisine uygun değil: {p}"),
            LoginError::Access(e) => write!(f, "karta erişilemedi: {e}"),
            LoginError::NoCertificates => write!(f, "kartta sertifika yok"),
            LoginError::Other(e) => write!(f, "{e}"),
        }
    }
}

// ------------------------------------------------------------ library search

fn lib_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Ok(exe) = std::env::current_exe()
        && let Some(d) = exe.parent()
    {
        dirs.push(d.to_path_buf());
    }
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        dirs.push(PathBuf::from(&root).join("System32"));
    }
    #[cfg(not(windows))]
    for d in [
        "/usr/lib",
        "/usr/local/lib",
        "/usr/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib/i386-linux-gnu",
        "/usr/lib/arm-linux-gnueabihf",
        "/usr/lib/pkcs11",
        "/lib",
        "/opt/homebrew/lib",
        "/Library/AkisCIF",
        "/usr/local/lib/pkcs11",
    ] {
        dirs.push(PathBuf::from(d));
    }
    dirs
}

/// Candidate names for a portal-supplied library name on this OS.
fn name_variants(name: &str) -> Vec<String> {
    let mut v = vec![name.to_string()];
    let stem = name.strip_suffix(".dll").or_else(|| name.strip_suffix(".so")).or_else(|| name.strip_suffix(".dylib"));
    if let Some(stem) = stem {
        let bare = stem.strip_prefix("lib").unwrap_or(stem);
        if cfg!(windows) {
            v.push(format!("{bare}.dll"));
        } else if cfg!(target_os = "macos") {
            v.push(format!("lib{bare}.dylib"));
            v.push(format!("lib{bare}.so"));
        } else {
            v.push(format!("lib{bare}.so"));
        }
    }
    v.dedup();
    v
}

pub fn find_library(dll: &str) -> Vec<PathBuf> {
    if dll.contains('/') || dll.contains('\\') {
        return vec![PathBuf::from(dll)];
    }
    let mut out = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for n in name_variants(dll) {
        for d in lib_dirs() {
            let p = d.join(&n);
            // the same file can be reached through several directories (system32 vs
            // System32, PATH entries): try each physical file once, so a PIN is never
            // presented twice to the same token
            let key = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            let key = if cfg!(windows) { PathBuf::from(key.to_string_lossy().to_lowercase()) } else { key };
            if p.is_file() && !seen.contains(&key) {
                seen.push(key);
                out.push(p);
            }
        }
    }
    out
}

/// Known drivers present on this machine (for the desktop card dialog).
pub fn detected_libraries() -> Vec<(String, PathBuf)> {
    let known = [
        ("TÜBİTAK AKİS", "akisp11.dll"),
        ("SafeNet eToken", "eTPKCS11.dll"),
        ("SafeNet / Gemalto IDPrime", "aetpkss1.dll"),
        ("Siemens CardOS", "siecap11.dll"),
        ("Gemalto GemSafe", "gclib.dll"),
        ("nCipher", "cknfast.dll"),
        ("OpenSC", "opensc-pkcs11.dll"),
    ];
    let mut out = Vec::new();
    if crate::akis::detect().is_some() {
        out.push(("AKİS akıllı kart (sürücü gerekmez)".to_string(), PathBuf::from(crate::akis::NATIVE_PATH)));
    }
    for (label, name) in known {
        if let Some(p) = find_library(name).into_iter().next() {
            out.push((label.to_string(), p));
        }
    }
    out
}

// ------------------------------------------------------------ errors

fn removal(e: &CkError) -> bool {
    matches!(
        e,
        CkError::Pkcs11(
            RvError::DeviceRemoved
                | RvError::TokenNotPresent
                | RvError::KeyHandleInvalid
                | RvError::UserNotLoggedIn
                | RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::DeviceError,
            _
        )
    )
}

#[derive(Debug)]
pub enum SignError {
    /// card removed / session invalid — session has been discarded
    Removed,
    NoPair,
    Invalid(String),
    Other(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::Removed => write!(
                f,
                "Akıllı kart çıkarılmış veya kart oturumu geçersizleşmiştir. Kartınızı yeniden takıp sertifika seçimini tekrar yapınız."
            ),
            SignError::NoPair => write!(f, "İmzalama sertifikası seçilmemiştir."),
            SignError::Invalid(m) => write!(f, "{m}"),
            SignError::Other(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for SignError {}

// ------------------------------------------------------------ login

fn label_of(attrs: &[Attribute]) -> (Option<String>, Option<Vec<u8>>, Option<Vec<u8>>) {
    let (mut label, mut id, mut value) = (None, None, None);
    for a in attrs {
        match a {
            Attribute::Label(l) => {
                let s = String::from_utf8_lossy(l).trim_end_matches(['\0', ' ']).to_string();
                if !s.is_empty() {
                    label = Some(s);
                }
            }
            Attribute::Id(i) => id = Some(i.clone()),
            Attribute::Value(v) => value = Some(v.clone()),
            _ => {}
        }
    }
    (label, id, value)
}

fn unique_alias(entries: &[Entry], base: String) -> String {
    if !entries.iter().any(|e| e.alias == base) {
        return base;
    }
    (2..).map(|i| format!("{base} ({i})")).find(|a| !entries.iter().any(|e| &e.alias == a)).unwrap()
}

/// Architectures a shared library is built for: PE (Windows DLL), ELF (Linux .so) or
/// Mach-O (macOS .dylib, universal binaries list every slice). None if unreadable.
fn lib_archs(lib: &Path) -> Option<Vec<&'static str>> {
    use std::io::Read;
    let mut b = Vec::with_capacity(4096);
    std::fs::File::open(lib).ok()?.take(4096).read_to_end(&mut b).ok()?;
    let u16le = |o: usize| b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32le = |o: usize| b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()));
    let u32be = |o: usize| b.get(o..o + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()));
    let macho = |cpu: u32| match cpu {
        0x0100_0007 => Some("x86_64"),
        0x0100_000C => Some("aarch64"),
        7 => Some("x86"),
        _ => None,
    };
    if b.starts_with(b"MZ") {
        let off = u32le(0x3c)? as usize;
        // the PE header may lie past the first 4 KiB in odd files; give up then
        if b.get(off..off + 4)? != b"PE\0\0" {
            return None;
        }
        return Some(vec![match u16le(off + 4)? {
            0x8664 => "x86_64",
            0xAA64 => "aarch64",
            0x014C => "x86",
            0x01C4 => "arm",
            _ => return None,
        }]);
    }
    if b.starts_with(b"\x7fELF") {
        let le = *b.get(5)? == 1;
        let m = b.get(18..20)?;
        let m = if le { u16::from_le_bytes([m[0], m[1]]) } else { u16::from_be_bytes([m[0], m[1]]) };
        return Some(vec![match m {
            0x3E => "x86_64",
            0xB7 => "aarch64",
            0x03 => "x86",
            0x28 => "arm",
            0xF3 => "riscv64",
            _ => return None,
        }]);
    }
    match u32be(0)? {
        // thin Mach-O, little-endian on disk (MH_MAGIC_64 / MH_MAGIC)
        0xCFFA_EDFE | 0xCEFA_EDFE => Some(vec![macho(u32le(4)?)?]),
        // universal (fat) binary: big-endian header, 20-byte arch entries
        0xCAFE_BABE => {
            let n = u32be(4)? as usize;
            Some((0..n.min(16)).filter_map(|i| u32be(8 + i * 20).and_then(macho)).collect())
        }
        _ => None,
    }
}

/// The library's architecture if it cannot be loaded into this process. Windows on ARM64
/// can run x64 programs, but a process still loads only DLLs of its own architecture.
fn arch_mismatch(lib: &Path) -> Option<String> {
    let archs = lib_archs(lib)?;
    // an ARM64EC process runs on ARM64 but uses the x64 ABI: it loads x64 (and ARM64X)
    // DLLs, not plain ARM64 ones
    let me = if std::env::consts::ARCH == "arm64ec" { "x86_64" } else { std::env::consts::ARCH };
    if archs.is_empty() || archs.contains(&me) {
        return None;
    }
    let name = |a: &'static str| match a {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        o => o,
    };
    Some(archs.iter().map(|a| name(a)).collect::<Vec<_>>().join("/"))
}

/// Calls the library's exported `C_Initialize(NULL_PTR)`. The module stays loaded by
/// cryptoki's own handle, so the initialized state is shared.
fn initialize_null(lib: &Path) -> Result<(), LoginError> {
    type InitFn = unsafe extern "C" fn(*mut std::ffi::c_void) -> std::ffi::c_ulong;
    unsafe {
        let l = libloading::Library::new(lib).map_err(|e| LoginError::Other(format!("sürücü yüklenemedi: {e}")))?;
        let init: libloading::Symbol<InitFn> =
            l.get(b"C_Initialize\0").map_err(|e| LoginError::Other(format!("C_Initialize bulunamadı: {e}")))?;
        let rv = init(std::ptr::null_mut());
        // CKR_OK or CKR_CRYPTOKI_ALREADY_INITIALIZED; the Library handle is dropped but the
        // module stays mapped because cryptoki holds another reference
        if rv != 0 && rv != 0x191 {
            return Err(LoginError::Other(format!("C_Initialize(NULL) rv={rv:#x}")));
        }
    }
    Ok(())
}

/// Why a driver cannot be used by this build (architecture mismatch), if it cannot.
pub fn driver_arch_warning(lib: &Path) -> Option<String> {
    arch_mismatch(lib).map(|dll| format!("{dll} sürücü; bu {} sürümüyle kullanılamaz", std::env::consts::ARCH))
}

fn open_pkcs11(lib: &Path, pin: &str) -> Result<Card, LoginError> {
    if let Some(dll) = arch_mismatch(lib) {
        return Err(LoginError::WrongArch(format!("{} ({dll} sürücü, program {})", lib.display(), std::env::consts::ARCH)));
    }
    let ctx = Pkcs11::new(lib).map_err(|e| {
        let s = e.to_string();
        if s.contains("193") || s.to_lowercase().contains("not a valid win32") || s.contains("wrong ELF class") || s.contains("incompatible architecture") {
            LoginError::WrongArch(format!("{} ({s})", lib.display()))
        } else {
            LoginError::Other(format!("sürücü yüklenemedi: {}: {s}", lib.display()))
        }
    })?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(CkError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        // Some drivers (AKİS akisp11.dll 2.40) accept only C_Initialize(NULL) and reject any
        // CK_C_INITIALIZE_ARGS; cryptoki always passes a struct, so initialize it ourselves.
        Err(CkError::Pkcs11(RvError::ArgumentsBad, _)) => {
            log::info!("sürücü argümanlı C_Initialize kabul etmiyor, NULL ile başlatılıyor");
            // the module is now initialized for cryptoki's handle too (same DLL instance)
            initialize_null(lib)?;
        }
        Err(e) => return Err(LoginError::Other(format!("C_Initialize: {e}"))),
    }
    let slots = ctx.get_slots_with_token().map_err(|e| LoginError::Other(e.to_string()))?;
    if slots.is_empty() {
        return Err(LoginError::Other("takılı kart (token) bulunamadı".into()));
    }
    // Prefer the first token that shows a signing certificate without login, so that the
    // PIN is not tried against unrelated tokens.
    let mut chosen = slots[0];
    if slots.len() > 1 {
        for s in &slots {
            if let Ok(sess) = ctx.open_ro_session(*s)
                && let Ok(objs) = sess.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
                && objs.iter().any(|o| {
                    sess.get_attributes(*o, &[AttributeType::Value])
                        .ok()
                        .and_then(|a| label_of(&a).2)
                        .and_then(|v| Cert::parse(&v).ok())
                        .is_some_and(|c| c.has_digital_signature())
                })
            {
                chosen = *s;
                break;
            }
        }
    }
    let session = ctx.open_ro_session(chosen).map_err(|e| LoginError::Other(e.to_string()))?;
    let auth = AuthPin::new(pin.to_string().into());
    match session.login(UserType::User, Some(&auth)) {
        Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
        Err(CkError::Pkcs11(RvError::PinIncorrect, _)) => return Err(LoginError::Access("PIN hatalı (CKR_PIN_INCORRECT)".into())),
        Err(CkError::Pkcs11(RvError::PinLocked, _)) => return Err(LoginError::Access("PIN kilitli (CKR_PIN_LOCKED)".into())),
        Err(e) => return Err(LoginError::Access(e.to_string())),
    }
    let cert_objs = session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).map_err(|e| LoginError::Other(e.to_string()))?;
    if cert_objs.is_empty() {
        return Err(LoginError::NoCertificates);
    }
    let key_objs = session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)]).unwrap_or_default();
    let mut keys = Vec::new();
    for k in key_objs {
        if let Ok(a) = session.get_attributes(k, &[AttributeType::Label, AttributeType::Id]) {
            let (l, i, _) = label_of(&a);
            keys.push((k, l, i));
        }
    }
    let mut entries: Vec<Entry> = Vec::new();
    for o in cert_objs {
        let Ok(a) = session.get_attributes(o, &[AttributeType::Label, AttributeType::Id, AttributeType::Value]) else { continue };
        let (label, id, value) = label_of(&a);
        let Some(value) = value else { continue };
        let Ok(cert) = Cert::parse(&value) else { continue };
        if !cert.has_digital_signature() {
            continue;
        }
        let key = keys
            .iter()
            .find(|(_, _, ki)| id.is_some() && ki == &id)
            .or_else(|| keys.iter().find(|(_, kl, _)| label.is_some() && kl == &label))
            .or_else(|| if keys.len() == 1 { keys.first() } else { None });
        let Some((kh, _, _)) = key else { continue };
        let base = label.clone().unwrap_or_else(|| id.as_ref().map(hex::encode).unwrap_or_else(|| cert.cn()));
        let alias = unique_alias(&entries, base);
        entries.push(Entry { alias, cert, key: KeyRef::P11(*kh) });
    }
    Ok(Card { backend: Backend::P11 { _ctx: ctx, session }, entries, selected: None, source: lib.display().to_string() })
}

fn open_pkcs12(path: &Path, pin: &str) -> Result<Card, LoginError> {
    use rsa::pkcs8::DecodePrivateKey;
    let data = std::fs::read(path).map_err(|e| LoginError::Other(format!("{}: {e}", path.display())))?;
    let ks = p12_keystore::KeyStore::from_pkcs12(&data, pin).map_err(|e| LoginError::Access(format!("PFX şifresi hatalı veya dosya bozuk ({e:?})")))?;
    let mut entries: Vec<Entry> = Vec::new();
    for (alias, entry) in ks.entries() {
        let p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) = entry else { continue };
        let Some(leaf) = chain.chain().first() else { continue };
        let Ok(cert) = Cert::parse(leaf.as_der()) else { continue };
        let k = chain.key();
        let key = if let Ok(r) = rsa::RsaPrivateKey::from_pkcs8_der(k) {
            SoftKey::Rsa(r)
        } else if let Ok(s) = p256::ecdsa::SigningKey::from_pkcs8_der(k) {
            SoftKey::P256(s)
        } else if let Ok(s) = p384::ecdsa::SigningKey::from_pkcs8_der(k) {
            SoftKey::P384(s)
        } else {
            log::warn!("PFX anahtar tipi desteklenmiyor: {alias}");
            continue;
        };
        if !cert.has_digital_signature() {
            continue;
        }
        let a = unique_alias(&entries, alias.to_string());
        entries.push(Entry { alias: a, cert, key: KeyRef::Soft(key) });
    }
    if ks.entries_count() == 0 {
        return Err(LoginError::NoCertificates);
    }
    Ok(Card { backend: Backend::Soft, entries, selected: None, source: path.display().to_string() })
}

fn open_akis(reader: &str, pin: &str) -> Result<Card, LoginError> {
    let (akis, keys) = crate::akis::open(reader, pin)?;
    let mut entries: Vec<Entry> = Vec::new();
    for k in keys {
        if !k.cert.has_digital_signature() {
            continue;
        }
        let alias = unique_alias(&entries, k.label);
        entries.push(Entry { alias, cert: k.cert, key: KeyRef::Akis(k.key_ref) });
    }
    if entries.is_empty() {
        return Err(LoginError::NoCertificates);
    }
    let source = format!("AKİS, sürücüsüz ({})", akis.reader);
    Ok(Card { backend: Backend::Akis(akis), entries, selected: None, source })
}

fn infos(card: &Card) -> Vec<CertInfo> {
    card.entries.iter().map(|e| CertInfo { alias: e.alias.clone(), cert: e.cert.clone() }).collect()
}

fn session_alive(card: &Card) -> bool {
    match &card.backend {
        Backend::P11 { session, .. } => match session.get_session_info() {
            Ok(_) => true,
            Err(e) => !removal(&e),
        },
        Backend::Akis(a) => a.alive(),
        Backend::Soft => true,
    }
}

/// Cheap, non-blocking view of the card session for the GUI (never touches the token).
pub enum Snapshot {
    /// a signing/login operation holds the card right now
    Busy,
    None,
    Open { source: String, names: Vec<String> },
}

pub fn snapshot() -> Snapshot {
    match CARD.try_lock() {
        Err(_) => Snapshot::Busy,
        Ok(g) => match g.as_ref() {
            Some(c) if !c.entries.is_empty() => Snapshot::Open {
                source: c.source.clone(),
                names: c.entries.iter().map(|e| e.cert.cn()).collect(),
            },
            _ => Snapshot::None,
        },
    }
}

/// Existing session's certificates (None if there is no usable session).
pub fn current_certs() -> Option<(String, Vec<CertInfo>)> {
    let mut g = CARD.lock().unwrap();
    if let Some(card) = g.as_ref() {
        if !session_alive(card) {
            log::warn!("kart oturumu geçersiz, kapatılıyor");
            *g = None;
            return None;
        }
        if !card.entries.is_empty() {
            return Some((card.source.clone(), infos(card)));
        }
    }
    None
}

/// `jsKartaGiris` semantics: reuse an existing session, else log in.
pub fn login(anahtar_tip: &str, dll: Option<&str>, pin: &str, reuse: bool) -> Result<Vec<CertInfo>, LoginError> {
    if reuse && let Some((_, certs)) = current_certs() {
        log::info!("Mevcut PKCS#11 oturumu kullanılıyor.");
        return Ok(certs);
    }
    let dll = dll.filter(|d| !d.trim().is_empty() && *d != "undefined").ok_or(LoginError::DriverNotFound)?;
    // AKİS cards are used directly over PC/SC when possible (no vendor driver, any CPU)
    let native_asked = dll == crate::akis::NATIVE_PATH;
    if anahtar_tip != "PKCS12" && (native_asked || dll.to_ascii_lowercase().contains("akis"))
        && let Some(reader) = crate::akis::detect()
    {
        log::info!("kart açılıyor: AKİS sürücüsüz, okuyucu {reader}");
        match open_akis(&reader, pin) {
            Ok(card) => {
                let list = infos(&card);
                logout();
                *CARD.lock().unwrap() = Some(card);
                return Ok(list);
            }
            // the PIN was presented: never fall back to presenting it again elsewhere
            Err(e @ (LoginError::Access(_) | LoginError::NoCertificates)) => return Err(e),
            Err(e) => log::warn!("AKİS sürücüsüz açılamadı, PKCS#11 sürücüsü denenecek: {e}"),
        }
    }
    if native_asked {
        return Err(LoginError::Other("AKİS kartı bulunamadı. Kartın takılı olduğundan emin olunuz.".into()));
    }
    let candidates = find_library(dll);
    if candidates.is_empty() {
        return Err(LoginError::DriverNotFound);
    }
    let mut last = LoginError::DriverNotFound;
    for c in candidates {
        log::info!("kart açılıyor: {} ({anahtar_tip})", c.display());
        let r = if anahtar_tip == "PKCS12" { open_pkcs12(&c, pin) } else { open_pkcs11(&c, pin) };
        match r {
            Ok(card) => {
                let list = infos(&card);
                logout();
                *CARD.lock().unwrap() = Some(card);
                return Ok(list);
            }
            Err(e) => {
                log::warn!("kart açılamadı {}: {e}", c.display());
                // Access = the PIN was presented and refused: never present it again
                let stop = matches!(e, LoginError::NoCertificates | LoginError::Access(_));
                last = e;
                if stop {
                    break;
                }
            }
        }
    }
    Err(last)
}

pub fn logout() {
    if let Some(card) = CARD.lock().unwrap().take()
        && let Backend::P11 { session, .. } = &card.backend
    {
        let _ = session.logout();
    }
}

/// Select `alias` as the signing pair. Returns false if no such certificate with a key.
pub fn select(alias: &str) -> bool {
    let mut g = CARD.lock().unwrap();
    let Some(card) = g.as_mut() else { return false };
    match card.entries.iter().position(|e| e.alias == alias) {
        Some(i) => {
            card.selected = Some(i);
            true
        }
        None => false,
    }
}

pub fn selected_cert() -> Option<Cert> {
    let g = CARD.lock().unwrap();
    let card = g.as_ref()?;
    card.selected.map(|i| card.entries[i].cert.clone())
}

pub fn cert_of(alias: &str) -> Option<Cert> {
    let g = CARD.lock().unwrap();
    g.as_ref()?.entries.iter().find(|e| e.alias == alias).map(|e| e.cert.clone())
}

/// Signs with `alias` (and selects it) or with the selected pair when alias is None.
pub fn sign(alias: Option<&str>, data: &[u8], hash: HashAlg) -> Result<Signed, SignError> {
    let mut g = CARD.lock().unwrap();
    let Some(card) = g.as_mut() else { return Err(SignError::NoPair) };
    let idx = match alias {
        Some(a) => card.entries.iter().position(|e| e.alias == a).ok_or(SignError::NoPair)?,
        None => card.selected.ok_or(SignError::NoPair)?,
    };
    card.selected = Some(idx);
    let entry = &card.entries[idx];
    let cert = entry.cert.clone();
    let digest = hash.digest(data);
    if let (Backend::Akis(_), KeyRef::Akis(kr)) = (&card.backend, &entry.key) {
        let kr = *kr;
        let Backend::Akis(a) = &mut card.backend else { unreachable!() };
        return match a.sign(kr, &digest) {
            Ok(sig) => Ok(Signed { cert, alg: KeyAlg::Ec, sig }),
            Err(SignError::Removed) => {
                log::warn!("kart çıkarılmış: oturum kapatıldı");
                *g = None;
                Err(SignError::Removed)
            }
            Err(e) => Err(e),
        };
    }
    let res: Result<(KeyAlg, Vec<u8>), SignError> = match (&card.backend, &entry.key) {
        (Backend::P11 { session, .. }, KeyRef::P11(h)) => {
            let is_ec = matches!(cert.key_kind(), crate::certs::KeyKind::Ec { .. });
            let r = if is_ec {
                session.sign(&Mechanism::Ecdsa, *h, &digest).map(|s| (KeyAlg::Ec, s))
            } else {
                match session.sign(&Mechanism::RsaPkcs, *h, &hash.digest_info(&digest)) {
                    Err(CkError::Pkcs11(RvError::MechanismInvalid | RvError::FunctionNotSupported | RvError::KeyFunctionNotPermitted, _)) => {
                        let m = match hash {
                            HashAlg::Sha256 => Mechanism::Sha256RsaPkcs,
                            HashAlg::Sha384 => Mechanism::Sha384RsaPkcs,
                            HashAlg::Sha512 => Mechanism::Sha512RsaPkcs,
                        };
                        session.sign(&m, *h, data)
                    }
                    other => other,
                }
                .map(|s| (KeyAlg::Rsa, s))
            };
            r.map_err(|e| if removal(&e) { SignError::Removed } else { SignError::Other(format!("kart imza hatası: {e}")) })
        }
        (_, KeyRef::Soft(k)) => soft_sign(k, hash, &digest),
        _ => Err(SignError::Other("anahtar türü uyuşmuyor".into())),
    };
    match res {
        Ok((alg, sig)) => Ok(Signed { cert, alg, sig }),
        Err(SignError::Removed) => {
            log::warn!("kart çıkarılmış: oturum kapatıldı");
            *g = None;
            Err(SignError::Removed)
        }
        Err(e) => Err(e),
    }
}

fn soft_sign(k: &SoftKey, hash: HashAlg, digest: &[u8]) -> Result<(KeyAlg, Vec<u8>), SignError> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let e = |e: String| SignError::Other(e);
    match k {
        SoftKey::Rsa(r) => {
            let scheme = match hash {
                HashAlg::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
                HashAlg::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
                HashAlg::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
            };
            r.sign(scheme, digest).map(|s| (KeyAlg::Rsa, s)).map_err(|x| e(x.to_string()))
        }
        SoftKey::P256(s) => {
            let sig: p256::ecdsa::Signature = s.sign_prehash(digest).map_err(|x| e(x.to_string()))?;
            Ok((KeyAlg::Ec, sig.to_bytes().to_vec()))
        }
        SoftKey::P384(s) => {
            let sig: p384::ecdsa::Signature = s.sign_prehash(digest).map_err(|x| e(x.to_string()))?;
            Ok((KeyAlg::Ec, sig.to_bytes().to_vec()))
        }
    }
}

/// Hash for a key: SHA-256 for RSA, SHA-384 for EC keys of ≥384 bits.
pub fn hash_for(cert: &Cert) -> HashAlg {
    match cert.key_kind() {
        crate::certs::KeyKind::Ec { bits, .. } if bits >= 384 => HashAlg::Sha384,
        _ => HashAlg::Sha256,
    }
}

pub fn has_selection() -> bool {
    selected_cert().is_some()
}

#[cfg(test)]
mod arch {
    #[test]
    fn own_executable_matches() {
        let exe = std::env::current_exe().unwrap();
        let archs = super::lib_archs(&exe).expect("own binary parsed");
        let me = if std::env::consts::ARCH == "arm64ec" { "x86_64" } else { std::env::consts::ARCH };
        assert_eq!(archs, vec![me]);
        assert!(super::arch_mismatch(&exe).is_none());
    }
}

#[cfg(test)]
mod probe {
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    /// No PIN is used. EFWS_PROBE_LIB=<pkcs11 dll> cargo test --target <arch> init_probe -- --ignored --nocapture
    #[test]
    #[ignore]
    fn init_probe() {
        let lib = std::env::var("EFWS_PROBE_LIB").unwrap();
        for (name, flags) in [("OS_LOCKING_OK", CInitializeFlags::OS_LOCKING_OK), ("empty", CInitializeFlags::empty())] {
            let ctx = Pkcs11::new(&lib).unwrap();
            let r = ctx.initialize(CInitializeArgs::new(flags));
            println!("{name}: {r:?}");
            if r.is_ok() {
                println!("  info: {:?}", ctx.get_library_info().map(|i| (i.manufacturer_id().to_string(), i.library_description().to_string(), i.cryptoki_version())));
                println!("  slots with token: {:?}", ctx.get_slots_with_token().map(|s| s.len()));
                let _ = ctx.finalize();
            }
        }
    }
}

#[cfg(test)]
mod probe_raw {
    /// Raw C_GetFunctionList + C_Initialize(NULL / packed args). No PIN is used.
    #[test]
    #[ignore]
    fn init_probe_raw() {
        use cryptoki_sys::*;
        let lib = std::env::var("EFWS_PROBE_LIB").unwrap();
        unsafe {
            let l = libloading::Library::new(&lib).unwrap();
            let gfl: libloading::Symbol<unsafe extern "C" fn(*mut CK_FUNCTION_LIST_PTR) -> CK_RV> = l.get(b"C_GetFunctionList").unwrap();
            let mut fl: CK_FUNCTION_LIST_PTR = std::ptr::null_mut();
            println!("C_GetFunctionList rv={:#x}", gfl(&mut fl));
            let f = &*fl;
            println!("version {}.{}", f.version.major, f.version.minor);
            println!("has C_GetInterface: {}", l.get::<*const ()>(b"C_GetInterface").is_ok());
            let init = f.C_Initialize.unwrap();
            let rv = init(std::ptr::null_mut());
            println!("C_Initialize(NULL) rv={rv:#x}");
            if rv == 0 {
                let mut n: CK_ULONG = 0;
                println!("C_GetSlotList rv={:#x} n={n}", f.C_GetSlotList.unwrap()(CK_TRUE, std::ptr::null_mut(), &mut n));
                f.C_Finalize.unwrap()(std::ptr::null_mut());
            }
            let mut a: CK_C_INITIALIZE_ARGS = std::mem::zeroed();
            a.flags = CKF_OS_LOCKING_OK;
            println!("C_Initialize(OS_LOCKING_OK) rv={:#x} sizeof(args)={}", init(&mut a as *mut _ as *mut _), std::mem::size_of::<CK_C_INITIALIZE_ARGS>());
            f.C_Finalize.unwrap()(std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod probe_fallback {
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    /// Same init path as open_pkcs11, then lists tokens. No PIN is used.
    #[test]
    #[ignore]
    fn init_fallback() {
        let lib = std::path::PathBuf::from(std::env::var("EFWS_PROBE_LIB").unwrap());
        let ctx = Pkcs11::new(&lib).unwrap();
        let first = ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK));
        println!("first: {first:?}");
        super::initialize_null(&lib).unwrap();
        let slots = ctx.get_slots_with_token().unwrap();
        println!("slots with token: {}", slots.len());
        for s in slots {
            let sess = ctx.open_ro_session(s).unwrap();
            let n = sess.find_objects(&[cryptoki::object::Attribute::Class(cryptoki::object::ObjectClass::CERTIFICATE)]).unwrap().len();
            println!("slot {}: {n} public certificate object(s) (no login)", s.id());
        }
    }
}

#[cfg(test)]
mod probe_card {
    use cryptoki::context::Pkcs11;
    use cryptoki::mechanism::MechanismType;
    use cryptoki::object::{Attribute, AttributeType, ObjectClass};
    /// Audits a real token without logging in. No PIN is used.
    #[test]
    #[ignore]
    fn card_audit() {
        let lib = std::path::PathBuf::from(std::env::var("EFWS_PROBE_LIB").unwrap());
        let ctx = Pkcs11::new(&lib).unwrap();
        let _ = ctx.initialize(cryptoki::context::CInitializeArgs::new(cryptoki::context::CInitializeFlags::OS_LOCKING_OK));
        let _ = super::initialize_null(&lib);
        for slot in ctx.get_slots_with_token().unwrap() {
            let mechs = ctx.get_mechanism_list(slot).unwrap();
            let want = [
                MechanismType::RSA_PKCS,
                MechanismType::SHA256_RSA_PKCS,
                MechanismType::ECDSA,
                MechanismType::ECDSA_SHA256,
                MechanismType::ECDSA_SHA384,
            ];
            for m in want {
                println!("mechanism {m}: {}", mechs.contains(&m));
            }
            let sess = ctx.open_ro_session(slot).unwrap();
            println!("session_info: {:?}", sess.get_session_info().map(|i| i.session_state()));
            for o in sess.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).unwrap() {
                let attrs = sess.get_attributes(o, &[AttributeType::Value, AttributeType::Label, AttributeType::Id]).unwrap();
                let mut der = vec![];
                let mut label = String::new();
                for a in attrs {
                    match a {
                        Attribute::Value(v) => der = v,
                        Attribute::Label(l) => label = String::from_utf8_lossy(&l).into(),
                        _ => {}
                    }
                }
                let c = crate::certs::Cert::parse(&der).unwrap();
                println!("--- cert label={label}");
                println!("  subject: {}", c.subject_rfc2253());
                println!("  key: {:?}  usage: {}  digitalSignature: {}", c.key_kind(), c.usage_text(), c.has_digital_signature());
                println!("  hash_for: {:?}", super::hash_for(&c));
                match crate::certs::store().chain(&c) {
                    Ok(ch) => println!("  chain: {}", ch.iter().map(|x| x.cn()).collect::<Vec<_>>().join(" -> ")),
                    Err(e) => println!("  chain ERROR: {e:#}"),
                }
                println!("  valid_for_signing: {:?}", crate::certs::valid_for_signing(&c));
                println!("  full_validation: {:?}", crate::certs::full_validation(&c));
            }
        }
    }
}

#[cfg(test)]
mod lib_dedupe {
    #[test]
    #[ignore]
    fn akis_once() {
        let v = super::find_library("akisp11.dll");
        println!("{v:?}");
        assert!(v.len() <= 1);
    }
}

#[cfg(test)]
mod probe_login {
    use cryptoki::context::Pkcs11;
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, AttributeType, ObjectClass};
    use cryptoki::session::UserType;
    use cryptoki::types::AuthPin;
    /// ONE login with the PIN from $EFWS_PIN_FILE (never printed), signs SHA-384 of a fixed
    /// test string with every private key, verifies the signature, logs out. Used to record
    /// the card's APDU traffic. Stops at the first login failure: no retry.
    #[test]
    #[ignore]
    fn login_sign_once() {
        use sha2::Digest;
        let lib = std::path::PathBuf::from(std::env::var("EFWS_PROBE_LIB").unwrap());
        let pin = std::fs::read_to_string(std::env::var("EFWS_PIN_FILE").unwrap()).unwrap();
        let pin = pin.trim().trim_start_matches('\u{feff}').to_string();
        assert!((4..=16).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_graphic()), "PIN dosyası biçimi beklenmedik (uzunluk {})", pin.len());
        let ctx = Pkcs11::new(&lib).unwrap();
        let _ = ctx.initialize(cryptoki::context::CInitializeArgs::new(cryptoki::context::CInitializeFlags::OS_LOCKING_OK));
        let _ = super::initialize_null(&lib);
        let slot = ctx.get_slots_with_token().unwrap()[0];
        let sess = ctx.open_ro_session(slot).unwrap();
        match sess.login(UserType::User, Some(&AuthPin::new(pin.into()))) {
            Ok(()) => println!("login: OK"),
            Err(e) => panic!("login REDDEDİLDİ, durduruldu: {e}"),
        }
        let digest = sha2::Sha384::digest(b"efatura-ws APDU kaydi - test imzasi, belge degildir");
        for k in sess.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)]).unwrap() {
            let label = sess
                .get_attributes(k, &[AttributeType::Label])
                .ok()
                .and_then(|v| v.into_iter().find_map(|a| if let Attribute::Label(l) = a { Some(String::from_utf8_lossy(&l).into_owned()) } else { None }))
                .unwrap_or_default();
            match sess.sign(&Mechanism::Ecdsa, k, &digest) {
                Ok(sig) => {
                    use p384::ecdsa::signature::hazmat::PrehashVerifier;
                    let mut ok = vec![];
                    for c in sess.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).unwrap() {
                        let der = sess.get_attributes(c, &[AttributeType::Value]).unwrap().into_iter().find_map(|a| if let Attribute::Value(v) = a { Some(v) } else { None }).unwrap();
                        let cert = crate::certs::Cert::parse(&der).unwrap();
                        if let (Ok(vk), Ok(sg)) = (p384::ecdsa::VerifyingKey::from_sec1_bytes(&cert.spki_key), p384::ecdsa::Signature::from_slice(&sig)) {
                            if vk.verify_prehash(&digest, &sg).is_ok() {
                                ok.push(cert.not_after.to_string());
                            }
                        }
                    }
                    println!("key {label}: sign OK, {} byte, doğrulayan sertifika sayısı {}", sig.len(), ok.len());
                }
                Err(e) => println!("key {label}: sign error {e}"),
            }
        }
        let _ = sess.logout();
        println!("logout");
    }
}

#[cfg(test)]
mod probe_pcsc {
    /// No PIN: selects the PKCS#15 application and asks the PIN retry counter with an
    /// empty VERIFY (ISO 7816-4: status only, the counter is not used). Run twice to
    /// confirm the counter does not move.
    #[test]
    #[ignore]
    fn pin_counter() {
        let ctx = pcsc::Context::establish(pcsc::Scope::User).unwrap();
        let mut buf = [0u8; 4096];
        let readers: Vec<_> = ctx.list_readers(&mut buf).unwrap().map(|r| r.to_owned()).collect();
        println!("readers: {readers:?}");
        let card = ctx.connect(&readers[0], pcsc::ShareMode::Shared, pcsc::Protocols::T1).unwrap();
        let mut rbuf = [0u8; 300];
        let mut tx = |apdu: &[u8]| -> Vec<u8> {
            let r = card.transmit(apdu, &mut rbuf).unwrap().to_vec();
            println!("> {}  < {}", hex::encode_upper(apdu), hex::encode_upper(&r));
            r
        };
        tx(&hex::decode("00A40000023F0000").unwrap());
        tx(&hex::decode("00A4040007504B43532D313500").unwrap());
        for _ in 0..2 {
            let r = tx(&[0x00, 0x20, 0x00, 0x81]);
            let sw = &r[r.len() - 2..];
            println!("  -> {}", match sw {
                [0x63, x] if x & 0xF0 == 0xC0 => format!("kalan hak {}", x & 0x0F),
                [0x90, 0x00] => "zaten doğrulanmış".into(),
                [0x69, 0x83] => "PIN KİLİTLİ".into(),
                _ => "bilinmeyen".into(),
            });
        }
    }
}

#[cfg(test)]
mod probe_flags {
    /// No PIN: raw C_GetTokenInfo (cryptoki's parser fails on AKİS) to read the PIN
    /// counter flags.
    #[test]
    #[ignore]
    fn token_flags() {
        use cryptoki_sys::*;
        let lib = std::env::var("EFWS_PROBE_LIB").unwrap();
        unsafe {
            let l = libloading::Library::new(&lib).unwrap();
            let gfl: libloading::Symbol<unsafe extern "C" fn(*mut CK_FUNCTION_LIST_PTR) -> CK_RV> = l.get(b"C_GetFunctionList").unwrap();
            let mut fl: CK_FUNCTION_LIST_PTR = std::ptr::null_mut();
            gfl(&mut fl);
            let f = &*fl;
            f.C_Initialize.unwrap()(std::ptr::null_mut());
            let mut slots = [0 as CK_SLOT_ID; 8];
            let mut n: CK_ULONG = 8;
            f.C_GetSlotList.unwrap()(CK_TRUE, slots.as_mut_ptr(), &mut n);
            let mut ti: CK_TOKEN_INFO = std::mem::zeroed();
            let rv = f.C_GetTokenInfo.unwrap()(slots[0], &mut ti);
            let fl = ti.flags;
            println!("C_GetTokenInfo rv={rv:#x} flags={fl:#x}");
            for (b, name) in [
                (CKF_USER_PIN_COUNT_LOW, "USER_PIN_COUNT_LOW"),
                (CKF_USER_PIN_FINAL_TRY, "USER_PIN_FINAL_TRY"),
                (CKF_USER_PIN_LOCKED, "USER_PIN_LOCKED"),
                (CKF_USER_PIN_INITIALIZED, "USER_PIN_INITIALIZED"),
                (CKF_LOGIN_REQUIRED, "LOGIN_REQUIRED"),
            ] {
                println!("  {name}: {}", fl & b != 0);
            }
            let (mn, mx) = (ti.ulMinPinLen, ti.ulMaxPinLen);
            println!("  minPin={mn} maxPin={mx}");
            f.C_Finalize.unwrap()(std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod native_e2e {
    /// Real card, portal-style login ("akisp11.dll") that must take the driverless path,
    /// then token::sign and verification. ONE PIN presentation ($EFWS_PIN_FILE).
    #[test]
    #[ignore]
    fn native_login_sign() {
        use p384::ecdsa::signature::hazmat::PrehashVerifier;
        let pin = std::fs::read_to_string(std::env::var("EFWS_PIN_FILE").unwrap()).unwrap();
        let pin = pin.trim().trim_start_matches('\u{feff}').to_string();
        let certs = super::login("PKCS11", Some("akisp11.dll"), &pin, false).unwrap();
        let src = match super::snapshot() {
            super::Snapshot::Open { source, .. } => source,
            _ => String::new(),
        };
        println!("kaynak: {src}");
        assert!(src.starts_with("AKİS, sürücüsüz"));
        println!("imza sertifikası: {}", certs.len());
        let alias = certs[0].alias.clone();
        let data = b"efatura-ws surucusuz token::sign testi - belge degildir";
        for round in 0..2 {
            let s = super::sign(Some(&alias), data, super::hash_for(&certs[0].cert)).unwrap();
            let digest = super::HashAlg::Sha384.digest(data);
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&s.cert.spki_key).unwrap();
            let ok = vk.verify_prehash(&digest, &p384::ecdsa::Signature::from_slice(&s.sig).unwrap()).is_ok();
            println!("imza {round}: {} bayt, doğrulandı: {ok}", s.sig.len());
            assert!(ok);
        }
        super::logout();
        println!("logout");
    }
}

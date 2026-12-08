//! Validation of client-supplied GİB back-end URLs (spec section 3.2) and of the
//! WebSocket `Origin` (section 3.1).

use url::Url;

pub fn host_allowed(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_lowercase();
    if h.is_empty() {
        return false;
    }
    ["gib.gov.tr", "efatura.gov.tr", "edefter.gov.tr"].iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

fn check_abs(u: &Url) -> Result<(), String> {
    if u.scheme() != "https" {
        return Err("Yalnızca HTTPS protokolüne izin verilir.".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Hedef URI user-info içeremez.".into());
    }
    let host = u.host_str().filter(|h| !h.is_empty()).ok_or("Hedef URI geçerli bir host içermiyor.")?;
    if !host_allowed(host) {
        return Err(format!("İzin verilmeyen hedef host: {host}"));
    }
    if u.port().is_some_and(|p| p != 443) {
        return Err("Yalnızca standart HTTPS portuna izin verilir.".into());
    }
    if u.fragment().is_some() {
        return Err("Hedef URI fragment içeremez.".into());
    }
    Ok(())
}

pub fn validate_base(base: Option<&str>) -> Result<Url, String> {
    let b = base.map(str::trim).filter(|s| !s.is_empty()).ok_or("serverBase boş olamaz.")?;
    let u = match Url::parse(b) {
        Ok(u) => u,
        Err(url::ParseError::RelativeUrlWithoutBase) => return Err("Hedef URI mutlak olmalıdır.".into()),
        Err(_) => return Err("serverBase geçerli bir URI değil.".into()),
    };
    check_abs(&u)?;
    Ok(u)
}

/// `serverBase` + optional `pathEx` → final target URL.
pub fn target(base: Option<&str>, path_ex: Option<&str>) -> Result<String, String> {
    let base = validate_base(base)?;
    let pe = path_ex.map(str::trim).unwrap_or("");
    if pe.is_empty() {
        return Ok(base.to_string());
    }
    if pe.contains('\\') {
        return Err("pathEx ters slash içeremez.".into());
    }
    if pe.to_lowercase().contains("%5c") {
        return Err("pathEx encode edilmiş ters slash içeremez.".into());
    }
    if pe.contains(' ') {
        return Err("pathEx geçerli bir URI yolu değil.".into());
    }
    if Url::parse(pe).is_ok() || pe.split(['/', '?', '#']).next().is_some_and(|s| s.contains(':')) {
        return Err("pathEx mutlak URL olamaz.".into());
    }
    if pe.starts_with("//") {
        return Err("pathEx farklı bir host içeremez.".into());
    }
    if pe.contains('#') {
        return Err("pathEx fragment içeremez.".into());
    }
    let mut b = base.clone();
    if !b.path().ends_with('/') {
        let p = format!("{}/", b.path());
        b.set_path(&p);
    }
    let rel = pe.trim_start_matches('/');
    let fin = if rel.is_empty() { base.clone() } else { b.join(rel).map_err(|_| "pathEx geçerli bir URI yolu değil.".to_string())? };
    check_abs(&fin)?;
    if fin.scheme() != base.scheme() || fin.host_str().map(str::to_lowercase) != base.host_str().map(str::to_lowercase) {
        return Err("Nihai hedef serverBase adresinden farklı olamaz.".into());
    }
    Ok(fin.to_string())
}

/// WebSocket Origin allow-list (3.1).
pub fn origin_allowed(origin: Option<&str>) -> bool {
    let Some(o) = origin.map(str::trim).filter(|s| !s.is_empty()) else { return false };
    if o.contains(',') {
        return false;
    }
    let Ok(u) = Url::parse(o) else { return false };
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    if u.port().is_some_and(|p| p != 443) || u.query().is_some() || u.fragment().is_some() {
        return false;
    }
    if !(u.path().is_empty() || u.path() == "/") {
        return false;
    }
    u.host_str().is_some_and(host_allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets() {
        assert_eq!(
            target(Some("https://portal.efatura.gov.tr:443/efatura"), Some("eyeks-esign")).unwrap(),
            "https://portal.efatura.gov.tr/efatura/eyeks-esign"
        );
        assert_eq!(target(Some("https://edefter.gib.gov.tr/esign"), Some("get_token")).unwrap(), "https://edefter.gib.gov.tr/esign/get_token");
        assert_eq!(
            target(Some("https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal"), Some("/dispatch")).unwrap(),
            "https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal/dispatch"
        );
        assert!(target(Some("https://evil.com/x"), None).is_err());
        assert!(target(Some("http://portal.efatura.gov.tr/x"), None).is_err());
        assert!(target(Some("https://portal.efatura.gov.tr:8443/x"), None).is_err());
        assert!(target(Some("https://portal.efatura.gov.tr/x"), Some("//evil.com/a")).is_err());
        assert!(target(Some("https://portal.efatura.gov.tr/x"), Some("https://evil.com/a")).is_err());
        assert!(target(Some("https://portal.efatura.gov.tr/x"), Some("..\\a")).is_err());
        assert!(target(Some("https://gib.gov.tr.evil.com/x"), None).is_err());
    }
    #[test]
    fn origins() {
        assert!(origin_allowed(Some("https://portal.efatura.gov.tr")));
        assert!(origin_allowed(Some("https://ebelgebasvuru.gib.gov.tr")));
        assert!(origin_allowed(Some("https://edefter.gov.tr")));
        assert!(!origin_allowed(Some("http://portal.efatura.gov.tr")));
        assert!(!origin_allowed(Some("https://evilgib.gov.tr")));
        assert!(!origin_allowed(Some("https://localhost")));
        assert!(!origin_allowed(None));
    }
}

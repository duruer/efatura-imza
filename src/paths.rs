//! File-system locations.

use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("EFATURA_WS_DATA") {
        return PathBuf::from(p);
    }
    dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("efatura-ws")
}

pub fn tls_dir() -> PathBuf {
    data_dir().join("tls")
}

pub fn cert_cache_dir() -> PathBuf {
    data_dir().join("certificates")
}

pub fn crl_cache_dir() -> PathBuf {
    data_dir().join("crls")
}

pub fn log_dir() -> PathBuf {
    std::env::temp_dir().join("EFaturaWebSocketLog")
}

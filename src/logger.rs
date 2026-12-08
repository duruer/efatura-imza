//! Daily log file `<tmp>/EFaturaWebSocketLog/Log_<yyyyMMdd>.txt` (+ stderr).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Mutex;

struct Logger {
    file: Mutex<Option<(String, File)>>,
    stderr: bool,
}

impl log::Log for Logger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Info || (m.level() == log::Level::Debug && std::env::var_os("EFATURA_WS_DEBUG").is_some())
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) || !r.target().starts_with("efatura_ws") {
            return;
        }
        let now = chrono::Local::now();
        let line = format!("{} [{}] {}\n", now.format("%Y-%m-%d %H:%M:%S%.3f"), r.level(), r.args());
        if self.stderr {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
        let day = now.format("%Y%m%d").to_string();
        let mut g = self.file.lock().unwrap();
        if g.as_ref().map(|(d, _)| d != &day).unwrap_or(true) {
            let dir = crate::paths::log_dir();
            let _ = std::fs::create_dir_all(&dir);
            *g = OpenOptions::new().create(true).append(true).open(dir.join(format!("Log_{day}.txt"))).ok().map(|f| (day, f));
        }
        if let Some((_, f)) = g.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }
    fn flush(&self) {}
}

pub fn init(stderr: bool) {
    let l = Box::leak(Box::new(Logger { file: Mutex::new(None), stderr }));
    let _ = log::set_logger(l);
    log::set_max_level(log::LevelFilter::Debug);
}

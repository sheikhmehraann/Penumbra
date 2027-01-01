/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Local;
use colored::Colorize;
use env_logger::fmt::Formatter;
use log::{Level, LevelFilter, Record};

pub const LOGGER_PREIX: &str = "Antumbra";
pub const INFO_SYMBOL: &str = "✦";
pub const WARN_SYMBOL: &str = "✧";
pub const ERROR_SYMBOL: &str = "❂";

fn open_session_log_file() -> Option<Arc<Mutex<File>>> {
    let base_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let logs_dir = base_dir.join("Logs");
    if let Err(e) = fs::create_dir_all(&logs_dir) {
        eprintln!("Failed to create Logs directory: {e}");
        return None;
    }

    let filename = Local::now().format("antumbra_%Y%m%d_%H%M%S.log").to_string();
    let log_path = logs_dir.join(filename);

    match File::create(&log_path) {
        Ok(file) => Some(Arc::new(Mutex::new(file))),
        Err(e) => {
            eprintln!("Failed to create log file '{}': {e}", log_path.display());
            None
        }
    }
}

pub fn init_logger(tui_mode: bool, verbose: bool) {
    let mut builder = env_logger::Builder::new();
    let log_file = open_session_log_file();

    builder.format(move |buf: &mut Formatter, record: &Record| {
        if let Some(ref log_file) = log_file
            && let Ok(mut file) = log_file.lock()
        {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
            let _ = writeln!(file, "[{ts}] [{}] [{}] {}", record.level(), record.target(), record.args());
            let _ = file.flush();
        }

        if tui_mode {
            return Ok(());
        }

        if matches!(record.level(), Level::Debug | Level::Trace) && !verbose {
            return Ok(());
        }

        let prefix = LOGGER_PREIX.bold().purple();
        let message = match record.level() {
            Level::Info => format!("{}  {}", INFO_SYMBOL.purple(), record.args()).white(),
            Level::Warn => format!("{}  {}", WARN_SYMBOL.yellow(), record.args()).yellow(),
            Level::Error => format!("{}  {}", ERROR_SYMBOL.red(), record.args()).red().bold(),
            Level::Debug | Level::Trace => {
                return writeln!(buf, "[{}] {}", record.level(), record.args());
            }
        };

        writeln!(buf, "{} {}", prefix, message)
    });

    builder.filter_level(LevelFilter::Trace);

    builder.target(env_logger::Target::Stdout);
    builder.init();

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log::error!("Panic: {info}");
        default_hook(info);
    }));

    log::info!(
        "Deep logging initialized (os={}, arch={}, version={})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION")
    );
}

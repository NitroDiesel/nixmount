//! NixMount: one executable holding the interface, the service and the command line.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod access;
#[cfg(windows)]
mod attempt;
#[cfg(windows)]
mod caller;
#[cfg(windows)]
mod canvas;
#[cfg(windows)]
mod cli;
#[cfg(windows)]
mod config;
#[cfg(windows)]
mod disk;
#[cfg(windows)]
mod drive;
#[cfg(windows)]
mod driver;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod images;
#[cfg(any(windows, test))]
mod import;
#[cfg(windows)]
mod ipc;
#[cfg(windows)]
mod mounts;
#[cfg(any(windows, test))]
mod names;
#[cfg(all(windows, test))]
mod rehearse;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod volumes;
#[cfg(windows)]
#[path = "projected.rs"]
mod host;

/// A string as NUL-terminated UTF-16, the form Windows takes.
#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A size for people. 1024-based with these labels, to match what Explorer shows for the
/// same volume.
#[cfg(windows)]
fn human(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < units.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

#[cfg(windows)]
fn main() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "render") {
        let dark = args.get(2).is_none_or(|t| t != "light");
        let scene = args.get(3).map_or("default", String::as_str);
        let number = |i: usize, default: f32| args.get(i).and_then(|v| v.parse().ok()).unwrap_or(default);
        let (w, h, scale) = (number(4, 1000.0), number(5, 640.0), number(6, 1.0));
        return gui::screenshot(std::path::Path::new(&args[1]), dark, scene, w as i32, h as i32, scale);
    }
    if args.is_empty() {
        return gui::run();
    }
    // A GUI-subsystem program has no console unless it borrows its parent's.
    // SAFETY: no pointers involved.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
    let windowed = args.last().is_some_and(|a| a == install::WINDOWED);
    if windowed {
        args.pop();
    }
    if let Err(e) = cli::run(args) {
        if windowed {
            gui::report(&e);
        }
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("NixMount runs on Windows. The filesystem engines are portable; see crates/.");
}

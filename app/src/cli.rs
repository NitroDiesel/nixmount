//! The command line: everything the interface does, for scripts.
use crate::ipc::{self, Request, Response, Secret};
use crate::mounts::MountRequest;
use crate::volumes::{self, Target, Volume};
use crate::human;
use crate::winfsp::Mount;
use fscore::{resolve, FileKind, Filesystem, MountOpts};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use zeroize::Zeroizing;

const USAGE: &str = "\
NixMount: mount ext2/3/4 and Btrfs volumes on Windows.

Usage:
  nixmount                        Open the interface
  nixmount list                   List Linux volumes
  nixmount info <target>          Show a volume's details and write eligibility
  nixmount mount <target> [X:]    Mount through the service
      --rw                        Allow writing (the default is read-only)
      --foreground                Mount in this process until Ctrl+C
      --codepage <n>              Decode names with Windows code page n
      --show-dotfiles             Don't mark dotfiles hidden
      --uid <n> --gid <n>         Owner of new files
  nixmount unmount <X:>           Commit and detach
  nixmount automount on|off <target> [X:] [--rw]   Mount whenever the volume is present
  nixmount sync                   Commit all mounted volumes now
  nixmount ls <target> [path]     List a directory without mounting
  nixmount export <target> <path> <dest>   Copy files out without mounting
  nixmount scrub <X:>             Verify checksums on a mounted volume
  nixmount snapshot <X:> <name> [--read-only]    Snapshot a mounted Btrfs volume
  nixmount subvolume list|create|delete <X:> [name]    Manage Btrfs subvolumes and snapshots
  nixmount install                Set up everything, including the driver
  nixmount uninstall              Remove everything setup added
  nixmount service run|debug      Run the service (debug: in this console)

A target is an image file (optionally file#partition) or disk:partition, e.g. 1:3.
Encrypted (LUKS) volumes ask for their passphrase in a window, or take the first line of piped input.

WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
https://github.com/winfsp/winfsp";

const MAX_EXPORT_DEPTH: u32 = 512;

fn parse_target(s: &str) -> Target {
    if let Some((d, p)) = s.split_once(':') {
        if let (Ok(disk), Ok(part)) = (d.parse(), p.parse()) {
            return Target::Partition { disk, part };
        }
    }
    // The service opens the image, and it runs somewhere else: a relative path would mean
    // a different file there, or none.
    let image = |path: &str, partition| Target::Image {
        path: std::path::absolute(path).unwrap_or_else(|_| path.into()),
        partition,
    };
    if let Some((path, part)) = s.rsplit_once('#') {
        if let Ok(n) = part.parse() {
            return image(path, Some(n));
        }
    }
    image(s, None)
}

fn call(r: &Request) -> Result<Response, String> {
    match ipc::call(r) {
        Ok(Response::Error(e)) => Err(e),
        Ok(r) => Ok(r),
        Err(_) => Err("the NixMount service isn't running: run `nixmount install`".into()),
    }
}

fn print_volume(v: &Volume) {
    let t = match &v.target {
        Target::Partition { disk, part } => format!("{disk}:{part}"),
        Target::Image { path, .. } => path.display().to_string(),
        Target::Group { members } => members.iter().map(|m| format!("{}:{}", m.0, m.1)).collect::<Vec<_>>().join("+"),
    };
    println!("{t:<16} {:<8} {:>10}  {}  ({})", v.kind, human(v.size), v.name(), v.location);
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    let n = args.len();
    args.retain(|a| a != flag);
    args.len() != n
}

fn take_value(args: &mut Vec<String>, flag: &str) -> Option<String> {
    let i = args.iter().position(|a| a == flag)?;
    let v = args.get(i + 1).cloned();
    args.drain(i..(i + 2).min(args.len()));
    v
}

/// The longest passphrase taken, in bytes. cryptsetup's own limit is 512 characters.
const MAX_PASSPHRASE: usize = 4096;

/// Asks for a passphrase in a console window of this program's own, without echo.
///
/// The console it was started from won't do. This is a windowed program, so the shell there
/// hasn't waited for it and is reading the same keyboard: what is typed reaches the shell,
/// which shows it and tries to run it.
fn ask_in_own_window(prompt: &str, line: &mut String) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Console::*;
    let open = |name: &str| {
        let name = crate::wide(name);
        // SAFETY: `name` is NUL-terminated.
        unsafe { CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut()) }
    };
    let (title, text) = (crate::wide("NixMount"), prompt.encode_utf16().collect::<Vec<u16>>());
    let mut typed = Zeroizing::new([0u16; 1024]);
    let (mut n, mut got) = (0, 0);
    // SAFETY: buffers are sized by the lengths passed, and the handles are closed once. The
    // console from before comes back whether or not one of our own could be had.
    let ok = unsafe {
        FreeConsole();
        let ours = AllocConsole() != 0;
        if ours {
            let (input, output) = (open("CONIN$"), open("CONOUT$"));
            SetConsoleTitleW(title.as_ptr());
            WriteConsoleW(output, text.as_ptr().cast(), text.len() as u32, &mut n, null());
            SetConsoleMode(input, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
            ReadConsoleW(input, typed.as_mut_ptr().cast(), typed.len() as u32, &mut got, null());
            CloseHandle(input);
            CloseHandle(output);
            FreeConsole();
        }
        AttachConsole(ATTACH_PARENT_PROCESS);
        ours
    };
    if !ok {
        return Err("could not open a window to ask for the passphrase: pipe it to this command instead".into());
    }
    line.extend(char::decode_utf16(typed[..got as usize].iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    Ok(())
}

/// Reads a passphrase: the first line of piped input, as cryptsetup takes one, or else typed
/// into a window. Everything it passes through is wiped, which rules out the standard
/// library's stdin: that keeps what it reads in a buffer for as long as the program runs.
fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>, String> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE};
    // SAFETY: the mode is an out-parameter valid for the call.
    let (h, mut mode) = (unsafe { GetStdHandle(STD_INPUT_HANDLE) }, 0);
    let piped = !h.is_null() && h != INVALID_HANDLE_VALUE && unsafe { GetConsoleMode(h, &mut mode) } == 0;
    // Sized once: a string that grows leaves its earlier, unwiped copies behind.
    let mut line = Zeroizing::new(String::with_capacity(MAX_PASSPHRASE));
    if piped {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE));
        loop {
            let (mut byte, mut n) = (0u8, 0);
            // One byte at a time, so that nothing after the first line is taken.
            // SAFETY: the buffer is the one byte passed.
            if unsafe { ReadFile(h, &mut byte, 1, &mut n, null_mut()) } == 0 || n == 0 || byte == b'\n' {
                break;
            }
            if bytes.len() == MAX_PASSPHRASE {
                return Err("the passphrase is too long".into());
            }
            bytes.push(byte);
        }
        line.push_str(std::str::from_utf8(&bytes).map_err(|_| "the passphrase isn't valid text")?);
    } else {
        ask_in_own_window(prompt, &mut line)?;
    }
    while line.ends_with(['\r', '\n']) {
        line.pop();
    }
    // Windows PowerShell can put a byte order mark before piped text. Nobody can type one at
    // a boot prompt, so it is never part of a passphrase.
    if line.starts_with('\u{FEFF}') {
        line.remove(0);
    }
    Ok(line)
}

/// The key of an encrypted volume, unlocked with a passphrase; None for one that isn't.
fn key_for(target: &Target, name: &str) -> Result<Option<luks::Key>, String> {
    if volumes::luks_header(target).is_none() {
        return Ok(None);
    }
    let pass = read_passphrase(&format!("Passphrase for {name}: "))?;
    if pass.is_empty() {
        return Err("this volume is encrypted, and no passphrase was given".into());
    }
    eprintln!("Unlocking…");
    volumes::unlock(target, pass.as_bytes()).map(Some).map_err(|e| match e {
        fscore::FsError::Unsupported(s) => s,
        e => e.to_string(),
    })
}

fn open_for_reading(t: &str) -> Result<Arc<dyn Filesystem>, String> {
    let target = parse_target(t);
    let key = key_for(&target, t)?;
    volumes::open(&target, MountOpts::default(), key.as_ref()).map_err(|e| e.to_string())
}

fn cmd_info(target: &str) -> Result<(), String> {
    let encryption = volumes::luks_header(&parse_target(target)).map(|h| format!("LUKS{}, {}", h.version, h.summary().join(", ")));
    let fs = open_for_reading(target)?;
    let i = fs.info();
    if let Some(e) = encryption {
        println!("Encryption: {e}");
    }
    println!("Type:       {}", i.fs_type);
    println!("Label:      {}", i.label);
    println!("UUID:       {}", i.uuid);
    println!("Size:       {} ({} free)", human(i.total_bytes), human(i.free_bytes));
    println!("Block size: {}", i.block_size);
    println!("Features:   {}", i.features.join(" "));
    if i.ro_reasons.is_empty() {
        println!("Writing:    available with --rw");
    }
    for r in &i.ro_reasons {
        println!("Read-only:  {r}");
    }
    for n in &i.notes {
        println!("Note:       {n}");
    }
    Ok(())
}

fn cmd_ls(target: &str, path: &str) -> Result<(), String> {
    let fs = open_for_reading(target)?;
    let dir = resolve(fs.as_ref(), path).map_err(|e| e.to_string())?;
    let mut rows = vec![];
    fs.read_dir(dir, 0, &mut |_, e| {
        rows.push(e);
        true
    })
    .map_err(|e| e.to_string())?;
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    for e in rows {
        let st = fs.stat(e.ino).map_err(|e| e.to_string())?;
        let tag = match st.kind {
            FileKind::Dir => 'd',
            FileKind::Symlink => 'l',
            FileKind::File => '-',
            _ => '?',
        };
        println!("{tag}{:04o} {:>6} {:>6} {:>12}  {}", st.mode, st.uid, st.gid, st.size, String::from_utf8_lossy(&e.name));
    }
    Ok(())
}

/// Copies a file or directory tree out of a volume. Names are sanitised, so a hostile
/// volume can't climb out of `dest`; symlinks are skipped rather than followed.
fn export(fs: &dyn Filesystem, ino: fscore::Ino, dest: &Path, depth: u32, count: &mut u64) -> Result<(), String> {
    // A crafted directory can contain its own ancestor.
    if depth > MAX_EXPORT_DEPTH {
        return Err(format!("{}: folders are nested too deeply", dest.display()));
    }
    let st = fs.stat(ino).map_err(|e| e.to_string())?;
    match st.kind {
        FileKind::Dir => {
            std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
            let mut ents = vec![];
            fs.read_dir(ino, 0, &mut |_, e| {
                ents.push(e);
                true
            })
            .map_err(|e| e.to_string())?;
            for e in ents {
                if let Some(name) = crate::names::host_component(&e.name) {
                    export(fs, e.ino, &dest.join(name), depth + 1, count)?;
                }
            }
        }
        FileKind::File => {
            let mut f = std::fs::File::create(dest).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 1 << 20];
            let mut off = 0;
            loop {
                let n = fs.read(ino, off, &mut buf).map_err(|e| format!("{}: {e}", dest.display()))?;
                if n == 0 {
                    break;
                }
                f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                off += n as u64;
            }
            *count += 1;
        }
        _ => {}
    }
    Ok(())
}

/// How many files were copied out, in words.
pub fn exported(n: u64) -> String {
    if n == 1 {
        "Exported 1 file".into()
    } else {
        format!("Exported {n} files")
    }
}

pub fn export_path(fs: &dyn Filesystem, path: &str, dest: &Path) -> Result<u64, String> {
    let ino = resolve(fs, path).map_err(|e| e.to_string())?;
    let mut count = 0;
    export(fs, ino, dest, 0, &mut count)?;
    Ok(count)
}

fn foreground(req: MountRequest, key: Option<luks::Key>) -> Result<(), String> {
    let opts = MountOpts { write: req.write, cache_bytes: 0 };
    let fs = volumes::open(&req.target, opts, key.as_ref()).map_err(|e| e.to_string())?;
    let info = fs.info();
    let point = if req.mount_point.is_empty() { "X:" } else { &req.mount_point };
    let mount = Mount::start(fs.clone(), point, req.host_options())?;
    println!("Mounted {} at {} ({})", info.fs_type, point, if info.read_only { "read-only" } else { "read-write" });
    for r in info.ro_reasons.iter().chain(&info.notes) {
        println!("  {r}");
    }
    println!("Press Enter to unmount.");
    let keep = fs.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let _ = keep.sync();
    });
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    drop(mount);
    fs.unmount().map_err(|e| e.to_string())?;
    println!("Unmounted cleanly.");
    Ok(())
}

pub fn run(mut args: Vec<String>) -> Result<(), String> {
    let cmd = args.remove(0);
    let arg = |i: usize| args.get(i).cloned().ok_or_else(|| format!("missing argument\n\n{USAGE}"));
    match cmd.as_str() {
        "help" | "--help" | "-h" | "/?" => println!("{USAGE}"),
        "install" | "uninstall" if !crate::install::elevated() => {
            if !crate::install::relaunch_elevated(&cmd) {
                return Err("administrator rights are needed".into());
            }
        }
        "install" => {
            crate::install::install()?;
            println!("NixMount is installed.");
        }
        "uninstall" => {
            crate::install::uninstall()?;
            println!("NixMount is removed.");
        }
        "list" => {
            let vols = match ipc::call(&Request::Scan) {
                Ok(Response::Volumes(v)) => v,
                _ => volumes::scan_disks(),
            };
            if vols.is_empty() {
                println!("No Linux volumes found. Reading disks needs administrator rights.");
            }
            vols.iter().for_each(print_volume);
        }
        "info" => cmd_info(&arg(0)?)?,
        "ls" => cmd_ls(&arg(0)?, args.get(1).map_or("/", String::as_str))?,
        "export" => {
            let fs = open_for_reading(&arg(0)?)?;
            let n = export_path(fs.as_ref(), &arg(1)?, &PathBuf::from(arg(2)?))?;
            println!("{}.", exported(n));
        }
        "mount" => {
            let fg = take_flag(&mut args, "--foreground");
            let write = take_flag(&mut args, "--rw");
            let show = take_flag(&mut args, "--show-dotfiles");
            let codepage = take_value(&mut args, "--codepage").and_then(|v| v.parse().ok()).unwrap_or(0);
            let uid = take_value(&mut args, "--uid").and_then(|v| v.parse().ok());
            let gid = take_value(&mut args, "--gid").and_then(|v| v.parse().ok());
            let name = args.first().cloned().ok_or(USAGE)?;
            let target = parse_target(&name);
            let key = key_for(&target, &name)?;
            let req = MountRequest {
                target,
                mount_point: args.get(1).cloned().unwrap_or_default(),
                write,
                hide_dotfiles: !show,
                codepage,
                uid,
                gid,
            };
            if fg {
                return foreground(req, key);
            }
            if let Response::Mounted(m) = call(&Request::Mount { mount: req, key: key.as_ref().map(Secret::new) })? {
                println!("Mounted at {} ({})", m.mount_point, if m.read_only { "read-only" } else { "read-write" });
                for r in m.ro_reasons.iter().chain(&m.notes) {
                    println!("  {r}");
                }
            }
        }
        "unmount" => {
            call(&Request::Unmount { point: arg(0)? })?;
            println!("Unmounted.");
        }
        "automount" => {
            let write = take_flag(&mut args, "--rw");
            let (mode, target) = (args.first().cloned().ok_or(USAGE)?, args.get(1).cloned().ok_or(USAGE)?);
            let device = parse_target(&target);
            // A writable mount owns the image exclusively. Use its live identity.
            let live = match call(&Request::Scan)? {
                Response::Volumes(v) => v.into_iter().find(|v| v.target == device && v.error.is_none()),
                _ => None,
            };
            let uuid = match live {
                Some(v) if v.encrypted => return Err(crate::service::NO_AUTO_ENCRYPTED.into()),
                Some(v) if !v.uuid.is_empty() => v.uuid,
                _ if volumes::luks_header(&device).is_some() => return Err(crate::service::NO_AUTO_ENCRYPTED.into()),
                _ => open_for_reading(&target)?.info().uuid,
            };
            let mount = (mode == "on").then(|| MountRequest {
                target: device,
                mount_point: args.get(2).cloned().unwrap_or_default(),
                write,
                hide_dotfiles: true,
                codepage: 0,
                uid: None,
                gid: None,
            });
            call(&Request::SetAutomount { uuid, mount })?;
        }
        "sync" => {
            call(&Request::Sync)?;
        }
        "scrub" => {
            let point = arg(0)?;
            call(&Request::Scrub { point })?;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let Response::Scrub(s) = call(&Request::ScrubProgress)? else { break };
                if !s.running {
                    println!("Scanned {}, {} repaired, {} errors.", human(s.scanned_bytes), s.repaired, s.total_errors());
                    s.errors.iter().for_each(|e| println!("  {e}"));
                    break;
                }
            }
        }
        "snapshot" => {
            let read_only = take_flag(&mut args, "--read-only");
            call(&Request::Snapshot { point: args.first().cloned().ok_or(USAGE)?, name: args.get(1).cloned().ok_or(USAGE)?, read_only })?;
        }
        "subvolume" => match arg(0)?.as_str() {
            "create" => {
                call(&Request::CreateSubvolume { point: arg(1)?, name: arg(2)? })?;
            }
            "delete" => {
                call(&Request::DeleteSubvolume { point: arg(1)?, name: arg(2)? })?;
                println!("Deleted. The space is reclaimed the next time Linux mounts the volume read-write.");
            }
            "list" => {
                let point = arg(1)?;
                if let Response::Status { mounts, .. } = call(&Request::Status)? {
                    let m = mounts.iter().find(|m| m.mount_point.eq_ignore_ascii_case(&point));
                    for (name, read_only) in m.ok_or("nothing is mounted there")?.subvolumes.iter() {
                        println!("{name}{}", if *read_only { "  (read-only)" } else { "" });
                    }
                }
            }
            _ => return Err(USAGE.into()),
        },
        "service" => match arg(0)?.as_str() {
            "run" => crate::service::run()?,
            "debug" => crate::service::run_foreground()?,
            _ => return Err(USAGE.into()),
        },
        _ => return Err(format!("unknown command `{cmd}`\n\n{USAGE}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(parse_target("1:3"), Target::Partition { disk: 1, part: 3 });
        let here = std::env::current_dir().unwrap();
        assert_eq!(parse_target("disk.img"), Target::Image { path: here.join("disk.img"), partition: None });
        assert_eq!(parse_target("disk.img#2"), Target::Image { path: here.join("disk.img"), partition: Some(2) });
        assert_eq!(parse_target(r"C:\images\a.img"), Target::Image { path: r"C:\images\a.img".into(), partition: None });
    }
}

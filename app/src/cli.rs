//! The command line: everything the interface does, for scripts.
use crate::ipc::{self, Request, Response, Secret};
use crate::mounts::{MountRequest, MountStatus};
use crate::volumes::{self, Target, Volume};
use crate::human;
use crate::mounts::start_host;
use fscore::{resolve, FileKind, Filesystem, MountOpts};
pub use nixmount_image::export_inode;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use zeroize::Zeroizing;

const USAGE: &str = "\
NixMount: mount ext2/3/4 and Btrfs volumes on Windows.

Usage:
  nixmount                        Open the interface
  nixmount list                   List Linux volumes and what is mounted
  nixmount info <target>          Show a volume's details and write eligibility
  nixmount mount <target> [X:]    Mount through the service, read-only
      --rw                        Let you write to it. Needs Windows 11 24H2 or later
      --foreground                Mount in this process until Enter
      --show-dotfiles             Don't mark dotfiles hidden
  nixmount import <target> <local-file> </new/path> --rw --uuid <UUID>
                                  Create one new file on an offline volume
  nixmount unmount <X:>           Commit and detach, or cancel a mount under way
      --force                     Even if files are open there. Needs administrator rights
  nixmount automount on|off <target> [X:]   Mount whenever the volume is present
  nixmount sync                   Commit all mounted volumes now
  nixmount ls <target> [path]     List a directory without mounting
  nixmount export <target> <path> <dest>   Copy files out without mounting
  nixmount scrub <X:>             Verify checksums on a mounted volume
  nixmount subvolume list <X:>    List Btrfs subvolumes
  nixmount install                Install the program and service
  nixmount uninstall              Remove everything setup added
  nixmount service start          Start the installed service
  nixmount service run|debug      Run the service (debug: in this console)

A target is an image file (optionally file#partition) or disk:partition, e.g. 1:3.
A volume on several disks is 1:3+2:1, as in the list. Disks need administrator rights.
Encrypted (LUKS) volumes ask for their passphrase in a window, or take the first line of piped input.";

const HOST_HELP: &str = "\
On Windows 11 24H2 or later, volumes get a drive letter for the account that mounts them, which can be
writable. Automatic mounts and older Windows get a read-only view. Encrypted volumes don't get one, so
there they can only be browsed and exported. To write on older Windows, use NixMount 0.2.4.";

fn parse_target(s: &str) -> Target {
    let on_disk = |s: &str| s.split_once(':').and_then(|(d, p)| Some((d.parse().ok()?, p.parse().ok()?)));
    match s.split('+').map(on_disk).collect::<Option<Vec<(u32, u32)>>>().as_deref() {
        Some(&[(disk, part)]) => return Target::Partition { disk, part },
        Some(members) => return Target::Group { members: members.to_vec() },
        None => {}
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
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err("this program may not use the NixMount service".into()),
        Err(_) if crate::service::installed() => Err("the NixMount service isn't running: run `nixmount service start`".into()),
        Err(_) => Err("NixMount isn't installed: run `nixmount install`".into()),
    }
}

fn print_volume(v: &Volume) {
    println!("{:<16} {:<8} {:>10}  {}  ({})", v.target.name(), v.kind, human(v.size), v.name(), v.location);
}

/// A mount, as far as it matters for ending it.
fn print_mount(m: &MountStatus) {
    let what = volumes::unread(&m.target, "");
    let what = if let Target::Image { path, .. } = &m.target { path.display().to_string() } else { what.title };
    let state = if m.pending { "is still being opened as" } else { "is mounted at" };
    let whose = m.owner.as_ref().map_or_else(String::new, |o| format!(", for {o}"));
    println!("{what} {state} {}{whose}", m.mount_point);
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    let n = args.len();
    args.retain(|a| a != flag);
    args.len() != n
}

fn take_number(args: &mut Vec<String>, flag: &str) -> Result<Option<u32>, String> {
    let Some(i) = args.iter().position(|a| a == flag) else { return Ok(None) };
    let n = args.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| format!("{flag} requires a number"))?;
    args.drain(i..i + 2);
    Ok(Some(n))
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
    volumes::unlock(target, pass.as_bytes()).map(Some).map_err(volumes::reason)
}

fn open_for_reading(t: &str) -> Result<Arc<dyn Filesystem>, String> {
    let target = parse_target(t);
    let key = key_for(&target, t)?;
    volumes::open(&target, MountOpts::default(), key.as_ref()).map_err(|e| explain(&target, e))
}

/// The mount of the image that `target` is in, going by what the service tells this person.
fn mounted(target: &Target) -> Option<MountStatus> {
    let Target::Image { .. } = target else { return None };
    let Ok(Response::Status { mounts, .. }) = ipc::call(&Request::Status { seen: 0 }) else { return None };
    mounts.into_iter().find(|m| !m.pending && m.target.same_image(target))
}

/// Why `target` couldn't be opened. An image that is mounted is open to nobody else.
fn explain(target: &Target, e: fscore::FsError) -> String {
    let Some(m) = mounted(target) else { return volumes::reason(e) };
    in_use(&m, ipc::describe(target, &ipc::call).as_ref())
}

/// What to do about the mount `m`, which keeps the image from being opened. `wanted` is what was
/// asked for, as far as the service knows.
fn in_use(m: &MountStatus, wanted: Option<&Volume>) -> String {
    let (at, whose) = (&m.mount_point, m.owner.as_ref().map_or_else(String::new, |o| format!(" for {o}")));
    match wanted {
        Some(Volume { error: Some(e), .. }) => e.clone(),
        Some(v) if v.target != m.target => format!("another partition of the image is mounted at {at}{whose}. Unmount that first"),
        _ => format!("the image is mounted at {at}{whose}. Use {at}\\, or unmount it first"),
    }
}

/// What to ask the service so that `name` mounts automatically from now on, or no longer does.
/// If it is mounted, nobody else can open it, and what is in it comes from the service.
pub fn automount_request(
    on: bool,
    name: &str,
    mount_point: &str,
    write: bool,
    ask: &dyn Fn(&Request) -> std::io::Result<Response>,
) -> Result<Request, String> {
    let target = parse_target(name);
    let (target, uuid) = match ipc::describe(&target, ask) {
        Some(v) if v.encrypted => return Err(crate::service::NO_AUTO_ENCRYPTED.into()),
        Some(Volume { error: Some(e), .. }) => return Err(e),
        Some(v) => (v.target, v.uuid),
        None if volumes::luks_header(&target).is_some() => return Err(crate::service::NO_AUTO_ENCRYPTED.into()),
        None => (target, open_for_reading(name)?.info().uuid),
    };
    let mount = on.then(|| MountRequest {
        target,
        expected_uuid: Some(uuid.clone()),
        mount_point: mount_point.into(),
        write,
        hide_dotfiles: true,
        codepage: 0,
        uid: None,
        gid: None,
    });
    Ok(Request::SetAutomount { uuid, mount })
}

fn cmd_info(target: &str) -> Result<(), String> {
    let encryption = volumes::luks_header(&parse_target(target)).map(|h| format!("LUKS{}, {}", h.version, h.summary().join(", ")));
    let (i, mount) = match open_for_reading(target) {
        Ok(fs) => (fs.info(), None),
        Err(e) => {
            let known = ipc::describe(&parse_target(target), &ipc::call).filter(|v| v.error.is_none()).ok_or(e)?;
            if known.encrypted {
                println!("Encryption: LUKS");
            }
            (known.info(), Some(known.target))
        }
    };
    if let Some(e) = encryption {
        println!("Encryption: {e}");
    }
    println!("Type:       {}", i.fs_type);
    println!("Label:      {}", i.label);
    println!("UUID:       {}", i.uuid);
    println!("Size:       {} ({} free)", human(i.total_bytes), human(i.free_bytes));
    if i.block_size != 0 {
        println!("Block size: {}", i.block_size);
    }
    println!("Features:   {}", i.features.join(" "));
    match mount.map(|t| (mounted(&t), t)) {
        Some((Some(m), t)) if m.target == t => println!("Mounted:    at {}", m.mount_point),
        Some((Some(m), _)) => println!("Mounted:    another partition of the image, at {}", m.mount_point),
        Some((None, _)) => {}
        None if i.ro_reasons.is_empty() => println!("Writing:    available for explicit offline imports"),
        None => {}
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
    export_inode(fs, ino, dest)
}

fn foreground(req: MountRequest, key: Option<luks::Key>) -> Result<(), String> {
    let point = req.resolve_point(None, &[])?;
    let opts = MountOpts { write: req.write, cache_bytes: 0 };
    let fs = volumes::open(&req.target, opts, key.as_ref()).map_err(|e| e.to_string())?;
    let info = fs.info();
    let mount = start_host(&fs, &point, req.host_options())?;
    println!("Mounted {} at {} ({})", info.fs_type, point, if info.read_only { "read-only" } else { "read-write" });
    for r in info.ro_reasons.iter().chain(&info.notes) {
        println!("  {r}");
    }
    println!("Press Enter to unmount.");
    if !info.read_only {
        let keep = Arc::downgrade(&fs);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            let Some(f) = keep.upgrade() else { return };
            if let Err(e) = f.sync() { eprintln!("Commit failed: {e}"); return; }
        });
    }
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let detach = mount.stop();
    fs.unmount().map_err(|e| e.to_string())?;
    detach?;
    println!("Unmounted cleanly.");
    Ok(())
}

pub fn run(mut args: Vec<String>) -> Result<(), String> {
    let cmd = args.remove(0);
    let arg = |i: usize| args.get(i).cloned().ok_or_else(|| format!("missing argument\n\n{USAGE}"));
    match cmd.as_str() {
        "help" | "--help" | "-h" | "/?" => println!("{USAGE}\n{HOST_HELP}"),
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
        "service" if args.as_slice() == ["start"] && !crate::install::elevated() => {
            if !crate::install::relaunch_elevated("service start") {
                return Err("administrator rights are needed".into());
            }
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
            if let Ok(Response::Status { mounts, .. }) = ipc::call(&Request::Status { seen: 0 }) {
                mounts.iter().for_each(print_mount);
            }
        }
        "info" => cmd_info(&arg(0)?)?,
        "ls" => cmd_ls(&arg(0)?, args.get(1).map_or("/", String::as_str))?,
        "export" => {
            let fs = open_for_reading(&arg(0)?)?;
            let n = export_path(fs.as_ref(), &arg(1)?, &PathBuf::from(arg(2)?))?;
            println!("{}.", exported(n));
        }
        "import" => {
            let [name, source, dest, rw, flag, uuid] = args.as_slice() else { return Err(USAGE.into()) };
            if rw != "--rw" || flag != "--uuid" || uuid.is_empty() { return Err(USAGE.into()); }
            let target = parse_target(name);
            let key = key_for(&target, name)?;
            let mut input = std::fs::File::open(source).map_err(|e| e.to_string())?;
            let meta = input.metadata().map_err(|e| e.to_string())?;
            if !meta.is_file() { return Err("choose a regular file".into()); }
            crate::import::validate(dest).map_err(|e| e.to_string())?;
            let fs = volumes::open_to_write(&target, key.as_ref(), uuid).map_err(|e| explain(&target, e))?;
            let result = crate::import::copy_new(&*fs, &mut input, meta.len(), dest);
            fs.unmount().map_err(|e| format!("Commit failed. Check the volume before retrying. {e}"))?;
            result.map_err(|e| e.to_string())?;
            println!("Imported {} bytes", meta.len());
        }
        "mount" => {
            let fg = take_flag(&mut args, "--foreground");
            let write = take_flag(&mut args, "--rw");
            let show = take_flag(&mut args, "--show-dotfiles");
            let codepage = take_number(&mut args, "--codepage")?.unwrap_or(0);
            let uid = take_number(&mut args, "--uid")?;
            let gid = take_number(&mut args, "--gid")?;
            if args.len() > 2 || args.iter().any(|a| a.starts_with("--")) { return Err(USAGE.into()); }
            let name = args.first().cloned().ok_or(USAGE)?;
            let target = parse_target(&name);
            let req = MountRequest {
                target,
                expected_uuid: None,
                mount_point: args.get(1).cloned().unwrap_or_default(),
                write,
                hide_dotfiles: !show,
                codepage,
                uid,
                gid,
            };
            // The service knows whether this Windows can have a drive that is written to.
            if fg { req.check_host(false)?; }
            let encrypted = volumes::luks_header(&req.target).is_some();
            // Nobody should type a passphrase for nothing.
            if encrypted && (fg || !matches!(call(&Request::Status { seen: 0 })?, Response::Status { drives: true, .. })) {
                req.check_host(true)?;
            }
            let key = if encrypted { key_for(&req.target, &name)? } else { None };
            if fg {
                return foreground(req, key);
            }
            let what = |m: &crate::mounts::MountStatus| match (m.drive, m.read_only) {
                (true, true) => "a read-only drive",
                (true, false) => "a drive you can write to",
                (false, _) => "a read-only view",
            };
            if let Response::Mounted(m) = call(&Request::Mount { mount: req, key: key.as_ref().map(Secret::new) })? {
                println!("Mounted at {} as {}", m.mount_point, what(&m));
                for r in m.ro_reasons.iter().chain(&m.notes) {
                    println!("  {r}");
                }
            }
        }
        "unmount" => {
            let force = take_flag(&mut args, "--force");
            let point = args.first().cloned().ok_or(USAGE)?;
            if let Response::InUse(e) = call(&Request::Unmount { point, force })? {
                return Err(format!("{e}. With --force it is unmounted anyway, and programs lose what they haven't saved there"));
            }
            println!("Unmounted.");
        }
        "automount" => {
            let write = take_flag(&mut args, "--rw");
            if write && !crate::host::SUPPORTS_WRITES { return Err(HOST_HELP.into()); }
            if args.len() > 3 || args.iter().any(|a| a.starts_with("--")) { return Err(USAGE.into()); }
            let (mode, target) = (args.first().cloned().ok_or(USAGE)?, args.get(1).cloned().ok_or(USAGE)?);
            if !matches!(mode.as_str(), "on" | "off") { return Err(USAGE.into()); }
            let point = args.get(2).map_or("", String::as_str);
            let r = automount_request(mode == "on", &target, point, write, &ipc::call)?;
            let rule = if let Request::SetAutomount { mount: Some(m), .. } = &r { Some(m.target.clone()) } else { None };
            call(&r)?;
            if let Some(m) = rule.and_then(|t| mounted(&t).filter(|m| m.target != t)) {
                println!("Saved. An image can only have one partition mounted at a time, and {} has another one now.", m.mount_point);
            }
        }
        "sync" => {
            call(&Request::Sync)?;
        }
        "scrub" => {
            let point = arg(0)?;
            let Response::Scrub(started) = call(&Request::Scrub { point })? else {
                return Err("verification was not acknowledged, update the service".into());
            };
            loop {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let Response::Scrub(s) = call(&Request::ScrubProgress { job: started.job })? else { return Err("verification status unavailable".into()) };
                if s.job != started.job { return Err("verification job changed".into()); }
                if !s.running {
                    println!("Scanned {}, {} repaired, {} errors.", human(s.scanned_bytes), s.repaired, s.error_count);
                    s.errors.iter().for_each(|e| println!("  {e}"));
                    if s.error_count != 0 { return Err("verification failed".into()); }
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
                if let Response::Status { mounts, .. } = call(&Request::Status { seen: 0 })? {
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
            "start" => crate::service::start_installed()?,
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
    fn projected_mode_rejects_writes_before_opening_the_target() {
        if crate::host::SUPPORTS_WRITES { return; }
        for args in [
            vec!["mount", "1:3", "X:", "--rw", "--foreground"],
            vec!["mount", "absent.img", "X:", "--rw", "--foreground"],
            vec!["automount", "on", "absent.img", "X:", "--rw"],
        ] {
            let error = run(args.into_iter().map(String::from).collect()).unwrap_err();
            assert!(error.contains("read-only"), "{error}");
        }
    }

    #[test]
    fn a_mounted_image_says_where_it_is() {
        let mut m = MountStatus::pending(parse_target(r"C:\a.img"), "Z:".into());
        assert_eq!(in_use(&m, None), r"the image is mounted at Z:. Use Z:\, or unmount it first");
        m.owner = Some(r"PC\maya".into());
        let same = volumes::unread(&m.target, "ext4");
        assert_eq!(in_use(&m, Some(&same)), r"the image is mounted at Z: for PC\maya. Use Z:\, or unmount it first");
        let mut other = volumes::unread(&parse_target(r"C:\a.img#2"), "ext4");
        assert_eq!(in_use(&m, Some(&other)), r"another partition of the image is mounted at Z: for PC\maya. Unmount that first");
        other.error = Some("no ext or btrfs filesystem found".into());
        assert_eq!(in_use(&m, Some(&other)), "no ext or btrfs filesystem found");
    }

    #[test]
    fn targets() {
        assert_eq!(parse_target("1:3"), Target::Partition { disk: 1, part: 3 });
        assert_eq!(parse_target("1:3+2:1"), Target::Group { members: vec![(1, 3), (2, 1)] });
        for target in ["1:3", "1:3+2:1"] {
            assert_eq!(parse_target(target).name(), target);
        }
        let here = std::env::current_dir().unwrap();
        assert_eq!(parse_target("1+2.img"), Target::Image { path: here.join("1+2.img"), partition: None });
        assert_eq!(parse_target("disk.img"), Target::Image { path: here.join("disk.img"), partition: None });
        assert_eq!(parse_target("disk.img#2"), Target::Image { path: here.join("disk.img"), partition: Some(2) });
        assert_eq!(parse_target(r"C:\images\a.img"), Target::Image { path: r"C:\images\a.img".into(), partition: None });
    }
}

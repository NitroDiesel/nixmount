//! The native package uses Windows components only.
use crate::{config, service, wide};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::ptr::{null, null_mut};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::Registry::*;
#[cfg(test)]
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_ProgramFilesX64, SHGetKnownFolderPath, ShellExecuteExW, ShellLink,
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NixMount";

/// True when this process holds a full administrator token.
pub fn elevated() -> bool {
    let mut tok = null_mut();
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut n = 0;
    // SAFETY: out-pointers are valid; the token is closed below.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let ok = GetTokenInformation(tok, TokenElevation, (&raw mut e).cast(), 4, &mut n);
        CloseHandle(tok);
        ok != 0 && e.TokenIsElevated != 0
    }
}

/// The last argument of a command that has no console to say what went wrong on.
pub const WINDOWED: &str = "--windowed";

/// Starts this program again through UAC, to open its window or, given a command, to run that.
/// Returns false if the user declined.
pub fn relaunch_elevated(command: &str) -> bool {
    // SAFETY: an open process handle, closed once.
    start_elevated(command).is_some_and(|p| unsafe { CloseHandle(p) } != 0)
}

/// Runs a command of this program through UAC and waits for it. None if the user declined,
/// and otherwise whether it worked. If not, it has said why in a window of its own.
pub fn run_elevated(command: &str) -> Option<bool> {
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    let process = start_elevated(command)?;
    let mut code = 1;
    // SAFETY: an open process handle, closed once.
    unsafe {
        WaitForSingleObject(process, INFINITE);
        GetExitCodeProcess(process, &mut code);
        CloseHandle(process);
    }
    Some(code == 0)
}

fn start_elevated(command: &str) -> Option<HANDLE> {
    let exe = std::env::current_exe().ok()?;
    let args = if command.is_empty() { String::new() } else { format!("{command} {WINDOWED}") };
    let (verb, path, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&args));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: path.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: strings are NUL-terminated and outlive the call.
    (unsafe { ShellExecuteExW(&mut info) } != 0 && !info.hProcess.is_null()).then_some(info.hProcess)
}

/// One of Windows' own folders, asked of Windows: anyone can set environment variables for
/// their account, and an elevated program started from it inherits them.
pub fn known_folder(id: &GUID, otherwise: &str) -> PathBuf {
    let mut text = null_mut();
    // SAFETY: `text` receives a NUL-terminated string to be freed whether or not this worked.
    unsafe {
        let ok = SHGetKnownFolderPath(id, 0, null_mut(), &mut text) >= 0 && !text.is_null();
        let path = ok.then(|| {
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, len)).into()
        });
        CoTaskMemFree(text.cast());
        path.unwrap_or_else(|| otherwise.into())
    }
}

/// Where the program is installed. Only administrators can create anything there.
pub fn program_dir() -> PathBuf {
    known_folder(&FOLDERID_ProgramFilesX64, r"C:\Program Files").join("NixMount")
}

/// Windows' own system folder, asked of Windows: tools run elevated must not come from a
/// path that an environment variable could redirect.
#[cfg(test)]
fn system_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is sized by the length passed.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    String::from_utf16_lossy(&buf[..n.min(buf.len())]).into()
}

fn start_menu_link() -> PathBuf {
    known_folder(&FOLDERID_CommonPrograms, r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs").join("NixMount.lnk")
}

fn set_string(key: HKEY, name: &str, value: &str) {
    let (n, v) = (wide(name), wide(value));
    // SAFETY: both strings are NUL-terminated and sized in bytes.
    unsafe { RegSetValueExW(key, n.as_ptr(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) };
}

fn set_number(key: HKEY, name: &str, value: u32) {
    let n = wide(name);
    // SAFETY: the value is one DWORD.
    unsafe { RegSetValueExW(key, n.as_ptr(), 0, REG_DWORD, (&raw const value).cast(), 4) };
}

/// Lists NixMount in Settings, under installed apps.
fn register_uninstaller(exe: &Path, dir: &Path) -> Result<(), String> {
    let path = wide(UNINSTALL_KEY);
    let mut key = null_mut();
    // SAFETY: `path` is NUL-terminated and `key` receives the handle closed below.
    let rc = unsafe {
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, null(), 0, KEY_SET_VALUE, null(), &mut key, null_mut())
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("could not register the uninstaller ({rc})"));
    }
    let size = std::fs::metadata(exe).map_or(0, |m| m.len() / 1024) as u32;
    set_string(key, "DisplayName", "NixMount");
    set_string(key, "DisplayVersion", env!("CARGO_PKG_VERSION"));
    set_string(key, "Publisher", "NixMount contributors");
    set_string(key, "DisplayIcon", &exe.display().to_string());
    set_string(key, "InstallLocation", &dir.display().to_string());
    set_string(key, "UninstallString", &format!("\"{}\" uninstall", exe.display()));
    set_number(key, "NoModify", 1);
    set_number(key, "NoRepair", 1);
    set_number(key, "EstimatedSize", size);
    // SAFETY: `key` was opened above.
    unsafe { RegCloseKey(key) };
    Ok(())
}

/// The start of every COM object's table of functions. Functions that aren't called are kept
/// only as the space they take up.
#[repr(C)]
struct Unknown {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    _add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

/// IShellLinkW, up to the last function used.
#[repr(C)]
struct ShellLinkW {
    base: Unknown,
    _get_path_to_get_description: [usize; 4],
    set_description: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT,
    _get_working_directory_to_resolve: [usize; 12],
    set_path: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT,
}

/// IPersistFile, up to the last function used.
#[repr(C)]
struct PersistFile {
    base: Unknown,
    _get_class_id_to_load: [usize; 3],
    save: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT,
}

const IID_SHELL_LINK: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
const IID_PERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);

/// Writes a shortcut to `exe` at `link`.
fn create_shortcut(exe: &Path, link: &Path) -> Result<(), String> {
    let check = |r: HRESULT| if r < 0 { Err(format!("could not create the shortcut ({r:#010x})")) } else { Ok(()) };
    let (exe, link) = (wide(&exe.to_string_lossy()), wide(&link.to_string_lossy()));
    let description = wide("Mount Linux volumes");
    // SAFETY: the tables match the interfaces asked for, an object is used only once its
    // creation succeeded and released once, strings are NUL-terminated, and COM is closed only
    // if this opened it, after everything that came from it is gone.
    unsafe {
        let ours = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) >= 0;
        let mut shell = null_mut();
        let mut done = check(CoCreateInstance(&ShellLink, null_mut(), CLSCTX_INPROC_SERVER, &IID_SHELL_LINK, &mut shell));
        if done.is_ok() {
            let calls = *shell.cast::<*const ShellLinkW>();
            let mut file = null_mut();
            done = check(((*calls).set_path)(shell, exe.as_ptr()))
                .and_then(|()| check(((*calls).set_description)(shell, description.as_ptr())))
                .and_then(|()| check(((*calls).base.query_interface)(shell, &IID_PERSIST_FILE, &mut file)));
            if done.is_ok() {
                let calls = *file.cast::<*const PersistFile>();
                done = check(((*calls).save)(file, link.as_ptr(), 1));
                ((*calls).base.release)(file);
            }
            ((*calls).base.release)(shell);
        }
        if ours {
            CoUninitialize();
        }
        done
    }
}

/// Whether two paths lead to the same file. Windows ignores case, and comparing text doesn't.
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Installs or upgrades everything. Safe to run again: each step keeps what is already right.
pub fn install() -> Result<(), String> {
    let dir = program_dir();
    let dest = dir.join("nixmount.exe");
    let this = std::env::current_exe().map_err(|e| e.to_string())?;
    // An upgrade has to stop the running copy. Its mounts close cleanly on the way, and if it
    // won't stop, nothing of it is touched.
    service::stop()?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let placed = config::prepare().and_then(|()| if same_file(&this, &dest) { Ok(()) } else { replace_program(&this, &dest, &service::stop) });
    if let Err(e) = placed {
        // Whatever is installed is better running than not.
        let _ = service::register(&dest);
        return Err(e);
    }
    service::register(&dest)?;
    // A missing shortcut isn't worth failing setup over.
    let _ = create_shortcut(&dest, &start_menu_link());
    register_uninstaller(&dest, &dir)
}

/// Copies the program into place. It is written beside the old one first, so a copy that fails
/// partway leaves the old one whole. A virus scanner can hold a new or a just-closed program
/// for a moment, so putting it in place is tried for a while.
///
/// Windows restarts a service that crashed up to 30 seconds later, and that can come in the
/// middle of this. So `stop`, which makes sure that the old one isn't running, comes before each
/// try. Such a restart only comes once.
fn replace_program(from: &Path, to: &Path, stop: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    let fresh = to.with_extension("new");
    let mut stopped = Ok(());
    let placed = std::fs::copy(from, &fresh).and_then(|_| patiently(|| {
        stopped = stop();
        // There is no use in going on without that, and stopping has been patient itself.
        if stopped.is_err() { Ok(()) } else { std::fs::rename(&fresh, to) }
    }));
    let placed = placed.map_err(|e| format!("could not copy to {}: {e}. If a NixMount window is open, close it and try again", to.display()));
    let done = stopped.and(placed);
    if done.is_err() {
        let _ = std::fs::remove_file(&fresh);
    }
    done
}

/// Repeats something a file still in use makes fail, for up to 10 seconds.
fn patiently(mut f: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    for _ in 0..50 {
        if f().is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    f()
}

/// Removes everything that installing and using NixMount left on this PC.
pub fn uninstall() -> Result<(), String> {
    let dir = program_dir();
    crate::drive::clear_for_removal();
    service::unregister()?;
    crate::drive::release_ports();
    config::remove();
    let _ = std::fs::remove_file(start_menu_link());
    // Last, so that an uninstall that failed before this can be run again from Settings.
    let key = wide(UNINSTALL_KEY);
    // SAFETY: `key` is NUL-terminated.
    unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, key.as_ptr()) };
    remove_program(&dir)
}

/// Deletes the program folder. Windows won't delete a program that is running, which the
/// installed copy is when it uninstalls itself, but it will rename one. So that moves out of
/// the folder, and Windows deletes it at the next restart.
fn remove_program(dir: &Path) -> Result<(), String> {
    let exe = dir.join("nixmount.exe");
    let running = std::env::current_exe().is_ok_and(|this| same_file(&this, &exe));
    let gone = !exe.exists() || (!running && patiently(|| std::fs::remove_file(&exe)).is_ok());
    let aside = if gone { None } else { Some(set_aside(&exe)?) };
    let _ = std::fs::remove_dir(dir);
    let Some(aside) = aside else { return Ok(()) };
    let path = wide(&aside.to_string_lossy());
    // SAFETY: `path` is NUL-terminated, and no destination means delete.
    if unsafe { MoveFileExW(path.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!("NixMount is removed, except for {}, which you can delete: {e}", aside.display()));
    }
    Ok(())
}

/// Moves a program that is running out of its folder, to beside it. That is `Program Files`,
/// where nobody but an administrator can touch it. The name is new each time, so that
/// installing again before the restart doesn't lose the new copy to it.
fn set_aside(exe: &Path) -> Result<PathBuf, String> {
    let beside = exe.parent().and_then(Path::parent).ok_or("the program is in no folder")?;
    let aside = beside.join(format!("NixMount-removed-{}.exe", std::process::id()));
    patiently(|| std::fs::rename(exe, &aside)).map_err(|e| format!("could not remove {}: {e}", exe.display()))?;
    Ok(aside)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nixmount-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn folders_come_from_windows() {
        // Nothing on a normal system redirects these, so both ways of asking agree.
        assert_eq!(program_dir(), PathBuf::from(std::env::var_os("ProgramW6432").unwrap()).join("NixMount"));
        assert!(start_menu_link().ends_with(r"Start Menu\Programs\NixMount.lnk"));
        assert!(start_menu_link().parent().unwrap().is_dir());
        assert_eq!(known_folder(&GUID::from_u128(1), r"C:\fallback"), PathBuf::from(r"C:\fallback"));
    }

    #[test]
    fn a_shortcut_points_at_the_program() {
        let d = scratch("shortcut");
        let (exe, link) = (std::env::current_exe().unwrap(), d.join("NixMount.lnk"));
        create_shortcut(&exe, &link).unwrap();
        let body = std::fs::read(&link).unwrap();
        // A shell link's header: its size, then the class it belongs to.
        assert_eq!(body[..8], [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]);
        let holds = |s: &str| {
            let utf16: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            body.windows(utf16.len()).any(|w| w == utf16)
        };
        assert!(holds(&exe.file_name().unwrap().to_string_lossy()) && holds("Mount Linux volumes"));
        assert!(create_shortcut(&exe, &d.join("missing").join("NixMount.lnk")).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_program_is_replaced_whole_or_not_at_all() {
        let d = scratch("replace");
        let (new, to) = (d.join("download.exe"), d.join("nixmount.exe"));
        std::fs::write(&to, "old").unwrap();
        let stop = || Ok(());
        assert!(replace_program(&new, &to, &stop).is_err());
        assert_eq!(std::fs::read(&to).unwrap(), b"old");
        std::fs::write(&new, "new").unwrap();
        // One that won't stop keeps its program.
        assert_eq!(replace_program(&new, &to, &|| Err("busy".into())), Err("busy".into()));
        assert!(std::fs::read(&to).unwrap() == b"old" && !d.join("nixmount.new").exists());
        replace_program(&new, &to, &stop).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        assert!(!d.join("nixmount.new").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Windows starts a service that crashed again some time later, also while its program is being
    /// replaced.
    #[test]
    fn a_service_that_comes_back_during_an_upgrade_is_stopped_again() {
        let d = scratch("comeback");
        let (new, to) = (d.join("download.exe"), d.join("nixmount.exe"));
        std::fs::copy(system_dir().join("PING.EXE"), &to).unwrap();
        std::fs::write(&new, "new").unwrap();
        // It was down when the upgrade looked, and is running when the program is replaced.
        let service = std::cell::RefCell::new(None);
        let looks = std::cell::Cell::new(0);
        let stop = || {
            looks.set(looks.get() + 1);
            if looks.get() == 1 {
                let quiet = std::process::Stdio::null();
                *service.borrow_mut() = Some(Command::new(&to).args(["-n", "60", "127.0.0.1"]).stdout(quiet).spawn().unwrap());
            } else if let Some(mut running) = service.borrow_mut().take() {
                running.kill().unwrap();
                running.wait().unwrap();
            }
            Ok(())
        };
        replace_program(&new, &to, &stop).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        assert!(looks.get() > 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What the installed copy relies on to uninstall itself.
    #[test]
    fn a_running_program_can_leave_its_folder() {
        let d = scratch("aside");
        let dir = d.join("NixMount");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("nixmount.exe");
        std::fs::copy(system_dir().join("PING.EXE"), &exe).unwrap();
        let mut running = Command::new(&exe).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let deleted = std::fs::remove_file(&exe);
        let aside = set_aside(&exe);
        let emptied = std::fs::remove_dir(&dir);
        running.kill().unwrap();
        running.wait().unwrap();
        assert!(deleted.is_err(), "Windows deleted a running program");
        assert!(aside.unwrap().exists());
        emptied.unwrap();
        let _ = patiently(|| std::fs::remove_dir_all(&d));
    }
}

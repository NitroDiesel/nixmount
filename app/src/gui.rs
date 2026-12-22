//! The interface: a sidebar of volumes and a detail pane. Everything is painted from
//! state on demand; nothing animates, so an idle window uses no CPU at all.
use crate::access::{Access, Element, Role};
use crate::canvas::{rgb, Canvas, Color, Font, Rect};
use crate::cli;
use crate::ipc::{self, Request, Response, ScrubState, Secret};
use crate::mounts::{DriverState, MountRequest, MountStatus, Notice};
use crate::volumes::{self, Target, Volume};
use crate::{human, images, install, service, wide};
use fscore::{DirEntry, FileKind, Filesystem, Ino, MountOpts};
use std::os::windows::ffi::OsStringExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_WORKER: u32 = WM_APP + 1;
/// Enter in the passphrase field.
const WM_UNLOCK: u32 = WM_APP + 2;
const ID_PASS: usize = 100;
const TIMER_STATUS: usize = 1;
const TIMER_POLL: usize = 2;
const WM_MOUSELEAVE: u32 = 0x02A3;

/// The most rows a folder listing shows. Exporting the folder is not limited by it.
const MAX_ROWS: usize = 50_000;
/// How many file sizes a listing delivers at a time.
const SIZE_BATCH: usize = 128;

/// What to say when a worker dies without an answer.
const CRASHED: &str = "NixMount hit an internal error";
/// The kind of a volume that nobody has looked into yet.
const UNREAD: &str = "not read yet";
const WRONG_ANSWER: &str = "the installed service is a different version, so install NixMount again";

/// Held while a key is worked out, so that happens one at a time: each can need gigabytes of
/// memory, and an attempt given up on still runs to its end.
static DERIVING: Mutex<()> = Mutex::new(());

const I_DISK: &str = "\u{EDA2}";
const I_USB: &str = "\u{E88E}";
const I_IMAGE: &str = "\u{E7C3}";
const I_ADD: &str = "\u{E710}";
const I_REFRESH: &str = "\u{E72C}";
const I_FOLDER: &str = "\u{E8B7}";
const I_FILE: &str = "\u{E7C3}";
const I_LINK: &str = "\u{E71B}";
const I_BACK: &str = "\u{E72B}";
const I_WARN: &str = "\u{E7BA}";
const I_CLOSE: &str = "\u{E711}";
const I_INFO: &str = "\u{E946}";
const I_CHEVRON: &str = "\u{E70D}";
const I_LOCK: &str = "\u{E72E}";
const I_SHIELD: &str = "\u{E83D}";

struct Theme {
    bg: Color,
    side: Color,
    card: Color,
    line: Color,
    text: Color,
    muted: Color,
    accent: Color,
    on_accent: Color,
    hover: Color,
    selected: Color,
    ok: Color,
    warn: Color,
    bad: Color,
    track: Color,
}

const DARK: Theme = Theme {
    bg: rgb(0x16181D),
    side: rgb(0x1B1E24),
    card: rgb(0x21252C),
    line: rgb(0x31363F),
    text: rgb(0xE8EAED),
    muted: rgb(0xA0A8B3),
    accent: rgb(0x5B9BFF),
    on_accent: rgb(0x0B1220),
    hover: rgb(0x2A2F38),
    selected: rgb(0x2C3A52),
    ok: rgb(0x4CC38A),
    warn: rgb(0xE0A93B),
    bad: rgb(0xF0716B),
    track: rgb(0x31363F),
};

const LIGHT: Theme = Theme {
    bg: rgb(0xF5F6F8),
    side: rgb(0xEBEDF1),
    card: rgb(0xFFFFFF),
    line: rgb(0xD9DDE3),
    text: rgb(0x1C1F26),
    muted: rgb(0x5B6573),
    accent: rgb(0x2257C9),
    on_accent: rgb(0xFFFFFF),
    hover: rgb(0xDFE2E8),
    selected: rgb(0xD5E2F8),
    ok: rgb(0x14804A),
    warn: rgb(0x96660C),
    bad: rgb(0xC62B2B),
    track: rgb(0xE3E6EB),
};

#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    Select(usize),
    AddImage,
    Refresh,
    Mount,
    Unmount,
    OpenFolder,
    PickLetter,
    ToggleWrite,
    ToggleAuto,
    Scrub,
    Snapshot,
    DeleteSubvolume(String),
    Browse,
    CloseBrowser,
    BrowseUp,
    BrowseRow(usize),
    Export,
    Install,
    StartService,
    /// Open this window again with administrator rights.
    Elevate,
    WindowsFeatures,
    Dismiss,
    FocusPass,
    Unlock,
    CancelUnlock,
    /// Give up on a mount that is still being opened.
    CancelMount,
    Lock,
}

struct Region {
    rect: Rect,
    act: Act,
}

#[derive(Clone, PartialEq, Debug)]
enum Service {
    Unknown,
    Missing,
    /// Installed but not running, so nothing is mounted.
    Stopped,
    Ready,
    /// It is there but didn't answer properly, so what is mounted isn't known for sure.
    Failing(String),
}

type Caller = dyn Fn(&Request) -> std::io::Result<Response> + Send + Sync;

/// Everything the window asks of the world outside it. A window with no screen behind it gets
/// stand-ins, so drawing or testing one can't touch a real service or disk.
#[derive(Clone)]
struct Host {
    call: Arc<Caller>,
    scan_disks: fn() -> Vec<Volume>,
    /// The images this person added, and how to add one.
    images: fn() -> Vec<PathBuf>,
    remember: fn(&Path) -> Result<(), String>,
    installed: fn() -> bool,
    /// Without administrator rights there are no disks and no projections, only images.
    elevated: bool,
    /// Asks the user to go ahead with something that can do harm.
    ask: fn(HWND, &str, &str) -> bool,
}

impl Host {
    fn real() -> Host {
        Host {
            call: Arc::new(ipc::call),
            scan_disks: volumes::scan_disks,
            images: images::load,
            remember: images::add,
            installed: service::installed,
            elevated: install::elevated(),
            ask: message_box,
        }
    }

    fn none() -> Host {
        Host {
            call: Arc::new(|_| Err(std::io::ErrorKind::NotConnected.into())),
            scan_disks: Vec::new,
            images: Vec::new,
            remember: |_| Ok(()),
            installed: || false,
            elevated: true,
            ask: |_, _, _| false,
        }
    }
}

fn message_box(owner: HWND, title: &str, text: &str) -> bool {
    let (t, b) = (wide(title), wide(text));
    // SAFETY: strings are NUL-terminated.
    let r = unsafe { MessageBoxW(owner, b.as_ptr(), t.as_ptr(), MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) };
    r == IDOK
}

/// Says what went wrong with a command that has no console to say it on.
pub fn report(text: &str) {
    let (t, b) = (wide("NixMount"), wide(&sentence(text)));
    // SAFETY: strings are NUL-terminated.
    unsafe { MessageBoxW(null_mut(), b.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR) };
}

/// A read-only file browser that needs neither a drive letter nor the service.
///
/// It moves by inode and keeps names as the bytes on the disk. What is painted is only a
/// rendering of them, so a name that isn't text opens and exports like any other.
struct Browser {
    fs: Option<Arc<dyn Filesystem>>,
    target: Target,
    uuid: String,
    /// The folders entered from the root down, by name and inode.
    path: Vec<(Vec<u8>, Ino)>,
    rows: Vec<Row>,
    /// The folder is still being read, so no rows doesn't mean it is empty.
    loading: bool,
    /// Why `rows` may not be everything in the folder.
    problem: Option<String>,
    scroll: i32,
    selected: Option<usize>,
}

impl Browser {
    fn new(fs: Option<Arc<dyn Filesystem>>, v: &Volume) -> Browser {
        Browser {
            fs,
            target: v.target.clone(),
            uuid: v.uuid.clone(),
            path: vec![],
            rows: vec![],
            loading: false,
            problem: None,
            scroll: 0,
            selected: None,
        }
    }
}

/// What an export copies: the volume it is on, its inode and its name there.
type Source = (Arc<dyn Filesystem>, Ino, Vec<u8>);

struct Row {
    name: Vec<u8>,
    ino: Ino,
    kind: FileKind,
    size: Size,
}

/// A file's size arrives after its name, because it takes another read for each file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Size {
    Pending,
    Known(u64),
    Unreadable,
}

/// A name from a volume as text that can be painted. Bytes that aren't text, and characters
/// that are invisible or reorder what surrounds them, show as their codes, so two different
/// names never look the same because of them.
fn shown(name: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(name.len());
    for chunk in name.utf8_chunks() {
        for c in chunk.valid().chars() {
            let hidden = matches!(c, '\u{FFFD}' | '\u{FEFF}' | '\u{61C}' | '\u{200B}' | '\u{200E}' | '\u{200F}'
                | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}');
            if c.is_control() || hidden {
                let _ = write!(out, "\u{FFFD}[U+{:04X}]", c as u32);
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\u{FFFD}[{b:02X}]");
        }
    }
    out
}

/// The verification pass this window started. It belongs to one mount of one volume, and is
/// only ever shown for that.
struct Watch {
    target: Target,
    /// What the volume was called, for when another one is selected.
    name: String,
    point: String,
    state: ScrubState,
    /// Why the outcome will never be known, if contact with the pass was lost.
    lost: Option<String>,
}

impl Watch {
    fn running(&self) -> bool {
        self.lost.is_none() && self.state.running
    }

    fn on(&self, m: &MountStatus) -> bool {
        m.target == self.target && m.mount_point.eq_ignore_ascii_case(&self.point)
    }
}

enum Msg {
    Status { mounts: Vec<MountStatus>, autos: Vec<String>, host_available: bool, driver: DriverState, notices: Vec<Notice> },
    NoService { installed: bool },
    /// The service exists but its status couldn't be read.
    StatusFailed(String),
    Volumes(Vec<Volume>),
    /// An image, and what went wrong remembering it.
    Added { volume: Box<Volume>, warning: Option<String> },
    Done { note: Option<String> },
    /// A mount that was being opened is being given up, or why not.
    Cancelled(Option<String>),
    /// The user unmounted what was at `point`.
    /// `volume` was written to, so it is read again before this arrives.
    Unmounted { point: String, note: String, volume: Option<Box<Volume>> },
    /// Files are open there, which an administrator can ignore. `done` is for when it is unmounted.
    InUse { what: String, error: String, done: Box<Msg> },
    /// The automatic mount of `volume` was saved with these options.
    AutoSaved { volume: Box<Volume>, choice: Choice },
    Failed(String),
    ScrubStarted(Box<Watch>),
    /// What the service said when asked how pass `job` is doing.
    Scrub { job: u64, result: Result<ScrubState, String> },
    /// The outcome of browse step `job`: opening the volume, reading a folder, then the sizes
    /// of its files from row `from` on.
    Opened { job: u64, result: Result<Box<Browser>, String> },
    Listed { job: u64, rows: Vec<Row>, problem: Option<String> },
    Sizes { job: u64, from: usize, sizes: Vec<Size> },
    ListLost { job: u64 },
    /// Somebody pressed this through a screen reader, or another program that works the window.
    Press(Act),
    /// The outcome of unlock attempt `job`.
    Unlocked { job: u64, result: Unlock },
}

/// An unlocked volume's key and what the volume holds, or why it stayed locked.
type Unlock = Result<(luks::Key, Box<Volume>), String>;

/// An encrypted volume unlocked in this window. The key goes when it is locked again or the
/// window closes, and is wiped as it goes.
struct Unlocked {
    key: luks::Key,
    locked: Volume,
    open: Volume,
}

/// Options the user has chosen for each volume, by list position.
#[derive(Clone, Debug, Default, PartialEq)]
struct Choice {
    letter: Option<char>,
    write: bool,
    /// The volume's automatic mount is known to use these options. One saved before this
    /// window opened has options the service doesn't tell.
    saved: bool,
}

struct App {
    hwnd: HWND,
    host: Host,
    canvas: Canvas,
    dark: bool,
    volumes: Vec<Volume>,
    mounts: Vec<MountStatus>,
    /// Those that are still being opened.
    pending: Vec<MountStatus>,
    autos: Vec<String>,
    choices: Vec<Choice>,
    /// Whether what gives volumes their drive letters is there to be used.
    host_available: bool,
    /// Drive letters are projections and not real drives: Windows shows what is on the volume
    /// and keeps a copy of every file opened on this PC's disk. Nothing done there reaches the
    /// volume, and encrypted volumes don't get a letter. A host that can write ends all of this.
    /// Images that the driver serves are an exception, see [`App::projects`].
    projected: bool,
    driver: DriverState,
    /// The last notice about a lost drive that was shown.
    seen: u64,
    service: Service,
    selected: usize,
    regions: Vec<Region>,
    /// What is shown but can't be used now.
    out_of_reach: Vec<Region>,
    /// The window for screen readers, once one asked.
    access: Option<Access>,
    hover: Option<Act>,
    /// What the keyboard is on. An action and not a position, because positions shift when
    /// something arrives in the background.
    focus: Option<Act>,
    busy: Option<String>,
    banner: Option<(bool, String)>,
    browser: Option<Browser>,
    /// The volume whose files are being opened, and the number of the browse step whose result
    /// is wanted. Going elsewhere moves the number on, which also stops the step.
    opening: Option<Target>,
    browse_job: Arc<AtomicU64>,
    scrub: Option<Watch>,
    /// A question is on its way to the service. One at a time: a service that is slow to
    /// answer must not gather a queue of them.
    asking_scrub: bool,
    asking_status: bool,
    /// Something changed after the question was asked, so its answer is already old.
    ask_again: bool,
    scanned: bool,
    side_scroll: usize,
    side_max: usize,
    detail_scroll: i32,
    detail_max: i32,
    unlocked: Vec<Unlocked>,
    /// The volume being unlocked, and the number of the attempt whose result is wanted.
    /// Cancelling moves the number on: an attempt left behind finishes in the background, or
    /// never starts, and a key it finds is wiped unused.
    unlocking: Option<Target>,
    unlock_job: Arc<AtomicU64>,
    unlock_began: Option<Instant>,
    /// The native passphrase field, where it should be this frame, and where it is.
    pass: HWND,
    pass_rect: Option<Rect>,
    pass_at: Option<Rect>,
    pass_brush: Option<(Color, HBRUSH)>,
    /// Put the cursor in the passphrase field once it is shown.
    focus_pass: bool,
    #[cfg(test)]
    inbox: (std::sync::mpsc::Sender<Msg>, std::sync::mpsc::Receiver<Msg>),
}

/// The window as workers see it: by number, because a raw `HWND` can't cross threads.
#[derive(Clone)]
struct Wnd {
    hwnd: usize,
    /// Where messages to a window that doesn't exist go, so tests can wait for them.
    #[cfg(test)]
    inbox: std::sync::mpsc::Sender<Msg>,
}

impl Wnd {
    fn post(&self, m: Msg) {
        // Posting to no window reaches this thread's own queue, where nobody would free it.
        if self.hwnd == 0 {
            #[cfg(test)]
            let _ = self.inbox.send(m);
            return;
        }
        let p = Box::into_raw(Box::new(m));
        // SAFETY: on success the window procedure takes ownership of `p`.
        let ok = unsafe { PostMessageW(self.hwnd as HWND, WM_WORKER, 0, p as LPARAM) };
        if ok == 0 {
            // SAFETY: the message was not delivered, so `p` is still owned here.
            drop(unsafe { Box::from_raw(p) });
        }
    }

    /// Runs `f` off the UI thread and posts what it returns, or `lost` if it panics: a
    /// window left waiting for an answer that never comes could only be closed.
    fn work(self, lost: Msg, f: impl FnOnce(&Wnd) -> Option<Msg> + Send + 'static) {
        std::thread::spawn(move || {
            if let Some(m) = catch_unwind(AssertUnwindSafe(|| f(&self))).unwrap_or(Some(lost)) {
                self.post(m);
            }
        });
    }
}

/// GDI wants colours as 0x00BBGGRR.
fn colorref(c: Color) -> u32 {
    (c & 0xFF) << 16 | (c & 0xFF00) | (c >> 16) & 0xFF
}

/// An engine message as a sentence for a banner.
fn sentence(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

fn system_dark() -> bool {
    let (key, val) = (wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"), wide("AppsUseLightTheme"));
    let (mut v, mut n) = (1u32, 4u32);
    // SAFETY: strings are NUL-terminated and the output is one DWORD.
    let rc = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), val.as_ptr(), RRF_RT_REG_DWORD, null_mut(), (&raw mut v).cast(), &mut n)
    };
    rc == 0 && v == 0
}

/// A path from a Windows dialog, exactly as given, up to its NUL.
fn from_buf(buf: &[u16]) -> PathBuf {
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    std::ffi::OsString::from_wide(&buf[..n]).into()
}

/// Windows' own system folder, asked of Windows and not of the environment.
fn system_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is sized by the length passed.
    unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    from_buf(&buf)
}

/// What the dialog before a writable mount says. `auto` is for one that will happen
/// unattended.
fn write_warning(v: &Volume, auto: bool) -> (String, String) {
    let name = v.name();
    let (title, what, every) = if auto {
        let what = "Windows will mount this volume with write access whenever it is present, without asking again.";
        (format!("Always allow writing to {name}?"), what, " every time")
    } else {
        (format!("Allow writing to {name}?"), "Changes go straight to the volume.", "")
    };
    let text = format!(
        "{what}\n\nIf {}, or the volume is in use anywhere else, writing can destroy data. Shut Linux down fully \
         first{every}, and keep a backup of anything you can't lose.",
        if is_image(v) { "a virtual machine using this image is running or suspended" } else { "Linux is hibernated or asleep" }
    );
    (title, text)
}

/// What the dialog before a snapshot says: what it covers, and what it leaves out.
fn snapshot_scope(name: &str, m: &MountStatus) -> (String, String) {
    const LISTED: usize = 8;
    let mut inside: Vec<String> = m.subvolumes.iter().take(LISTED).map(|s| shown(s.0.as_bytes())).collect();
    if m.subvolumes.len() > LISTED {
        inside.push(format!("and {} more", m.subvolumes.len() - LISTED));
    }
    let left_out = if inside.is_empty() {
        "Any subvolumes inside it are separate and won't be included.".to_string()
    } else {
        format!("Subvolumes inside it are separate and won't be included, at any depth:\n{}", inside.join("\n"))
    };
    let text = format!(
        "This makes a read-only snapshot of the top of {name}, which is what {} shows.\n\n{left_out}\n\n\
         A snapshot stays on the same disk, so it isn't a backup.",
        m.mount_point
    );
    ("Create a snapshot?".into(), text)
}

/// How a verification pass on a volume of type `kind` reads, and whether it is bad news.
fn scrub_report(kind: &str, s: &ScrubState) -> (String, bool) {
    if s.running {
        // Every copy is read, so the count can pass the total before the end.
        let pct = s.done.saturating_mul(100).checked_div(s.total).unwrap_or(0).min(99);
        return (format!("Verifying… {pct}%"), false);
    }
    // The service keeps only some of the messages, but counts them all.
    let errors = s.error_count.max(s.errors.len() as u64);
    let repaired = match s.repaired {
        0 => String::new(),
        n => format!(" Repaired {n} from good copies."),
    };
    if errors > 0 {
        const LISTED: usize = 5;
        let mut text = format!("{errors} {} found.{repaired}", if errors == 1 { "problem" } else { "problems" });
        for e in s.errors.iter().take(LISTED) {
            text += &format!("\n{e}");
        }
        let more = errors - s.errors.len().min(LISTED) as u64;
        if more > 0 {
            text += &format!("\n…and {more} more");
        }
        return (text, true);
    }
    let text = if kind == "btrfs" {
        format!("No checksum errors in {} read.{repaired}", human(s.scanned_bytes))
    } else {
        // ext has checksums for its own structures only.
        format!("No errors in the volume's structure.{repaired} This type keeps no checksums of file contents.")
    };
    (text, false)
}

impl App {
    /// A window showing nothing yet.
    fn new(hwnd: HWND, canvas: Canvas, dark: bool, pass: HWND, host: Host) -> App {
        App {
            hwnd,
            host,
            canvas,
            dark,
            volumes: vec![],
            mounts: vec![],
            pending: vec![],
            autos: vec![],
            choices: vec![],
            host_available: true,
            projected: !crate::host::SUPPORTS_WRITES,
            driver: DriverState::Missing,
            seen: 0,
            service: Service::Unknown,
            selected: 0,
            regions: vec![],
            out_of_reach: vec![],
            access: None,
            hover: None,
            focus: None,
            busy: Some("Starting…".into()),
            banner: None,
            browser: None,
            opening: None,
            browse_job: Arc::default(),
            scrub: None,
            asking_scrub: false,
            asking_status: false,
            ask_again: false,
            scanned: false,
            side_scroll: 0,
            side_max: 0,
            detail_scroll: 0,
            detail_max: 0,
            unlocked: vec![],
            unlocking: None,
            unlock_job: Arc::default(),
            unlock_began: None,
            pass,
            pass_rect: None,
            pass_at: None,
            pass_brush: None,
            focus_pass: false,
            #[cfg(test)]
            inbox: std::sync::mpsc::channel(),
        }
    }

    fn theme(&self) -> &'static Theme {
        if self.dark {
            &DARK
        } else {
            &LIGHT
        }
    }

    fn wnd(&self) -> Wnd {
        Wnd {
            hwnd: self.hwnd as usize,
            #[cfg(test)]
            inbox: self.inbox.0.clone(),
        }
    }

    fn invalidate(&self) {
        // A headless render has no window, and to Windows no window means every window.
        if self.hwnd.is_null() {
            return;
        }
        // SAFETY: the window is alive while `App` is.
        unsafe { InvalidateRect(self.hwnd, null(), 0) };
    }

    /// Starts or restarts a timer, or stops it if given no period.
    fn timer(&self, id: usize, period: Option<u32>) {
        // With no window, Windows would make up a timer that belongs to the thread.
        if self.hwnd.is_null() {
            return;
        }
        // SAFETY: the window is alive.
        unsafe {
            match period {
                Some(ms) => {
                    SetTimer(self.hwnd, id, ms, None);
                }
                None => {
                    KillTimer(self.hwnd, id);
                }
            }
        }
    }

    /// Native menus ignore the window's theme unless asked. These two entry points have no
    /// names, only ordinals, but they are what Windows' own dark apps use; on a system without
    /// them the menu simply stays light.
    fn theme_menus(&self) {
        let name = wide("uxtheme.dll");
        // SAFETY: the module comes from System32, and these ordinals take the arguments below.
        unsafe {
            let m = LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if m.is_null() {
                return;
            }
            if let Some(f) = GetProcAddress(m, 135 as *const u8) {
                let set: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(f);
                set(if self.dark { 2 } else { 3 });
            }
            if let Some(f) = GetProcAddress(m, 136 as *const u8) {
                let flush: unsafe extern "system" fn() = std::mem::transmute(f);
                flush();
            }
        }
    }

    fn apply_title_bar(&self) {
        self.theme_menus();
        let dark = self.dark as i32;
        let bgr = colorref(self.theme().side);
        // SAFETY: attribute sizes match the values passed; failure leaves the default frame.
        unsafe {
            DwmSetWindowAttribute(self.hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE as u32, (&raw const dark).cast(), 4);
            DwmSetWindowAttribute(self.hwnd, DWMWA_CAPTION_COLOR as u32, (&raw const bgr).cast(), 4);
        }
    }

    fn current(&self) -> Option<&Volume> {
        self.volumes.get(self.selected)
    }

    fn mount_of(&self, v: &Volume) -> Option<&MountStatus> {
        self.mounts.iter().find(|m| m.target == v.target)
    }

    /// The selected volume's mount, if it has one.
    fn mounted(&self) -> Option<&MountStatus> {
        self.current().and_then(|v| self.mount_of(v))
    }

    /// The selected volume's mount, if it is still being opened.
    fn opening(&self) -> Option<&MountStatus> {
        self.current().and_then(|v| self.pending.iter().find(|m| m.target == v.target))
    }

    /// Gives every mount that is being opened a row, also when it is somebody else's image. An
    /// administrator who can't see it couldn't end it.
    fn show_pending(&mut self) {
        let known = |t: &Target| self.pending.iter().chain(&self.mounts).any(|m| m.target == *t);
        let gone: Vec<_> = (0..self.volumes.len()).filter(|i| self.volumes[*i].kind == UNREAD && !known(&self.volumes[*i].target)).collect();
        for i in gone.into_iter().rev() {
            self.volumes.remove(i);
            self.choices.remove(i);
            self.selected -= usize::from(self.selected > i);
            self.regions.clear();
        }
        self.selected = self.selected.min(self.volumes.len().saturating_sub(1));
        for m in &self.pending {
            if !self.volumes.iter().any(|v| v.target == m.target) {
                self.volumes.push(volumes::unread(&m.target, UNREAD));
                self.choices.push(Choice::default());
            }
        }
    }

    /// Where the selected volume is mounted, if it is.
    fn mount_point(&self) -> Option<String> {
        self.mounted().map(|m| m.mount_point.clone())
    }

    /// What people know the selected volume as.
    fn current_name(&self) -> String {
        self.current().map_or_else(String::new, |v| v.name().to_string())
    }

    /// Whether `new`, from a fresh scan, is the volume `old` was. A place in the list or on a
    /// disk isn't enough: another disk can have taken that number. A scan sees only the
    /// encryption header of a volume unlocked here, and that counts as the same one.
    fn same_volume(&self, old: &Volume, new: &Volume) -> bool {
        same_id(old, new) || self.unlocked.iter().any(|u| same_id(&u.open, old) && same_id(&u.locked, new))
    }

    /// Whether `v` can have a drive letter in this build.
    fn letterable(&self, v: &Volume) -> bool {
        v.mountable && !(self.projected && v.encrypted)
    }

    /// Whether mounting `v` gives it a real drive, now or once the driver is free. A disk can have
    /// a view meanwhile, and one volume on several disks never has anything else.
    fn by_driver(&self, v: &Volume) -> bool {
        match v.target {
            Target::Image { .. } => self.driver != DriverState::Missing,
            Target::Partition { .. } => self.driver == DriverState::Ready,
            Target::Group { .. } => false,
        }
    }

    /// Whether the letter `v` has, or would get, is only a projection.
    fn projects(&self, v: &Volume) -> bool {
        self.projected && !self.mount_of(v).map_or_else(|| self.by_driver(v), |m| m.driver)
    }

    /// Whether `v` could be mounted right now, apart from the driver being taken.
    fn ready(&self, v: &Volume) -> bool {
        let host = self.by_driver(v) || (self.host_available && self.host.elevated);
        self.letterable(v) && host && self.service == Service::Ready
    }

    /// Takes back write access from volumes that can't have it, or that nothing identifies, and
    /// from mounted ones: it was given for one mount, not for the next.
    fn settle_choices(&mut self) {
        for (i, v) in self.volumes.iter().enumerate() {
            let can = !self.projects(v) && v.ro_reasons.is_empty() && !v.uuid.is_empty();
            let used = self.mount_of(v).is_some();
            if let Some(c) = self.choices.get_mut(i) {
                c.write &= can && (c.saved || !used);
            }
        }
    }

    fn key_of(&self, t: &Target) -> Option<luks::Key> {
        self.unlocked.iter().find(|u| u.open.target == *t).map(|u| u.key.clone())
    }

    /// Takes what was typed in the passphrase field and clears the field.
    fn take_passphrase(&self) -> Zeroizing<String> {
        if self.pass.is_null() {
            return Zeroizing::new(String::new());
        }
        // SAFETY: the field is alive, and the buffer is sized by the length passed.
        unsafe {
            let n = GetWindowTextLengthW(self.pass).max(0) as usize;
            let mut buf = Zeroizing::new(vec![0u16; n + 1]);
            let got = GetWindowTextW(self.pass, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
            SetWindowTextW(self.pass, [0u16].as_ptr());
            // Sized once: a string that grows leaves its earlier, unwiped copies behind.
            let mut pass = Zeroizing::new(String::with_capacity(n * 3));
            pass.extend(char::decode_utf16(buf[..got.min(n)].iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
            pass
        }
    }

    fn unlock(&mut self) {
        let Some(v) = self.current().cloned().filter(|v| v.locked) else { return };
        let pass = self.take_passphrase();
        if pass.is_empty() {
            self.banner = Some((true, "Type the volume's passphrase first".into()));
            self.focus_pass = true;
            return;
        }
        self.set_busy("Unlocking… this takes a few seconds");
        let job = self.unlock_job.fetch_add(1, Relaxed) + 1;
        self.unlocking = Some(v.target.clone());
        self.unlock_began = Some(Instant::now());
        let wanted = self.unlock_job.clone();
        let lost = Msg::Unlocked { job, result: Err(CRASHED.into()) };
        self.wnd().work(lost, move |_| {
            try_unlock(&v, pass.as_bytes(), job, &wanted).map(|result| Msg::Unlocked { job, result })
        });
    }

    /// Gives up waiting for an unlock. Working out the key can't be interrupted, but it is
    /// bounded, so it finishes on its own and its result is ignored.
    fn cancel_unlock(&mut self) {
        if self.unlocking.take().is_some() {
            self.unlock_job.fetch_add(1, Relaxed);
            self.busy = None;
            self.focus_pass = true;
        }
    }

    /// Forgets the key of the selected volume. A mount keeps its own until unmounted.
    fn lock(&mut self) {
        let Some(v) = self.current().cloned() else { return };
        let Some(i) = self.unlocked.iter().position(|u| u.open.target == v.target) else { return };
        let u = self.unlocked.remove(i);
        if self.browser.as_ref().is_some_and(|b| b.target == v.target) {
            self.close_browser();
        }
        self.volumes[self.selected] = u.locked;
        self.banner = Some((false, "Locked. The passphrase is needed to open it again".into()));
        self.focus_pass = true;
    }

    /// Shows the passphrase field where the last paint asked for it, or hides it.
    fn place_pass(&mut self) {
        if self.pass.is_null() {
            return;
        }
        let want = self.pass_rect.filter(|_| self.browser.is_none());
        // SAFETY: the field is a live child of this window.
        unsafe {
            if want != self.pass_at {
                self.pass_at = want;
                match want {
                    Some(r) => {
                        let h = self.canvas.px(20.0);
                        let (x, w) = (r.x + self.canvas.px(12.0), r.w - self.canvas.px(24.0));
                        SendMessageW(self.pass, WM_SETFONT, self.canvas.hfont(Font::Body) as WPARAM, 0);
                        SetWindowPos(self.pass, null_mut(), x, r.y + (r.h - h) / 2, w, h, SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
                    }
                    None => {
                        // Nothing typed lingers in a field nobody can see.
                        SetWindowTextW(self.pass, [0u16].as_ptr());
                        if GetFocus() == self.pass {
                            SetFocus(self.hwnd);
                        }
                        ShowWindow(self.pass, SW_HIDE);
                    }
                }
            }
            if self.focus_pass && want.is_some() && self.busy.is_none() {
                self.focus_pass = false;
                SetFocus(self.pass);
            }
        }
    }

    /// The background brush the passphrase field paints with, following the theme.
    fn field_brush(&mut self) -> HBRUSH {
        let bg = self.theme().bg;
        match self.pass_brush {
            Some((c, b)) if c == bg => b,
            old => {
                // SAFETY: the old brush is ours and no longer selected anywhere.
                unsafe {
                    if let Some((_, b)) = old {
                        DeleteObject(b);
                    }
                    let b = CreateSolidBrush(colorref(bg));
                    self.pass_brush = Some((bg, b));
                    b
                }
            }
        }
    }

    fn set_busy(&mut self, s: &str) {
        self.busy = Some(s.to_string());
        self.banner = None;
        self.invalidate();
    }

    /// Asks what is mounted now. An answer already on its way would be out of date, so that one
    /// is thrown away and the question asked again.
    fn refresh_status(&mut self) {
        if self.asking_status {
            self.ask_again = true;
        } else {
            self.poll_status();
        }
    }

    /// Asks what is mounted, unless that question is still waiting for its answer.
    fn poll_status(&mut self) {
        if std::mem::replace(&mut self.asking_status, true) {
            return;
        }
        let Host { call, installed, .. } = self.host.clone();
        let seen = self.seen;
        self.wnd().work(Msg::StatusFailed(CRASHED.into()), move |_| {
            Some(match call(&Request::Status { seen }) {
                Ok(Response::Status { mounts, automount_uuids, host_available, driver, notices }) => {
                    Msg::Status { mounts, autos: automount_uuids, host_available, driver, notices }
                }
                Ok(Response::Error(e)) => Msg::StatusFailed(sentence(&e)),
                Ok(_) => Msg::StatusFailed(sentence(WRONG_ANSWER)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Msg::NoService { installed: installed() },
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    Msg::StatusFailed("This program may not use the NixMount service. Sign in to this PC and start it normally".into())
                }
                Err(e) => Msg::StatusFailed(format!("The service didn't answer: {e}")),
            })
        });
    }

    /// Takes in the answer to a status question. True if something changed since it was asked,
    /// in which case it has been asked again.
    fn answer_is_old(&mut self) -> bool {
        self.asking_status = false;
        let old = std::mem::take(&mut self.ask_again);
        if old {
            self.poll_status();
        }
        old
    }

    fn scan(&mut self) {
        self.set_busy(if self.host.elevated { "Scanning disks…" } else { "Reading images…" });
        let Host { call, scan_disks, images, elevated, .. } = self.host.clone();
        self.wnd().work(Msg::Failed(CRASHED.into()), move |_| {
            let mut found = match call(&Request::Scan) {
                Ok(Response::Volumes(v)) => v,
                Ok(Response::Error(e)) => return Some(Msg::Failed(sentence(&e))),
                // Without the service the list still works, for browsing and exporting.
                _ if elevated => scan_disks(),
                _ => vec![],
            };
            for path in images() {
                let target = Target::Image { path: path.clone(), partition: None };
                // One that is on a disk that isn't connected now comes back with it.
                if path.exists() && !found.iter().any(|v| v.target == target) {
                    let v = describe_image(&path, &*call);
                    if !found.iter().any(|x| x.target == v.target) {
                        found.push(v);
                    }
                }
            }
            Some(Msg::Volumes(found))
        });
    }

    /// Runs a service request off the UI thread. `what` names the attempt if it fails, since
    /// by then another volume may be on screen.
    fn request(&mut self, label: &str, what: String, req: Request, done: Msg) {
        self.set_busy(label);
        let call = self.host.call.clone();
        self.wnd().work(Msg::Failed(format!("{what}: {CRASHED}")), move |_| {
            Some(match call(&req) {
                Ok(Response::Ok) => match done {
                    Msg::Unmounted { point, note, volume: Some(mut v) } => {
                        if let Target::Image { path, .. } = &v.target {
                            *v = volumes::describe_image(path);
                        }
                        Msg::Unmounted { point, note, volume: Some(v) }
                    }
                    done => done,
                },
                Ok(Response::Mounted(m)) => {
                    let text = match m.ro_reasons.first() {
                        Some(r) => format!("Mounted read-only at {}. {r}", m.mount_point),
                        None if m.read_only => format!("Mounted read-only at {}", m.mount_point),
                        None => format!("Mounted at {}", m.mount_point),
                    };
                    Msg::Done { note: Some(text) }
                }
                Ok(Response::InUse(error)) => Msg::InUse { what, error, done: Box::new(done) },
                Ok(Response::Error(e)) => Msg::Failed(format!("{what}: {e}")),
                Ok(_) => Msg::Failed(format!("{what}: {WRONG_ANSWER}")),
                Err(e) => Msg::Failed(format!("{what}: the service didn't answer: {e}")),
            })
        });
    }

    fn mount_request(&self, v: &Volume, c: &Choice) -> MountRequest {
        MountRequest {
            target: v.target.clone(),
            // While locked all that is known is the header's UUID, not the filesystem's.
            expected_uuid: (!v.locked && !v.uuid.is_empty()).then(|| v.uuid.clone()),
            mount_point: c.letter.map_or_else(String::new, |l| format!("{l}:")),
            write: c.write && !self.projects(v),
            hide_dotfiles: true,
            codepage: 0,
            uid: None,
            gid: None,
        }
    }

    fn confirm(&self, (title, text): (String, String)) -> bool {
        (self.host.ask)(self.hwnd, &title, &text)
    }

    fn act(&mut self, a: Act) {
        // One action at a time, while still letting people look around.
        if self.busy.is_some() && !matches!(a, Act::Select(_) | Act::Dismiss | Act::CancelUnlock | Act::CancelMount) {
            return;
        }
        match a {
            Act::Select(i) => {
                if i >= self.volumes.len() {
                    return;
                }
                self.selected = i;
                self.close_browser();
                self.banner = None;
                self.detail_scroll = 0;
                self.focus_pass = self.volumes.get(i).is_some_and(|v| v.locked);
            }
            Act::FocusPass => self.focus_pass = true,
            Act::Unlock => self.unlock(),
            Act::CancelUnlock => self.cancel_unlock(),
            Act::CancelMount => self.cancel_mount(),
            Act::Lock => self.lock(),
            Act::AddImage => self.add_image(),
            Act::Refresh => {
                self.refresh_status();
                self.scan();
            }
            Act::Mount => self.do_mount(),
            Act::Unmount => {
                let Some(point) = self.mount_point() else { return };
                let name = self.current_name();
                let writable = self.mounted().is_some_and(|m| !m.read_only);
                let after = if self.current().is_some_and(is_image) { "" } else { " and safe to disconnect" };
                let note = format!("{name} is detached from {point}{after}");
                let label = if writable { "Saving the last changes and detaching…" } else { "Detaching…" };
                let what = format!("Couldn't detach {name}");
                let volume = self.current().filter(|v| writable && is_image(v) && !v.encrypted).cloned().map(Box::new);
                self.request(label, what, Request::Unmount { point: point.clone(), force: false }, Msg::Unmounted { point, note, volume });
            }
            Act::OpenFolder => {
                if let Some(point) = self.mount_point() {
                    let p = wide(&format!("{point}\\"));
                    let verb = wide("open");
                    // SAFETY: strings are NUL-terminated.
                    unsafe { ShellExecuteW(self.hwnd, verb.as_ptr(), p.as_ptr(), null(), null(), SW_SHOW) };
                }
            }
            Act::PickLetter => self.pick_letter(),
            Act::ToggleWrite => {
                let on = self.current().is_some_and(|v| !self.projects(v) && v.ro_reasons.is_empty());
                let Some(c) = self.choices.get(self.selected).cloned().filter(|_| on) else { return };
                self.choose(Choice { write: !c.write, ..c });
            }
            Act::ToggleAuto => self.toggle_auto(),
            Act::Scrub => self.start_scrub(),
            Act::Snapshot => {
                let name = self.current_name();
                let Some(m) = self.mounted().filter(|m| !m.read_only && !m.driver) else { return };
                let (point, scope) = (m.mount_point.clone(), snapshot_scope(&name, m));
                if self.confirm(scope) {
                    let snapshot = format!("snapshot-{}", fscore::Time::now().sec);
                    let note = Some(format!("Created read-only snapshot {snapshot} on {name}"));
                    let req = Request::Snapshot { point, name: snapshot, read_only: true };
                    self.request("Creating snapshot…", format!("Couldn't snapshot {name}"), req, Msg::Done { note });
                }
            }
            Act::DeleteSubvolume(name) => {
                let volume = self.current_name();
                let Some(m) = self.mounted().filter(|m| !m.read_only && !m.driver) else { return };
                let (point, label) = (m.mount_point.clone(), shown(name.as_bytes()));
                let text = format!("Delete {label} and everything in it from {volume} at {point}? This can't be undone.");
                if self.confirm(("Delete this subvolume?".into(), text)) {
                    let req = Request::DeleteSubvolume { point, name };
                    let note = Some(format!("Deleted {label}. Linux reclaims the space on its next read-write mount."));
                    self.request("Deleting…", format!("Couldn't delete {label}"), req, Msg::Done { note });
                }
            }
            Act::Browse => self.open_browser(),
            Act::CloseBrowser => self.close_browser(),
            Act::BrowseUp => {
                if self.browser.as_mut().is_some_and(|b| b.path.pop().is_some()) {
                    self.list();
                }
            }
            Act::BrowseRow(i) => self.browse_row(i),
            Act::Export => self.export(),
            Act::Install => self.install(),
            Act::StartService => self.start_service(),
            Act::Elevate => {
                if install::relaunch_elevated("") {
                    // Mounts belong to the service, so they stay.
                    // SAFETY: the window is alive.
                    unsafe { PostMessageW(self.hwnd, WM_CLOSE, 0, 0) };
                } else {
                    self.banner = Some((true, "That needs administrator rights, which weren't given".into()));
                }
            }
            Act::WindowsFeatures => {
                // By its full path: this process has administrator rights.
                let (verb, exe) = (wide("open"), wide(&system_dir().join("OptionalFeatures.exe").to_string_lossy()));
                // SAFETY: strings are NUL-terminated.
                unsafe { ShellExecuteW(self.hwnd, verb.as_ptr(), exe.as_ptr(), null(), null(), SW_SHOW) };
            }
            Act::Dismiss => self.banner = None,
        }
        self.invalidate();
    }

    fn do_mount(&mut self) {
        let Some(v) = self.current().cloned().filter(|v| self.ready(v)) else { return };
        let c = self.choices.get(self.selected).cloned().unwrap_or_default();
        if c.write && !self.confirm(write_warning(&v, false)) {
            return;
        }
        let key = self.key_of(&v.target);
        let req = Request::Mount { mount: self.mount_request(&v, &c), key: key.as_ref().map(Secret::new) };
        self.request("Mounting…", format!("Couldn't mount {}", v.name()), req, Msg::Done { note: None });
        // If it takes long, there will be something to cancel.
        self.timer(TIMER_POLL, Some(1000));
    }

    /// Ends the mount that is being opened. How that went is for whoever asked for the mount to
    /// hear, in this window or another.
    fn cancel_mount(&mut self) {
        let Some(point) = self.opening().map(|m| m.mount_point.clone()) else { return };
        let call = self.host.call.clone();
        self.wnd().work(Msg::Cancelled(Some(CRASHED.into())), move |_| {
            Some(Msg::Cancelled(match call(&Request::Unmount { point, force: false }) {
                Ok(Response::Ok) => None,
                Ok(Response::Error(e) | Response::InUse(e)) => Some(e),
                Ok(_) => Some(WRONG_ANSWER.into()),
                Err(e) => Some(format!("the service didn't answer: {e}")),
            }))
        });
    }

    /// Changes the selected volume's mount options. A volume that mounts automatically was
    /// saved with the old ones, so it is saved again: what is on screen is what will happen.
    fn choose(&mut self, c: Choice) {
        let Some(v) = self.current().cloned() else { return };
        if self.choices.get(self.selected).is_none_or(|old| *old == c) {
            return;
        }
        // Only an administrator can save it, and it never writes through the driver.
        let same = self.projected && self.choices[self.selected].letter == c.letter;
        if self.autos.contains(&v.uuid) && self.host.elevated && !same {
            self.save_auto(v, c);
        } else {
            self.choices[self.selected] = c;
        }
    }

    fn toggle_auto(&mut self) {
        let Some(v) = self.current().cloned().filter(|v| self.host.elevated && !v.uuid.is_empty() && !v.encrypted) else { return };
        if self.autos.contains(&v.uuid) {
            let what = format!("Couldn't stop mounting {} automatically", v.name());
            let req = Request::SetAutomount { uuid: v.uuid, mount: None };
            self.request("Saving…", what, req, Msg::Done { note: None });
        } else {
            let c = self.choices.get(self.selected).cloned().unwrap_or_default();
            self.save_auto(v, c);
        }
    }

    /// Remembers to mount `v` whenever it appears, with the options in `c`. Nobody is there to
    /// ask at that moment, so writing needs its consent now.
    fn save_auto(&mut self, v: Volume, c: Choice) {
        // Automatic mounts don't go through the driver, not even for an image.
        let write = c.write && !self.projected;
        if write && !self.confirm(write_warning(&v, true)) {
            return;
        }
        let mount = MountRequest { write, ..self.mount_request(&v, &c) };
        let req = Request::SetAutomount { uuid: v.uuid.clone(), mount: Some(mount) };
        let what = format!("Couldn't save the automatic mount of {}, so it stays as it was", v.name());
        let choice = Choice { saved: true, ..c };
        self.request("Saving…", what, req, Msg::AutoSaved { volume: Box::new(v), choice });
    }

    fn add_image(&mut self) {
        let mut buf = [0u16; 1024];
        let filter: Vec<u16> = "Disk images\0*.img;*.raw;*.bin;*.dd;*.iso\0All files\0*.*\0\0".encode_utf16().collect();
        // SAFETY: an all-zero OPENFILENAMEW is valid before its fields are set.
        let mut o: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        o.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        o.hwndOwner = self.hwnd;
        o.lpstrFilter = filter.as_ptr();
        o.lpstrFile = buf.as_mut_ptr();
        o.nMaxFile = buf.len() as u32;
        // An image that is mounted can't be opened, which the dialog would otherwise insist on.
        o.Flags = OFN_FILEMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_SHAREAWARE;
        // SAFETY: `o` points at buffers that outlive the call.
        if unsafe { GetOpenFileNameW(&mut o) } == 0 {
            return;
        }
        let path = from_buf(&buf);
        self.set_busy("Reading the image…");
        let Host { call, remember, .. } = self.host.clone();
        self.wnd().work(Msg::Failed(format!("Couldn't read the image: {CRASHED}")), move |_| {
            let volume = Box::new(describe_image(&path, &*call));
            let warning = match &volume.target {
                Target::Image { path, .. } if volume.error.is_none() => remember(path).err(),
                _ => None,
            };
            Some(Msg::Added { volume, warning })
        });
    }

    fn pick_letter(&mut self) {
        let Some(c) = self.choices.get(self.selected).cloned() else { return };
        // SAFETY: a fresh popup menu, destroyed below.
        let menu = unsafe { CreatePopupMenu() };
        let auto = wide("Next free letter");
        // SAFETY: `menu` is live; strings are NUL-terminated.
        unsafe {
            AppendMenuW(menu, MF_STRING, 1, auto.as_ptr());
            for letter in crate::mounts::free_letters(self.host.elevated) {
                let label = wide(&format!("{letter}:"));
                AppendMenuW(menu, MF_STRING, 2 + (letter as u8 - b'A') as usize, label.as_ptr());
            }
            // Below what was pressed, which needn't have been with the mouse.
            let r = self.regions.iter().find(|r| r.act == Act::PickLetter).map_or(Rect::default(), |r| r.rect);
            let mut p = POINT { x: r.x, y: r.bottom() };
            ClientToScreen(self.hwnd, &mut p);
            let id = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, p.x, p.y, 0, self.hwnd, null());
            DestroyMenu(menu);
            match id {
                0 => {}
                1 => self.choose(Choice { letter: None, ..c }),
                n => self.choose(Choice { letter: Some((b'A' + (n - 2) as u8) as char), ..c }),
            }
        }
    }

    fn open_browser(&mut self) {
        let Some(v) = self.current().cloned() else { return };
        let key = self.key_of(&v.target);
        self.set_busy("Opening…");
        self.opening = Some(v.target.clone());
        let job = self.browse_job.fetch_add(1, Relaxed) + 1;
        self.wnd().work(Msg::Opened { job, result: Err(CRASHED.into()) }, move |_| {
            let result = match volumes::open(&v.target, MountOpts::default(), key.as_ref()) {
                // The disk may have been swapped since it was listed.
                Ok(fs) if !v.uuid.is_empty() && fs.info().uuid != v.uuid => {
                    Err("A different volume is there now. Refresh the list first".into())
                }
                Ok(fs) => Ok(Box::new(Browser::new(Some(fs), &v))),
                Err(e) => Err(sentence(&e.to_string())),
            };
            Some(Msg::Opened { job, result })
        });
    }

    /// Leaves the browser, or gives up opening one. Whatever it was still reading is dropped.
    fn close_browser(&mut self) {
        self.browse_job.fetch_add(1, Relaxed);
        self.browser = None;
        if self.opening.take().is_some() {
            self.busy = None;
        }
    }

    /// Reads the browser's current folder in the background. Going elsewhere stops it.
    fn list(&mut self) {
        let job = self.browse_job.fetch_add(1, Relaxed) + 1;
        let wanted = self.browse_job.clone();
        let Some(b) = &mut self.browser else { return };
        let Some(fs) = b.fs.clone() else { return };
        let dir = b.path.last().map_or_else(|| fs.root(), |p| p.1);
        b.rows.clear();
        b.problem = None;
        b.loading = true;
        b.selected = None;
        b.scroll = 0;
        // The rows painted last belong to another folder.
        self.regions.clear();
        self.wnd().work(Msg::ListLost { job }, move |w| {
            let still = || wanted.load(Relaxed) == job;
            let (rows, problem) = read_folder(fs.as_ref(), dir, MAX_ROWS, &still)?;
            let files: Vec<Option<Ino>> = rows.iter().map(|r| (r.kind != FileKind::Dir).then_some(r.ino)).collect();
            w.post(Msg::Listed { job, rows, problem });
            for (i, batch) in files.chunks(SIZE_BATCH).enumerate() {
                let mut sizes = Vec::with_capacity(batch.len());
                for ino in batch {
                    if !still() {
                        return None;
                    }
                    sizes.push(match ino.map(|i| fs.stat(i)) {
                        None => Size::Pending,
                        Some(Ok(s)) => Size::Known(s.size),
                        Some(Err(_)) => Size::Unreadable,
                    });
                }
                w.post(Msg::Sizes { job, from: i * SIZE_BATCH, sizes });
            }
            None
        });
    }

    /// The browser, if what browse step `job` brought is still for it.
    fn browsing(&mut self, job: u64) -> Option<&mut Browser> {
        let wanted = job == self.browse_job.load(Relaxed);
        self.browser.as_mut().filter(|_| wanted)
    }

    fn browse_row(&mut self, i: usize) {
        let Some(b) = &mut self.browser else { return };
        let Some(r) = b.rows.get(i) else { return };
        if b.selected == Some(i) && r.kind == FileKind::Dir {
            b.path.push((r.name.clone(), r.ino));
            self.list();
        } else {
            b.selected = Some(i);
        }
    }

    /// What Export would copy.
    fn export_source(&self) -> Result<Source, String> {
        let b = self.browser.as_ref().ok_or("No volume is open")?;
        let fs = b.fs.clone().ok_or("No volume is open")?;
        if let Some(r) = b.selected.and_then(|i| b.rows.get(i)) {
            if !matches!(r.kind, FileKind::Dir | FileKind::File | FileKind::Unknown) {
                return Err(format!("{} is a link or a device, so it has no contents to export", shown(&r.name)));
            }
            return Ok((fs, r.ino, r.name.clone()));
        }
        let (name, ino) = b.path.last().cloned().unwrap_or_else(|| (b"volume".to_vec(), fs.root()));
        Ok((fs, ino, name))
    }

    /// Copies the selection, or the current folder, to a folder the user picks.
    fn export(&mut self) {
        match self.export_source() {
            Err(e) => self.banner = Some((true, e)),
            Ok((fs, ino, name)) => {
                if let Some(folder) = pick_folder(self.hwnd) {
                    self.export_to(fs, ino, &name, &folder);
                }
            }
        }
    }

    /// Copies one entry into `folder` under its own name, made safe for Windows.
    fn export_to(&mut self, fs: Arc<dyn Filesystem>, ino: Ino, name: &[u8], folder: &Path) {
        let what = format!("Couldn't export {}", shown(name));
        let Some(safe) = crate::names::host_component(name) else {
            self.banner = Some((true, format!("{what}: that name can only mean somewhere else")));
            return;
        };
        let dest = folder.join(safe);
        self.set_busy("Exporting…");
        self.wnd().work(Msg::Failed(format!("{what}: {CRASHED}")), move |_| {
            Some(match cli::export_inode(fs.as_ref(), ino, &dest) {
                Ok(n) => Msg::Done { note: Some(format!("{} to {}", cli::exported(n), dest.display())) },
                Err(e) => Msg::Failed(format!("{what}: {e}")),
            })
        });
    }

    fn install(&mut self) {
        self.as_administrator("Installing…", "install", "NixMount is installed and ready", install::install);
    }

    fn start_service(&mut self) {
        self.as_administrator("Starting the service…", "service start", "The NixMount service is running", service::start_installed);
    }

    /// Runs `f` here if this program may, and otherwise as `command` in one that Windows asks
    /// the user about. That one shows its own errors.
    fn as_administrator(&mut self, label: &str, command: &'static str, done: &'static str, f: fn() -> Result<(), String>) {
        self.set_busy(label);
        let elevated = self.host.elevated;
        self.wnd().work(Msg::Failed(CRASHED.into()), move |_| {
            let result = if elevated {
                f()
            } else {
                match install::run_elevated(command) {
                    Some(true) => Ok(()),
                    Some(false) => Err("That didn't work".into()),
                    None => Err("That needs administrator rights, which weren't given".into()),
                }
            };
            Some(match result {
                Ok(()) => Msg::Done { note: Some(done.into()) },
                Err(e) => Msg::Failed(sentence(&e)),
            })
        });
    }

    fn start_scrub(&mut self) {
        // The service checks one volume at a time.
        if self.scrub.as_ref().is_some_and(Watch::running) {
            return;
        }
        let (Some(v), Some(point)) = (self.current().cloned(), self.mount_point()) else { return };
        self.scrub = None;
        self.set_busy("Starting verification…");
        let call = self.host.call.clone();
        let what = format!("Couldn't verify {}", v.name());
        self.wnd().work(Msg::Failed(format!("{what}: {CRASHED}")), move |_| {
            Some(match call(&Request::Scrub { point: point.clone() }) {
                Ok(Response::Scrub(state)) if state.point.eq_ignore_ascii_case(&point) => {
                    let name = v.name().to_string();
                    Msg::ScrubStarted(Box::new(Watch { target: v.target, name, point, state, lost: None }))
                }
                Ok(Response::Error(e)) => Msg::Failed(format!("{what}: {e}")),
                Ok(_) => Msg::Failed(format!("{what}: {WRONG_ANSWER}")),
                Err(e) => Msg::Failed(format!("{what}: the service didn't answer: {e}")),
            })
        });
    }

    /// Asks how the pass being watched is doing, unless that is already being asked.
    fn poll_scrub(&mut self) {
        let Some(job) = self.scrub.as_ref().filter(|w| w.running()).map(|w| w.state.job) else {
            return self.timer(TIMER_STATUS, None);
        };
        if std::mem::replace(&mut self.asking_scrub, true) {
            return;
        }
        let call = self.host.call.clone();
        self.wnd().work(Msg::Scrub { job, result: Err(CRASHED.into()) }, move |_| {
            let result = match call(&Request::ScrubProgress { job }) {
                Ok(Response::Scrub(s)) => Ok(s),
                Ok(Response::Error(e)) => Err(e),
                Ok(_) => Err(WRONG_ANSWER.into()),
                Err(e) => Err(format!("the service didn't answer: {e}")),
            };
            Some(Msg::Scrub { job, result })
        });
    }

    fn receive(&mut self, m: Msg) {
        if matches!(m, Msg::Status { .. } | Msg::NoService { .. } | Msg::StatusFailed(_)) && self.answer_is_old() {
            return;
        }
        match m {
            Msg::Press(a) => {
                // Only what is still on screen can be pressed.
                if self.regions.iter().any(|r| r.act == a) {
                    self.act(a);
                }
                return;
            }
            Msg::Status { mounts, autos, host_available, driver, notices } => {
                let (pending, mounts): (Vec<_>, Vec<_>) = mounts.into_iter().partition(|m| m.pending);
                self.tell_lost(&mounts, &notices);
                let changed = mounts != self.mounts
                    || pending != self.pending
                    || !notices.is_empty()
                    || driver != self.driver
                    || autos != self.autos
                    || host_available != self.host_available
                    || self.service != Service::Ready;
                // Counters only move while something is mounted, so only then is it worth
                // asking; an idle window with nothing mounted stays completely quiet.
                // The same goes for a driver that somebody else will be done with.
                self.timer(TIMER_POLL, (!mounts.is_empty() || !pending.is_empty() || driver == DriverState::InUse).then_some(2000));
                // A result belongs to the mount it was made on. That can go, and the volume or
                // another come back at the same letter: then the counters have started over.
                let same_mount = |w: &Watch| {
                    let counts = |l: &[MountStatus]| l.iter().find(|m| w.on(m)).map(|m| (m.reads, m.writes));
                    let before = counts(&self.mounts).unwrap_or((0, 0));
                    counts(&mounts).is_some_and(|now| now.0 >= before.0 && now.1 >= before.1)
                };
                if self.scrub.as_ref().is_some_and(|w| !same_mount(w)) {
                    self.scrub = None;
                }
                self.mounts = mounts;
                self.pending = pending;
                self.show_pending();
                self.autos = autos;
                for (v, c) in self.volumes.iter().zip(&mut self.choices) {
                    c.saved &= self.autos.contains(&v.uuid);
                }
                self.host_available = host_available;
                self.driver = driver;
                self.settle_choices();
                self.service = Service::Ready;
                if !self.scanned {
                    self.scanned = true;
                    self.scan();
                }
                if !changed {
                    return;
                }
            }
            Msg::NoService { installed } => {
                let now = if installed { Service::Stopped } else { Service::Missing };
                // Windows starts it again after a crash, so that is worth waiting for.
                self.timer(TIMER_POLL, installed.then_some(2000));
                let news = self.service != now || !self.mounts.is_empty();
                self.service = now;
                self.driver = DriverState::Missing;
                self.host_available = crate::host::available();
                self.pending.clear();
                self.show_pending();
                if !self.mounts.is_empty() {
                    let points: Vec<_> = self.mounts.drain(..).map(|m| m.mount_point).collect();
                    self.scrub = None;
                    self.banner = Some((true, format!(
                        "The NixMount service stopped, and {} went with it. If you didn't stop it, the last changes may be missing",
                        points.join(" and ")
                    )));
                }
                if !self.scanned {
                    self.scanned = true;
                    self.scan();
                }
                if !news {
                    return;
                }
            }
            Msg::StatusFailed(e) => {
                // Said once, not again at every poll after somebody dismissed it.
                let news = self.service != Service::Failing(e.clone());
                self.service = Service::Failing(e.clone());
                self.host_available = crate::host::available();
                if !self.scanned {
                    self.scanned = true;
                    self.scan();
                }
                if !news {
                    return;
                }
                self.banner = Some((true, e));
            }
            Msg::Volumes(v) => {
                self.busy = None;
                self.take_volumes(v);
            }
            Msg::Unlocked { job, result } => {
                if job != self.unlock_job.load(Relaxed) {
                    return;
                }
                self.unlocking = None;
                self.busy = None;
                match result {
                    Ok((key, volume)) => {
                        if let Some(i) = self.volumes.iter().position(|x| x.target == volume.target) {
                            let next = if self.projects(&volume) || !self.letterable(&volume) { "Browse its files and export the ones you need" } else { "Mount it, or browse its files" };
                            let locked = std::mem::replace(&mut self.volumes[i], (*volume).clone());
                            self.unlocked.retain(|u| u.open.target != volume.target);
                            self.banner = Some((false, format!("Unlocked {}. {next}", volume.name())));
                            self.unlocked.push(Unlocked { key, locked, open: *volume });
                            self.settle_choices();
                        }
                    }
                    Err(e) => {
                        self.banner = Some((true, e));
                        self.focus_pass = true;
                    }
                }
            }
            Msg::Added { volume: v, warning } => {
                self.busy = None;
                if let Some(e) = &v.error {
                    self.banner = Some((true, format!("Can't use this image: {e}")));
                } else {
                    let known = self.volumes.iter().position(|x| x.target == v.target);
                    self.close_browser();
                    self.detail_scroll = 0;
                    self.selected = known.unwrap_or(self.volumes.len());
                    self.banner = warning.map(|e| (true, format!("{} won't be remembered: {e}", v.name())));
                    if known.is_none() {
                        self.volumes.push(*v);
                        self.choices.push(Choice::default());
                    }
                }
            }
            Msg::Done { note } => {
                self.busy = None;
                self.banner = note.map(|n| (false, n));
                self.refresh_status();
            }
            Msg::Cancelled(e) => {
                if let Some(e) = e {
                    self.banner = Some((true, format!("Couldn't cancel it: {e}")));
                }
                self.refresh_status();
            }
            Msg::Unmounted { point, note, volume } => {
                self.busy = None;
                if let Some(new) = volume.filter(|v| v.error.is_none()) {
                    if let Some(old) = self.volumes.iter_mut().find(|v| same_id(v, &new)) {
                        *old = *new;
                    }
                }
                self.banner = Some((false, note));
                self.mounts.retain(|m| m.mount_point != point);
                self.refresh_status();
            }
            Msg::InUse { what, error, done } => {
                self.busy = None;
                let point = match &*done { Msg::Unmounted { point, .. } => point.clone(), _ => String::new() };
                let text = "Files there are still open. Whoever uses them loses what they haven't saved yet, and their \
                            programs get errors until they open the files again.";
                if self.confirm((format!("Unmount {point} anyway?"), text.into())) {
                    self.request("Detaching…", what, Request::Unmount { point, force: true }, *done);
                } else {
                    self.banner = Some((true, format!("{what}: {error}")));
                    self.refresh_status();
                }
            }
            Msg::AutoSaved { volume, choice } => {
                self.busy = None;
                if let Some(i) = self.volumes.iter().position(|x| same_id(x, &volume)) {
                    self.choices[i] = choice;
                }
                self.refresh_status();
            }
            Msg::Failed(e) => {
                self.busy = None;
                self.banner = Some((true, e));
                self.refresh_status();
            }
            Msg::ScrubStarted(w) => {
                self.busy = None;
                self.timer(TIMER_STATUS, w.running().then_some(500));
                self.scrub = Some(*w);
                // The volume may have been detached while this was on its way.
                self.refresh_status();
            }
            Msg::Scrub { job, result } => {
                self.asking_scrub = false;
                // An answer to a question about an earlier pass says nothing about this one.
                let Some(w) = self.scrub.as_mut().filter(|w| w.running() && w.state.job == job) else { return };
                match result {
                    Ok(s) if s.job == job && s.point.eq_ignore_ascii_case(&w.point) => w.state = s,
                    Ok(_) => w.lost = Some("another verification took its place".into()),
                    Err(e) => w.lost = Some(e),
                }
                if !w.running() {
                    self.timer(TIMER_STATUS, None);
                }
            }
            Msg::Opened { job, result } => {
                if job != self.browse_job.load(Relaxed) {
                    return;
                }
                self.opening = None;
                self.busy = None;
                match result {
                    Ok(b) => {
                        self.browser = Some(*b);
                        self.list();
                    }
                    Err(e) => self.banner = Some((true, e)),
                }
            }
            Msg::Listed { job, rows, problem } => {
                let Some(b) = self.browsing(job) else { return };
                b.loading = false;
                b.rows = rows;
                b.problem = problem;
                self.focus = self.focus.take().filter(|a| !matches!(a, Act::BrowseRow(_)));
            }
            Msg::Sizes { job, from, sizes } => {
                let Some(b) = self.browsing(job) else { return };
                for (r, s) in b.rows.iter_mut().skip(from).zip(sizes) {
                    r.size = s;
                }
            }
            Msg::ListLost { job } => {
                let Some(b) = self.browsing(job) else { return };
                b.loading = false;
                b.problem = Some(format!("{CRASHED}, so this may not be everything in the folder"));
            }
        }
        self.invalidate();
    }

    /// Says which drives went away on their own, given what is mounted now and what the service
    /// has to say about it. Without a word from it, it isn't the one that mounted them.
    fn tell_lost(&mut self, now: &[MountStatus], notices: &[Notice]) {
        let name = |t: &Target| self.volumes.iter().find(|v| v.target == *t).map_or("The image", Volume::name);
        let mut news: Vec<String> = vec![];
        for n in notices.iter().filter(|n| n.id > self.seen) {
            news.push(format!("{} at {} is gone. {}. The last changes may be missing", name(&n.target), n.mount_point, n.reason));
        }
        // While something is under way that can be what was asked for.
        if news.is_empty() && self.busy.is_none() && self.banner.as_ref().is_none_or(|b| !b.0) {
            let there = |m: &&MountStatus| now.iter().any(|n| n.target == m.target && n.mount_point == m.mount_point);
            for m in self.mounts.iter().filter(|m| m.driver && !there(m)) {
                news.push(format!(
                    "{} is no longer mounted at {}. It was unmounted elsewhere, or the NixMount service started again",
                    name(&m.target), m.mount_point
                ));
            }
        }
        if !news.is_empty() {
            self.banner = Some((true, news.join("\n")));
        }
        self.seen = notices.iter().map(|n| n.id).fold(self.seen, u64::max);
    }

    /// Puts a fresh scan in the list. Options, keys and the selection follow the volumes they
    /// were made for, and go when those do.
    fn take_volumes(&mut self, v: Vec<Volume>) {
        let was = |new: &Volume| self.volumes.iter().position(|old| self.same_volume(old, new));
        let choices: Vec<Choice> =
            v.iter().map(|x| was(x).and_then(|i| self.choices.get(i)).cloned().unwrap_or_default()).collect();
        let followed = v.iter().position(|x| was(x) == Some(self.selected));
        let same_place = || v.iter().position(|x| self.current().is_some_and(|c| c.target == x.target));
        let selected = followed.or_else(same_place).unwrap_or(self.selected).min(v.len().saturating_sub(1));
        if followed.is_none() {
            self.detail_scroll = 0;
        }
        self.choices = choices;
        self.selected = selected;
        self.volumes = v;
        // Keys of volumes that went away go with them; the rest stay unlocked.
        let present = |u: &Unlocked| self.volumes.iter().any(|x| same_id(x, if x.locked { &u.locked } else { &u.open }));
        self.unlocked.retain(present);
        for x in self.volumes.iter_mut().filter(|x| x.locked) {
            if let Some(u) = self.unlocked.iter().find(|u| u.open.target == x.target) {
                *x = u.open.clone();
            }
        }
        self.settle_choices();
        self.show_pending();
        // A volume a scan can't read may still answer the browser that already has it open.
        let there = |b: &Browser| self.volumes.iter().any(|x| x.target == b.target && (x.uuid == b.uuid || x.uuid.is_empty()));
        if self.browser.as_ref().is_some_and(|b| !there(b)) {
            self.close_browser();
            self.banner = Some((true, "The volume you were browsing isn't there any more".into()));
        }
        // What was painted last no longer says which volume is where.
        self.regions.clear();
        self.focus = self.focus.take().filter(|a| !matches!(a, Act::Select(_)));
    }

    fn button(&mut self, r: Rect, label: &str, act: Act, primary: bool) {
        self.button_if(true, r, label, act, primary);
    }

    /// A button that can be out of reach: then it shows, but does nothing.
    fn button_if(&mut self, enabled: bool, r: Rect, label: &str, act: Act, primary: bool) {
        let t = self.theme();
        let hot = self.hover.as_ref() == Some(&act);
        let radius = self.canvas.px(6.0);
        // One action at a time: a double click can't start a second mount.
        if !enabled || (self.busy.is_some() && !matches!(act, Act::CancelUnlock | Act::CancelMount)) {
            self.canvas.card(r, radius, t.card, t.line);
            self.canvas.text(r, label, Font::Body, t.muted, true);
            self.out_of_reach.push(Region { rect: r, act });
            return;
        }
        if primary {
            self.canvas.round(r, radius, t.accent);
            self.canvas.text(r, label, Font::Strong, t.on_accent, true);
        } else {
            let fill = if hot { t.hover } else { t.card };
            self.canvas.card(r, radius, fill, t.line);
            self.canvas.text(r, label, Font::Body, t.text, true);
        }
        self.region(r, act);
    }

    /// A square button holding one glyph.
    fn glyph_button(&mut self, r: Rect, glyph: &str, act: Act, enabled: bool) {
        let t = self.theme();
        let hot = enabled && self.hover.as_ref() == Some(&act);
        self.canvas.card(r, self.canvas.px(6.0), if hot { t.hover } else { t.card }, t.line);
        self.canvas.text(r, glyph, Font::Icon, if enabled { t.text } else { t.line }, true);
        if enabled {
            self.region(r, act);
        } else {
            self.out_of_reach.push(Region { rect: r, act });
        }
    }

    fn region(&mut self, rect: Rect, act: Act) {
        let focused = self.focus.as_ref() == Some(&act);
        self.regions.push(Region { rect, act });
        if focused {
            let t = self.theme();
            let (gap, w) = (self.canvas.px(2.0), self.canvas.px(2.0).max(1));
            let outer = rect.inset(-gap);
            self.canvas.ring(outer, self.canvas.px(8.0), w, t.accent);
        }
    }

    fn switch(&mut self, r: Rect, label: &str, hint: &str, on: bool, enabled: bool, act: Act) {
        let t = self.theme();
        let (sw, sh) = (self.canvas.px(36.0), self.canvas.px(20.0));
        let sy = r.y + self.canvas.px(2.0);
        let track = Rect::new(r.x, sy, sw, sh);
        let knob = sh / 2 - self.canvas.px(4.0);
        let kx = if on { track.right() - sh / 2 } else { track.x + sh / 2 };
        // Off is an outline and on is solid, so the state reads without comparing the two.
        if on && enabled {
            self.canvas.round(track, sh / 2, t.accent);
            self.canvas.circle(kx, track.y + sh / 2, knob, t.on_accent);
        } else {
            let line = if enabled { t.muted } else { t.line };
            self.canvas.card(track, sh / 2, t.card, line);
            self.canvas.circle(kx, track.y + sh / 2, knob, line);
        }
        let tx = r.x + sw + self.canvas.px(12.0);
        let tw = r.right() - tx;
        let color = if enabled { t.text } else { t.muted };
        self.canvas.text(Rect::new(tx, r.y, tw, self.canvas.px(22.0)), label, Font::Body, color, false);
        if !hint.is_empty() {
            let y = r.y + self.canvas.px(22.0);
            self.canvas.text(Rect::new(tx, y, tw, self.canvas.px(18.0)), hint, Font::Small, t.muted, false);
        }
        if enabled {
            self.region(r, act);
        } else {
            self.out_of_reach.push(Region { rect: r, act });
        }
    }

    /// A thin thumb showing that a list continues, and how far.
    fn scrollbar(&mut self, x: i32, y: i32, h: i32, offset: i32, visible: i32, total: i32) {
        if total <= visible || total <= 0 {
            return;
        }
        let t = self.theme();
        let w = self.canvas.px(3.0).max(2);
        let thumb = (h as i64 * visible as i64 / total as i64) as i32;
        let thumb = thumb.max(self.canvas.px(24.0)).min(h);
        let travel = h - thumb;
        let at = (travel as i64 * offset as i64 / (total - visible) as i64) as i32;
        self.canvas.round(Rect::new(x, y + at, w, thumb), w, t.line);
    }

    fn pill(&mut self, right: i32, y: i32, label: &str, c: Color) -> i32 {
        let t = self.theme();
        let (tw, _) = self.canvas.measure(label, Font::Small);
        let (pad, h) = (self.canvas.px(10.0), self.canvas.px(24.0));
        let r = Rect::new(right - tw - pad * 2 - self.canvas.px(14.0), y, tw + pad * 2 + self.canvas.px(14.0), h);
        self.canvas.card(r, h / 2, t.card, t.line);
        self.canvas.circle(r.x + pad + self.canvas.px(1.0), r.y + h / 2, self.canvas.px(3.5), c);
        let text = Rect::new(r.x + pad + self.canvas.px(8.0), r.y, tw + pad, h);
        self.canvas.text(text, label, Font::Small, t.text, false);
        r.x
    }

    fn paint(&mut self) {
        self.canvas.written = self.access.is_some().then(Vec::new);
        self.paint_all();
        if let Some(texts) = self.canvas.written.take() {
            let now = self.elements(texts);
            if let Some(a) = &self.access {
                a.update(now);
            }
        }
    }

    /// Describes what was just painted: each region with the text inside it as its name, and
    /// the text that belongs to none.
    fn elements(&self, texts: Vec<(Rect, String)>) -> Vec<Element> {
        let regions: Vec<(&Region, bool)> =
            self.regions.iter().map(|r| (r, true)).chain(self.out_of_reach.iter().map(|r| (r, false))).collect();
        let owner = |r: &Rect| regions.iter().position(|(x, _)| x.rect.contains(r.x + r.w / 2, r.y + r.h / 2));
        let mut said: Vec<Vec<String>> = vec![vec![]; regions.len()];
        // In the order they were painted, which is how one would read them.
        let mut order: Vec<Result<usize, Element>> = vec![];
        for (rect, text) in texts {
            match owner(&rect) {
                Some(i) => {
                    if said[i].is_empty() {
                        order.push(Ok(i));
                    }
                    said[i].push(text);
                }
                None => {
                    let news = self.busy.as_ref() == Some(&text) || self.banner.as_ref().is_some_and(|b| b.1 == text);
                    let role = if news { Role::Alert } else { Role::Text };
                    order.push(Err(Element {
                        role, name: text, description: String::new(), rect, act: None, enabled: true, on: false, focused: false,
                    }));
                }
            }
        }
        order.extend((0..regions.len()).filter(|i| said[*i].is_empty()).map(Ok));
        // The passphrase field is a real one, which describes itself.
        let ours = |e: &Result<usize, Element>| !matches!(e, Ok(i) if regions[*i].0.act == Act::FocusPass);
        order.into_iter().filter(ours).map(|e| match e {
            Ok(i) => self.element(regions[i].0, regions[i].1, std::mem::take(&mut said[i])),
            Err(text) => text,
        }).collect()
    }

    fn element(&self, r: &Region, enabled: bool, mut said: Vec<String>) -> Element {
        let v = self.current();
        let (role, on) = match &r.act {
            Act::Select(i) => (Role::Item, *i == self.selected),
            Act::BrowseRow(i) => (Role::Item, self.browser.as_ref().is_some_and(|b| b.selected == Some(*i))),
            Act::ToggleWrite => (Role::Switch, self.choices.get(self.selected).is_some_and(|c| c.write)),
            Act::ToggleAuto => (Role::Switch, v.is_some_and(|v| self.autos.contains(&v.uuid))),
            _ => (Role::Button, false),
        };
        let mut description = String::new();
        match &r.act {
            Act::Dismiss => said = vec!["Dismiss".into()],
            Act::BrowseUp => said = vec!["Up one folder".into()],
            Act::DeleteSubvolume(name) => said = vec![format!("Delete {}", shown(name.as_bytes()))],
            _ if role == Role::Switch && said.len() > 1 => description = said.split_off(1).join(". "),
            Act::Select(i) => {
                // A dot is all that is painted for it.
                if let Some(m) = self.volumes.get(*i).and_then(|v| self.mount_of(v)) {
                    said.push(format!("mounted at {}", m.mount_point));
                } else if self.volumes.get(*i).is_some_and(|v| self.pending.iter().any(|m| m.target == v.target)) {
                    said.push("being opened".into());
                }
            }
            _ => {}
        }
        let focused = self.focus.as_ref() == Some(&r.act);
        Element { role, name: said.join(", "), description, rect: r.rect, act: Some(r.act.clone()), enabled, on, focused }
    }

    /// Answers a screen reader's first question, for what there is to see.
    fn accessible(&mut self, wp: WPARAM) -> LRESULT {
        if self.access.is_none() {
            let wnd = self.wnd();
            // By what it does and not by its place, which can have changed when it arrives.
            self.access = Some(Access::new(self.hwnd, move |act| wnd.post(Msg::Press(act))));
            self.paint();
        }
        self.access.as_ref().map_or(0, |a| a.answer(wp))
    }

    fn paint_all(&mut self) {
        let t = self.theme();
        self.regions.clear();
        self.out_of_reach.clear();
        self.pass_rect = None;
        let (w, h) = (self.canvas.w, self.canvas.h);
        let side = self.canvas.px(280.0).min(w / 2);
        self.canvas.fill(Rect::new(0, 0, w, h), t.bg);
        self.canvas.fill(Rect::new(0, 0, side, h), t.side);
        self.canvas.fill(Rect::new(side, 0, self.canvas.px(1.0).max(1), h), t.line);
        self.paint_sidebar(Rect::new(0, 0, side, h));
        let body = Rect::new(side + 1, 0, w - side - 1, h);
        if self.browser.is_some() {
            self.paint_browser(body);
        } else {
            self.paint_details(body);
        }
    }

    fn paint_sidebar(&mut self, r: Rect) {
        let t = self.theme();
        let p = |c: &Canvas, v: f32| c.px(v);
        let pad = p(&self.canvas, 16.0);
        let row_h = p(&self.canvas, 56.0);
        let step = row_h + p(&self.canvas, 2.0);
        let x = r.x + pad;
        let cw = r.w - pad * 2;
        let mut y = p(&self.canvas, 16.0);
        self.canvas.text(Rect::new(x, y, cw, p(&self.canvas, 24.0)), "Volumes", Font::Strong, t.text, false);
        y += p(&self.canvas, 32.0);
        let list_top = y;
        // Disks need another start of this window, so there is a third button for that.
        let extra = if self.host.elevated { 0 } else { p(&self.canvas, 40.0) };
        let bottom = r.bottom() - p(&self.canvas, 94.0) - extra;
        let list: Vec<(String, String, String, bool, bool)> = self
            .volumes
            .iter()
            .map(|v| {
                let name = v.name().to_string();
                let icon = if v.locked {
                    I_LOCK
                } else if matches!(v.target, Target::Image { .. }) {
                    I_IMAGE
                } else if v.removable {
                    I_USB
                } else {
                    I_DISK
                };
                let sub = if v.size > 0 { format!("{} · {}", v.kind, human(v.size)) } else { v.kind.clone() };
                (name, sub, icon.to_string(), self.mount_of(v).is_some(), v.mountable)
            })
            .collect();
        if list.is_empty() {
            let msg = if self.busy.is_some() { "Looking…" } else { "None found" };
            self.canvas.text(Rect::new(x, y, cw, p(&self.canvas, 24.0)), msg, Font::Body, t.muted, false);
        }
        // Keep the selection in view when the keyboard moves it past either end.
        let fits = ((bottom - list_top) / step).max(1) as usize;
        self.side_max = list.len().saturating_sub(fits);
        if self.selected < self.side_scroll {
            self.side_scroll = self.selected;
        } else if self.selected >= self.side_scroll + fits {
            self.side_scroll = self.selected + 1 - fits;
        }
        self.side_scroll = self.side_scroll.min(self.side_max);
        for (i, (name, sub, icon, mounted, usable)) in list.iter().enumerate().skip(self.side_scroll).take(fits) {
            let row = Rect::new(r.x + p(&self.canvas, 8.0), y, r.w - p(&self.canvas, 16.0), row_h);
            let hot = self.hover == Some(Act::Select(i));
            let sel = i == self.selected;
            if sel || hot {
                let radius = p(&self.canvas, 6.0);
                self.canvas.round(row, radius, if sel { t.selected } else { t.hover });
            }
            let ix = row.x + p(&self.canvas, 12.0);
            let color = if *usable { t.text } else { t.muted };
            self.canvas.text(Rect::new(ix, row.y, p(&self.canvas, 24.0), row.h), icon, Font::IconLarge, color, false);
            let tx = ix + p(&self.canvas, 34.0);
            let tw = row.right() - tx - p(&self.canvas, 18.0);
            let y1 = row.y + p(&self.canvas, 9.0);
            self.canvas.text(Rect::new(tx, y1, tw, p(&self.canvas, 20.0)), name, Font::Body, color, false);
            let y2 = row.y + p(&self.canvas, 29.0);
            self.canvas.text(Rect::new(tx, y2, tw, p(&self.canvas, 18.0)), sub, Font::Small, t.muted, false);
            if *mounted {
                let radius = p(&self.canvas, 4.0);
                self.canvas.circle(row.right() - p(&self.canvas, 12.0), row.y + row.h / 2, radius, t.ok);
            }
            self.region(row, Act::Select(i));
            y += step;
        }
        let bar_x = r.right() - p(&self.canvas, 6.0);
        let shown = list.len().min(fits) as i32;
        self.scrollbar(bar_x, list_top, shown * step, self.side_scroll as i32, shown, list.len() as i32);
        let by = r.bottom() - p(&self.canvas, 86.0) - extra;
        let bh = p(&self.canvas, 32.0);
        let half = (cw - p(&self.canvas, 8.0)) / 2;
        self.icon_button(Rect::new(x, by, half, bh), I_ADD, "Add image", Act::AddImage);
        self.icon_button(Rect::new(x + half + p(&self.canvas, 8.0), by, half, bh), I_REFRESH, "Refresh", Act::Refresh);
        if extra > 0 {
            self.icon_button(Rect::new(x, by + extra, cw, bh), I_SHIELD, "Show disks as administrator", Act::Elevate);
        }
        let sy = by + extra + bh + p(&self.canvas, 12.0);
        let (dot, label) = match (&self.service, self.host_available) {
            (Service::Ready, _) if self.driver != DriverState::Missing => (t.ok, "Ready"),
            (Service::Ready, _) if !self.host.elevated => (t.warn, "Driver not running"),
            (Service::Ready, true) => (t.ok, "Ready"),
            (Service::Ready, false) if self.projected => (t.warn, "Windows feature needed"),
            (Service::Ready, false) => (t.warn, "Driver missing"),
            (Service::Missing, _) => (t.warn, "Not installed yet"),
            (Service::Stopped, _) => (t.bad, "Service stopped"),
            (Service::Failing(_), _) => (t.bad, "Service not answering"),
            (Service::Unknown, _) => (t.muted, "Connecting…"),
        };
        let radius = p(&self.canvas, 4.0);
        self.canvas.circle(x + radius, sy + p(&self.canvas, 12.0), radius, dot);
        let tx = x + p(&self.canvas, 16.0);
        self.canvas.text(Rect::new(tx, sy, cw - p(&self.canvas, 16.0), p(&self.canvas, 24.0)), label, Font::Small, t.muted, false);
    }

    fn icon_button(&mut self, r: Rect, icon: &str, label: &str, act: Act) {
        let t = self.theme();
        let hot = self.hover.as_ref() == Some(&act);
        let radius = self.canvas.px(6.0);
        self.canvas.card(r, radius, if hot { t.hover } else { t.side }, t.line);
        let (tw, _) = self.canvas.measure(label, Font::Small);
        let gap = self.canvas.px(22.0);
        let x = r.x + (r.w - tw - gap) / 2;
        self.canvas.text(Rect::new(x, r.y, self.canvas.px(18.0), r.h), icon, Font::Icon, t.text, false);
        self.canvas.text(Rect::new(x + gap, r.y, tw + 2, r.h), label, Font::Small, t.text, false);
        self.region(r, act);
    }

    /// What stands between the user and a drive letter for the selected volume: what it is, what
    /// that means, and the button that deals with it.
    fn next_step(&self) -> Option<(&'static str, &'static str, &'static str, Act)> {
        let v = self.current();
        Some(match self.service {
            Service::Missing if self.projected => (
                "Install NixMount",
                "Sets up the background service that gives volumes a drive letter in Explorer. Setup doesn't include the \
                 NixMount driver, and without that letters are read-only views: changes there never reach the volume, \
                 opened files are cached on this PC, and Windows' optional Projected File System is needed.",
                "Install",
                Act::Install,
            ),
            Service::Missing => (
                "Install NixMount",
                "Sets up the driver and background service that give volumes a drive letter.",
                "Install",
                Act::Install,
            ),
            Service::Stopped => (
                "The NixMount service isn't running",
                "Volumes can't have a drive letter until it runs again. Browsing and exporting work without it.",
                "Start service",
                Act::StartService,
            ),
            Service::Ready if v.is_some_and(|v| self.by_driver(v) || self.mount_of(v).is_some()) => return None,
            Service::Ready if !self.host.elevated => {
                v.filter(|v| self.letterable(v))?;
                (
                    "The NixMount driver isn't running",
                    "With it, images and disks get a real drive that can be writable. NixMount doesn't install or start it: for now \
                     it is a test build for lab PCs. You can still browse and export files here, or start NixMount as \
                     administrator for a read-only view in Explorer.",
                    "As administrator",
                    Act::Elevate,
                )
            }
            Service::Ready if self.host_available => return None,
            Service::Ready if self.projected => (
                "Turn on Projected File System",
                "The read-only view in Explorer needs this optional Windows feature. Turn it on in Windows Features, restart \
                 if Windows asks, then refresh. Browsing and exporting work without it.",
                "Turn on…",
                Act::WindowsFeatures,
            ),
            Service::Ready => (
                "Install NixMount",
                "Sets up the driver and background service that give volumes a drive letter.",
                "Install",
                Act::Install,
            ),
            _ => return None,
        })
    }

    fn paint_setup(&mut self, r: Rect, y: i32) -> i32 {
        let t = self.theme();
        let radius = self.canvas.px(8.0);
        let Some((title, text, label, act)) = self.next_step() else { return y };
        let inner = r.w - self.canvas.px(32.0);
        let tw = inner - self.canvas.px(170.0);
        let text_h = self.canvas.wrapped_height(text, Font::Small, tw);
        let h = (self.canvas.px(48.0) + text_h).max(self.canvas.px(88.0));
        let card = Rect::new(r.x, y, r.w, h);
        self.canvas.card(card, radius, t.card, t.line);
        let tx = r.x + self.canvas.px(16.0);
        let ty = y + self.canvas.px(12.0);
        self.canvas.text(Rect::new(tx, ty, tw, self.canvas.px(20.0)), title, Font::Strong, t.text, false);
        self.canvas.paragraph(Rect::new(tx, ty + self.canvas.px(22.0), tw, text_h), text, Font::Small, t.muted);
        let bw = self.canvas.px(136.0);
        let bh = self.canvas.px(34.0);
        let br = Rect::new(card.right() - bw - self.canvas.px(16.0), y + (h - bh) / 2, bw, bh);
        self.button(br, label, act, true);
        y + h + self.canvas.px(16.0)
    }

    fn paint_banner(&mut self, r: Rect, y: i32) -> i32 {
        let t = self.theme();
        let radius = self.canvas.px(6.0);
        if let Some(b) = self.busy.clone() {
            let h = self.canvas.px(36.0);
            self.canvas.card(Rect::new(r.x, y, r.w, h), radius, t.card, t.line);
            let tr = Rect::new(r.x + self.canvas.px(14.0), y, r.w - self.canvas.px(28.0), h);
            self.canvas.text(tr, &b, Font::Body, t.muted, false);
            return y + h + self.canvas.px(12.0);
        }
        let Some((is_err, msg)) = self.banner.clone() else { return y };
        let c = if is_err { t.bad } else { t.ok };
        let tw = r.w - self.canvas.px(64.0);
        let h = self.canvas.px(16.0) + self.canvas.wrapped_height(&msg, Font::Body, tw);
        self.canvas.card(Rect::new(r.x, y, r.w, h), radius, t.card, c);
        let pr = Rect::new(r.x + self.canvas.px(14.0), y + self.canvas.px(8.0), tw, h);
        self.canvas.paragraph(pr, &msg, Font::Body, t.text);
        let close = Rect::new(r.right() - self.canvas.px(36.0), y + self.canvas.px(4.0), self.canvas.px(28.0), self.canvas.px(28.0));
        self.canvas.text(close, I_CLOSE, Font::IconSmall, t.muted, true);
        self.region(close, Act::Dismiss);
        y + h + self.canvas.px(12.0)
    }

    fn paint_details(&mut self, area: Rect) {
        let pad = self.canvas.px(28.0);
        let r = Rect::new(area.x + pad, area.y, area.w - pad * 2, area.h);
        let top = self.canvas.px(24.0) - self.detail_scroll;
        let end = self.details(r, top);
        // Scrolling only exists when the window is too short for the content.
        self.detail_max = (end + self.detail_scroll + self.canvas.px(24.0) - area.h).max(0);
        if self.detail_scroll > self.detail_max {
            self.detail_scroll = self.detail_max;
            self.invalidate();
        }
        let x = area.right() - self.canvas.px(6.0);
        self.scrollbar(x, 0, area.h, self.detail_scroll, area.h, area.h + self.detail_max);
    }

    /// The first thing a new user may see, so it says what to do and offers the way forward.
    fn empty_state(&mut self, r: Rect, y: i32) -> i32 {
        let t = self.theme();
        if self.busy.is_some() {
            return y;
        }
        let block = self.canvas.px(132.0);
        let top = y.max((r.h - block) / 2);
        let line = |me: &App, v: f32| me.canvas.px(v);
        let icon = Rect::new(r.x, top - line(self, 16.0), r.w, line(self, 48.0));
        self.canvas.text(icon, I_DISK, Font::IconHero, t.muted, true);
        let title = Rect::new(r.x, top + line(self, 36.0), r.w, line(self, 28.0));
        let (heading, hint) = if self.host.elevated {
            ("No Linux volumes found", "Connect a disk with an ext or Btrfs volume, or open a disk image.")
        } else {
            ("No images yet", "Add a disk image with an ext or Btrfs volume to open it.")
        };
        self.canvas.text(title, heading, Font::Heading, t.text, true);
        let text = Rect::new(r.x, title.bottom(), r.w, line(self, 24.0));
        self.canvas.text(text, hint, Font::Body, t.muted, true);
        let (bw, bh) = (line(self, 128.0), line(self, 36.0));
        let b = Rect::new(r.x + (r.w - bw) / 2, text.bottom() + line(self, 12.0), bw, bh);
        self.button(b, "Add image", Act::AddImage, true);
        b.bottom()
    }

    /// One label and value on a row of a card. Long values end in an ellipsis.
    fn fact(&mut self, x: i32, y: i32, width: i32, k: &str, val: &str) {
        let t = self.theme();
        let (lw, h) = (self.canvas.px(68.0), self.canvas.px(22.0));
        self.canvas.text(Rect::new(x, y, lw, h), k, Font::Small, t.muted, false);
        self.canvas.text(Rect::new(x + lw, y, width - lw, h), val, Font::Small, t.text, false);
    }

    /// Paints the selected volume from `y` down and returns where it ended.
    fn details(&mut self, r: Rect, mut y: i32) -> i32 {
        let t = self.theme();
        y = self.paint_banner(r, y);
        y = self.paint_setup(r, y);
        let Some(v) = self.current().cloned() else { return self.empty_state(r, y) };
        let mounted = self.mount_of(&v).cloned();
        let name = v.name().to_string();
        let (projects, by_driver) = (self.projects(&v), self.by_driver(&v));

        let opening = self.opening().cloned();
        let (status, dot) = match &mounted {
            None if opening.is_some() => ("Being opened".to_string(), t.muted),
            // Only worth a warning where writing could have been expected.
            Some(m) if m.read_only => {
                let expected = m.ro_reasons.is_empty();
                (format!("Read-only at {}", m.mount_point), if projects || expected { t.ok } else { t.warn })
            }
            Some(m) => (format!("Mounted at {}", m.mount_point), t.ok),
            None if v.locked => ("Locked".to_string(), t.muted),
            None => ("Not mounted".to_string(), t.muted),
        };
        let px = self.pill(r.right(), y + self.canvas.px(6.0), &status, dot);
        let title = Rect::new(r.x, y, px - r.x - self.canvas.px(12.0), self.canvas.px(36.0));
        self.canvas.text(title, &name, Font::Title, t.text, false);
        y += self.canvas.px(38.0);
        let kind = if v.encrypted && !v.locked { format!("{} · encrypted", v.kind) } else { v.kind.clone() };
        let size = if v.size > 0 { format!("{} · ", human(v.size)) } else { String::new() };
        let sub = format!("{kind} · {size}{}", v.location);
        self.canvas.text(Rect::new(r.x, y, r.w, self.canvas.px(20.0)), &sub, Font::Body, t.muted, false);
        y += self.canvas.px(34.0);
        if let Some(m) = &opening {
            let whose = m.owner.as_ref().map_or_else(String::new, |o| format!(" for {o}"));
            let text = format!(
                "NixMount is opening this{whose}, and keeps {} for it. If that takes long, another program may be holding on to the {}.",
                m.mount_point,
                if is_image(&v) { "image" } else { "disk" }
            );
            y += self.canvas.paragraph(Rect::new(r.x, y, r.w, 0), &text, Font::Body, t.text) + self.canvas.px(16.0);
            let b = Rect::new(r.x, y, self.canvas.px(104.0), self.canvas.px(36.0));
            self.button(b, "Cancel", Act::CancelMount, false);
            return b.bottom();
        }
        if v.locked && mounted.is_none() {
            return self.locked_details(r, y, &v);
        }

        if let Some(e) = &v.error {
            let pr = Rect::new(r.x, y, r.w, self.canvas.px(60.0));
            y += self.canvas.paragraph(pr, e, Font::Body, t.warn) + self.canvas.px(12.0);
        }

        // Capacity.
        let (used, total) = match &mounted {
            Some(m) => (m.total_bytes.saturating_sub(m.free_bytes), m.total_bytes),
            None => (v.used.unwrap_or(0), v.size),
        };
        if total > 0 && v.used.is_some() {
            let bh = self.canvas.px(8.0);
            let bar = Rect::new(r.x, y, r.w, bh);
            self.canvas.round(bar, bh / 2, t.track);
            let frac = (used as f64 / total as f64).clamp(0.0, 1.0);
            let fill = ((bar.w as f64 * frac) as i32).max(bh);
            let color = if frac > 0.9 { t.warn } else { t.accent };
            self.canvas.round(Rect::new(r.x, y, fill, bh), bh / 2, color);
            y += bh + self.canvas.px(8.0);
            let cap = format!("{} used of {} · {} free", human(used), human(total), human(total - used.min(total)));
            self.canvas.text(Rect::new(r.x, y, r.w, self.canvas.px(18.0)), &cap, Font::Small, t.muted, false);
            y += self.canvas.px(32.0);
        }

        // Actions.
        let bh = self.canvas.px(36.0);
        let gap = self.canvas.px(8.0);
        let mut bx = r.x;
        let letterable = self.letterable(&v);
        let usable = self.ready(&v);
        // The driver serves one drive, and it isn't this one.
        let taken = by_driver && mounted.is_none() && self.driver == DriverState::InUse;
        let verifying = self.scrub.as_ref().is_some_and(Watch::running);
        // Subvolumes can't be changed under a drive that the driver serves.
        let writable = mounted.as_ref().is_some_and(|m| !m.read_only && !m.driver);
        let mut add = |me: &mut App, enabled: bool, label: &str, act: Act, primary: bool, width: f32| {
            let bw = me.canvas.px(width);
            me.button_if(enabled, Rect::new(bx, y, bw, bh), label, act, primary);
            bx += bw + gap;
        };
        if mounted.is_some() {
            add(self, true, "Open", Act::OpenFolder, true, 96.0);
            add(self, true, "Unmount", Act::Unmount, false, 104.0);
            add(self, !verifying, "Verify checksums", Act::Scrub, false, 148.0);
            if v.kind == "btrfs" && !projects && !mounted.as_ref().is_some_and(|m| m.driver) {
                add(self, writable, "Snapshot", Act::Snapshot, false, 104.0);
            }
        } else {
            if usable {
                add(self, !taken, "Mount", Act::Mount, true, 104.0);
            }
            if v.mountable {
                add(self, true, "Browse files", Act::Browse, false, 120.0);
            }
            if self.key_of(&v.target).is_some() {
                add(self, true, "Lock", Act::Lock, false, 88.0);
            }
        }
        y += bh + self.canvas.px(20.0);

        // Why the volume behaves the way it does comes first: it changes what is safe.
        let mut reasons = mounted.as_ref().map_or_else(|| v.ro_reasons.clone(), |m| m.ro_reasons.clone());
        let mut notes = mounted.as_ref().map_or_else(|| v.notes.clone(), |m| m.notes.clone());
        if let Some(owner) = mounted.as_ref().and_then(|m| m.owner.as_ref()) {
            notes.insert(0, format!("Mounted by {owner}."));
        }
        if self.projected && mounted.is_none() {
            if self.driver == DriverState::Missing {
                // Why this one volume couldn't be written to matters only where others can.
                reasons.clear();
            }
            let note = if v.encrypted && by_driver {
                Some("Encrypted volumes don't get a drive letter yet. Browse files and export the ones you need.")
            } else if v.encrypted {
                Some(
                    "Encrypted volumes don't get a drive letter, because Windows would keep decrypted copies of the \
                     files you open on this PC's disk. Browse files and export the ones you need.",
                )
            } else if taken {
                Some("The NixMount driver serves one drive at a time, and another volume has it now. Unmount that one first.")
            } else if usable && by_driver {
                Some("While it is mounted, everybody signed in to this PC can read the drive. Only you and administrators can write to it, if you allow writing.")
            } else if usable && self.driver == DriverState::InUse && matches!(v.target, Target::Partition { .. }) {
                Some("The NixMount driver serves one drive at a time, and another volume has it now. Until that is unmounted, this can only be a read-only view.")
            } else if usable && is_image(&v) {
                Some("The NixMount driver isn't running, so this can only be a read-only view. NixMount doesn't install the driver.")
            } else {
                None
            };
            if let Some(n) = note {
                notes.insert(0, n.into());
            }
        }
        let radius = self.canvas.px(8.0);
        for (line, warn) in reasons.iter().map(|l| (l, true)).chain(notes.iter().map(|l| (l, false))).take(3) {
            let tw = r.w - self.canvas.px(56.0);
            let h = self.canvas.wrapped_height(line, Font::Body, tw) + self.canvas.px(20.0);
            let card = Rect::new(r.x, y, r.w, h);
            self.canvas.card(card, radius, t.card, if warn { t.warn } else { t.line });
            let ic = Rect::new(r.x + self.canvas.px(14.0), y, self.canvas.px(20.0), self.canvas.px(40.0));
            self.canvas.text(ic, if warn { I_WARN } else { I_INFO }, Font::Icon, if warn { t.warn } else { t.muted }, false);
            let tr = Rect::new(r.x + self.canvas.px(42.0), y + self.canvas.px(10.0), tw, h);
            self.canvas.paragraph(tr, line, Font::Body, t.text);
            y += h + self.canvas.px(8.0);
        }
        y += self.canvas.px(4.0);

        if let Some(m) = &mounted {
            if let Some((text, color)) = self.scrub_line(&v.kind, m) {
                y += self.canvas.paragraph(Rect::new(r.x, y, r.w, 0), &text, Font::Body, color) + self.canvas.px(12.0);
            }
        }

        // Two cards side by side: how it is mounted, and what it is. They stack when narrow.
        let gap = self.canvas.px(16.0);
        // A volume that can't have a letter has no mount options, so its facts take the full width.
        let options = mounted.is_some() || (letterable && (usable || self.host.elevated));
        let stacked = r.w < self.canvas.px(560.0) || !options;
        let col = if stacked { r.w } else { (r.w - gap) / 2 };
        let pad = self.canvas.px(16.0);
        let inner = col - pad * 2;
        let c = self.choices.get(self.selected).cloned().unwrap_or_default();
        let on_auto = self.autos.contains(&v.uuid);
        // Nothing could unlock an encrypted volume unattended: passphrases are never stored.
        let can_auto = self.service == Service::Ready && !v.uuid.is_empty() && !v.encrypted;
        // Saving it takes administrator rights.
        let show_auto = self.host.elevated;
        let auto_hint = match &c {
            _ if v.encrypted => "Not available for encrypted volumes",
            _ if by_driver => "As a read-only view, whenever present",
            _ if self.projected => "Read-only, whenever present",
            c if on_auto && !c.saved => "With the options it was saved with",
            c if c.write => "With write access, whenever present",
            _ => "Read-only, whenever present",
        };
        let head = self.canvas.px(44.0);
        let row = self.canvas.px(26.0);
        let option = self.canvas.px(52.0);

        // Raw feature flags matter to few people, so they are quiet text, not decoration.
        let features = v.features.join(", ");
        let value_w = inner - self.canvas.px(68.0);
        let features_h = self.canvas.wrapped_height(&features, Font::Small, value_w);
        let fact_rows = 2 + !features.is_empty() as i32;
        let about_h = head + (fact_rows - 1) * row + features_h.max(row) + pad;
        // A drive letter that isn't a real drive says so where it is asked for.
        let view = "Changes made there never reach the volume. Opened files are cached on this PC's disk.";
        let view_h = if projects { self.canvas.wrapped_height(view, Font::Small, inner) - self.canvas.px(12.0) } else { 0 };
        let left_h = if mounted.is_some() { head + 3 * row } else { head + 2 * option + view_h };
        let left_h = left_h + if show_auto { option } else { 0 } + pad / 2;
        let left_h = if options { left_h } else { 0 };
        let h = if stacked { left_h } else { left_h.max(about_h) };

        let left = Rect::new(r.x, y, col, h);
        if options {
            self.canvas.card(left, radius, t.card, t.line);
            let title = if mounted.is_some() { "This mount" } else { "Mount options" };
            let tr = Rect::new(left.x + pad, y + self.canvas.px(12.0), inner, self.canvas.px(22.0));
            self.canvas.text(tr, title, Font::Strong, t.text, false);
            let mut oy = y + head;
            if let Some(m) = &mounted {
                let mode = match m.read_only {
                    true if projects => "Read-only view",
                    true => "Read-only",
                    false => "Read and write",
                };
                self.fact(left.x + pad, oy, inner, "Access", mode);
                oy += row;
                self.fact(left.x + pad, oy, inner, "Read", &human(m.read_bytes));
                oy += row;
                if projects {
                    self.fact(left.x + pad, oy, inner, "Cache", "Opened files, on this PC's disk");
                } else {
                    self.fact(left.x + pad, oy, inner, "Written", &human(m.written_bytes));
                }
                oy += row + self.canvas.px(6.0);
            } else {
                let letter = c.letter.map_or_else(|| "Next free letter".to_string(), |l| format!("{l}:"));
                let lr = Rect::new(left.x + pad, oy, inner, self.canvas.px(36.0));
                let hot = self.hover == Some(Act::PickLetter);
                self.canvas.card(lr, self.canvas.px(6.0), if hot { t.hover } else { t.bg }, t.line);
                let tr = Rect::new(lr.x + self.canvas.px(12.0), lr.y, lr.w - self.canvas.px(40.0), lr.h);
                self.canvas.text(tr, &format!("Drive letter: {letter}"), Font::Body, t.text, false);
                let cr = Rect::new(lr.right() - self.canvas.px(30.0), lr.y, self.canvas.px(20.0), lr.h);
                self.canvas.text(cr, I_CHEVRON, Font::Icon, t.muted, true);
                self.region(lr, Act::PickLetter);
                oy += option;
                let sr = Rect::new(left.x + pad, oy, inner, self.canvas.px(42.0));
                let hint = if !v.ro_reasons.is_empty() {
                    "Not available for this volume"
                } else if c.write {
                    if is_image(&v) { "Changes go to the image file" } else { "Changes go to the volume" }
                } else {
                    "Read-only protects the volume"
                };
                if projects {
                    let top = Rect::new(sr.x, sr.y, sr.w, self.canvas.px(22.0));
                    self.canvas.text(top, "Read-only view in Explorer", Font::Body, t.text, false);
                    let under = Rect::new(sr.x, top.bottom(), sr.w, 0);
                    self.canvas.paragraph(under, view, Font::Small, t.muted);
                    oy += view_h;
                } else {
                    self.switch(sr, "Allow writing", hint, c.write, v.ro_reasons.is_empty(), Act::ToggleWrite);
                }
                oy += option;
            }
            if show_auto {
                let sr = Rect::new(left.x + pad, oy, inner, self.canvas.px(42.0));
                self.switch(sr, "Mount automatically", auto_hint, on_auto, can_auto, Act::ToggleAuto);
            }
        }

        let about = if stacked {
            Rect::new(r.x, if options { y + h + gap } else { y }, col, about_h)
        } else {
            Rect::new(r.x + col + gap, y, col, h.max(about_h))
        };
        self.about_card(about, &v, "Features", &features, features_h);
        let mut end = about.bottom();

        // Snapshots get their own card: this is the way back out of creating them.
        let subvols = mounted.as_ref().map(|m| &m.subvolumes).filter(|s| !s.is_empty());
        if let Some(subvols) = subvols {
            let names: Vec<String> = subvols.iter().map(|s| s.0.clone()).collect();
            let sy = end + gap;
            let rows = self.chip_rows(&names, r.w - pad * 2, writable);
            let card = Rect::new(r.x, sy, r.w, head + rows * self.canvas.px(30.0) + pad / 2);
            self.canvas.card(card, radius, t.card, t.line);
            let tr = Rect::new(card.x + pad, sy + self.canvas.px(12.0), r.w - pad * 2, self.canvas.px(22.0));
            let title = if writable { "Snapshots and subvolumes" } else { "Snapshots and subvolumes (read-only here)" };
            self.canvas.text(tr, title, Font::Strong, t.text, false);
            self.chips(card.x + pad, sy + head, r.w - pad * 2, &names, writable);
            end = card.bottom();
        }
        end
    }

    /// What there is to say about verification for mount `m`: how its own pass went, or which
    /// one it has to wait for.
    fn scrub_line(&self, kind: &str, m: &MountStatus) -> Option<(String, Color)> {
        let t = self.theme();
        let w = self.scrub.as_ref()?;
        Some(if !w.on(m) {
            if !w.running() {
                return None;
            }
            (format!("Verifying {} at {}. One volume is checked at a time", w.name, w.point), t.muted)
        } else if let Some(e) = &w.lost {
            (format!("Lost track of the verification, so its outcome is unknown: {e}"), t.warn)
        } else {
            let (text, bad) = scrub_report(kind, &w.state);
            let color = if bad { t.bad } else if w.running() { t.muted } else { t.ok };
            (text, color)
        })
    }

    /// An encrypted volume before its passphrase is given: the way in, then what its
    /// header says.
    fn locked_details(&mut self, r: Rect, y: i32, v: &Volume) -> i32 {
        let t = self.theme();
        let px = |me: &App, v: f32| me.canvas.px(v);
        let (radius, pad, head, row) = (px(self, 8.0), px(self, 16.0), px(self, 44.0), px(self, 26.0));
        let inner = r.w - pad * 2;
        let text = "Type the passphrase you use when Linux starts. The volume stays unlocked until you lock it or \
                    close NixMount, and the passphrase is never saved.";
        let text_h = self.canvas.wrapped_height(text, Font::Body, inner);
        let field_h = px(self, 36.0);
        let card = Rect::new(r.x, y, r.w, head + text_h + px(self, 14.0) + field_h + pad);
        self.canvas.card(card, radius, t.card, t.line);
        let tr = Rect::new(card.x + pad, y + px(self, 12.0), inner, px(self, 22.0));
        self.canvas.text(tr, "This volume is encrypted", Font::Strong, t.text, false);
        self.canvas.paragraph(Rect::new(card.x + pad, y + head, inner, text_h), text, Font::Body, t.muted);
        let fy = y + head + text_h + px(self, 14.0);
        let (bw, gap) = (px(self, 104.0), px(self, 8.0));
        let field = Rect::new(card.x + pad, fy, inner - bw - gap, field_h);
        // SAFETY: only asks which window has the keyboard.
        let focused = !self.pass.is_null() && unsafe { GetFocus() } == self.pass;
        self.canvas.card(field, px(self, 6.0), t.bg, if focused { t.accent } else { t.line });
        if self.pass.is_null() {
            // A headless render has no native field, so it shows what one would.
            let cue = Rect::new(field.x + px(self, 12.0), field.y, field.w - px(self, 24.0), field.h);
            self.canvas.text(cue, "Passphrase", Font::Body, t.muted, false);
        }
        self.region(field, Act::FocusPass);
        self.pass_rect = Some(field);
        let b = Rect::new(field.right() + gap, fy, bw, field_h);
        if self.unlocking.as_ref() == Some(&v.target) {
            self.button(b, "Cancel", Act::CancelUnlock, false);
        } else {
            self.button(b, "Unlock", Act::Unlock, true);
        }

        let features = v.features.join(", ");
        let label_w = px(self, 68.0);
        let features_h = self.canvas.wrapped_height(&features, Font::Small, inner - label_w);
        let about = Rect::new(r.x, card.bottom() + pad, r.w, head + row * 2 + features_h.max(row) + pad);
        self.about_card(about, v, "Encryption", &features, features_h);
        about.bottom()
    }

    /// The card of facts about a volume. `features` goes under the name `label`.
    fn about_card(&mut self, about: Rect, v: &Volume, label: &str, features: &str, features_h: i32) {
        let t = self.theme();
        let (pad, row, lw) = (self.canvas.px(16.0), self.canvas.px(26.0), self.canvas.px(68.0));
        let inner = about.w - pad * 2;
        self.canvas.card(about, self.canvas.px(8.0), t.card, t.line);
        let tr = Rect::new(about.x + pad, about.y + self.canvas.px(12.0), inner, self.canvas.px(22.0));
        self.canvas.text(tr, "About this volume", Font::Strong, t.text, false);
        let mut ay = about.y + self.canvas.px(44.0);
        self.fact(about.x + pad, ay, inner, "Type", &v.kind);
        ay += row;
        let uuid = if v.uuid.is_empty() { "Unknown" } else { &v.uuid };
        self.fact(about.x + pad, ay, inner, "UUID", uuid);
        ay += row;
        if !features.is_empty() {
            let lr = Rect::new(about.x + pad, ay, lw, self.canvas.px(22.0));
            self.canvas.text(lr, label, Font::Small, t.muted, false);
            let fr = Rect::new(about.x + pad + lw, ay + self.canvas.px(3.0), inner - lw, features_h);
            self.canvas.paragraph(fr, features, Font::Small, t.muted);
        }
    }

    fn chip_width(&self, s: &str, deletable: bool) -> i32 {
        self.canvas.measure(&shown(s.as_bytes()), Font::Small).0 + self.canvas.px(if deletable { 38.0 } else { 24.0 })
    }

    /// How many rows `chips` needs at this width.
    fn chip_rows(&self, items: &[String], width: i32, deletable: bool) -> i32 {
        let (mut x, mut rows) = (0, 1);
        for s in items {
            let w = self.chip_width(s, deletable);
            if x + w > width && x > 0 {
                rows += 1;
                x = 0;
            }
            x += w + self.canvas.px(6.0);
        }
        rows
    }

    /// Subvolumes as tags that wrap within `width`, each with its delete mark if it can go.
    fn chips(&mut self, x0: i32, y0: i32, width: i32, items: &[String], deletable: bool) {
        let t = self.theme();
        let (h, gap) = (self.canvas.px(24.0), self.canvas.px(6.0));
        let (mut x, mut y) = (x0, y0);
        for s in items {
            let w = self.chip_width(s, deletable);
            if x + w > x0 + width && x > x0 {
                x = x0;
                y += h + gap;
            }
            let c = Rect::new(x, y, w, h);
            let act = Act::DeleteSubvolume(s.clone());
            let hot = self.hover.as_ref() == Some(&act);
            self.canvas.round(c, h / 2, if hot { t.hover } else { t.track });
            let label = Rect::new(c.x + self.canvas.px(12.0), c.y, w - self.canvas.px(if deletable { 30.0 } else { 12.0 }), h);
            self.canvas.text(label, &shown(s.as_bytes()), Font::Small, t.text, false);
            if deletable {
                let mark = Rect::new(c.right() - self.canvas.px(24.0), c.y, self.canvas.px(18.0), h);
                self.canvas.text(mark, I_CLOSE, Font::IconSmall, t.muted, true);
                self.region(c, act);
            }
            x += w + gap;
        }
    }

    fn paint_browser(&mut self, area: Rect) {
        let t = self.theme();
        let pad = self.canvas.px(28.0);
        let r = Rect::new(area.x + pad, area.y, area.w - pad * 2, area.h);
        let mut y = self.canvas.px(20.0);
        y = self.paint_banner(r, y);
        let bh = self.canvas.px(34.0);
        let Some(b) = &self.browser else { return };
        let at_root = b.path.is_empty();
        let crumb = format!("/{}", b.path.iter().map(|(name, _)| shown(name)).collect::<Vec<_>>().join("/"));
        let problem = b.problem.clone();
        let label = if b.selected.is_some() { "Export selection" } else { "Export folder" };

        let up = Rect::new(r.x, y, self.canvas.px(40.0), bh);
        self.glyph_button(up, I_BACK, Act::BrowseUp, !at_root);
        let (ew, cw) = (self.canvas.px(136.0), self.canvas.px(76.0));
        let er = Rect::new(r.right() - ew, y, ew, bh);
        let cr = Rect::new(er.x - cw - self.canvas.px(8.0), y, cw, bh);
        let tr = Rect::new(up.right() + self.canvas.px(14.0), y, cr.x - up.right() - self.canvas.px(24.0), bh);
        self.canvas.text(tr, &crumb, Font::Strong, t.text, false);
        self.button(cr, "Close", Act::CloseBrowser, false);
        self.button(er, label, Act::Export, true);
        y += bh + self.canvas.px(14.0);
        if let Some(p) = problem {
            let tw = r.w - self.canvas.px(56.0);
            let h = self.canvas.wrapped_height(&p, Font::Body, tw) + self.canvas.px(16.0);
            self.canvas.card(Rect::new(r.x, y, r.w, h), self.canvas.px(6.0), t.card, t.warn);
            let ic = Rect::new(r.x + self.canvas.px(14.0), y, self.canvas.px(20.0), self.canvas.px(36.0));
            self.canvas.text(ic, I_WARN, Font::Icon, t.warn, false);
            let pr = Rect::new(r.x + self.canvas.px(42.0), y + self.canvas.px(8.0), tw, h);
            self.canvas.paragraph(pr, &p, Font::Body, t.text);
            y += h + self.canvas.px(12.0);
        }

        let row_h = self.canvas.px(32.0);
        let hdr = self.canvas.px(24.0);
        let inset = self.canvas.px(12.0);
        let size_w = self.canvas.px(100.0);
        let size_r = Rect::new(r.right() - size_w - inset, y, size_w, hdr);
        self.canvas.text(Rect::new(r.x + self.canvas.px(36.0), y, r.w / 2, hdr), "Name", Font::Small, t.muted, false);
        self.canvas.text_right(size_r, "Size", Font::Small, t.muted);
        y += hdr;
        self.canvas.fill(Rect::new(r.x, y, r.w, self.canvas.px(1.0).max(1)), t.line);
        y += self.canvas.px(4.0);
        let list_top = y;
        let Some(b) = &self.browser else { return };
        let (sel, total) = (b.selected, b.rows.len());
        if total == 0 {
            let text = match &b.problem {
                _ if b.loading => "Reading this folder…",
                Some(_) => "Nothing could be read here",
                None => "This folder is empty",
            };
            let tr = Rect::new(r.x, y + self.canvas.px(8.0), r.w, self.canvas.px(24.0));
            self.canvas.text(tr, text, Font::Body, t.muted, true);
            return;
        }
        let bottom = r.bottom() - self.canvas.px(12.0);
        let fits = ((bottom - y) / row_h).max(1) as usize;
        let first = b.scroll.max(0) as usize;
        // Only what fits on screen is copied: a folder can hold tens of thousands.
        let rows: Vec<(usize, String, FileKind, Size)> =
            b.rows.iter().enumerate().skip(first).take(fits).map(|(i, x)| (i, shown(&x.name), x.kind, x.size)).collect();
        for (i, name, kind, size) in rows {
            let row = Rect::new(r.x - self.canvas.px(6.0), y, r.w + self.canvas.px(12.0), row_h);
            let radius = self.canvas.px(4.0);
            if sel == Some(i) {
                self.canvas.round(row, radius, t.selected);
            } else if self.hover == Some(Act::BrowseRow(i)) {
                self.canvas.round(row, radius, t.hover);
            }
            let icon = match kind {
                FileKind::Dir => I_FOLDER,
                FileKind::Symlink => I_LINK,
                _ => I_FILE,
            };
            self.canvas.text(Rect::new(r.x + self.canvas.px(4.0), y, self.canvas.px(24.0), row_h), icon, Font::Icon, t.muted, false);
            let nw = r.w - size_w - self.canvas.px(56.0);
            self.canvas.text(Rect::new(r.x + self.canvas.px(36.0), y, nw, row_h), &name, Font::Body, t.text, false);
            let sr = Rect::new(size_r.x, y, size_w, row_h);
            match size {
                Size::Pending => {}
                Size::Known(n) => self.canvas.text_right(sr, &human(n), Font::Small, t.muted),
                Size::Unreadable => self.canvas.text_right(sr, "Unreadable", Font::Small, t.bad),
            }
            self.region(row, Act::BrowseRow(i));
            y += row_h;
        }
        let x = area.right() - self.canvas.px(6.0);
        self.scrollbar(x, list_top, bottom - list_top, first as i32, fits as i32, total as i32);
    }

    /// A click at a point of the window.
    fn click(&mut self, x: i32, y: i32) {
        self.focus = None;
        let Some(act) = self.hit(x, y).map(|r| r.act.clone()) else { return };
        // Cancel takes Unlock's place, so the second half of a double click on Unlock can
        // land on it. That is not somebody changing their mind.
        // SAFETY: takes no arguments.
        let double = Duration::from_millis(unsafe { GetDoubleClickTime() }.into());
        if act == Act::CancelUnlock && self.unlock_began.is_some_and(|t| t.elapsed() < double) {
            return;
        }
        self.act(act);
    }

    fn hit(&self, x: i32, y: i32) -> Option<&Region> {
        self.regions.iter().rev().find(|r| r.rect.contains(x, y))
    }

    /// Scrolls whichever pane the pointer is over.
    fn wheel(&mut self, x: i32, delta: i32) {
        let notches = delta.signum();
        if x < self.canvas.px(280.0).min(self.canvas.w / 2) {
            let next = self.side_scroll as i32 - notches;
            self.side_scroll = next.clamp(0, self.side_max as i32) as usize;
        } else if let Some(b) = &mut self.browser {
            let max = b.rows.len().saturating_sub(5) as i32;
            b.scroll = (b.scroll - notches * 3).clamp(0, max);
        } else {
            let step = self.canvas.px(48.0);
            self.detail_scroll = (self.detail_scroll - notches * step).clamp(0, self.detail_max);
        }
        self.invalidate();
    }

    fn key(&mut self, vk: u16) {
        match vk {
            VK_F5 => self.act(Act::Refresh),
            VK_TAB => {
                // SAFETY: no pointers involved.
                let back = unsafe { GetKeyState(VK_SHIFT as i32) } < 0;
                let n = self.regions.len();
                if n > 0 {
                    let at = self.regions.iter().position(|r| self.focus.as_ref() == Some(&r.act));
                    let cur = at.unwrap_or(if back { 0 } else { n - 1 });
                    let next = if back { (cur + n - 1) % n } else { (cur + 1) % n };
                    self.focus = Some(self.regions[next].act.clone());
                    self.invalidate();
                }
            }
            VK_RETURN | VK_SPACE => {
                // Only what is still on screen can be pressed.
                if let Some(a) = self.focus.clone().filter(|a| self.regions.iter().any(|r| r.act == *a)) {
                    self.act(a);
                }
            }
            VK_UP | VK_DOWN if self.browser.is_none() && !self.volumes.is_empty() => {
                let n = self.volumes.len();
                let i = if vk == VK_UP { (self.selected + n - 1) % n } else { (self.selected + 1) % n };
                self.act(Act::Select(i));
            }
            VK_ESCAPE if self.unlocking.is_some() => self.act(Act::CancelUnlock),
            VK_ESCAPE if self.opening.is_some() => {
                self.close_browser();
                self.invalidate();
            }
            VK_ESCAPE if self.browser.is_some() => self.act(Act::CloseBrowser),
            _ => {}
        }
    }
}

/// Describes an image file. One that this person has mounted can't be opened, so then the service
/// says what is in it.
fn describe_image(path: &Path, call: &Caller) -> Volume {
    let v = volumes::describe_image(path);
    if v.error.is_none() { v } else { ipc::describe(&v.target, &call).unwrap_or(v) }
}

/// Works out the key of `v` from its passphrase and reads what the volume holds, as attempt
/// `job`. Attempts take turns, and one given up on before its turn comes never starts.
fn try_unlock(v: &Volume, passphrase: &[u8], job: u64, wanted: &AtomicU64) -> Option<Unlock> {
    let _turn = DERIVING.lock().unwrap_or_else(|e| e.into_inner());
    if wanted.load(Relaxed) != job {
        return None;
    }
    let r = volumes::unlock(&v.target, passphrase).and_then(|key| {
        let open = volumes::describe_unlocked(v, &key)?;
        Ok((key, Box::new(open)))
    });
    Some(r.map_err(|e| match e {
        fscore::FsError::Unsupported(s) => sentence(&s),
        e => e.to_string(),
    }))
}

fn is_image(v: &Volume) -> bool {
    matches!(v.target, Target::Image { .. })
}

/// Whether two list entries are one volume: the same place holding the same thing.
fn same_id(a: &Volume, b: &Volume) -> bool {
    a.target == b.target && a.uuid == b.uuid
}

/// The rows of a folder, folders first and then by name, and why they may not be all of it.
/// None once `wanted` says nobody is waiting any more.
fn read_folder(fs: &dyn Filesystem, dir: Ino, max: usize, wanted: &dyn Fn() -> bool) -> Option<(Vec<Row>, Option<String>)> {
    let (mut ents, mut more): (Vec<DirEntry>, bool) = (vec![], false);
    let read = fs.read_dir(dir, 0, &mut |_, e| {
        more = ents.len() == max;
        if !more {
            ents.push(e);
        }
        !more && wanted()
    });
    let problem = match read {
        Err(e) if ents.is_empty() => Some(format!("This folder can't be read: {e}")),
        Err(e) => Some(format!("Only part of this folder could be read, so items are missing: {e}")),
        Ok(()) if more => Some(format!("Only {max} of the items here are shown. Exporting the folder includes the rest")),
        Ok(()) => None,
    };
    let mut rows = Vec::with_capacity(ents.len());
    for DirEntry { name, ino, mut kind } in ents {
        if !wanted() {
            return None;
        }
        if kind == FileKind::Unknown {
            kind = fs.stat(ino).map_or(kind, |s| s.kind);
        }
        rows.push(Row { name, ino, kind, size: Size::Pending });
    }
    rows.sort_by(|x, y| (x.kind != FileKind::Dir, &x.name).cmp(&(y.kind != FileKind::Dir, &y.name)));
    wanted().then_some((rows, problem))
}

fn pick_folder(owner: HWND) -> Option<PathBuf> {
    let title = wide("Export to");
    // SAFETY: an all-zero BROWSEINFOW is valid before its fields are set.
    let mut bi: BROWSEINFOW = unsafe { std::mem::zeroed() };
    bi.hwndOwner = owner;
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    // SAFETY: `bi` is valid for the call; the returned list is freed below.
    unsafe {
        let list = SHBrowseForFolderW(&bi);
        if list.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let ok = SHGetPathFromIDListW(list, buf.as_mut_ptr());
        windows_sys::Win32::System::Com::CoTaskMemFree(list as *const _);
        (ok != 0).then(|| from_buf(&buf))
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // SAFETY: GWLP_USERDATA holds the App set at WM_CREATE, or null before it.
    let app = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut App;
    if app.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wp, lp) };
    }
    // SAFETY: the window procedure runs on the one thread that owns the App.
    let a = unsafe { &mut *app };
    let lo = (lp & 0xFFFF) as i16 as i32;
    let hi = ((lp >> 16) & 0xFFFF) as i16 as i32;
    match msg {
        WM_PAINT => {
            a.paint();
            // SAFETY: standard paint bracket on our window.
            unsafe {
                let mut ps = std::mem::zeroed();
                let dc = BeginPaint(hwnd, &mut ps);
                a.canvas.present(dc);
                EndPaint(hwnd, &ps);
            }
            a.place_pass();
            0
        }
        WM_CTLCOLOREDIT if lp as HWND == a.pass => {
            let t = a.theme();
            // SAFETY: wParam is the field's device context for this message.
            unsafe {
                SetTextColor(wp as HDC, colorref(t.text));
                SetBkColor(wp as HDC, colorref(t.bg));
            }
            a.field_brush() as LRESULT
        }
        WM_COMMAND if wp & 0xFFFF == ID_PASS => {
            // The field gained or lost the keyboard: its outline follows.
            const EN_SETFOCUS: usize = 0x0100;
            const EN_KILLFOCUS: usize = 0x0200;
            if matches!(wp >> 16, EN_SETFOCUS | EN_KILLFOCUS) {
                a.invalidate();
            }
            0
        }
        WM_UNLOCK => {
            a.act(Act::Unlock);
            0
        }
        WM_LBUTTONDOWN => {
            // A click anywhere else takes the keyboard back from the passphrase field.
            // SAFETY: the window is alive.
            unsafe { SetFocus(hwnd) };
            0
        }
        WM_GETOBJECT if lp as i32 == OBJID_CLIENT => a.accessible(wp),
        WM_ERASEBKGND => 1,
        WM_SIZE => {
            a.canvas.resize(lo, hi);
            a.invalidate();
            0
        }
        WM_GETMINMAXINFO => {
            // SAFETY: lParam points at a MINMAXINFO for this message.
            let m = unsafe { &mut *(lp as *mut MINMAXINFO) };
            m.ptMinTrackSize = POINT { x: a.canvas.px(820.0), y: a.canvas.px(560.0) };
            0
        }
        WM_DPICHANGED => {
            // SAFETY: lParam points at the suggested RECT for this message.
            let r = unsafe { &*(lp as *const RECT) };
            a.canvas.set_scale((wp & 0xFFFF) as f32 / 96.0);
            // The fonts were remade, so the field takes the new one when next placed.
            a.pass_at = None;
            // SAFETY: the window is alive.
            unsafe { SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER) };
            0
        }
        WM_SETTINGCHANGE => {
            a.dark = system_dark();
            a.apply_title_bar();
            a.invalidate();
            0
        }
        WM_MOUSEMOVE => {
            let now = a.hit(lo, hi).map(|r| r.act.clone());
            if now != a.hover {
                a.hover = now;
                a.invalidate();
            }
            let mut tme = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            // SAFETY: `tme` is valid for the call.
            unsafe { TrackMouseEvent(&mut tme) };
            0
        }
        WM_MOUSELEAVE => {
            if a.hover.take().is_some() {
                a.invalidate();
            }
            0
        }
        WM_SETCURSOR => {
            let id = if a.hover.is_some() { IDC_HAND } else { IDC_ARROW };
            // SAFETY: a stock cursor.
            unsafe { SetCursor(LoadCursorW(null_mut(), id)) };
            1
        }
        WM_LBUTTONUP => {
            a.click(lo, hi);
            0
        }
        WM_MOUSEWHEEL => {
            let mut p = POINT { x: lo, y: hi };
            // SAFETY: `p` is valid; wheel messages carry screen coordinates.
            unsafe { ScreenToClient(hwnd, &mut p) };
            a.wheel(p.x, ((wp >> 16) & 0xFFFF) as i16 as i32);
            0
        }
        WM_KEYDOWN => {
            a.key(wp as u16);
            0
        }
        WM_TIMER => {
            if wp == TIMER_POLL {
                a.poll_status();
            } else {
                a.poll_scrub();
            }
            0
        }
        // An idle window asks nothing, so what others mounted meanwhile is looked up on return.
        WM_ACTIVATEAPP if wp != 0 => {
            a.poll_status();
            0
        }
        WM_WORKER => {
            // SAFETY: posted by `Wnd::post`, which gave up ownership.
            let m = unsafe { Box::from_raw(lp as *mut Msg) };
            a.receive(*m);
            0
        }
        WM_DESTROY => {
            // SAFETY: stops the message loop.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: default handling for everything else.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// A native password box. Typing, input methods, the clipboard rules for passwords and
/// screen readers all come with it, which a painted field would have to imitate.
fn passphrase_field(parent: HWND, inst: HINSTANCE) -> HWND {
    let (class, cue) = (wide("EDIT"), wide("Passphrase"));
    let style = WS_CHILD | WS_TABSTOP | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
    // SAFETY: strings outlive the calls; the field is owned by `parent` and dies with it.
    unsafe {
        let h = CreateWindowExW(0, class.as_ptr(), null(), style, 0, 0, 0, 0, parent, ID_PASS as HMENU, inst, null());
        if h.is_null() {
            return h;
        }
        SetWindowSubclass(h, Some(pass_keys), 1, 0);
        SendMessageW(h, windows_sys::Win32::UI::Controls::EM_SETCUEBANNER, 1, cue.as_ptr() as LPARAM);
        const EM_SETLIMITTEXT: u32 = 0x00C5;
        SendMessageW(h, EM_SETLIMITTEXT, 1024, 0);
        h
    }
}

/// Enter unlocks, Escape clears the field and gives up an unlock in progress, and Tab hands
/// the keyboard back to the window.
unsafe extern "system" fn pass_keys(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _: usize, _: usize) -> LRESULT {
    // SAFETY: `h` is the live field; its parent is the main window.
    unsafe {
        match (msg, wp as u16) {
            (WM_KEYDOWN, VK_RETURN) => {
                PostMessageW(GetParent(h), WM_UNLOCK, 0, 0);
                0
            }
            (WM_KEYDOWN, VK_ESCAPE) => {
                SetWindowTextW(h, [0u16].as_ptr());
                PostMessageW(GetParent(h), WM_KEYDOWN, VK_ESCAPE as WPARAM, 0);
                0
            }
            (WM_KEYDOWN, VK_TAB) => {
                let p = GetParent(h);
                SetFocus(p);
                PostMessageW(p, WM_KEYDOWN, VK_TAB as WPARAM, 0);
                0
            }
            // Swallowed so the field doesn't beep at them.
            (WM_CHAR, 0x09 | 0x0D | 0x1B) => 0,
            _ => DefSubclassProc(h, msg, wp, lp),
        }
    }
}

pub fn run() {
    let class = wide("NixMountWindow");
    // SAFETY: standard window setup; strings outlive the calls that read them.
    unsafe {
        // Screen readers and the file dialogs both need this.
        windows_sys::Win32::System::Com::CoInitializeEx(null(), windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED as u32);
        let inst = GetModuleHandleW(null());
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: inst,
            hIcon: LoadIconW(inst, std::ptr::without_provenance(1)),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
            hIconSm: LoadIconW(inst, std::ptr::without_provenance(1)),
        };
        RegisterClassExW(&wc);
        let title = wide("NixMount");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            // The passphrase field is a child window, so painting must leave it alone.
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1000,
            680,
            null_mut(),
            null_mut(),
            inst,
            null(),
        );
        let scale = GetDpiForWindow(hwnd) as f32 / 96.0;
        let (w, h) = ((1000.0 * scale) as i32, (640.0 * scale) as i32);
        SetWindowPos(hwnd, null_mut(), 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);
        let mut rc = std::mem::zeroed();
        GetClientRect(hwnd, &mut rc);
        let pass = passphrase_field(hwnd, inst);
        let canvas = Canvas::new(rc.right, rc.bottom, scale);
        let app = Box::into_raw(Box::new(App::new(hwnd, canvas, system_dark(), pass, Host::real())));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, app as isize);
        (*app).apply_title_bar();
        (*app).refresh_status();
        ShowWindow(hwnd, SW_SHOW);
        let mut msg = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(app));
    }
}

/// Renders the interface with sample data to a BMP, to check the design headlessly.
pub fn screenshot(path: &std::path::Path, dark: bool, scene: &str, width: i32, height: i32, scale: f32) {
    let mut a = staged(dark, scene, width, height, scale);
    a.paint();
    let _ = a.canvas.save_bmp(path);
}

/// The interface with no window behind it, showing sample data for `scene`.
fn staged(dark: bool, scene: &str, width: i32, height: i32, scale: f32) -> App {
    let sample = |label: &str, kind: &str, size: u64, used: u64, removable: bool, feats: &[&str]| {
        let target = Target::Partition { disk: 1, part: label.len() as u32 };
        let mut v = Volume::new(target, "Disk 1 · Partition 2".into(), "SanDisk Extreme Pro".into(), size, kind.into());
        v.label = label.into();
        v.uuid = "6a823ff5-4a92-4fce-b538-02dc1d57d87b".into();
        v.removable = removable;
        v.used = Some(used);
        v.features = feats.iter().map(|f| f.to_string()).collect();
        v
    };
    const GB: u64 = 1 << 30;
    let ext4 = [
        "has_journal", "ext_attr", "resize_inode", "dir_index", "orphan_file", "filetype", "extent", "64bit", "flex_bg",
        "metadata_csum_seed", "sparse_super", "large_file", "huge_file", "dir_nlink", "extra_isize", "metadata_csum",
    ];
    let mut quota = sample("backups", "ext4", 1863 * GB, 1770 * GB, false, &["has_journal", "extent", "quota"]);
    quota.ro_reasons = vec!["This volume uses quotas, and writing would leave them out of date".into()];
    let mut volumes = vec![
        sample("home", "ext4", 476 * GB, 199 * GB, false, &ext4),
        sample("fedora-root", "btrfs", 238 * GB, 82 * GB, true, &["free_space_tree", "no_holes", "skinny_metadata", "raid1"]),
        quota,
    ];
    if scene == "many" {
        for i in 0..14 {
            volumes.push(sample(&format!("volume-{i}"), "ext4", (i + 1) * 40 * GB, 8 * GB, false, &ext4));
        }
    }
    if matches!(scene, "empty" | "no-images") {
        volumes.clear();
    }
    // What somebody without administrator rights sees: images, and what the driver does with them.
    let images = matches!(scene, "image" | "image-mounted" | "taken" | "no-driver" | "stopped" | "gone");
    if images {
        volumes.truncate(2);
        for (v, file) in volumes.iter_mut().zip(["debian.img", "backup.img"]) {
            v.target = Target::Image { path: Path::new(r"C:\Users\maya\Images").join(file), partition: None };
            (v.title, v.location, v.removable) = (file.into(), r"C:\Users\maya\Images".into(), false);
        }
    }
    if matches!(scene, "locked" | "unlocking" | "unlocked") {
        let mut v = sample("", "LUKS2", 464 * GB, 0, false, &["LUKS2", "aes-xts-plain64", "512-bit key", "Argon2id"]);
        v.title = "Disk 0 · Partition 2".into();
        v.location = "Samsung SSD 970 EVO Plus".into();
        v.used = None;
        v.encrypted = true;
        v.locked = scene != "unlocked";
        if !v.locked {
            (v.kind, v.label, v.used) = ("btrfs".into(), "omarchy".into(), Some(191 * GB));
            v.features = vec!["free_space_tree".into(), "no_holes".into()];
        }
        volumes.insert(0, v);
    }
    // Every scene about a mount shows the same one, in different states.
    let verify = matches!(scene, "verifying" | "verified" | "problems" | "lost");
    let opening = matches!(scene, "opening").then(|| {
        let target = Target::Image { path: r"C:\Users\maya\Images\debian.img".into(), partition: None };
        MountStatus { driver: true, owner: Some(r"WORKSHOP\maya".into()), ..MountStatus::pending(target, "Z:".into()) }
    });
    let mounts = if verify || matches!(scene, "mounted" | "mounted-readonly" | "image-mounted" | "disk-mounted") {
        vec![MountStatus {
            target: volumes[1].target.clone(),
            mount_point: "L:".into(),
            read_only: scene == "mounted-readonly" || (!images && scene != "disk-mounted" && !crate::host::SUPPORTS_WRITES),
            ro_reasons: vec![],
            notes: vec!["Journal recovered: 212 blocks replayed".into()],
            total_bytes: 238 * GB,
            free_bytes: 156 * GB,
            reads: 4120,
            writes: 311,
            read_bytes: 1340 << 20,
            written_bytes: 72 << 20,
            subvolumes: vec![("@home".into(), false), ("snapshot-1731000000".into(), true)],
            driver: images || scene == "disk-mounted",
            pending: false,
            owner: None,
        }]
    } else {
        vec![]
    };
    let browser = matches!(scene, "browser" | "partial" | "reading").then(|| {
        let row = |name: &[u8], kind, size: u64| {
            let size = if kind == FileKind::Dir { Size::Pending } else { Size::Known(size) };
            Row { name: name.to_vec(), ino: Ino { tree: 0, id: 0 }, kind, size }
        };
        let mut b = Browser::new(None, &volumes[0]);
        b.path = [b"home", b"maya"].map(|n| (n.to_vec(), Ino { tree: 0, id: 0 })).to_vec();
        b.loading = scene == "reading";
        if b.loading {
            return b;
        }
        b.rows = vec![
            row(b"Documents", FileKind::Dir, 0),
            row(b"Music", FileKind::Dir, 0),
            row(b"Pictures", FileKind::Dir, 0),
            row(b"projects", FileKind::Dir, 0),
            row(b"backup-2026.tar.zst", FileKind::File, 8_400_000_000),
            row(b"current-notes", FileKind::Symlink, 24),
            row(b"notes.md", FileKind::File, 18_300),
            row(b"thesis-final-v3.pdf", FileKind::File, 4_180_000),
            row(b"vacation.mp4", FileKind::File, 2_210_000_000),
        ];
        if scene == "partial" {
            b.rows.push(row(b"r\xE9sum\xE9.txt", FileKind::File, 9_120));
            b.rows[4].size = Size::Unreadable;
            b.problem = Some("Only part of this folder could be read, so items are missing: I/O error: device not ready".into());
        } else {
            b.selected = Some(7);
        }
        b
    });
    let scrub = verify.then(|| Watch {
        target: volumes[1].target.clone(),
        name: "fedora-root".into(),
        point: "L:".into(),
        lost: (scene == "lost").then(|| "the service didn't answer: the pipe has been ended".into()),
        state: ScrubState {
            job: 1,
            running: scene == "verifying",
            point: "L:".into(),
            done: 31 * GB,
            total: 82 * GB,
            scanned_bytes: 164 * GB,
            repaired: 2,
            error_count: if scene == "problems" { 1204 } else { 0 },
            errors: if scene == "problems" {
                (0..6).map(|i| format!("data at {}: the checksum doesn't match on any copy", 1_048_576 * (i + 9))).collect()
            } else {
                vec![]
            },
        },
    });
    let n = volumes.len();
    let unlocking = (scene == "unlocking").then(|| volumes[0].target.clone());
    let canvas = Canvas::new((width as f32 * scale) as i32, (height as f32 * scale) as i32, scale);
    let mut a = App::new(null_mut(), canvas, dark, null_mut(), Host::none());
    a.selected = match scene {
        "readonly" => 2,
        _ if !mounts.is_empty() => 1,
        _ => 0,
    };
    a.volumes = volumes;
    a.mounts = mounts;
    a.choices = vec![Choice::default(); n];
    if let Some(m) = opening {
        a.pending = vec![m];
        a.show_pending();
        a.selected = n;
    }
    a.host_available = !matches!(scene, "setup" | "feature");
    a.host.elevated = !images && scene != "no-images";
    a.driver = match scene {
        "image" | "gone" | "no-images" => DriverState::Ready,
        "image-mounted" | "taken" => DriverState::InUse,
        "opening" | "disk" => DriverState::Ready,
        "disk-mounted" => DriverState::InUse,
        _ => DriverState::Missing,
    };
    a.service = match scene {
        "setup" => Service::Missing,
        "stopped" => Service::Stopped,
        _ => Service::Ready,
    };
    if scene == "gone" {
        let reason = crate::drive::FAILED.into();
        a.tell_lost(&[], &[Notice { id: 1, target: a.volumes[0].target.clone(), mount_point: "L:".into(), reason }]);
    }
    a.busy = match scene {
        "busy" => Some("Mounting…".to_string()),
        "unlocking" => Some("Unlocking… this takes a few seconds".to_string()),
        _ => None,
    };
    a.browser = browser;
    a.scrub = scrub;
    a.scanned = true;
    a.unlocking = unlocking;
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window as it is while the first volume is being unlocked, painted once.
    fn unlocking() -> App {
        let mut a = staged(true, "unlocking", 1000, 640, 1.0);
        a.paint();
        a
    }

    fn offers(a: &App, act: Act) -> bool {
        a.regions.iter().any(|r| r.act == act)
    }

    /// What the worker sends when attempt `job` finds the key.
    fn found(a: &App, job: u64) -> Msg {
        let mut open = a.volumes[0].clone();
        open.locked = false;
        Msg::Unlocked { job, result: Ok((luks::Key::from_bytes(vec![7; 64]), Box::new(open))) }
    }

    #[test]
    fn cancel_gives_the_window_back_and_drops_a_late_key() {
        let mut a = unlocking();
        let job = a.unlock_job.load(Relaxed);
        // While unlocking, Cancel stands where Unlock was.
        assert!(offers(&a, Act::CancelUnlock) && !offers(&a, Act::Unlock));
        let r = a.regions.iter().find(|r| r.act == Act::CancelUnlock).unwrap().rect;
        // The second half of a double click on Unlock lands here, and means nothing.
        a.unlock_began = Some(Instant::now());
        a.click(r.x + r.w / 2, r.y + r.h / 2);
        assert!(a.busy.is_some() && a.unlocking.is_some());
        a.unlock_began = Instant::now().checked_sub(Duration::from_secs(5));
        a.click(r.x + r.w / 2, r.y + r.h / 2);
        assert!(a.busy.is_none() && a.unlocking.is_none() && a.focus_pass);
        a.paint();
        assert!(offers(&a, Act::Unlock) && !offers(&a, Act::CancelUnlock));
        // The attempt left behind finishes anyway. Its key is not kept.
        let late = found(&a, job);
        a.receive(late);
        assert!(a.volumes[0].locked && a.unlocked.is_empty() && a.banner.is_none());
    }

    /// The service only knows about images that are mounted. The rest come from the user's list.
    #[test]
    fn a_scan_lists_the_users_own_images_after_what_the_service_knows() {
        fn mine() -> Vec<PathBuf> {
            let real = std::env::current_exe().unwrap();
            vec![PathBuf::from(r"C:\mounted.img"), real, PathBuf::from(r"C:\no such folder\gone.img")]
        }
        let mut a = staged(true, "image", 1000, 640, 1.0);
        let target = Target::Image { path: r"C:\mounted.img".into(), partition: None };
        let mounted = Volume::new(target, "mounted.img".into(), r"C:\".into(), 1 << 30, "ext4".into());
        let answer = mounted.clone();
        connect(&mut a, move |r| Response::Volumes(if matches!(r, Request::Scan) { vec![answer.clone()] } else { vec![] }));
        a.host.images = mine;
        a.scan();
        pump(&mut a);
        // The mounted one is there once, a file that isn't a volume says so, and one that isn't
        // there now is left out.
        assert_eq!(a.volumes.len(), 2);
        assert!(a.volumes[0].target == mounted.target && a.volumes[0].error.is_none());
        assert!(a.volumes[1].error.is_some() && !a.volumes[1].mountable);

        // Without the service and without rights, no disk is even looked for.
        let mut a = staged(true, "image", 1000, 640, 1.0);
        a.host.scan_disks = || panic!("looked at disks without administrator rights");
        a.scan();
        pump(&mut a);
        assert!(a.volumes.is_empty() && a.busy.is_none());
    }

    /// An image that is mounted can't be opened, so what is known about it comes from the service.
    /// The one in this person's list can be the same file by another name.
    #[test]
    fn a_mounted_image_is_listed_once_and_can_be_added() {
        fn mine() -> Vec<PathBuf> {
            vec![std::env::current_exe().unwrap()]
        }
        let target = Target::Image { path: r"C:\mounted.img".into(), partition: Some(1) };
        let mounted = Volume::new(target, "mounted.img".into(), r"C:\".into(), 1 << 30, "ext4".into());
        for visible in [true, false] {
            let mut a = staged(true, "image", 1000, 640, 1.0);
            let answer = mounted.clone();
            let known = move |r: &Request| match r {
                Request::Describe { .. } if !visible => vec![],
                _ => vec![answer.clone()],
            };
            let answers = known.clone();
            connect(&mut a, move |r| Response::Volumes(answers(r)));
            a.host.images = mine;
            a.scan();
            pump(&mut a);
            // This file isn't a volume. That is what it says, unless the service knows better.
            assert_eq!(a.volumes.len(), if visible { 1 } else { 2 });
            assert_eq!(a.volumes.last().unwrap().error.is_none(), visible);
            let v = describe_image(&mine()[0], &move |r: &Request| Ok(Response::Volumes(known(r))));
            assert!(v.error.is_none() == visible && (v.target == mounted.target) == visible);
        }
    }

    #[test]
    fn an_image_the_driver_serves_can_be_written_to_once_the_user_agrees() {
        let mut a = staged(true, "image", 1000, 900, 1.0);
        let log = connect(&mut a, |_| Response::Ok);
        a.paint();
        assert!(offers(&a, Act::Mount) && offers(&a, Act::ToggleWrite) && offers(&a, Act::Elevate));
        assert!(!offers(&a, Act::ToggleAuto) && !offers(&a, Act::Install));
        assert!(!a.choices[0].write, "writing is off until it is asked for");
        a.act(Act::ToggleWrite);
        a.host.ask = |_, _, text| {
            assert!(text.contains("virtual machine"), "{text}");
            false
        };
        a.act(Act::Mount);
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty(), "mounted without consent");
        a.host.ask = |_, _, _| true;
        a.act(Act::Mount);
        assert_eq!(log_of(&mut a, &log)["Mount"]["mount"]["write"], true);
        // The consent was for this mount. The next one starts without it.
        let mounts = vec![MountStatus { target: a.volumes[0].target.clone(), ..staged(true, "image-mounted", 1000, 900, 1.0).mounts.remove(0) }];
        a.receive(Msg::Status { mounts, autos: vec![], host_available: false, driver: DriverState::InUse, notices: vec![] });
        assert!(!a.choices[0].write);

        // Mounted, it offers what works on a real drive, and nothing that doesn't.
        let mut a = staged(true, "image-mounted", 1000, 900, 1.0);
        a.paint();
        assert!(offers(&a, Act::Unmount) && offers(&a, Act::OpenFolder));
        assert!(!offers(&a, Act::Snapshot) && !offers(&a, Act::DeleteSubvolume("@home".into())));
    }

    #[test]
    fn a_disk_can_be_written_to_while_the_driver_is_free() {
        let mut a = staged(true, "disk", 1000, 900, 1.0);
        let log = connect(&mut a, |_| Response::Ok);
        a.paint();
        assert!(offers(&a, Act::Mount) && offers(&a, Act::ToggleWrite) && offers(&a, Act::ToggleAuto));
        a.act(Act::ToggleWrite);
        a.host.ask = |_, _, text| {
            assert!(text.contains("hibernated") && text.contains("Shut Linux down"), "{text}");
            false
        };
        a.act(Act::Mount);
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty(), "mounted without consent");
        a.host.ask = |_, _, _| true;
        a.act(Act::Mount);
        assert_eq!(log_of(&mut a, &log)["Mount"]["mount"]["write"], true);

        // A volume that something speaks against says so, and can't be switched.
        let mut a = staged(true, "disk", 1000, 900, 1.0);
        a.volumes[0].ro_reasons = vec!["Linux is hibernated".into()];
        a.canvas.written = Some(vec![]);
        a.paint_all();
        assert!(offers(&a, Act::Mount) && !offers(&a, Act::ToggleWrite));
        assert!(a.canvas.written.take().unwrap().iter().any(|t| format!("{t:?}").contains("Linux is hibernated")));
        // So does one on several disks, which only gets a view.
        let mut a = staged(true, "disk", 1000, 900, 1.0);
        a.volumes[0].target = Target::Group { members: vec![(1, 1), (2, 1)] };
        a.choices[0].write = true;
        a.paint();
        assert!(offers(&a, Act::Mount) && !offers(&a, Act::ToggleWrite));
        assert!(!a.mount_request(&a.volumes[0], &a.choices[0]).write);

        // Mounted, it can be unmounted, and the other disks can still be read.
        let mut a = staged(true, "disk-mounted", 1000, 900, 1.0);
        a.paint();
        assert!(offers(&a, Act::Unmount) && !offers(&a, Act::Snapshot) && !a.projects(&a.volumes[1]));
        a.selected = 0;
        a.choices[0].write = true;
        a.paint();
        assert!(offers(&a, Act::Mount) && !offers(&a, Act::ToggleWrite));
        assert!(!a.mount_request(&a.volumes[0], &a.choices[0]).write);
    }

    /// What the service was asked first, once the action is over.
    fn log_of(a: &mut App, log: &Log) -> serde_json::Value {
        finish(a);
        log.lock().unwrap()[0].clone()
    }

    #[test]
    fn without_the_driver_an_image_is_browsed_and_the_window_says_why() {
        let mut a = staged(true, "no-driver", 1000, 900, 1.0);
        let log = connect(&mut a, |_| Response::Ok);
        a.choices[0].write = true;
        a.paint();
        assert!(offers(&a, Act::Browse) && offers(&a, Act::Elevate));
        assert!(!offers(&a, Act::Mount) && !offers(&a, Act::ToggleWrite) && !offers(&a, Act::Install));
        let (title, text, ..) = a.next_step().unwrap();
        assert!(title.contains("driver isn't running") && text.contains("doesn't install"));
        a.act(Act::Mount);
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty());
        assert!(!a.mount_request(&a.volumes[0], &a.choices[0]).write);
        // An administrator still gets the read-only view.
        a.host.elevated = true;
        a.paint();
        assert!(offers(&a, Act::Mount) && !offers(&a, Act::ToggleWrite) && !offers(&a, Act::Elevate));
    }

    /// Somebody else's image that never finishes opening is there for an administrator to see
    /// and end, and goes again once it has.
    #[test]
    fn a_mount_that_is_still_being_opened_can_be_cancelled() {
        let mut a = staged(true, "opening", 1000, 640, 1.0);
        let theirs = a.pending.clone();
        let log = connect(&mut a, |r| if matches!(r, Request::Unmount { .. }) { Response::Ok } else { answer(vec![]) });
        a.volumes.truncate(3);
        a.choices.truncate(3);
        a.selected = 0;
        let status = |mounts| Msg::Status { mounts, autos: vec![], host_available: true, driver: DriverState::Ready, notices: vec![] };
        a.receive(status(theirs.clone()));
        assert_eq!((a.volumes.len(), a.choices.len(), a.mounts.len()), (4, 4, 0));
        assert!(a.volumes[3].target == theirs[0].target && a.volumes[3].name() == "debian.img");
        // Also while this window is busy with a mount of its own.
        a.act(Act::Select(3));
        a.set_busy("Mounting…");
        a.paint();
        assert!(offers(&a, Act::CancelMount));
        assert!(!offers(&a, Act::Mount) && !offers(&a, Act::Unmount) && !offers(&a, Act::Browse) && !offers(&a, Act::ToggleWrite));
        a.act(Act::CancelMount);
        while a.asking_status || log.lock().unwrap().is_empty() {
            pump(&mut a);
        }
        assert_eq!(log.lock().unwrap()[0]["Unmount"]["point"], "Z:");
        assert!(a.busy.is_some(), "that is up to the mount itself");
        assert_eq!((a.volumes.len(), a.choices.len(), a.selected, a.pending.len()), (3, 3, 2, 0));
        assert!(a.banner.is_none());

        // Once mounted it keeps its row.
        a.receive(status(theirs.clone()));
        a.receive(status(vec![MountStatus { pending: false, ..theirs[0].clone() }]));
        a.act(Act::Select(3));
        a.busy = None;
        a.paint();
        assert!(a.volumes.len() == 4 && offers(&a, Act::Unmount) && !offers(&a, Act::CancelMount));
    }

    #[test]
    fn a_driver_that_is_taken_says_so() {
        let mut a = staged(true, "taken", 1000, 900, 1.0);
        a.paint();
        assert!(!offers(&a, Act::Mount) && offers(&a, Act::Browse) && offers(&a, Act::ToggleWrite));
    }

    #[test]
    fn automatic_mounts_of_images_never_write() {
        let mut a = staged(true, "image", 1000, 900, 1.0);
        a.host.elevated = true;
        let log = connect(&mut a, |_| Response::Ok);
        a.host.elevated = true;
        a.host.ask = |_, _, _| panic!("asked about writing, which it won't do");
        a.choices[0].write = true;
        a.act(Act::ToggleAuto);
        assert_eq!(log_of(&mut a, &log)["SetAutomount"]["mount"]["write"], false);
        // The choice for mounting by hand stays.
        assert!(a.choices[0].write);
    }

    #[test]
    fn a_lost_drive_is_told_once() {
        let notice = |id, a: &App| Notice {
            id,
            target: a.volumes[1].target.clone(),
            mount_point: "L:".into(),
            reason: crate::drive::FAILED.into(),
        };
        let gone = |notices| Msg::Status { mounts: vec![], autos: vec![], host_available: false, driver: DriverState::Ready, notices };
        let mut a = staged(true, "image-mounted", 1000, 640, 1.0);
        let n = notice(5, &a);
        a.receive(gone(vec![n]));
        let text = a.banner.clone().unwrap();
        assert!(text.0 && text.1.contains("fedora-root at L: is gone") && text.1.contains("unplugged"), "{text:?}");
        assert!(a.mounts.is_empty() && a.seen == 5);
        a.act(Act::Dismiss);
        let n = notice(5, &a);
        a.receive(gone(vec![n]));
        assert!(a.banner.is_none());

        // Nobody asked for this and the service doesn't know about it: it started again.
        let mut a = staged(true, "image-mounted", 1000, 640, 1.0);
        a.receive(gone(vec![]));
        assert!(a.banner.as_ref().unwrap().1.contains("no longer mounted at L:"));

        // Unmounting is no news.
        let mut a = staged(true, "image-mounted", 1000, 640, 1.0);
        connect(&mut a, |r| match r {
            Request::Unmount { .. } => Response::Ok,
            _ => answer(vec![]),
        });
        a.act(Act::Unmount);
        a.receive(gone(vec![]));
        finish(&mut a);
        while a.asking_status {
            pump(&mut a);
        }
        assert_eq!(a.banner, Some((false, "fedora-root is detached from L:".into())));
    }

    /// The service offers that to administrators only, and it takes a second yes.
    #[test]
    fn a_drive_in_use_can_be_unmounted_anyway() {
        for yes in [true, false] {
            let mut a = staged(true, "image-mounted", 1000, 640, 1.0);
            let log = connect(&mut a, |r| match r {
                Request::Unmount { force: true, .. } => Response::Ok,
                Request::Unmount { .. } => Response::InUse("files on L: are still open".into()),
                _ => answer(vec![]),
            });
            if !yes {
                a.host.ask = |_, _, _| false;
            }
            a.act(Act::Unmount);
            finish(&mut a);
            let forced = log.lock().unwrap().iter().filter(|r| r["Unmount"]["force"] == true).count();
            let (bad, text) = a.banner.clone().unwrap();
            assert_eq!((forced == 1, bad), (yes, !yes), "{text}");
            assert!(text.contains(if yes { "detached" } else { "still open" }), "{text}");
        }
    }

    #[test]
    fn an_image_that_was_written_to_is_read_again_once_it_is_detached() {
        let path = unpack("ext4-default.img.gz", "gui-reread");
        let mut a = staged(true, "image-mounted", 1000, 640, 1.0);
        connect(&mut a, |r| match r {
            Request::Unmount { .. } => Response::Ok,
            _ => Response::Status { mounts: vec![], automount_uuids: vec![], host_available: false, driver: DriverState::Ready, notices: vec![] },
        });
        let mut v = volumes::describe_image(&path);
        let used = v.used.replace(1);
        a.mounts[0].target = v.target.clone();
        a.mounts[0].read_only = false;
        let i = a.selected;
        a.volumes[i] = v;
        a.act(Act::Unmount);
        finish(&mut a);
        assert!(used.is_some() && a.volumes[i].used == used);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_service_that_stopped_is_told_apart_from_one_that_was_never_there() {
        let mut a = staged(true, "image-mounted", 1000, 640, 1.0);
        a.receive(Msg::NoService { installed: true });
        a.paint();
        assert!(offers(&a, Act::StartService) && !offers(&a, Act::Install) && !offers(&a, Act::Unmount) && offers(&a, Act::Browse));
        assert!(a.mounts.is_empty() && a.banner.as_ref().unwrap().1.contains("L: went with it"));
        // Dismissed, the next look doesn't bring it back.
        a.act(Act::Dismiss);
        a.receive(Msg::NoService { installed: true });
        assert!(a.banner.is_none());
        a.receive(Msg::NoService { installed: false });
        a.paint();
        assert!(offers(&a, Act::Install) && !offers(&a, Act::StartService));
    }

    #[test]
    fn escape_cancels_too() {
        let mut a = unlocking();
        a.key(VK_ESCAPE);
        assert!(a.busy.is_none() && a.unlocking.is_none());
    }

    #[test]
    fn an_unlock_that_was_waited_for_is_kept() {
        let mut a = unlocking();
        let job = a.unlock_job.load(Relaxed);
        let done = found(&a, job);
        a.receive(done);
        assert!(!a.volumes[0].locked && a.unlocked.len() == 1 && a.busy.is_none() && a.unlocking.is_none());

        let mut a = unlocking();
        a.receive(Msg::Unlocked { job, result: Err("That passphrase doesn't unlock this volume".into()) });
        assert!(a.volumes[0].locked && a.unlocked.is_empty() && a.busy.is_none());
        assert!(a.banner.as_ref().is_some_and(|b| b.0) && a.focus_pass);
    }

    /// The whole way from a passphrase to an open volume in the list, on an image cryptsetup made.
    #[test]
    fn a_real_volume_unlocks_only_for_the_attempt_still_wanted() {
        let path = unpack("luks2-btrfs.img.gz", "unlock.img");
        let locked = volumes::describe_image(&path);
        assert!(locked.locked && locked.error.is_none());

        let mut a = unlocking();
        a.volumes[0] = locked.clone();
        a.unlocking = Some(locked.target.clone());
        let wanted = a.unlock_job.clone();
        wanted.store(2, Relaxed);
        assert!(try_unlock(&locked, b"nixmount", 1, &wanted).is_none(), "an attempt given up on still ran");
        assert!(try_unlock(&locked, b"not it", 2, &wanted).unwrap().is_err());
        let result = try_unlock(&locked, b"nixmount", 2, &wanted).unwrap();
        a.receive(Msg::Unlocked { job: 2, result });
        assert!(!a.volumes[0].locked && a.volumes[0].kind == "btrfs" && a.key_of(&locked.target).is_some());
        std::fs::remove_file(&path).unwrap();
    }

    /// The window with a host that can write, whatever this build has.
    fn writable(scene: &str) -> App {
        let mut a = staged(true, scene, 1000, 900, 1.0);
        a.projected = false;
        for m in &mut a.mounts {
            m.read_only = scene == "mounted-readonly";
        }
        a
    }

    /// The window with a host that only projects volumes, whatever this build has.
    fn projected(scene: &str) -> App {
        let mut a = staged(true, scene, 1000, 900, 1.0);
        a.projected = true;
        for m in &mut a.mounts {
            m.read_only = true;
        }
        a
    }

    #[test]
    fn projected_volumes_never_ask_to_write() {
        let mut a = projected("default");
        let log = connect(&mut a, |_| Response::Ok);
        a.host.ask = |_, _, _| panic!("asked about writing, which it can't do");
        a.choices[0].write = true;
        a.paint();
        assert!(offers(&a, Act::Mount) && !offers(&a, Act::ToggleWrite));
        // Not even a choice left over from somewhere asks the service to write.
        a.act(Act::ToggleWrite);
        assert!(!a.mount_request(&a.volumes[0], &a.choices[0]).write);
        let seen = a.volumes.clone();
        a.receive(Msg::Volumes(seen));
        assert!(!a.choices[0].write);
        a.act(Act::ToggleAuto);
        pump(&mut a);
        assert_eq!(log.lock().unwrap()[0]["SetAutomount"]["mount"]["write"], false);

        let mut a = projected("mounted");
        a.paint();
        assert!(offers(&a, Act::Unmount) && offers(&a, Act::Scrub) && !offers(&a, Act::Snapshot));

        let mut a = writable("default");
        a.paint();
        assert!(offers(&a, Act::ToggleWrite));
    }

    #[test]
    fn projected_encrypted_volumes_are_browsed_and_never_mounted() {
        let mut a = projected("unlocked");
        let log = connect(&mut a, |_| Response::Ok);
        a.paint();
        assert!(offers(&a, Act::Browse) && !offers(&a, Act::Mount) && !offers(&a, Act::ToggleAuto) && !offers(&a, Act::PickLetter));
        a.act(Act::Mount);
        a.act(Act::ToggleAuto);
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty());
        let mut a = writable("unlocked");
        a.paint();
        assert!(offers(&a, Act::Mount));
    }

    #[test]
    fn a_missing_windows_feature_is_named_and_not_reinstalled() {
        let mut a = projected("feature");
        a.paint();
        assert!(offers(&a, Act::WindowsFeatures) && !offers(&a, Act::Install) && !offers(&a, Act::Mount) && offers(&a, Act::Browse));
        let mut a = writable("feature");
        a.paint();
        assert!(offers(&a, Act::Install) && !offers(&a, Act::WindowsFeatures));
        let mut a = projected("setup");
        a.paint();
        assert!(offers(&a, Act::Install));
    }

    /// The whole window in words, as somebody who can't see it gets it.
    #[test]
    fn everything_painted_can_be_read_and_pressed_by_name() {
        let told = |scene: &str| {
            let mut a = staged(true, scene, 1000, 900, 1.0);
            a.paint();
            assert!(a.canvas.written.is_none(), "taken down for nobody");
            a.canvas.written = Some(vec![]);
            a.paint_all();
            let texts = a.canvas.written.take().unwrap();
            let e = a.elements(texts);
            (a, e)
        };
        let find = |all: &[Element], name: &str| all.iter().find(|e| e.name == name).unwrap_or_else(|| panic!("no {name}: {all:#?}")).clone();

        let (a, all) = told("image");
        assert!(all.iter().all(|e| !e.name.is_empty()) && a.regions.iter().all(|r| all.iter().any(|e| e.act.as_ref() == Some(&r.act))));
        let e = find(&all, "Allow writing");
        assert!(e.role == Role::Switch && !e.on && e.enabled && e.description == "Read-only protects the volume");
        assert_eq!(find(&all, "Mount").role, Role::Button);
        assert_eq!(find(&all, "Drive letter: Next free letter").act, Some(Act::PickLetter));
        assert!(find(&all, "home, ext4 · 476.0 GB").on);
        assert_eq!(find(&all, "Volumes").role, Role::Text);

        let (_, all) = told("taken");
        assert!(!find(&all, "Mount").enabled);
        let (_, all) = told("image-mounted");
        assert!(find(&all, "fedora-root, btrfs · 238.0 GB, mounted at L:").on);
        let (a, all) = told("gone");
        assert_eq!(find(&all, &a.banner.unwrap().1).role, Role::Alert);
        find(&all, "Dismiss");
        let (_, all) = told("browser");
        find(&all, "Up one folder");
        assert_eq!(find(&all, "Documents").role, Role::Item);
    }

    #[test]
    fn a_press_that_comes_too_late_does_nothing() {
        let mut a = staged(true, "taken", 1000, 900, 1.0);
        let log = connect(&mut a, |_| Response::Ok);
        a.paint();
        a.receive(Msg::Press(Act::Mount));
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty());
        a.receive(Msg::Press(Act::ToggleWrite));
        assert!(a.choices[0].write);
    }

    type Log = Arc<Mutex<Vec<serde_json::Value>>>;

    /// Gives `a` a service that notes what it is asked, and a user who says yes to everything.
    fn connect(a: &mut App, reply: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Log {
        let log = Log::default();
        let notes = log.clone();
        let call = move |r: &Request| {
            notes.lock().unwrap().push(serde_json::to_value(r).unwrap());
            Ok(reply(r))
        };
        a.host = Host { call: Arc::new(call), elevated: a.host.elevated, ask: |_, _, _| true, ..Host::none() };
        log
    }

    /// Hands the window the next message from its workers. The limit only ends a hung test.
    fn pump(a: &mut App) {
        let m = a.inbox.1.recv_timeout(Duration::from_secs(60)).expect("a worker never answered");
        a.receive(m);
    }

    /// Waits for the action under way. Status answers can come in between.
    fn finish(a: &mut App) {
        while a.busy.is_some() {
            pump(a);
        }
    }

    fn settle(a: &mut App) {
        while a.browser.as_ref().is_none_or(|b| b.loading || b.rows.iter().any(|r| r.kind == FileKind::File && r.size == Size::Pending)) {
            pump(a);
        }
    }

    fn status(a: &App) -> Msg {
        now_mounted(a.mounts.clone())
    }

    fn now_mounted(mounts: Vec<MountStatus>) -> Msg {
        Msg::Status { mounts, autos: vec![], host_available: true, driver: DriverState::Missing, notices: vec![] }
    }

    /// The service's answer when that is all there is to say.
    fn answer(mounts: Vec<MountStatus>) -> Response {
        Response::Status { mounts, host_available: true, automount_uuids: vec![], driver: DriverState::Missing, notices: vec![] }
    }

    /// What the window says about verification for the volume on screen.
    fn verdict(a: &App) -> Option<String> {
        let v = a.current()?;
        a.scrub_line(&v.kind, a.mount_of(v)?).map(|l| l.0)
    }

    /// Two mounted volumes, the second being verified as job 1.
    fn verifying() -> App {
        let mut a = staged(true, "verifying", 1000, 640, 1.0);
        let mut other = a.mounts[0].clone();
        other.target = a.volumes[0].target.clone();
        other.mount_point = "M:".into();
        a.mounts.push(other);
        a
    }

    fn finished(job: u64, point: &str) -> ScrubState {
        ScrubState { job, point: point.into(), scanned_bytes: 1 << 30, ..ScrubState::default() }
    }

    #[test]
    fn a_verification_result_stays_with_its_volume() {
        let mut a = verifying();
        a.act(Act::Select(0));
        // Another volume says what it waits for, and can't start a second pass meanwhile.
        assert!(verdict(&a).unwrap().contains("fedora-root at L:"));
        a.paint();
        assert!(!offers(&a, Act::Scrub));
        a.receive(Msg::Scrub { job: 1, result: Ok(finished(1, "L:")) });
        assert_eq!(verdict(&a), None, "one volume's result showed for another");
        a.paint();
        assert!(offers(&a, Act::Scrub));
        a.act(Act::Select(1));
        assert!(verdict(&a).unwrap().starts_with("No checksum errors"));
    }

    #[test]
    fn answers_about_other_passes_are_not_taken_for_this_one() {
        // Late, about the pass before this one.
        let mut a = verifying();
        a.scrub.as_mut().unwrap().state.job = 2;
        a.receive(Msg::Scrub { job: 1, result: Ok(finished(1, "L:")) });
        assert!(a.scrub.as_ref().unwrap().running());
        // Another pass replaced this one, the connection broke, or it names another letter.
        for wrong in [Ok(finished(3, "L:")), Ok(finished(2, "M:")), Err("gone".into())] {
            let mut a = verifying();
            a.scrub.as_mut().unwrap().state.job = 2;
            a.receive(Msg::Scrub { job: 2, result: wrong });
            assert!(verdict(&a).unwrap().contains("outcome is unknown"));
        }
    }

    #[test]
    fn a_verification_result_goes_with_its_mount() {
        // Detached, and something else mounted at the same letter.
        let mut a = verifying();
        a.receive(Msg::Scrub { job: 1, result: Ok(finished(1, "L:")) });
        a.mounts.remove(0);
        a.mounts[0].mount_point = "L:".into();
        let now = status(&a);
        a.receive(now);
        assert!(a.scrub.is_none());
        // The same volume mounted again between two looks: its counters started over.
        let mut a = verifying();
        a.receive(Msg::Scrub { job: 1, result: Ok(finished(1, "L:")) });
        let now = status(&a);
        a.receive(now);
        assert!(a.scrub.is_some());
        let mut mounts = a.mounts.clone();
        mounts[0].reads = 3;
        a.receive(now_mounted(mounts));
        assert!(a.scrub.is_none());
    }

    #[test]
    fn a_pass_that_never_started_leaves_nothing_running() {
        let mut a = verifying();
        a.scrub = None;
        connect(&mut a, |_| Response::Error("a scrub is already running".into()));
        a.act(Act::Scrub);
        pump(&mut a);
        assert!(a.scrub.is_none() && a.busy.is_none());
        assert!(a.banner.as_ref().unwrap().1.contains("fedora-root: a scrub is already running"));

        // Selecting another volume while it starts doesn't hand the pass to that one.
        let mut a = verifying();
        a.scrub = None;
        connect(&mut a, |_| Response::Scrub(ScrubState { job: 7, running: true, point: "L:".into(), ..ScrubState::default() }));
        a.act(Act::Scrub);
        a.act(Act::Select(0));
        pump(&mut a);
        let w = a.scrub.as_ref().unwrap();
        assert!(w.state.job == 7 && w.target == a.volumes[1].target && w.running());
    }

    #[test]
    fn polls_never_pile_up_behind_a_slow_service() {
        let mut a = verifying();
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let log = connect(&mut a, move |r| {
            let _ = gate.lock().unwrap().recv();
            match r {
                Request::Status { .. } => answer(vec![]),
                _ => Response::Scrub(ScrubState { job: 1, running: true, point: "L:".into(), ..ScrubState::default() }),
            }
        });
        for _ in 0..5 {
            a.poll_scrub();
            a.poll_status();
        }
        drop(release);
        pump(&mut a);
        pump(&mut a);
        assert_eq!(log.lock().unwrap().len(), 2, "one question of each kind at a time");
        // Answered, so it can be asked again.
        assert!(!a.asking_scrub && !a.asking_status);
    }

    #[test]
    fn a_status_from_before_the_last_change_is_asked_for_again() {
        let mut a = staged(true, "mounted", 1000, 640, 1.0);
        let old = status(&a);
        connect(&mut a, |_| answer(vec![]));
        // A poll is on its way when the unmount finishes.
        a.asking_status = true;
        a.receive(Msg::Done { note: None });
        a.mounts.clear();
        a.receive(old);
        assert!(a.mounts.is_empty() && a.asking_status, "the old answer was believed");
        pump(&mut a);
        assert!(a.mounts.is_empty() && !a.asking_status);
    }

    #[test]
    fn a_service_in_trouble_is_not_called_missing() {
        let mut a = staged(true, "mounted", 1000, 640, 1.0);
        a.receive(Msg::StatusFailed("The settings can't be read".into()));
        a.paint();
        assert!(!offers(&a, Act::Install) && a.banner.is_some() && a.mounts.len() == 1);
        a.act(Act::Dismiss);
        a.receive(Msg::StatusFailed("The settings can't be read".into()));
        assert!(a.banner.is_none(), "dismissed, and the next poll brought it back");
    }

    #[test]
    fn automatic_writing_needs_its_own_consent() {
        let saved = |log: &Log| log.lock().unwrap().iter().find_map(|r| r.get("SetAutomount").cloned());
        let write = Choice { write: true, ..Choice::default() };

        let mut a = writable("default");
        let log = connect(&mut a, |_| Response::Ok);
        a.choices[0] = write.clone();
        a.host.ask = |_, title, text| {
            assert!(title.contains("Always") && title.contains("home") && text.contains("hibernated") && text.contains("without asking"));
            false
        };
        a.act(Act::ToggleAuto);
        assert!(a.busy.is_none() && saved(&log).is_none(), "saved without consent");

        a.host.ask = |_, _, _| true;
        a.act(Act::ToggleAuto);
        finish(&mut a);
        let mount = saved(&log).unwrap()["mount"].clone();
        assert_eq!((&mount["write"], &mount["expected_uuid"]), (&true.into(), &a.volumes[0].uuid.clone().into()));

        // Read-only needs no question.
        a.host.ask = |_, _, _| panic!("asked about a read-only mount");
        a.choices[0] = Choice::default();
        a.act(Act::ToggleAuto);
        finish(&mut a);
        assert!(a.choices[0].saved && !a.choices[0].write);
    }

    /// The image can't be opened while it is mounted, and doesn't have to be: the list has its UUID.
    #[test]
    fn a_mounted_image_can_be_made_automatic_and_not() {
        let mut a = staged(true, "image-mounted", 1000, 900, 1.0);
        a.host.elevated = true;
        a.selected = a.volumes.iter().position(|v| v.target == a.mounts[0].target).unwrap();
        let v = a.volumes[a.selected].clone();
        assert!(matches!(v.target, Target::Image { .. }) && !v.uuid.is_empty());
        for on in [true, false] {
            let log = connect(&mut a, |_| Response::Ok);
            a.autos = if on { vec![] } else { vec![v.uuid.clone()] };
            a.paint();
            assert!(offers(&a, Act::ToggleAuto));
            a.act(Act::ToggleAuto);
            let r = log_of(&mut a, &log)["SetAutomount"].clone();
            assert!(r["uuid"] == v.uuid && r["mount"].is_object() == on, "{r}");
        }
    }

    /// With automatic mounting on, the options on screen and the saved ones can't drift apart.
    #[test]
    fn changing_options_updates_the_saved_mount_or_nothing() {
        let mut a = writable("default");
        a.autos = vec![a.volumes[0].uuid.clone()];
        a.choices[0] = Choice { write: true, saved: true, letter: None };
        connect(&mut a, |_| Response::Error("the disk is full".into()));
        a.act(Act::ToggleWrite);
        pump(&mut a);
        assert!(a.choices[0].write && a.banner.as_ref().unwrap().1.contains("stays as it was"));

        let log = connect(&mut a, |_| Response::Ok);
        a.act(Act::ToggleWrite);
        finish(&mut a);
        assert!(!a.choices[0].write && a.choices[0].saved);
        let log = log.lock().unwrap();
        assert!(log.iter().any(|r| r["SetAutomount"]["mount"]["write"] == false));
    }

    #[test]
    fn options_and_selection_follow_the_volume_and_not_its_place() {
        let mut a = writable("default");
        for (i, v) in a.volumes.iter_mut().enumerate() {
            v.uuid = format!("uuid-{i}");
        }
        a.choices[1] = Choice { write: true, letter: Some('Q'), saved: false };
        a.selected = 1;
        // The same disks in another order.
        let mut next = a.volumes.clone();
        next.reverse();
        next.swap(0, 1);
        a.receive(Msg::Volumes(next.clone()));
        assert_eq!((a.selected, a.volumes[a.selected].uuid.as_str()), (0, "uuid-1"));
        assert!(a.choices[0].write && a.choices[0].letter == Some('Q'));
        // Another disk took that number. It gets neither the write consent nor the letter.
        next[0].uuid = "somebody-else".into();
        a.receive(Msg::Volumes(next));
        assert_eq!(a.choices[0], Choice::default());
    }

    #[test]
    fn a_key_is_dropped_when_another_disk_takes_the_place() {
        let mut a = unlocking();
        a.projected = false;
        a.volumes[0].uuid = "header".into();
        let locked = a.volumes[0].clone();
        let done = {
            let mut open = locked.clone();
            (open.locked, open.uuid) = (false, "inside".into());
            Msg::Unlocked { job: 0, result: Ok((luks::Key::from_bytes(vec![7; 64]), Box::new(open))) }
        };
        a.receive(done);
        a.choices[0].write = true;
        assert_eq!(a.mount_request(&a.volumes[0], &a.choices[0]).expected_uuid.as_deref(), Some("inside"));
        assert_eq!(a.mount_request(&locked, &a.choices[0]).expected_uuid, None);
        // A scan sees the header again, and that is still the volume unlocked here.
        a.receive(Msg::Volumes(vec![locked.clone()]));
        assert!(!a.volumes[0].locked && a.choices[0].write && a.unlocked.len() == 1);
        let other = Volume { uuid: "another header".into(), ..locked };
        a.receive(Msg::Volumes(vec![other]));
        assert!(a.volumes[0].locked && !a.choices[0].write && a.unlocked.is_empty());
    }

    #[test]
    fn a_read_only_mount_offers_no_snapshots() {
        let delete = || Act::DeleteSubvolume("@home".into());
        let mut a = writable("mounted");
        a.paint();
        assert!(offers(&a, Act::Snapshot) && offers(&a, delete()));

        let mut a = writable("mounted-readonly");
        let log = connect(&mut a, |_| Response::Ok);
        a.paint();
        assert!(offers(&a, Act::Unmount) && !offers(&a, Act::Snapshot) && !offers(&a, delete()));
        a.act(Act::Snapshot);
        a.act(delete());
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty());
    }

    #[test]
    fn a_snapshot_says_what_it_leaves_out() {
        let a = staged(true, "mounted", 1000, 640, 1.0);
        let (_, text) = snapshot_scope("fedora-root", &a.mounts[0]);
        for part in ["fedora-root", "L:", "@home", "isn't a backup"] {
            assert!(text.contains(part), "{text}");
        }
    }

    #[test]
    fn a_verification_report_counts_errors_it_has_no_text_for() {
        let mut s = finished(1, "L:");
        assert!(!scrub_report("btrfs", &s).1);
        // ext checks its own structures, so it must not claim to have verified file contents.
        assert!(!scrub_report("ext4", &s).0.contains("1.0 GB"));
        s.error_count = 1204;
        let (text, bad) = scrub_report("btrfs", &s);
        assert!(bad && text.starts_with("1204 problems"), "{text}");
        s.errors = vec!["tree block 5".into()];
        assert!(scrub_report("btrfs", &s).0.ends_with("tree block 5\n…and 1203 more"));
        // A service that only sends messages is still believed.
        s.error_count = 0;
        assert!(scrub_report("btrfs", &s).1);
        s = ScrubState { running: true, done: 150, total: 100, ..ScrubState::default() };
        assert_eq!(scrub_report("btrfs", &s).0, "Verifying… 99%");
    }

    #[test]
    fn names_that_differ_look_different() {
        assert_eq!(shown("ünï çödé 👩‍💻.txt".as_bytes()), "ünï çödé 👩‍💻.txt");
        let names: [&[u8]; 8] = [
            b"caf\xE9", b"caf\xEA", "caf\u{FFFD}".as_bytes(), "\u{FFFD}[E9]".as_bytes(), b"\xE9",
            "a\u{202E}b".as_bytes(), "a\u{200B}b".as_bytes(), b"a\nb",
        ];
        for (i, a) in names.iter().enumerate() {
            assert!(names[..i].iter().all(|b| shown(a) != shown(b)));
            assert!(!shown(a).contains(['\u{202E}', '\u{200B}', '\n']));
        }
    }

    /// A folder of `files` whose listing can fail part way, and nothing else.
    struct Folder {
        files: Vec<(&'static [u8], FileKind)>,
        fails: bool,
    }

    impl Filesystem for Folder {
        fn info(&self) -> fscore::VolumeInfo {
            fscore::VolumeInfo::default()
        }
        fn root(&self) -> Ino {
            Ino { tree: 0, id: 0 }
        }
        fn read_dir(&self, dir: Ino, _: u64, out: &mut dyn FnMut(u64, DirEntry) -> bool) -> fscore::Result<()> {
            assert!(dir.id < 100, "a crash inside the engine");
            for (i, (name, kind)) in self.files.iter().enumerate() {
                let e = DirEntry { name: name.to_vec(), ino: Ino { tree: 0, id: i as u64 + 1 }, kind: *kind };
                if !out(i as u64 + 1, e) {
                    return Ok(());
                }
            }
            if self.fails { Err(fscore::FsError::Corrupt("bad block".into())) } else { Ok(()) }
        }
        fn stat(&self, _: Ino) -> fscore::Result<fscore::Stat> {
            Err(fscore::FsError::Corrupt("bad inode".into()))
        }
        fn lookup(&self, _: Ino, _: &[u8]) -> fscore::Result<Ino> {
            unreachable!("the browser goes by inode")
        }
        fn read(&self, _: Ino, _: u64, _: &mut [u8]) -> fscore::Result<usize> {
            unreachable!()
        }
        fn read_link(&self, _: Ino) -> fscore::Result<Vec<u8>> {
            unreachable!()
        }
        fn list_xattrs(&self, _: Ino) -> fscore::Result<Vec<Vec<u8>>> {
            unreachable!()
        }
        fn get_xattr(&self, _: Ino, _: &[u8]) -> fscore::Result<Vec<u8>> {
            unreachable!()
        }
        fn create(&self, _: Ino, _: &[u8], _: fscore::NewNode, _: fscore::Owner) -> fscore::Result<Ino> {
            unreachable!()
        }
        fn link(&self, _: Ino, _: Ino, _: &[u8]) -> fscore::Result<()> {
            unreachable!()
        }
        fn unlink(&self, _: Ino, _: &[u8]) -> fscore::Result<()> {
            unreachable!()
        }
        fn rmdir(&self, _: Ino, _: &[u8]) -> fscore::Result<()> {
            unreachable!()
        }
        fn rename(&self, _: Ino, _: &[u8], _: Ino, _: &[u8], _: bool) -> fscore::Result<()> {
            unreachable!()
        }
        fn write(&self, _: Ino, _: u64, _: &[u8]) -> fscore::Result<usize> {
            unreachable!()
        }
        fn set_attr(&self, _: Ino, _: &fscore::SetAttr) -> fscore::Result<fscore::Stat> {
            unreachable!()
        }
        fn sync(&self) -> fscore::Result<()> {
            unreachable!()
        }
        fn unmount(&self) -> fscore::Result<()> {
            unreachable!()
        }
    }

    /// The window with `f` open in its browser and the root being read.
    fn browsing(f: Folder) -> App {
        let mut a = staged(true, "default", 1000, 640, 1.0);
        let b = Browser::new(Some(Arc::new(f)), &a.volumes[0]);
        let job = a.browse_job.load(Relaxed);
        a.receive(Msg::Opened { job, result: Ok(Box::new(b)) });
        a
    }

    #[test]
    fn a_folder_that_fails_to_read_is_not_an_empty_one() {
        let mut a = browsing(Folder { files: vec![], fails: true });
        assert!(a.browser.as_ref().unwrap().loading);
        settle(&mut a);
        assert!(a.browser.as_ref().unwrap().problem.as_ref().unwrap().contains("can't be read"));

        let mut a = browsing(Folder { files: vec![(b"b", FileKind::File), (b"a", FileKind::File), (b"z", FileKind::Dir)], fails: true });
        settle(&mut a);
        let b = a.browser.as_ref().unwrap();
        assert!(b.problem.as_ref().unwrap().contains("Only part"));
        assert_eq!(b.rows.iter().map(|r| r.name.as_slice()).collect::<Vec<_>>(), [b"z", b"a", b"b"]);
        assert_eq!(b.rows[1].size, Size::Unreadable);

        let mut a = browsing(Folder { files: vec![], fails: false });
        settle(&mut a);
        assert!(a.browser.as_ref().unwrap().problem.is_none());
    }

    #[test]
    fn a_huge_folder_is_cut_short_and_says_so() {
        let f = Folder { files: vec![(b"a", FileKind::File), (b"b", FileKind::File), (b"c", FileKind::File)], fails: false };
        let (rows, problem) = read_folder(&f, f.root(), 2, &|| true).unwrap();
        assert!(rows.len() == 2 && problem.unwrap().contains("Only 2"));
        let (rows, problem) = read_folder(&f, f.root(), 3, &|| true).unwrap();
        assert!(rows.len() == 3 && problem.is_none());
        assert!(read_folder(&f, f.root(), 3, &|| false).is_none(), "read on for nobody");
    }

    #[test]
    fn a_crash_while_reading_a_folder_ends_the_wait() {
        let mut a = browsing(Folder { files: vec![], fails: false });
        settle(&mut a);
        a.browser.as_mut().unwrap().path.push((b"bad".to_vec(), Ino { tree: 0, id: 100 }));
        a.list();
        settle(&mut a);
        assert!(a.browser.as_ref().unwrap().problem.as_ref().unwrap().contains(CRASHED));
        // And there is a way back out.
        a.act(Act::BrowseUp);
        settle(&mut a);
        assert!(a.browser.as_ref().unwrap().problem.is_none());
    }

    #[test]
    fn late_folders_do_not_land_in_the_wrong_place() {
        let dir = |n: &[u8]| Row { name: n.to_vec(), ino: Ino { tree: 0, id: 1 }, kind: FileKind::Dir, size: Size::Pending };
        let mut a = browsing(Folder { files: vec![(b"sub", FileKind::Dir)], fails: false });
        let old = a.browse_job.load(Relaxed);
        settle(&mut a);
        a.act(Act::BrowseRow(0));
        a.act(Act::BrowseRow(0));
        assert_eq!(a.browser.as_ref().unwrap().path.len(), 1);
        a.receive(Msg::Listed { job: old, rows: vec![dir(b"late")], problem: None });
        let b = a.browser.as_ref().unwrap();
        assert!(b.loading && b.rows.is_empty());
        // Nor does a volume that took too long to open replace the one chosen since.
        a.act(Act::CloseBrowser);
        a.busy = Some("Opening…".into());
        a.opening = Some(a.volumes[0].target.clone());
        let job = a.browse_job.load(Relaxed);
        a.act(Act::Select(1));
        assert!(a.busy.is_none() && a.opening.is_none());
        a.busy = Some("Mounting…".into());
        let b = Browser::new(None, &a.volumes[0]);
        a.receive(Msg::Opened { job, result: Ok(Box::new(b)) });
        assert!(a.browser.is_none() && a.busy.is_some());
    }

    #[test]
    fn links_are_refused_before_asking_where_to_put_them() {
        let mut a = browsing(Folder { files: vec![(b"link", FileKind::Symlink)], fails: false });
        while a.browser.as_ref().unwrap().loading {
            pump(&mut a);
        }
        a.act(Act::BrowseRow(0));
        assert!(a.export_source().is_err_and(|e| e.contains("link")));
    }

    /// Unpacks a fixture image to a file of its own.
    fn unpack(fixture: &str, name: &str) -> PathBuf {
        use std::io::Read;
        let packed = std::fs::File::open(format!("{}/../tests/fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let mut image = vec![];
        flate2::read::GzDecoder::new(packed).read_to_end(&mut image).unwrap();
        let path = std::env::temp_dir().join(format!("nixmount-gui-{}-{name}", std::process::id()));
        std::fs::write(&path, image).unwrap();
        path
    }

    /// Two folders whose names are different bytes but the same text once made into a string.
    #[test]
    fn folders_that_read_the_same_open_and_export_apart() {
        let path = unpack("ext4-default.img.gz", "names.img");
        let target = Target::Image { path: path.clone(), partition: None };
        let names: [&[u8]; 2] = [b"caf\xE9", b"caf\xEA"];
        let fs = volumes::open(&target, MountOpts { write: true, cache_bytes: 0 }, None).unwrap();
        for (i, name) in names.iter().enumerate() {
            let own = |mode| fscore::Owner { mode, uid: 0, gid: 0 };
            let dir = fs.create(fs.root(), name, fscore::NewNode::Dir, own(0o755)).unwrap();
            let file = fs.create(dir, b"who", fscore::NewNode::File, own(0o644)).unwrap();
            fs.write(file, 0, &vec![b'0' + i as u8; i + 1]).unwrap();
        }
        fs.unmount().unwrap();
        drop(fs);

        let mut a = staged(true, "default", 1000, 640, 1.0);
        a.volumes[0] = volumes::describe_image(&path);
        let out = std::env::temp_dir().join(format!("nixmount-gui-{}-out", std::process::id()));
        std::fs::create_dir(&out).unwrap();
        for (i, name) in names.iter().enumerate() {
            a.act(Act::Browse);
            settle(&mut a);
            let at = a.browser.as_ref().unwrap().rows.iter().position(|r| r.name == *name).unwrap();
            a.act(Act::BrowseRow(at));
            let (fs, ino, leaf) = a.export_source().unwrap();
            a.act(Act::BrowseRow(at));
            settle(&mut a);
            assert_eq!(a.browser.as_ref().unwrap().rows[0].size, Size::Known(i as u64 + 1));
            a.export_to(fs, ino, &leaf, &out);
            finish(&mut a);
            assert!(a.banner.as_ref().is_some_and(|b| !b.0), "{:?}", a.banner);
            a.act(Act::CloseBrowser);
        }
        let mut got: Vec<Vec<u8>> =
            std::fs::read_dir(&out).unwrap().map(|d| std::fs::read(d.unwrap().path().join("who")).unwrap()).collect();
        got.sort();
        assert_eq!(got, [b"0".to_vec(), b"11".to_vec()]);

        // A different volume in the same place is refused, not opened.
        a.volumes[0].uuid = "what was there before".into();
        a.act(Act::Browse);
        finish(&mut a);
        assert!(a.browser.is_none() && a.banner.as_ref().unwrap().1.contains("different volume"));
        drop(a);
        std::fs::remove_dir_all(&out).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// Something arriving in the background must not change what Enter is about to do.
    #[test]
    fn the_keyboard_stays_on_what_it_was_put_on() {
        let mut a = staged(true, "default", 1000, 640, 1.0);
        a.paint();
        a.focus = Some(Act::Mount);
        // Mounted from elsewhere: where Mount was there are other buttons now.
        let log = connect(&mut a, |_| Response::Ok);
        let mounts = staged(true, "mounted", 1000, 640, 1.0).mounts;
        a.mounts = mounts;
        a.mounts[0].target = a.volumes[0].target.clone();
        a.paint();
        a.key(VK_RETURN);
        assert!(a.busy.is_none() && log.lock().unwrap().is_empty());
    }
}

//! The Windows service: owns all mounts, so they outlive the interface, reach every
//! logon session, and shut down cleanly with the machine.
use crate::attempt::{within, Attempt, LOOK_LIMIT};
use crate::caller::Caller;
use crate::config::{Automount, Config};
use crate::ipc::{self, Request, Response, ScrubState, Secret};
use crate::mounts::{Found, MountRequest, Mounts, NEEDS_ADMIN};
use crate::disk::watch;
use crate::volumes;
use crate::wide;
use fscore::{FileDev, Filesystem, FsError};
use std::collections::BTreeSet;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows_sys::Win32::System::RemoteDesktop::WTSSESSION_NOTIFICATION;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    RegisterDeviceNotificationW, WTS_SESSION_LOGOFF, DBT_DEVTYP_DEVICEINTERFACE, DEV_BROADCAST_DEVICEINTERFACE_W, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND,
};

pub const NAME: &str = "NixMount";
pub const NO_AUTO_ENCRYPTED: &str = "Encrypted volumes can't mount automatically, because NixMount never stores passphrases";
const SERVICE_WIN32_OWN: u32 = SERVICE_WIN32_OWN_PROCESS;
const DBT_DEVICEARRIVAL: u32 = 0x8000;
const DBT_DEVICEREMOVECOMPLETE: u32 = 0x8004;
const DEVICE_NOTIFY_SERVICE_HANDLE: u32 = 1;

#[derive(Default)]
struct State {
    mounts: Arc<Mounts>,
    scrubs: Scrubs,
}

static STATE: OnceLock<State> = OnceLock::new();
static STATUS_HANDLE: Mutex<usize> = Mutex::new(0);

static STOP: OnceLock<std::sync::mpsc::Sender<u32>> = OnceLock::new();

fn set_state(state: u32, accept: u32, exit: u32) {
    let h = *STATUS_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN,
        dwCurrentState: state,
        dwControlsAccepted: accept,
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 15_000,
    };
    // SAFETY: `h` was returned by RegisterServiceCtrlHandlerExW.
    unsafe { SetServiceStatus(h as SERVICE_STATUS_HANDLE, &st) };
}

unsafe extern "system" fn control(code: u32, ty: u32, data: *mut std::ffi::c_void, _ctx: *mut std::ffi::c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(stop) = STOP.get() { let _ = stop.send(NO_ERROR); }
            NO_ERROR
        }
        SERVICE_CONTROL_DEVICEEVENT => {
            if ty == DBT_DEVICEARRIVAL || ty == DBT_DEVICEREMOVECOMPLETE {
                device_changed();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_POWEREVENT => {
            match ty {
                PBT_APMSUSPEND => before_sleep(),
                PBT_APMRESUMEAUTOMATIC => after_sleep(),
                _ => {}
            }
            NO_ERROR
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            if ty == WTS_SESSION_LOGOFF && !data.is_null() {
                // SAFETY: Windows passes this structure with this event.
                let session = unsafe { (*data.cast::<WTSSESSION_NOTIFICATION>()).dwSessionId };
                std::thread::spawn(move || if let Some(s) = STATE.get() { s.mounts.signed_out(session) });
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// How long Windows is kept from sleeping. It doesn't wait for much longer.
const SLEEP_LIMIT: std::time::Duration = std::time::Duration::from_secs(4);

/// Saves everything and lets nothing more reach the disks: Linux may start before Windows wakes
/// up. "Shut down" is one of these too, unless fast startup is off.
fn before_sleep() {
    let (send, done) = std::sync::mpsc::channel();
    // On its own thread, because a broken disk can take forever.
    std::thread::spawn(move || {
        if let Some(s) = STATE.get() { let _ = s.mounts.sync_all(); }
        watch::hold();
        let _ = send.send(());
    });
    let _ = done.recv_timeout(SLEEP_LIMIT);
}

/// Gives up what somebody else changed meanwhile, or took away.
fn after_sleep() {
    watch::release();
    std::thread::spawn(|| if let Some(s) = STATE.get() { s.mounts.prune_missing() });
    device_changed();
}

/// Reacts to disks coming and going. One unplug raises a burst of events, and control
/// handlers must return quickly, so a single worker settles and then handles them all.
fn device_changed() {
    static PENDING: AtomicBool = AtomicBool::new(false);
    if PENDING.swap(true, Ordering::AcqRel) {
        return;
    }
    std::thread::spawn(|| {
        // Partitions appear some time after their disk, with no event of their own, and a
        // slow USB drive can take seconds. So look again until everything has turned up.
        for (i, seconds) in [2, 3, 5, 10].into_iter().enumerate() {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            if i == 0 {
                PENDING.store(false, Ordering::Release);
            }
            let Some(s) = STATE.get() else { return };
            s.mounts.prune_missing();
            if automount(&s.mounts) {
                return;
            }
        }
    });
}

/// Asks for disk arrival and removal events, the job of the original driver's PnP code.
fn watch_devices(h: SERVICE_STATUS_HANDLE) {
    // SAFETY: an all-zero filter is valid before its fields are set.
    let mut filter: DEV_BROADCAST_DEVICEINTERFACE_W = unsafe { std::mem::zeroed() };
    filter.dbcc_size = size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as u32;
    filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
    filter.dbcc_classguid = GUID::from_u128(0x53F56307_B6BF_11D0_94F2_00A0C91EFB8B);
    // SAFETY: the filter is valid for the call. Failure only costs hotplug automounting.
    unsafe { RegisterDeviceNotificationW(h, (&raw const filter).cast(), DEVICE_NOTIFY_SERVICE_HANDLE) };
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(NAME);
    // SAFETY: `name` is NUL-terminated, `control` has the documented signature.
    let h = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), null_mut()) };
    *STATUS_HANDLE.lock().unwrap_or_else(|e| e.into_inner()) = h as usize;
    if h.is_null() { return; }
    set_state(SERVICE_START_PENDING, 0, NO_ERROR);
    let (stop, shutdown) = std::sync::mpsc::channel();
    let _ = STOP.set(stop.clone());
    let mounts = Arc::new(Mounts::default());
    let _ = STATE.set(State { mounts: mounts.clone(), ..State::default() });
    watch_devices(h);
    set_state(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_POWEREVENT | SERVICE_ACCEPT_SESSIONCHANGE, NO_ERROR);
    // Scanning disks can take a while, and the service manager shouldn't wait for it.
    std::thread::spawn(move || {
        // A service that was killed can have left the letter of a drive that no longer works.
        mounts.drives.clear();
        automount(&mounts);
    });
    std::thread::spawn(move || serve(stop));
    let mut exit = shutdown.recv().unwrap_or(windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE);
    set_state(SERVICE_STOP_PENDING, 0, NO_ERROR);
    if STATE.get().is_some_and(|s| s.mounts.unmount_all().is_err()) {
        exit = windows_sys::Win32::Foundation::ERROR_WRITE_FAULT;
    }
    set_state(SERVICE_STOPPED, 0, exit);
}

/// Answers requests for as long as the service runs. Drives stay mounted while the pipe's name is
/// taken, which only an administrator can do, such as with `service debug`.
fn serve(stop: std::sync::mpsc::Sender<u32>) {
    let serving = std::panic::catch_unwind(|| loop {
        match ipc::Server::open() {
            Ok(server) => server.run(handle),
            Err(_) => std::thread::sleep(std::time::Duration::from_secs(1)),
        }
    });
    // Without this thread nobody could reach the service, not even to unmount.
    if serving.is_err() {
        let _ = stop.send(windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE);
    }
}

/// Volumes the user unmounted by hand. Every disk that arrives runs automount, and that
/// shouldn't bring back a volume someone just detached. Unplugging the volume clears it.
static DISMISSED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn dismissed() -> std::sync::MutexGuard<'static, BTreeSet<String>> {
    DISMISSED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Mounts remembered volumes that are present. Returns false if one isn't there yet or
/// wouldn't mount, which is worth another look once the disk has settled.
///
/// They come back as read-only views that everybody sees. A drive belongs to one sign-in, and
/// nobody has signed in yet.
fn automount(mounts: &Arc<Mounts>) -> bool {
    // Overlapping device events must not mount one volume twice.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(cfg) = Config::load() else { return false };
    if cfg.automounts.is_empty() {
        return true;
    }
    let present = volumes::scan_disks();
    let mounted = mounts.trusted_uuids();
    let is_image = |a: &Automount| matches!(a.mount.target, volumes::Target::Image { .. });
    // An image file never gets unplugged, so its dismissal lasts until the service restarts.
    dismissed().retain(|u| {
        present.iter().any(|v| v.uuid == *u) || cfg.automounts.iter().any(|a| a.uuid == *u && is_image(a))
    });
    let mut settled = true;
    for a in &cfg.automounts {
        // A saved writable rule from an older installation must stay dormant.
        if a.mount.check_host(false).is_err() || dismissed().contains(&a.uuid) || mounted.contains(&a.uuid) {
            continue;
        }
        let mut req = a.mount.clone();
        req.expected_uuid = Some(a.uuid.clone());
        if !is_image(a) {
            let mut choices = present.iter().filter(|v| v.uuid == a.uuid && !v.encrypted && v.error.is_none());
            let Some(v) = choices.next() else { settled = false; continue };
            if choices.next().is_some() { settled = false; continue; }
            req.target = v.target.clone();
        }
        settled &= mounts.automount(req, a.owner.as_deref()).is_ok();
    }
    settled
}

/// What somebody signed in may ask without administrator rights. It is all about image files
/// they can open themselves and drives they mounted. `Mounts` checks whose those are.
fn for_everyone(r: &Request) -> bool {
    match r {
        Request::Status { .. } | Request::Scan | Request::Describe { .. } | Request::Scrub { .. } | Request::ScrubProgress { .. } => true,
        Request::Unmount { force, .. } => !force,
        Request::Mount { mount, .. } => matches!(mount.target, volumes::Target::Image { .. }),
        Request::Sync
        | Request::Snapshot { .. }
        | Request::CreateSubvolume { .. }
        | Request::DeleteSubvolume { .. }
        | Request::SetAutomount { .. } => false,
    }
}

fn handle(who: &Caller, r: Request) -> Response {
    let Some(s) = STATE.get() else { return Response::Error("service is starting".into()) };
    let done = |r: Result<(), String>| r.map_or_else(Response::Error, |()| Response::Ok);
    if !who.admin && !for_everyone(&r) {
        return Response::Error(NEEDS_ADMIN.into());
    }
    match r {
        Request::Status { seen } => {
            let autos = match Config::load() {
                Ok(c) if who.admin => c.automounts,
                Err(e) if who.admin => return Response::Error(e),
                _ => vec![],
            };
            Response::Status {
                mounts: s.mounts.status(who),
                host_available: crate::host::available(),
                drives: s.mounts.drives.supported,
                automount_uuids: autos.into_iter()
                    .filter(|a| a.mount.check_host(false).is_ok())
                    .map(|a| a.uuid).collect(),
                notices: s.mounts.notices(who, seen),
            }
        }
        // One they may not know about is no different from one that isn't mounted.
        Request::Describe { target } => Response::Volumes(s.mounts.describe(&target, who).into_iter().collect()),
        // Their images they can read themselves.
        Request::Scan if !who.admin => Response::Volumes(s.mounts.volumes(who)),
        Request::Scan => {
            let mut all = volumes::scan_disks();
            let cfg = match Config::load() {
                Ok(c) => c,
                Err(e) => return Response::Error(e),
            };
            for path in &cfg.images {
                let target = volumes::Target::Image { path: path.clone(), partition: None };
                let v = s.mounts.describe(&target, who).unwrap_or_else(|| look_at(path, who));
                if !all.iter().any(|x| x.target == v.target) {
                    all.push(v);
                }
            }
            // A partition mounted read-write is locked, so a rescan can't see it. An encrypted
            // one shows only its header to a scan, while the mount knows what it holds.
            for v in s.mounts.volumes(who) {
                match all.iter_mut().find(|x| x.target == v.target) {
                    Some(x) if x.encrypted || x.error.is_some() => *x = v,
                    Some(_) => {}
                    None => all.push(v),
                }
            }
            Response::Volumes(all)
        }
        Request::Mount { mount, key } => {
            s.mounts.mount(mount, key.map(Secret::into_key), who).map_or_else(Response::Error, Response::Mounted)
        }
        Request::Unmount { point, force } => {
            let found = match s.mounts.find(&point, who) {
                Ok(found) => found,
                Err(e) => return Response::Error(e),
            };
            // Dismissed before it is detached, or an automount running now would see a
            // remembered volume that is neither mounted nor dismissed, and bring it back.
            let uuid = found.trusted_uuid();
            if let Some(u) = &uuid {
                dismissed().insert(u.clone());
            }
            let result = s.mounts.unmount(found, force);
            if let (Err(_) | Ok(false), Some(u)) = (&result, &uuid) {
                dismissed().remove(u);
            }
            match result {
                Ok(false) => {
                    let e = format!("files on {point} are still open. Close the programs and folders that use it, then try again");
                    if who.admin { Response::InUse(e) } else { Response::Error(e) }
                }
                other => done(other.map(drop)),
            }
        }
        Request::Sync => done(s.mounts.sync_all()),
        Request::Scrub { point } => {
            s.mounts.find(&point, who).and_then(|found| s.scrubs.start(&found, point, who)).map_or_else(Response::Error, Response::Scrub)
        }
        Request::ScrubProgress { job } => s.scrubs.progress(job, who).map_or_else(Response::Error, Response::Scrub),
        Request::Snapshot { point, name, read_only } => done(s.mounts.snapshot(&point, who, &name, read_only)),
        Request::CreateSubvolume { point, name } => done(s.mounts.create_subvolume(&point, who, &name)),
        Request::DeleteSubvolume { point, name } => done(s.mounts.delete_subvolume(&point, who, &name)),
        Request::SetAutomount { uuid, mount } => {
            if let Some(Err(e)) = mount.as_ref().map(|m| may_automount(m, who, &s.mounts)) {
                return Response::Error(e);
            }
            if uuid.is_empty() { return Response::Error("a volume UUID is required".into()); }
            let result = Config::update(|c| {
                c.automounts.retain(|a| a.uuid != uuid);
                if let Some(mount) = mount {
                    c.automounts.push(Automount { uuid: uuid.clone(), mount, owner: Some(who.user.clone()) });
                }
            });
            if result.is_ok() { dismissed().remove(&uuid); }
            done(result)
        }
    }
}

/// Describes an image for `who`, as far as they may read it.
fn look_at(path: &Path, who: &Caller) -> volumes::Volume {
    let look = |attempt: &Arc<Attempt>| {
        let file = who.look_at_image(path).map_err(FsError::Unsupported).and_then(|f| FileDev::from_file(f, false));
        Ok(volumes::describe_opened(path, file.map(|f| attempt.guard(Arc::new(f)))))
    };
    within(LOOK_LIMIT, look).unwrap_or_else(|e| volumes::describe_opened(path, Err(FsError::Unsupported(e))))
}

/// Whether `who`, an administrator, may have this mount come back by itself.
pub fn may_automount(m: &MountRequest, who: &Caller, mounts: &Mounts) -> Result<(), String> {
    m.check_host(false)?;
    let encrypted = match &m.target {
        volumes::Target::Image { path, partition } => within(LOOK_LIMIT, |attempt| {
            who.check_automatic(path)?;
            // One that is mounted can't be opened again, but its mount knows what is in it.
            if let Some(v) = mounts.describe(&m.target, who) {
                return v.error.map_or(Ok(v.encrypted), Err);
            }
            let file = FileDev::from_file(who.look_at_image(path)?, false).map_err(|e| e.to_string())?;
            let devs = volumes::image_devices(attempt.guard(Arc::new(file)), *partition).map_err(|e| e.to_string())?;
            Ok(volumes::luks_on(&devs).is_some())
        })?,
        disk => volumes::luks_header(disk).is_some(),
    };
    if encrypted { Err(NO_AUTO_ENCRYPTED.into()) } else { Ok(()) }
}

/// The verifications of this run of the service, at most one at a time for each mount.
#[derive(Default)]
struct Scrubs(Mutex<Vec<Scrub>>);

struct Scrub {
    job: u64,
    /// The account that started it.
    user: String,
    fs: Weak<dyn Filesystem>,
    state: Arc<Mutex<ScrubState>>,
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// How many results are kept for whoever asked for them.
const RESULTS: usize = 64;

impl Scrubs {
    fn start(&self, found: &Found, point: String, who: &Caller) -> Result<ScrubState, String> {
        self.run(found.filesystem()?, point, &who.user)
    }

    fn run(&self, fs: Arc<dyn Filesystem>, point: String, user: &str) -> Result<ScrubState, String> {
        static NEXT_JOB: AtomicU64 = AtomicU64::new(1);
        let mut all = locked(&self.0);
        let running = |s: &Scrub| locked(&s.state).running;
        let here = |s: &Scrub| std::ptr::addr_eq(s.fs.as_ptr(), Arc::as_ptr(&fs));
        if all.iter().any(|s| here(s) && running(s)) {
            return Err("this volume is already being verified".into());
        }
        all.retain(|s| !here(s) || running(s));
        if all.len() >= RESULTS {
            let oldest = all.iter().position(|s| !running(s)).ok_or("too many volumes are being verified")?;
            all.remove(oldest);
        }
        let started = ScrubState { job: NEXT_JOB.fetch_add(1, Ordering::Relaxed), running: true, point, ..ScrubState::default() };
        let state = Arc::new(Mutex::new(started.clone()));
        let entry = Scrub { job: started.job, user: user.into(), fs: Arc::downgrade(&fs), state: state.clone() };
        std::thread::Builder::new().spawn(move || verify(&*fs, &state)).map_err(|e| e.to_string())?;
        all.push(entry);
        Ok(started)
    }

    fn progress(&self, job: u64, who: &Caller) -> Result<ScrubState, String> {
        let all = locked(&self.0);
        let mine = all.iter().find(|s| s.job == job && (who.admin || s.user == who.user));
        mine.map(|s| locked(&s.state).clone()).ok_or_else(|| "the service no longer knows about it".into())
    }
}

fn verify(fs: &dyn Filesystem, state: &Mutex<ScrubState>) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fs.scrub(&mut |done, total| {
            let mut st = locked(state);
            st.done = done;
            st.total = total;
        }).map_err(|e| e.to_string())
    })).unwrap_or_else(|_| Err("verification stopped after an internal error".into()));
    let mut st = locked(state);
    st.running = false;
    match result {
        Ok(rep) => {
            st.scanned_bytes = rep.scanned_bytes;
            st.repaired = rep.repaired;
            st.error_count = rep.error_count;
            st.errors = rep.errors;
        }
        Err(e) => {
            st.error_count = 1;
            st.errors = vec![e];
        }
    }
}

/// Entry point for `nixmount service run`, which the service control manager starts.
pub fn run() -> Result<(), String> {
    let name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_ptr() as *mut u16, lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None },
    ];
    // SAFETY: the table outlives this call, which blocks until the service stops.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// Runs the service logic in the foreground, for debugging.
pub fn run_foreground() -> Result<(), String> {
    let server = ipc::Server::open().map_err(|e| format!("could not take the service's place, is it running? {e}"))?;
    let mounts = Arc::new(Mounts::default());
    mounts.drives.clear();
    let _ = STATE.set(State { mounts: mounts.clone(), ..State::default() });
    automount(&mounts);
    server.run(handle)
}

use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_REQUEST_TIMEOUT,
};

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: owned handle, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> Result<ScHandle, String> {
    // SAFETY: null arguments select the local manager.
    let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        return Err("administrator rights are needed to manage the service".into());
    }
    Ok(ScHandle(h))
}

/// The NixMount service, or None if there isn't one. Any other failure is an error: taken for
/// a missing service, it would let setup go on while the service runs.
fn open_service(sc: &ScHandle, access: u32) -> Result<Option<ScHandle>, String> {
    let name = wide(NAME);
    // SAFETY: `name` is NUL-terminated.
    let h = unsafe { OpenServiceW(sc.0, name.as_ptr(), access) };
    if !h.is_null() {
        return Ok(Some(ScHandle(h)));
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
        return Ok(None);
    }
    Err(format!("could not open the service: {e}"))
}

/// The service's state and the process it runs in.
fn query(svc: &ScHandle) -> Result<SERVICE_STATUS_PROCESS, String> {
    // SAFETY: all zeros is a valid value, and the call fills it up to the size passed.
    unsafe {
        let mut st: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0;
        let size = size_of::<SERVICE_STATUS_PROCESS>() as u32;
        if QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, (&raw mut st).cast(), size, &mut needed) == 0 {
            return Err(format!("could not read the service's state: {}", std::io::Error::last_os_error()));
        }
        Ok(st)
    }
}

/// The process the service manager runs NixMount in, or None while it isn't running. Asking
/// takes no special rights, and only the service manager can decide the answer.
pub fn process_id() -> Result<Option<u32>, String> {
    Ok(ask()?.map(|st| st.dwProcessId).filter(|id| *id != 0))
}

/// Whether NixMount is installed, running or not.
pub fn installed() -> bool {
    matches!(ask(), Ok(Some(_)))
}

fn ask() -> Result<Option<SERVICE_STATUS_PROCESS>, String> {
    // SAFETY: null arguments select the local manager.
    let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if h.is_null() {
        return Err(format!("could not reach the service manager: {}", std::io::Error::last_os_error()));
    }
    let sc = ScHandle(h);
    let Some(svc) = open_service(&sc, SERVICE_QUERY_STATUS)? else { return Ok(None) };
    query(&svc).map(Some)
}

fn start(svc: &ScHandle) -> Result<(), String> {
    const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
    // SAFETY: `svc` is open.
    if unsafe { StartServiceW(svc.0, 0, null()) } == 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
            return Err(format!("the service could not start: {e}"));
        }
    }
    Ok(())
}

/// How long stopping may take. Every mount commits on the way, and a slow disk needs a while.
const STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);
/// How long the service's process may take to exit once it has reported itself stopped.
const EXIT_LIMIT_MS: u32 = 30_000;

/// Asks for a stop until one is accepted, then waits until `state` says stopped. `ask` gives
/// the Windows error when the request fails.
fn stop_within(
    limit: std::time::Duration,
    mut state: impl FnMut() -> Result<u32, String>,
    mut ask: impl FnMut() -> Result<(), u32>,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + limit;
    let mut asked = false;
    loop {
        let now = state()?;
        if now == SERVICE_STOPPED {
            return Ok(());
        }
        if !asked && now != SERVICE_STOP_PENDING {
            asked = match ask() {
                // Unmounting can outlast the 30 seconds Windows waits for an answer. The
                // service has the request, so what counts is whether it gets there.
                Ok(()) | Err(ERROR_SERVICE_REQUEST_TIMEOUT) => true,
                // Still starting, or stopped just now. Look again.
                Err(ERROR_SERVICE_CANNOT_ACCEPT_CTRL | ERROR_SERVICE_NOT_ACTIVE) => false,
                Err(e) => return Err(format!("the service would not stop: {}", std::io::Error::from_raw_os_error(e as i32))),
            };
        }
        if std::time::Instant::now() >= deadline {
            return Err("the service is still running. It may be writing to a slow disk: unmount the volumes, then try again".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Stops the service and waits for its process to exit, which commits and detaches every
/// mount and lets go of the program file. An error means that it may
/// still be running, and nothing it uses may be replaced.
fn stop_and_wait(svc: &ScHandle) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    // Opened while it runs: once it has exited, its number could belong to something else.
    let id = query(svc)?.dwProcessId;
    // SAFETY: no pointers involved. A null handle is checked for below.
    let process = if id == 0 { null_mut() } else { unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, id) } };
    let stopped = stop_within(
        STOP_LIMIT,
        || {
            let st = query(svc)?;
            if st.dwCurrentState == SERVICE_STOPPED && st.dwWin32ExitCode == windows_sys::Win32::Foundation::ERROR_WRITE_FAULT {
                return Err("a volume failed to commit on shutdown. Check your data before upgrading".into());
            }
            Ok(st.dwCurrentState)
        },
        || {
            // SAFETY: an all-zero SERVICE_STATUS is valid; `svc` is open.
            let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            // SAFETY: as above.
            if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } == 0 {
                return Err(crate::disk::last_error());
            }
            Ok(())
        },
    );
    if process.is_null() {
        return stopped;
    }
    // SAFETY: an open process handle, closed once.
    let timed_out = unsafe {
        let timed_out = stopped.is_ok() && WaitForSingleObject(process, EXIT_LIMIT_MS) == WAIT_TIMEOUT;
        CloseHandle(process);
        timed_out
    };
    stopped?;
    if timed_out {
        return Err("the service stopped, but its process has not exited. Restart Windows, then try again".into());
    }
    Ok(())
}

/// Stops the service if it exists, so its executable can be replaced.
pub fn stop() -> Result<(), String> {
    let sc = manager()?;
    open_service(&sc, SERVICE_ALL_ACCESS)?.map_or(Ok(()), |svc| stop_and_wait(&svc))
}

/// Creates the service for `exe` if needed, and starts it.
pub fn register(exe: &std::path::Path) -> Result<(), String> {
    let sc = manager()?;
    let deps = wide("\0");
    if let Some(svc) = open_service(&sc, SERVICE_ALL_ACCESS)? {
        // Clear the legacy launcher dependency on upgrade.
        // SAFETY: deps is a double-NUL terminated list, other fields are unchanged.
        let ok = unsafe { ChangeServiceConfigW(svc.0, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
            null(), null(), null_mut(), deps.as_ptr(), null(), null(), null()) };
        if ok == 0 { return Err(std::io::Error::last_os_error().to_string()); }
        restart_after_a_crash(&svc);
        return start(&svc);
    }
    // Quoted, or a path with spaces becomes a privilege-escalation hole.
    let cmd = wide(&format!("\"{}\" service run", exe.display()));
    let (name, display) = (wide(NAME), wide("NixMount Volume Service"));
    // SAFETY: all strings are NUL-terminated.
    let h = unsafe {
        CreateServiceW(
            sc.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            null(),
            null_mut(),
            deps.as_ptr(),
            null(),
            null(),
        )
    };
    if h.is_null() {
        return Err(format!("could not create the service: {}", std::io::Error::last_os_error()));
    }
    let svc = ScHandle(h);
    let mut desc = wide("Mounts ext2/3/4 and Btrfs volumes.");
    let d = SERVICE_DESCRIPTIONW { lpDescription: desc.as_mut_ptr() };
    let mut pre = SERVICE_PRESHUTDOWN_INFO { dwPreshutdownTimeout: 60_000 };
    // SAFETY: info structures match the requested levels.
    unsafe {
        ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, (&raw const d).cast());
        ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_PRESHUTDOWN_INFO, (&raw mut pre).cast());
    }
    restart_after_a_crash(&svc);
    start(&svc)
}

/// A service that dies leaves the letter of a drive that no longer works. The next start
/// removes it, so Windows is asked to make one right away. The same goes for a service that ends
/// with an error, which Windows doesn't count as a failure unless told to. That includes a stop
/// somebody asked for in which a volume failed to commit.
fn restart_after_a_crash(svc: &ScHandle) {
    let mut actions = [1000, 1000, 30_000].map(|ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms });
    let f = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 60 * 60,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    // SAFETY: the structures match the levels, and what they point to outlives the calls.
    unsafe {
        ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const f).cast());
        ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const flag).cast());
    }
}

/// Starts the installed service. This needs administrator rights.
pub fn start_installed() -> Result<(), String> {
    start(&open_service(&manager()?, SERVICE_ALL_ACCESS)?.ok_or("NixMount isn't installed")?)
}

/// Stops and deletes the service, if there is one.
pub fn unregister() -> Result<(), String> {
    let sc = manager()?;
    let Some(svc) = open_service(&sc, SERVICE_ALL_ACCESS)? else { return Ok(()) };
    stop_and_wait(&svc)?;
    // SAFETY: `svc` is open.
    if unsafe { DeleteService(svc.0) } == 0 {
        let e = std::io::Error::last_os_error();
        // An uninstall that stopped halfway already did this much.
        if e.raw_os_error() != Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) {
            return Err(format!("could not delete the service: {e}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod permission_tests {
    use super::*;

    fn mount(target: volumes::Target, key: bool) -> Request {
        let mount = MountRequest {
            target,
            expected_uuid: None,
            mount_point: String::new(),
            write: true,
            hide_dotfiles: true,
            codepage: 0,
            uid: None,
            gid: None,
        };
        Request::Mount { mount, key: key.then(|| Secret::new(&luks::Key::from_bytes(vec![7; 64]))) }
    }

    #[test]
    fn only_requests_about_a_persons_own_images_are_for_everyone() {
        let image = || volumes::Target::Image { path: r"C:\a.img".into(), partition: None };
        let point = || String::from("X:");
        // Whoever has the image and its passphrase needs no more rights than for any other image.
        assert!(for_everyone(&mount(image(), false)) && for_everyone(&mount(image(), true)));
        assert!(for_everyone(&Request::Status { seen: 0 }) && for_everyone(&Request::Scan));
        assert!(for_everyone(&Request::Describe { target: image() }));
        assert!(for_everyone(&Request::Unmount { point: point(), force: false }));
        for r in [
            mount(volumes::Target::Partition { disk: 0, part: 1 }, false),
            mount(volumes::Target::Partition { disk: 0, part: 1 }, true),
            mount(volumes::Target::Group { members: vec![(0, 1)] }, false),
            Request::Unmount { point: point(), force: true },
            Request::Sync,
            Request::Snapshot { point: point(), name: "s".into(), read_only: true },
            Request::CreateSubvolume { point: point(), name: "s".into() },
            Request::DeleteSubvolume { point: point(), name: "s".into() },
            Request::SetAutomount { uuid: "u".into(), mount: None },
        ] {
            assert!(!for_everyone(&r), "{r:?}");
        }
    }
}

#[cfg(test)]
mod scrub_tests {
    use super::*;
    use fscore::{BlockDev, MemDev, MountOpts};
    use std::io::Read;

    /// A disk whose reads wait for as long as somebody holds the lock.
    struct Slow(MemDev, Arc<Mutex<()>>);

    impl BlockDev for Slow {
        fn read_at(&self, off: u64, buf: &mut [u8]) -> fscore::Result<()> {
            drop(locked(&self.1));
            self.0.read_at(off, buf)
        }
        fn write_at(&self, off: u64, data: &[u8]) -> fscore::Result<()> {
            self.0.write_at(off, data)
        }
        fn flush(&self) -> fscore::Result<()> {
            self.0.flush()
        }
        fn len(&self) -> u64 {
            self.0.len()
        }
    }

    fn volume(gate: &Arc<Mutex<()>>) -> Arc<dyn Filesystem> {
        let mut image = vec![];
        let packed = include_bytes!("../../tests/fixtures/btrfs-default.img.gz");
        flate2::read::GzDecoder::new(&packed[..]).read_to_end(&mut image).unwrap();
        let dev = Arc::new(Slow(MemDev::new(image), gate.clone()));
        Arc::new(btrfs::Btrfs::open(vec![dev], MountOpts { write: false, cache_bytes: 0 }).unwrap())
    }

    fn done(scrubs: &Scrubs, job: u64, who: &Caller) -> ScrubState {
        loop {
            let s = scrubs.progress(job, who).unwrap();
            if !s.running {
                return s;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn one_persons_verification_doesnt_keep_another_waiting() {
        let scrubs = Scrubs::default();
        let somebody = |user: &str, admin| {
            let mut who = crate::caller::tests::me();
            (who.user, who.admin) = (user.into(), admin);
            who
        };
        let (one, two, admin) = (somebody("S-1-5-21-1", false), somebody("S-1-5-21-2", false), somebody("S-1-5-21-3", true));
        let (gate, free) = (Arc::default(), Arc::default());
        let (slow, quick) = (volume(&gate), volume(&free));
        let hold = locked(&gate);
        let first = scrubs.run(slow.clone(), "X:".into(), &one.user).unwrap();
        // The same mount only once, but another one right away.
        assert!(scrubs.run(slow.clone(), "X:".into(), &one.user).unwrap_err().contains("already being verified"));
        let second = scrubs.run(quick.clone(), "Y:".into(), &two.user).unwrap();
        let s = done(&scrubs, second.job, &two);
        assert!(s.scanned_bytes > 0 && s.error_count == 0 && s.point == "Y:");
        assert!(scrubs.progress(first.job, &one).unwrap().running);
        // Everybody hears about their own, and administrators about all.
        assert!(scrubs.progress(first.job, &two).is_err() && scrubs.progress(second.job, &one).is_err());
        assert!(scrubs.progress(first.job, &admin).unwrap().running);
        drop(hold);
        assert_eq!(done(&scrubs, first.job, &one).error_count, 0);
        // Finished, it can be done again, and the last result makes room.
        let again = scrubs.run(slow, "X:".into(), &one.user).unwrap();
        done(&scrubs, again.job, &one);
        assert!(scrubs.progress(first.job, &one).is_err());
        // Results of people who never come back for them don't pile up.
        for _ in 0..RESULTS + 5 {
            let s = scrubs.run(volume(&free), "Z:".into(), &two.user).unwrap();
            done(&scrubs, s.job, &two);
        }
        assert_eq!(locked(&scrubs.0).len(), RESULTS);
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    /// Runs a stop against a service that goes through `states` and then stays in the last,
    /// and answers each request in turn. Returns the outcome and how often it was asked.
    fn stop(limit_ms: u64, states: &[u32], answers: &[Result<(), u32>]) -> (Result<(), String>, usize) {
        let (mut seen, mut asked) = (0, 0);
        let r = stop_within(
            std::time::Duration::from_millis(limit_ms),
            || {
                seen += 1;
                Ok(states[(seen - 1).min(states.len() - 1)])
            },
            || {
                asked += 1;
                answers[asked - 1]
            },
        );
        (r, asked)
    }

    #[test]
    fn a_stop_is_over_only_once_the_service_has_stopped() {
        assert_eq!(stop(5000, &[SERVICE_STOPPED], &[]), (Ok(()), 0));
        assert_eq!(stop(5000, &[SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED], &[Ok(())]), (Ok(()), 1));
        // Something else already asked.
        assert_eq!(stop(5000, &[SERVICE_STOP_PENDING, SERVICE_STOPPED], &[]), (Ok(()), 0));
        // Unmounting took longer than Windows waits for the answer.
        let slow = [Err(ERROR_SERVICE_REQUEST_TIMEOUT)];
        assert_eq!(stop(5000, &[SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED], &slow), (Ok(()), 1));
        // Not ready to be asked yet, so it has to be asked again.
        let starting = [Err(ERROR_SERVICE_CANNOT_ACCEPT_CTRL), Ok(())];
        assert_eq!(stop(5000, &[SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOPPED], &starting), (Ok(()), 2));
    }

    #[test]
    fn a_stop_that_fails_says_so() {
        let (r, asked) = stop(300, &[SERVICE_RUNNING], &[Ok(())]);
        assert!(r.unwrap_err().contains("still running"));
        assert_eq!(asked, 1);
        assert!(stop(300, &[SERVICE_STOP_PENDING], &[]).0.is_err());
        assert!(stop(5000, &[SERVICE_RUNNING], &[Err(5)]).0.unwrap_err().contains("would not stop"));
        // A state that can't be read isn't taken for a stopped service.
        assert!(stop_within(std::time::Duration::ZERO, || Err("unknown".into()), || Ok(())).is_err());
    }
}

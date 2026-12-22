//! The Windows service: owns all mounts, so they outlive the interface, reach every
//! logon session, and shut down cleanly with the machine.
use crate::caller::Caller;
use crate::config::{Automount, Config};
use crate::ipc::{self, Request, Response, ScrubState, Secret};
use crate::mounts::Mounts;
use crate::volumes;
use crate::wide;
use std::collections::BTreeSet;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    RegisterDeviceNotificationW, DBT_DEVTYP_DEVICEINTERFACE, DEV_BROADCAST_DEVICEINTERFACE_W,
};

pub const NAME: &str = "NixMount";
pub const NO_AUTO_ENCRYPTED: &str = "Encrypted volumes can't mount automatically, because NixMount never stores passphrases";
const SERVICE_WIN32_OWN: u32 = SERVICE_WIN32_OWN_PROCESS;
const DBT_DEVICEARRIVAL: u32 = 0x8000;
const DBT_DEVICEREMOVECOMPLETE: u32 = 0x8004;
const DEVICE_NOTIFY_SERVICE_HANDLE: u32 = 1;

struct State {
    mounts: Arc<Mounts>,
    scrub: Arc<Mutex<ScrubState>>,
    /// The account that started the last verification.
    scrub_owner: Mutex<String>,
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

unsafe extern "system" fn control(code: u32, ty: u32, _data: *mut std::ffi::c_void, _ctx: *mut std::ffi::c_void) -> u32 {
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
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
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
    let _ = STATE.set(State { mounts: mounts.clone(), scrub: Arc::default(), scrub_owner: Mutex::default() });
    watch_devices(h);
    set_state(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN, NO_ERROR);
    // Scanning disks can take a while, and the service manager shouldn't wait for it.
    std::thread::spawn(move || {
        // A service that was killed can have left the letter of a drive that no longer works.
        let _ = crate::drive::ready();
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
/// They come back as read-only views and never through the driver: the right to write there
/// belongs to one sign-in, and nobody has signed in yet.
fn automount(mounts: &Arc<Mounts>) -> bool {
    // Overlapping device events must not mount one volume twice.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(cfg) = Config::load() else { return false };
    if cfg.automounts.is_empty() {
        return true;
    }
    let present = volumes::scan_disks();
    let mounted = mounts.projected_uuids();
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
        settled &= mounts.mount(req, None, None).is_ok();
    }
    settled
}

/// What somebody signed in may ask without administrator rights. It is all about image files
/// they can open themselves and drives they mounted. `Mounts` checks whose those are.
fn for_everyone(r: &Request) -> bool {
    match r {
        Request::Status { .. } | Request::Scan | Request::Unmount { .. } | Request::Scrub { .. } | Request::ScrubProgress => true,
        Request::Mount { mount, key } => key.is_none() && matches!(mount.target, volumes::Target::Image { .. }),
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
        return Response::Error("administrator rights are needed for that".into());
    }
    if let Request::Unmount { point } | Request::Scrub { point } = &r {
        // The same answer as for a letter that isn't mounted: other people's drives are not
        // this caller's business.
        if !s.mounts.is_for(point, who) {
            return Response::Error("nothing is mounted there".into());
        }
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
                driver: s.mounts.driver(),
                automount_uuids: autos.into_iter()
                    .filter(|a| a.mount.check_host(false).is_ok())
                    .map(|a| a.uuid).collect(),
                notices: s.mounts.notices(who, seen),
            }
        }
        // Their images they can read themselves.
        Request::Scan if !who.admin => Response::Volumes(s.mounts.volumes(who)),
        Request::Scan => {
            let mut all = volumes::scan_disks();
            let cfg = match Config::load() {
                Ok(c) => c,
                Err(e) => return Response::Error(e),
            };
            all.extend(cfg.images.iter().map(|p| volumes::describe_image(p)));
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
            s.mounts.mount(mount, key.map(Secret::into_key), Some(who)).map_or_else(Response::Error, Response::Mounted)
        }
        Request::Unmount { point } => {
            // Dismissed before it is detached, or an automount running now would see a
            // remembered volume that is neither mounted nor dismissed, and bring it back.
            let uuid = s.mounts.uuid_at(&point);
            if let Some(u) = &uuid {
                dismissed().insert(u.clone());
            }
            let result = s.mounts.unmount(&point);
            if let (Err(_), Some(u)) = (&result, &uuid) {
                dismissed().remove(u);
            }
            done(result)
        }
        Request::Sync => done(s.mounts.sync_all()),
        Request::Scrub { point } => start_scrub(s, point, who),
        Request::ScrubProgress => {
            if !who.admin && *s.scrub_owner.lock().unwrap_or_else(|e| e.into_inner()) != who.user {
                return Response::Error("another verification took its place".into());
            }
            Response::Scrub(s.scrub.lock().unwrap_or_else(|e| e.into_inner()).clone())
        }
        Request::Snapshot { point, name, read_only } => done(s.mounts.snapshot(&point, &name, read_only)),
        Request::CreateSubvolume { point, name } => done(s.mounts.create_subvolume(&point, &name)),
        Request::DeleteSubvolume { point, name } => done(s.mounts.delete_subvolume(&point, &name)),
        Request::SetAutomount { uuid, mount } => {
            if let Some(m) = &mount {
                if let Err(e) = m.check_host(false) { return Response::Error(e); }
            }
            if mount.as_ref().is_some_and(|m| volumes::luks_header(&m.target).is_some()) {
                return Response::Error(NO_AUTO_ENCRYPTED.into());
            }
            if uuid.is_empty() { return Response::Error("a volume UUID is required".into()); }
            let result = Config::update(|c| {
                c.automounts.retain(|a| a.uuid != uuid);
                if let Some(mount) = mount {
                    c.automounts.push(Automount { uuid: uuid.clone(), mount });
                }
            });
            if result.is_ok() { dismissed().remove(&uuid); }
            done(result)
        }
    }
}

fn start_scrub(s: &State, point: String, who: &Caller) -> Response {
    static NEXT_JOB: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let fs = match s.mounts.find(&point) {
        Ok(fs) => fs,
        Err(e) => return Response::Error(e),
    };
    let started = ScrubState {
        job: NEXT_JOB.fetch_add(1, Ordering::Relaxed),
        running: true,
        point,
        ..ScrubState::default()
    };
    {
        let mut st = s.scrub.lock().unwrap_or_else(|e| e.into_inner());
        if st.running { return Response::Error("a scrub is already running".into()); }
        *s.scrub_owner.lock().unwrap_or_else(|e| e.into_inner()) = who.user.clone();
        *st = started.clone();
    }
    let state = s.scrub.clone();
    let worker = std::thread::Builder::new().spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fs.scrub(&mut |done, total| {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.done = done;
                st.total = total;
            }).map_err(|e| e.to_string())
        })).unwrap_or_else(|_| Err("verification stopped after an internal error".into()));
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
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
    });
    if let Err(e) = worker {
        *s.scrub.lock().unwrap_or_else(|e| e.into_inner()) = ScrubState::default();
        return Response::Error(e.to_string());
    }
    Response::Scrub(started)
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
    let _ = crate::drive::ready();
    let _ = STATE.set(State { mounts: mounts.clone(), scrub: Arc::default(), scrub_owner: Mutex::default() });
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
/// mount and lets go of the program file and the driver's DLL. An error means that it may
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
    use crate::mounts::MountRequest;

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
        assert!(for_everyone(&mount(image(), false)));
        assert!(for_everyone(&Request::Status { seen: 0 }) && for_everyone(&Request::Scan));
        assert!(for_everyone(&Request::Unmount { point: point() }));
        for r in [
            mount(image(), true),
            mount(volumes::Target::Partition { disk: 0, part: 1 }, false),
            mount(volumes::Target::Group { members: vec![(0, 1)] }, false),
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

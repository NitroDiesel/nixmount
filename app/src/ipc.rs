//! The local protocol between the interface and the service: length-prefixed JSON over
//! a named pipe that only people signed in to this PC can open. The service looks at who sent
//! each request before it does anything, see `service::handle`.
use crate::caller::Caller;
use crate::mounts::{MountRequest, MountStatus, Notice};
use crate::volumes::{Target, Volume};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroize;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientSessionId, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// Windows lets only administrators create pipes below this prefix, and anyone open them. So no
/// other program can take the name, whether or not the service runs.
const PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\NixMount";
/// Requests are small; refusing anything large caps what a client can make the service allocate.
const MAX_REQUEST: usize = 64 << 10;
const MAX_RESPONSE: usize = 4 << 20;
/// How long the service waits for a client that sends half a request or doesn't take its answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// How many connections one sign-in session can have open. The interface needs three.
const MAX_CONNECTIONS: usize = 16;

/// Everything a client needs to talk over a pipe, spelled out. The generic write right would
/// include FILE_CREATE_PIPE_INSTANCE, and with it any user could answer in the service's place.
const CLIENT_ACCESS: u32 = 0x12_019B;
/// SYSTEM and administrators, and people signed in to this PC, which network logons are not.
/// The label keeps out programs below medium integrity. App containers have
/// no entry, so they can't open it either.
const PERMISSIONS: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019B;;;IU)S:(ML;;NWNR;;;ME)";

/// Key material in a message. It is wiped when dropped and never printed.
#[derive(Serialize)]
#[serde(transparent)]
pub struct Secret(Vec<u8>);

/// The longest key any supported cipher takes.
const MAX_KEY: usize = 64;

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Secret, D::Error> {
        struct Bytes;
        impl<'de> serde::de::Visitor<'de> for Bytes {
            type Value = Secret;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a volume key")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Secret, A::Error> {
                // Sized once: a buffer that grows leaves its earlier, unwiped copies behind.
                let mut key = Secret(Vec::with_capacity(MAX_KEY));
                while let Some(b) = seq.next_element()? {
                    if key.0.len() == MAX_KEY {
                        return Err(serde::de::Error::custom("the key is too long"));
                    }
                    key.0.push(b);
                }
                Ok(key)
            }
        }
        d.deserialize_seq(Bytes)
    }
}

impl Secret {
    pub fn new(key: &luks::Key) -> Secret {
        Secret(key.as_bytes().to_vec())
    }

    pub fn into_key(mut self) -> luks::Key {
        luks::Key::from_bytes(std::mem::take(&mut self.0))
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    /// `seen` is the last notice the client has shown, which can then be forgotten.
    Status { seen: u64 },
    Scan,
    /// What is in an image that the caller has mounted, which nobody else can open meanwhile. The
    /// answer is [`Response::Volumes`], with nothing in it for any other image.
    Describe { target: Target },
    /// `key` unlocks an encrypted volume. The passphrase itself never reaches the service.
    Mount { mount: MountRequest, key: Option<Secret> },
    /// Only administrators may use `force`, which cuts off whatever has files open there.
    Unmount {
        point: String,
        #[serde(default)]
        force: bool,
    },
    Sync,
    Scrub { point: String },
    /// `job` is the number that starting it gave.
    ScrubProgress { job: u64 },
    Snapshot { point: String, name: String, read_only: bool },
    CreateSubvolume { point: String, name: String },
    DeleteSubvolume { point: String, name: String },
    SetAutomount { uuid: String, mount: Option<MountRequest> },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScrubState {
    #[serde(default)]
    pub job: u64,
    #[serde(default)]
    pub error_count: u64,
    pub running: bool,
    pub point: String,
    pub done: u64,
    pub total: u64,
    pub scanned_bytes: u64,
    pub repaired: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    Ok,
    Error(String),
    /// Files are open there, so it wasn't unmounted. An administrator can force it.
    InUse(String),
    Status {
        mounts: Vec<MountStatus>,
        host_available: bool,
        /// Whether this Windows can give a volume a drive letter that can be written to.
        #[serde(default)]
        drives: bool,
        automount_uuids: Vec<String>,
        /// Drives of the caller that went away on their own, oldest first.
        notices: Vec<Notice>,
    },
    Volumes(Vec<Volume>),
    Mounted(MountStatus),
    Scrub(ScrubState),
}

/// An open pipe end.
pub struct Pipe {
    h: HANDLE,
    /// Signalled when the transfer under way is over. There is only ever one.
    event: HANDLE,
    /// How long one transfer may take.
    patience: Option<Duration>,
}

// SAFETY: a pipe handle is usable from any thread and each `Pipe` is used by one.
unsafe impl Send for Pipe {}

impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: owned handles, closed once.
        unsafe {
            CloseHandle(self.h);
            CloseHandle(self.event);
        }
    }
}

impl Pipe {
    /// Takes ownership of `h`, which was opened for overlapped I/O.
    fn new(h: HANDLE, patience: Option<Duration>) -> std::io::Result<Pipe> {
        // SAFETY: no pointers. The event belongs to the new pipe.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        let pipe = Pipe { h, event, patience };
        if event.is_null() {
            let e = std::io::Error::last_os_error();
            std::mem::forget(pipe);
            // SAFETY: owned handle, closed once.
            unsafe { CloseHandle(h) };
            return Err(e);
        }
        Ok(pipe)
    }

    /// Starts a transfer and waits for its end, at most as long as this pipe allows. Returns the
    /// number of bytes moved. `start` gives what the Windows function returned.
    fn transfer(&self, patience: Option<Duration>, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> std::io::Result<usize> {
        let mut o = OVERLAPPED { hEvent: self.event, ..Default::default() };
        let mut n = 0;
        if start(&mut o) == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
        }
        let limit = patience.map_or(INFINITE, |d| d.as_millis() as u32);
        // SAFETY: `o` and the buffer inside `start` outlive the transfer, because this returns
        // only after Windows has reported it finished or cancelled.
        unsafe {
            let late = WaitForSingleObject(self.event, limit) != WAIT_OBJECT_0;
            if late {
                CancelIoEx(self.h, &o);
            }
            if GetOverlappedResult(self.h, &o, &mut n, 1) == 0 {
                return Err(if late { std::io::ErrorKind::TimedOut.into() } else { std::io::Error::last_os_error() });
            }
        }
        Ok(n as usize)
    }

    fn read_exact(&self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let rest = &mut buf[done..];
            // SAFETY: the slice is writable for the length passed, and outlives the transfer.
            let n = self.transfer(self.patience, |o| unsafe {
                ReadFile(self.h, rest.as_mut_ptr(), rest.len() as u32, null_mut(), o)
            })?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }

    fn write_all(&self, buf: &[u8]) -> std::io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let rest = &buf[done..];
            // SAFETY: the slice is readable for the length passed, and outlives the transfer.
            done += self.transfer(self.patience, |o| unsafe {
                WriteFile(self.h, rest.as_ptr(), rest.len() as u32, null_mut(), o)
            })?;
        }
        Ok(())
    }

    /// Messages can carry a volume key, so their encoded form is wiped once used. The buffer
    /// starts larger than any request that holds one, so it never moves and leaves a copy.
    pub fn send<T: Serialize>(&self, msg: &T) -> std::io::Result<()> {
        let mut body = zeroize::Zeroizing::new(Vec::with_capacity(64 << 10));
        serde_json::to_writer(&mut *body, msg)?;
        self.write_all(&(body.len() as u32).to_le_bytes()).and_then(|()| self.write_all(&body))
    }

    fn receive<T: for<'a> Deserialize<'a>>(&self, limit: usize) -> std::io::Result<T> {
        let mut len = [0u8; 4];
        self.read_exact(&mut len)?;
        let n = u32::from_le_bytes(len) as usize;
        if n > limit {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut body = vec![0u8; n];
        let r = self.read_exact(&mut body).and_then(|()| Ok(serde_json::from_slice(&body)?));
        body.zeroize();
        r
    }
}

/// Whether administrators or SYSTEM own this pipe. Any program can put a pipe at a free name,
/// but only one already that privileged can make it belong to either of them.
fn owned_by_admins(p: &Pipe) -> bool {
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
    };
    let (mut owner, mut sd) = (null_mut(), null_mut());
    let which = OWNER_SECURITY_INFORMATION;
    // SAFETY: on success `owner` points into `sd`, which is LocalAlloc'd and freed after use.
    unsafe {
        if GetSecurityInfo(p.h, SE_KERNEL_OBJECT, which, &mut owner, null_mut(), null_mut(), null_mut(), &mut sd) != 0 {
            return false;
        }
        let ours = !owner.is_null()
            && [WinBuiltinAdministratorsSid, WinLocalSystemSid].into_iter().any(|sid| IsWellKnownSid(owner, sid) != 0);
        LocalFree(sd);
        ours
    }
}

/// Checks who is at the other end before anything is sent. An ordinary request may go to any
/// server administrators run, which is what `service debug` is. A volume key goes only to the
/// process the service manager says is the NixMount service, and when that can't be
/// established it isn't sent at all.
fn check_server(p: &Pipe, carries_key: bool) -> Result<(), String> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    if !owned_by_admins(p) {
        return Err("another program is answering in place of the NixMount service, so nothing was sent to it".into());
    }
    if !carries_key {
        return Ok(());
    }
    let mut server = 0;
    // SAFETY: a valid pipe handle and out-pointer.
    let service = if unsafe { GetNamedPipeServerProcessId(p.h, &mut server) } == 0 {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        crate::service::process_id()
    };
    match service {
        Ok(Some(id)) if id == server => Ok(()),
        Ok(_) => Err("the key was not sent, because what answered isn't the installed NixMount service. \
                      `nixmount service debug` doesn't take keys: mount encrypted volumes with --foreground there"
            .into()),
        Err(e) => Err(format!("the key was not sent, because the service could not be identified: {e}")),
    }
}

/// Opens the client end of a pipe. The server can be busy with too many others, and a service
/// that is starting has no pipe at all, so both are tried again. `lend` allows the server to open
/// files as this user, which it needs to for an image.
fn connect(name: &str, lend: bool) -> std::io::Result<Pipe> {
    use windows_sys::Win32::Storage::FileSystem::{
        SECURITY_CONTEXT_TRACKING, SECURITY_IDENTIFICATION, SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT,
    };
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;
    // By default a pipe's server may act as whoever connects, from the moment they do. With
    // tracking it may only once something was sent, and by then `call` knows who it is.
    let level = if lend { SECURITY_IMPERSONATION | SECURITY_CONTEXT_TRACKING } else { SECURITY_IDENTIFICATION };
    let flags = SECURITY_SQOS_PRESENT | FILE_FLAG_OVERLAPPED | level;
    let wide = crate::wide(name);
    for attempt in 0.. {
        // SAFETY: `wide` is NUL-terminated.
        let h = unsafe { CreateFileW(wide.as_ptr(), CLIENT_ACCESS, 0, null(), OPEN_EXISTING, flags, null_mut()) };
        if h != INVALID_HANDLE_VALUE {
            return Pipe::new(h, None);
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(ERROR_PIPE_BUSY) if attempt < 20 => {
                // SAFETY: `wide` is NUL-terminated.
                unsafe { WaitNamedPipeW(wide.as_ptr(), 500) };
            }
            Some(ERROR_FILE_NOT_FOUND) if attempt < 3 => std::thread::sleep(std::time::Duration::from_millis(30)),
            _ => return Err(e),
        }
    }
    unreachable!()
}

/// What is in the image `target`, going by the service, if it is mounted and `ask` may know.
pub fn describe(target: &Target, ask: &dyn Fn(&Request) -> std::io::Result<Response>) -> Option<Volume> {
    match ask(&Request::Describe { target: target.clone() }) {
        Ok(Response::Volumes(v)) => v.into_iter().next(),
        _ => None,
    }
}

/// Sends one request to the service, once sure of who is answering. A refusal comes back as
/// an error response, so what people see is the reason and not a missing service.
pub fn call(req: &Request) -> std::io::Result<Response> {
    // The service opens these images, and makes drive letters, as whoever asks.
    let lend = matches!(req, Request::Mount { .. } | Request::SetAutomount { .. } | Request::Scan);
    let p = connect(PIPE, lend)?;
    if let Err(e) = check_server(&p, matches!(req, Request::Mount { key: Some(_), .. })) {
        return Ok(Response::Error(e));
    }
    p.send(req)?;
    p.receive(MAX_RESPONSE)
}

/// Creates one server end. The original design let Guests and Anonymous onto its pipe. Here
/// they, remote clients and sandboxed programs are all rejected.
fn server_instance(name: &str, first: bool) -> std::io::Result<Pipe> {
    let sddl = crate::wide(PERMISSIONS);
    let mut sd: *mut c_void = null_mut();
    // SAFETY: on success `sd` is a LocalAlloc'd descriptor, freed below.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let wide = crate::wide(name);
    // The first one fails if the name is taken. The later ones only add to it.
    let open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: all pointers are valid for the call.
    let h = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            &sa,
        )
    };
    // SAFETY: `sd` came from LocalAlloc and isn't used after this.
    unsafe { LocalFree(sd) };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Pipe::new(h, Some(PATIENCE))
}

/// The connections open now, by the sign-in session they come from. Without a limit one user
/// could take up all the threads and memory the service can get.
#[derive(Default)]
struct Connections(Mutex<HashMap<u32, usize>>);

struct Connection {
    all: Arc<Connections>,
    session: u32,
}

impl Connections {
    fn admit(self: &Arc<Self>, session: u32) -> Option<Connection> {
        let mut open = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry(session).or_default();
        if *n >= MAX_CONNECTIONS {
            return None;
        }
        *n += 1;
        Some(Connection { all: self.clone(), session })
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut open = self.all.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.session) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.session);
            }
        }
    }
}

/// Reads one request, finds out who sent it, and answers.
fn converse(p: &Pipe, handler: &impl Fn(&Caller, Request) -> Response) {
    // Windows tells who a client is only once something was read from it.
    let Ok(req) = p.receive::<Request>(MAX_REQUEST) else { return };
    let answer = match Caller::of_pipe(p.h) {
        // A crafted image must not be able to end the service, or leave its owner waiting.
        Ok(caller) => catch_unwind(AssertUnwindSafe(|| handler(&caller, req)))
            .unwrap_or_else(|_| Response::Error("NixMount hit an internal error".into())),
        Err(e) => Response::Error(e.to_string()),
    };
    if p.send(&answer).is_ok() {
        // Disconnecting discards what the client hasn't read yet, so wait until it hangs up.
        let _ = p.read_exact(&mut [0]);
    }
}

/// The server end of the pipe. One instance always exists while this does: a pipe whose last
/// instance closes gives up its name, and then the next program to ask for it gets it.
pub struct Server {
    name: String,
    /// The instance the next client gets.
    waiting: Pipe,
}

impl Server {
    /// Takes the pipe's name, which fails if anything else has it.
    pub fn open() -> std::io::Result<Server> {
        Server::at(PIPE)
    }

    fn at(name: &str) -> std::io::Result<Server> {
        Ok(Server { name: name.into(), waiting: server_instance(name, true)? })
    }

    /// Serves requests until the process exits, one thread per connection. Nothing a client
    /// does ends this, and neither does a shortage of memory or threads.
    pub fn run(mut self, handler: impl Fn(&Caller, Request) -> Response + Send + Sync + 'static) -> ! {
        let handler = Arc::new(handler);
        let connections = Arc::new(Connections::default());
        loop {
            let Some((p, connection)) = self.accept(&connections) else {
                // Hang up on whoever it was, and wait for the next one on the same instance.
                // SAFETY: a valid pipe handle.
                unsafe { DisconnectNamedPipe(self.waiting.h) };
                continue;
            };
            let h = handler.clone();
            // Without a thread the client is hung up on, and the next one may have more luck.
            let _ = std::thread::Builder::new().spawn(move || {
                let _connection = connection;
                converse(&p, &*h);
                // SAFETY: a valid pipe handle.
                unsafe { DisconnectNamedPipe(p.h) };
            });
        }
    }

    /// Waits for a client and hands over its connection, with the next instance already in
    /// place. None means that it can't be served, and is still on the waiting instance.
    fn accept(&mut self, connections: &Arc<Connections>) -> Option<(Pipe, Connection)> {
        const ERROR_NO_DATA: i32 = 232;
        const SHORTAGE: Duration = Duration::from_millis(50);
        let p = &self.waiting;
        // SAFETY: a valid pipe handle, and `transfer` keeps the structure alive.
        if let Err(e) = p.transfer(None, |o| unsafe { ConnectNamedPipe(p.h, o) }) {
            match e.raw_os_error() {
                Some(e) if e == ERROR_PIPE_CONNECTED as i32 => {}
                // It hung up before it was noticed, which is nothing to slow down for.
                Some(ERROR_NO_DATA) => return None,
                _ => {
                    std::thread::sleep(SHORTAGE);
                    return None;
                }
            }
        }
        let mut session = 0;
        // SAFETY: a valid pipe handle and out-pointer.
        if unsafe { GetNamedPipeClientSessionId(p.h, &mut session) } == 0 {
            return None;
        }
        let connection = connections.admit(session)?;
        let Ok(next) = server_instance(&self.name, false) else {
            std::thread::sleep(SHORTAGE);
            return None;
        };
        Some((std::mem::replace(&mut self.waiting, next), connection))
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;

    /// A pipe served by this process with the given permissions, and a client connected to it.
    fn pair(name: &str, sddl: &str) -> (Pipe, Pipe) {
        let name = format!(r"\\.\pipe\nixmount-test-{name}-{}", std::process::id());
        let (path, sddl) = (crate::wide(&name), crate::wide(sddl));
        let mut sd: *mut c_void = null_mut();
        // SAFETY: strings are NUL-terminated; `sd` outlives its use and is freed once.
        let h = unsafe {
            assert_ne!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut()), 0);
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            CreateNamedPipeW(path.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa)
        };
        assert_ne!(h, INVALID_HANDLE_VALUE, "{}", std::io::Error::last_os_error());
        // SAFETY: `sd` came from LocalAlloc and isn't used after this.
        unsafe { LocalFree(sd) };
        (Pipe::new(h, Some(Duration::from_millis(300))).unwrap(), connect(&name, true).unwrap())
    }

    /// The account running the tests, as SDDL writes it.
    fn me() -> String {
        crate::caller::tests::me().user
    }

    /// What a squatter would do: make the pipe first, and let everybody connect.
    #[test]
    fn a_server_an_ordinary_account_runs_gets_nothing() {
        let (_server, client) = pair("squatter", &format!("O:{}D:P(A;;GA;;;WD)", me()));
        assert!(check_server(&client, false).is_err());
        assert!(check_server(&client, true).is_err());
    }

    /// `service debug` is such a server: administrators run it, but it isn't the service.
    #[test]
    fn a_privileged_server_that_is_not_the_service_gets_no_key() {
        if !crate::install::elevated() {
            eprintln!("skipped: only an administrator can make a pipe administrators own");
            return;
        }
        let (_server, client) = pair("debug", "O:BAD:P(A;;GA;;;BA)");
        assert_eq!(check_server(&client, false), Ok(()));
        assert!(check_server(&client, true).unwrap_err().contains("the key was not sent"));
    }

    #[test]
    fn a_request_and_its_answer_cross_the_pipe() {
        let (server, client) = pair("crossing", &format!("D:P(A;;GA;;;{})", me()));
        client.send(&Request::Unmount { point: "X:".into(), force: false }).unwrap();
        assert!(matches!(server.receive(MAX_REQUEST).unwrap(), Request::Unmount { point, force: false } if point == "X:"));
        server.send(&Response::Ok).unwrap();
        assert!(matches!(client.receive(MAX_RESPONSE).unwrap(), Response::Ok));
    }

    /// The rights the service asks Windows about are those of whoever sent the request, and it
    /// can't have them before that.
    #[test]
    fn the_service_learns_who_asked_only_from_a_request() {
        let (server, client) = pair("identity", &format!("D:P(A;;GA;;;{})", me()));
        assert!(Caller::of_pipe(server.h).is_err(), "acted as a client that sent nothing");
        client.send(&Request::Sync).unwrap();
        let asked = std::thread::scope(|s| {
            let asked = s.spawn(move || {
                let mut asked = None;
                let user = std::cell::RefCell::new(&mut asked);
                converse(&server, &|caller, _| {
                    **user.borrow_mut() = Some((caller.user.clone(), caller.logon));
                    Response::Ok
                });
                asked
            });
            assert!(matches!(client.receive(MAX_RESPONSE).unwrap(), Response::Ok));
            drop(client);
            asked.join().unwrap()
        });
        let me = crate::caller::tests::me();
        assert_eq!(asked, Some((me.user, me.logon)));
    }

    #[test]
    fn a_client_that_stalls_or_sends_too_much_is_dropped() {
        let (server, client) = pair("stall", &format!("D:P(A;;GA;;;{})", me()));
        client.write_all(&[100, 0]).unwrap();
        let began = std::time::Instant::now();
        assert_eq!(server.receive::<Request>(MAX_REQUEST).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(5));
        let (server, client) = pair("flood", &format!("D:P(A;;GA;;;{})", me()));
        client.write_all(&(MAX_REQUEST as u32 + 1).to_le_bytes()).unwrap();
        assert_eq!(server.receive::<Request>(MAX_REQUEST).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    /// Clients that connect and hang up at once must not make the server give up its name,
    /// which a program that keeps asking for it would then get, nor make it stop.
    #[test]
    fn no_client_can_make_the_server_give_up_its_name() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let name = format!(r"\\.\pipe\nixmount-test-race-{}", std::process::id());
        // Its clients go by the permissions of the real pipe, so this needs a signed-in account.
        let server = Server::at(&name).unwrap();
        assert!(Server::at(&name).is_err(), "two servers with one name");
        std::thread::spawn(move || server.run(|_, _| Response::Ok));
        let path = crate::wide(&name);
        let (over, tries) = (AtomicBool::new(false), AtomicUsize::new(0));
        let taken = std::thread::scope(|s| {
            let takers: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(|| {
                        while !over.load(Ordering::Relaxed) {
                            if server_instance(&name, true).is_ok() {
                                return true;
                            }
                            tries.fetch_add(1, Ordering::Relaxed);
                        }
                        false
                    })
                })
                .collect();
            let clients: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        for _ in 0..5000 {
                            // SAFETY: `path` is NUL-terminated, and the handle is closed once.
                            unsafe {
                                let h = CreateFileW(path.as_ptr(), CLIENT_ACCESS, 0, null(), OPEN_EXISTING, 0, null_mut());
                                if h != INVALID_HANDLE_VALUE {
                                    CloseHandle(h);
                                }
                            }
                        }
                    })
                })
                .collect();
            clients.into_iter().for_each(|c| c.join().unwrap());
            over.store(true, Ordering::Relaxed);
            takers.into_iter().any(|t| t.join().unwrap())
        });
        assert!(!taken, "the name was free for a moment");
        assert!(tries.into_inner() > 100);
        // And it still answers.
        let client = connect(&name, false).unwrap();
        client.send(&Request::Sync).unwrap();
        assert!(matches!(client.receive(MAX_RESPONSE).unwrap(), Response::Ok));
    }

    #[test]
    fn one_session_cannot_use_up_the_connections() {
        let all = Arc::new(Connections::default());
        let mut open: Vec<_> = (0..MAX_CONNECTIONS).map(|_| all.admit(1).unwrap()).collect();
        assert!(all.admit(1).is_none() && all.admit(2).is_some());
        open.pop();
        assert!(all.admit(1).is_some());
        drop(open);
        assert!(all.0.lock().unwrap().is_empty());
    }

    /// A client that may talk to the pipe must not be able to serve it.
    #[test]
    fn clients_cannot_answer_in_place_of_the_service() {
        const FILE_CREATE_PIPE_INSTANCE: u32 = 4;
        assert_eq!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert!(PERMISSIONS.contains(&format!("(A;;0x{CLIENT_ACCESS:X};;;IU)")));
        let (server, client) = pair("instance", &format!("D:P(A;;0x{CLIENT_ACCESS:X};;;{})", me()));
        client.send(&Request::Sync).unwrap();
        assert!(matches!(server.receive(MAX_REQUEST).unwrap(), Request::Sync));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_crosses_intact_and_an_oversized_one_is_refused() {
        let key = luks::Key::from_bytes((0..64).collect());
        let wire = serde_json::to_string(&Secret::new(&key)).unwrap();
        let back: Secret = serde_json::from_str(&wire).unwrap();
        assert_eq!(back.into_key().as_bytes(), key.as_bytes());
        let long = serde_json::to_string(&vec![0u8; 65]).unwrap();
        assert!(serde_json::from_str::<Secret>(&long).is_err());
    }
}

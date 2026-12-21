//! The local protocol between the interface and the service: length-prefixed JSON over
//! a named pipe that only administrators and SYSTEM can open.
use crate::mounts::{MountRequest, MountStatus};
use crate::volumes::Volume;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use zeroize::Zeroize;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers,
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

const PIPE: &str = r"\\.\pipe\nixmount-projected";
/// Requests are small; refusing anything large caps what a client can make us allocate.
const MAX_MESSAGE: usize = 4 << 20;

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
    Status,
    Scan,
    Inspect { path: PathBuf },
    /// `key` unlocks an encrypted volume. The passphrase itself never reaches the service.
    Mount { mount: MountRequest, key: Option<Secret> },
    Unmount { point: String },
    Sync,
    Scrub { point: String },
    ScrubProgress,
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
    Status { mounts: Vec<MountStatus>, host_available: bool, automount_uuids: Vec<String> },
    Volumes(Vec<Volume>),
    Volume(Box<Volume>),
    Mounted(MountStatus),
    Scrub(ScrubState),
}

/// An open pipe end.
pub struct Pipe(HANDLE);

// SAFETY: a pipe handle is usable from any thread and each `Pipe` is used by one.
unsafe impl Send for Pipe {}

impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: owned handle, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

impl Pipe {
    fn read_exact(&self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let mut n = 0;
            // SAFETY: the slice is writable for the length passed.
            let ok = unsafe { ReadFile(self.0, buf[done..].as_mut_ptr(), (buf.len() - done) as u32, &mut n, null_mut()) };
            if ok == 0 || n == 0 {
                return Err(std::io::Error::last_os_error());
            }
            done += n as usize;
        }
        Ok(())
    }

    fn write_all(&self, buf: &[u8]) -> std::io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let mut n = 0;
            // SAFETY: the slice is readable for the length passed.
            let ok = unsafe { WriteFile(self.0, buf[done..].as_ptr(), (buf.len() - done) as u32, &mut n, null_mut()) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            done += n as usize;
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

    pub fn receive<T: for<'a> Deserialize<'a>>(&self) -> std::io::Result<T> {
        let mut len = [0u8; 4];
        self.read_exact(&mut len)?;
        let n = u32::from_le_bytes(len) as usize;
        if n > MAX_MESSAGE {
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
        if GetSecurityInfo(p.0, SE_KERNEL_OBJECT, which, &mut owner, null_mut(), null_mut(), null_mut(), &mut sd) != 0 {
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
    let service = if unsafe { GetNamedPipeServerProcessId(p.0, &mut server) } == 0 {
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

/// Opens the client end of a pipe. Between connections the server briefly has no free
/// instance, which shows up as busy or not-found, so those are retried.
fn connect(name: &str) -> std::io::Result<Pipe> {
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;
    // By default a pipe's server may act as whoever connects, here an administrator.
    let flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let wide = crate::wide(name);
    for attempt in 0.. {
        // SAFETY: `wide` is NUL-terminated.
        let h = unsafe { CreateFileW(wide.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, flags, null_mut()) };
        if h != INVALID_HANDLE_VALUE {
            return Ok(Pipe(h));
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

/// Sends one request to the service, once sure of who is answering. A refusal comes back as
/// an error response, so what people see is the reason and not a missing service.
pub fn call(req: &Request) -> std::io::Result<Response> {
    let p = connect(PIPE)?;
    if let Err(e) = check_server(&p, matches!(req, Request::Mount { key: Some(_), .. })) {
        return Ok(Response::Error(e));
    }
    p.send(req)?;
    p.receive()
}

/// Creates one server end. The original design let Guests and Anonymous onto its pipe;
/// here the DACL admits only SYSTEM and Administrators, and remote clients are rejected.
fn server_instance(first: bool) -> std::io::Result<Pipe> {
    let sddl = crate::wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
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
    let wide = crate::wide(PIPE);
    // First-instance ownership stops another process squatting on the pipe name.
    let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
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
    Ok(Pipe(h))
}

/// Serves requests until the process exits, one thread per connection.
pub fn serve(handler: impl Fn(Request) -> Response + Send + Sync + 'static) -> std::io::Result<()> {
    let handler = std::sync::Arc::new(handler);
    let mut first = true;
    loop {
        let p = server_instance(first)?;
        first = false;
        // SAFETY: a valid pipe handle, synchronous mode.
        let connected = unsafe { ConnectNamedPipe(p.0, null_mut()) } != 0 || crate::disk::last_error() == 535;
        if !connected {
            continue;
        }
        let h = handler.clone();
        std::thread::spawn(move || {
            if let Ok(req) = p.receive::<Request>() {
                let _ = p.send(&h(req));
            }
            // Flushing first: disconnecting discards anything the client hasn't read yet.
            // SAFETY: a valid pipe handle.
            unsafe {
                FlushFileBuffers(p.0);
                DisconnectNamedPipe(p.0);
            }
        });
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
            CreateNamedPipeW(path.as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa)
        };
        assert_ne!(h, INVALID_HANDLE_VALUE, "{}", std::io::Error::last_os_error());
        // SAFETY: `sd` came from LocalAlloc and isn't used after this.
        unsafe { LocalFree(sd) };
        (Pipe(h), connect(&name).unwrap())
    }

    /// The account running the tests, as SDDL writes it.
    fn me() -> String {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut buf = [0u64; 32];
        let (mut token, mut n, mut text) = (null_mut(), 0, null_mut());
        // SAFETY: the buffer is aligned and sized as passed, and the string is NUL-terminated.
        unsafe {
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token), 0);
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut n);
            CloseHandle(token);
            assert_ne!(ok, 0);
            assert_ne!(ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text), 0);
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            sid
        }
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
        client.send(&Request::Unmount { point: "X:".into() }).unwrap();
        assert!(matches!(server.receive().unwrap(), Request::Unmount { point } if point == "X:"));
        server.send(&Response::Ok).unwrap();
        assert!(matches!(client.receive().unwrap(), Response::Ok));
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

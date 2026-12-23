//! Who is asking the service for something, and images opened with their rights.
//!
//! The service runs as SYSTEM, which can open nearly anything. So it never opens an image that
//! somebody asks for as itself: it takes on that person's identity for the open, and then keeps
//! using that one handle. Windows decides what they may read and write, as it does everywhere.
//!
//! An image that mounts automatically is the exception, because nobody is there to ask for it.
//! The service opens that one itself, and only if nobody but administrators can have changed
//! what it is about to read, see [`open_automatic`].
use nixmount_drive::host::targets;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    LocalFree, RtlNtStatusToDosError, ERROR_BAD_IMPERSONATION_LEVEL, ERROR_INVALID_PARAMETER, ERROR_SHARING_VIOLATION, GENERIC_ALL, GENERIC_WRITE, HANDLE,
    OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::RemoteDesktop::{WTSEnumerateProcessesW, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE, SECURITY_MANDATORY_MEDIUM_RID,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken, SetThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Logons up to this number are Windows' own services and not people.
const LAST_SYSTEM_LOGON: u64 = 0x3FF;

pub struct Caller {
    token: OwnedHandle,
    /// Their account's SID.
    pub user: String,
    /// Their desktop logon. It changes at every sign-in.
    pub logon: u64,
    /// SYSTEM, or an administrator who agreed to use those rights.
    pub admin: bool,
    /// The Windows session they are in, which ends when they sign out.
    pub session: u32,
    /// The desktop logon of an administrator who did.
    desktop: Option<OwnedHandle>,
}

/// Ends impersonation, however the code inside it ends.
struct Revert;

impl Drop for Revert {
    fn drop(&mut self) {
        // SAFETY: takes no arguments.
        if unsafe { RevertToSelf() } == 0 {
            // Going on would do the service's own work as somebody else.
            std::process::abort();
        }
    }
}

/// A fixed-size answer about a token.
fn info<T: Default>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<T> {
    let (mut out, mut n) = (T::default(), 0);
    // SAFETY: every caller names the plain structure that Windows documents for `class`.
    match unsafe { GetTokenInformation(token, class, (&raw mut out).cast(), size_of::<T>() as u32, &mut n) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(out),
    }
}

/// The SID that an answer of variable size starts with a pointer to, read by `f`.
fn with_sid<T>(token: HANDLE, class: TOKEN_INFORMATION_CLASS, f: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    let (mut buf, mut n) = ([0usize; 32], 0);
    // SAFETY: TOKEN_USER and TOKEN_MANDATORY_LABEL both start with the pointer, which leads
    // into the same buffer. It is aligned, and outlives `f`.
    unsafe {
        if GetTokenInformation(token, class, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut n) == 0 {
            return Err(io::Error::last_os_error());
        }
        f(*buf.as_ptr().cast::<PSID>())
    }
}

fn logon_of(token: HANDLE) -> io::Result<u64> {
    let id = info::<TOKEN_STATISTICS>(token, TokenStatistics)?.AuthenticationId;
    Ok((id.HighPart as u32 as u64) << 32 | u64::from(id.LowPart))
}

fn is_member(token: HANDLE, sid: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let mut buf = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let (mut n, mut yes) = (size_of_val(&buf) as u32, 0);
    // SAFETY: the buffer fits any SID and the token is one for impersonation.
    unsafe {
        let sid_at = buf.as_mut_ptr().cast();
        if CreateWellKnownSid(sid, null_mut(), sid_at, &mut n) == 0 || CheckTokenMembership(token, sid_at, &mut yes) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(yes != 0)
}

impl Caller {
    /// Who sent the last message read from this pipe.
    pub fn of_pipe(pipe: HANDLE) -> io::Result<Caller> {
        let mut token = null_mut();
        // SAFETY: a valid pipe handle, and an out-pointer that receives an owned handle.
        unsafe {
            if ImpersonateNamedPipeClient(pipe) == 0 {
                return Err(io::Error::last_os_error());
            }
            let revert = Revert;
            if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE, 1, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            drop(revert);
            Caller::new(OwnedHandle::from_raw_handle(token))
        }
    }

    fn new(token: OwnedHandle) -> io::Result<Caller> {
        let h = token.as_raw_handle();
        // SAFETY: the SID of a token is valid.
        let user = with_sid(h, TokenUser, |sid| unsafe { sid_text(sid) })?;
        // SAFETY: a valid SID has at least one subauthority, and the last is the level.
        let level = with_sid(h, TokenIntegrityLevel, |sid| unsafe {
            Ok(*GetSidSubAuthority(sid, u32::from(*GetSidSubAuthorityCount(sid)).saturating_sub(1)))
        })?;
        // The pipe turns these away already. A sandboxed program must not get its user's drive.
        let sandboxed = level < SECURITY_MANDATORY_MEDIUM_RID as u32
            || info::<u32>(h, TokenIsAppContainer)? != 0
            // SAFETY: a valid token.
            || unsafe { IsTokenRestricted(h) } != 0;
        if sandboxed {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "a sandboxed program can't use NixMount"));
        }
        let mut logon = logon_of(h)?;
        let mut desktop = None;
        // Agreeing to use administrator rights makes a second logon, but the person's desktop
        // and Explorer stay in the first. That is the one that will use the drive.
        if info::<TOKEN_ELEVATION_TYPE>(h, TokenElevationType)? == TokenElevationTypeFull {
            let linked = info::<TokenLink>(h, TokenLinkedToken)?.0;
            // SAFETY: the query handed over ownership of this handle.
            let linked = unsafe { OwnedHandle::from_raw_handle(linked) };
            logon = logon_of(linked.as_raw_handle())?;
            // Only SYSTEM is given a token that can be acted with.
            desktop = to_act_with(&linked).ok();
        }
        let admin = is_member(h, WinBuiltinAdministratorsSid)?;
        if !admin && !is_member(h, WinInteractiveSid)? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "only people signed in to this PC can use NixMount"));
        }
        Ok(Caller { session: info::<u32>(h, TokenSessionId)?, token, user, logon, admin, desktop })
    }

    /// The account's name, for telling an administrator whose something is.
    pub fn name(&self) -> String {
        let named = with_sid(self.token.as_raw_handle(), TokenUser, |sid| {
            let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
            let (mut n, mut d, mut kind) = (name.len() as u32, domain.len() as u32, 0);
            // SAFETY: a valid SID, and buffers sized by the lengths passed.
            let ok = unsafe { LookupAccountSidW(null(), sid, name.as_mut_ptr(), &mut n, domain.as_mut_ptr(), &mut d, &mut kind) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(format!(r"{}\{}", String::from_utf16_lossy(&domain[..d as usize]), String::from_utf16_lossy(&name[..n as usize])))
        });
        named.unwrap_or_else(|_| self.user.clone())
    }

    /// Whether this is a person, who can have drive letters of their own.
    pub fn is_person(&self) -> bool {
        self.logon > LAST_SYSTEM_LOGON
    }

    /// The sign-ins that a drive of theirs is for. The first is that of their desktop.
    pub fn seats(&self) -> io::Result<Vec<Seat>> {
        let seat = |t: &OwnedHandle| Ok(Seat { logon: logon_of(t.as_raw_handle())?, token: t.try_clone()? });
        self.desktop.iter().chain([&self.token]).map(seat).collect()
    }

    pub fn binary_sid(&self) -> io::Result<Vec<u8>> {
        // SAFETY: the SID of a token is valid, and as long as Windows says.
        with_sid(self.token.as_raw_handle(), TokenUser, |sid| unsafe {
            Ok(std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec())
        })
    }

    /// Whose desktop this program is on, if it is somebody else's: that of a person who typed in
    /// an administrator's password. Only the service can find out.
    pub fn on_foreign_desktop(&self) -> bool {
        session_token(self.session).is_ok_and(|t| {
            // SAFETY: the SID of a token is valid.
            with_sid(t.as_raw_handle(), TokenUser, |sid| unsafe { sid_text(sid) }).is_ok_and(|user| user != self.user)
        })
    }

    /// Runs `f` with this caller's rights and nothing else.
    fn act<T>(&self, f: impl FnOnce() -> T) -> io::Result<T> {
        act_as(&self.token, f)
    }

    /// Whether `letter` leads somewhere for this person. Network drives and some others belong
    /// to one logon, and the service can't see them as itself.
    pub fn has_letter(&self, letter: char) -> bool {
        let name = format!("{letter}:");
        let taken = |token| match act_as(token, || targets(&name)).and_then(|r| r) {
            Ok(targets) => !targets.is_empty(),
            // Without the caller's leave to act for them, all there is to go by is what
            // everybody sees, which the service looks at itself.
            Err(e) => e.raw_os_error() != Some(ERROR_BAD_IMPERSONATION_LEVEL as i32),
        };
        std::iter::once(&self.token).chain(&self.desktop).any(taken)
    }

    /// Opens an image file as this caller, to mount it. Only a real file on a disk of this PC
    /// will do. Nobody else can open it for as long as the handle lives, not even to read:
    /// Windows lets a reader lock parts of a file, and then the drive's own reads would fail.
    ///
    /// Opening can take forever, so this belongs in an [`Attempt`](crate::attempt::Attempt).
    pub fn open_image(&self, path: &Path, write: bool) -> Result<File, String> {
        self.open(path, if write { For::Writing } else { For::Reading })
    }

    /// The same, only to have a look at what is in it.
    pub fn look_at_image(&self, path: &Path) -> Result<File, String> {
        self.open(path, For::Looking)
    }

    fn open(&self, path: &Path, how: For) -> Result<File, String> {
        plain_path(path)?;
        let file = self.act(|| how.open(path)).and_then(|r| r).map_err(|e| how.explain(&e))?;
        real_file(&file)?;
        Ok(file)
    }

    /// Whether this administrator may have the image at `path` mount automatically: the checks
    /// of [`open_automatic`], but as them and without reading anything.
    pub fn check_automatic(&self, path: &Path) -> Result<(), String> {
        let file = self.open(path, For::Checking)?;
        only_admins_change(&file, path, Some(&self.user))
    }
}

/// One sign-in of a person, with drive letters of its own.
pub struct Seat {
    token: OwnedHandle,
    pub logon: u64,
}

impl Seat {
    /// Runs `f` as that sign-in and nothing else.
    pub fn act<T>(&self, f: impl FnOnce() -> T) -> io::Result<T> {
        act_as(&self.token, f)
    }

    /// The sign-ins of these people, given by SID, in which a program runs. None stands for one
    /// that can't be acted with. This finds those of desktops, and also that of somebody who typed
    /// in their password on another person's. Without a program nobody can use its letters. Only
    /// the service can see them all.
    pub fn of(users: &[String]) -> io::Result<Vec<(String, Option<Seat>)>> {
        let mut found: Vec<(String, Option<Seat>)> = vec![];
        let mut unusable = vec![];
        let mut add = |token: &OwnedHandle| -> io::Result<()> {
            let h = token.as_raw_handle();
            // SAFETY: the SID of a token is valid.
            let user = with_sid(h, TokenUser, |sid| unsafe { sid_text(sid) })?;
            let logon = logon_of(h)?;
            if !users.contains(&user) || found.iter().any(|(_, s)| s.as_ref().is_some_and(|s| s.logon == logon)) {
                return Ok(());
            }
            // A sandboxed program can't do all that its user can. Another one will.
            // SAFETY: a valid token.
            let sandboxed = info::<u32>(h, TokenIsAppContainer)? != 0 || unsafe { IsTokenRestricted(h) } != 0;
            match to_act_with(token) {
                Ok(token) if !sandboxed => found.push((user, Some(Seat { logon, token }))),
                _ => unusable.push((user, logon)),
            }
            Ok(())
        };
        for token in desktops() {
            for t in linked(&token).iter().chain([&token]) {
                let _ = add(t);
            }
        }
        let mut closed = vec![];
        for (user, id) in programs()?.into_iter().filter(|(user, _)| users.contains(user)) {
            match process_token(id).and_then(|t| add(&t)) {
                Ok(()) => {}
                // It has just ended.
                Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {}
                Err(_) => closed.push(user),
            }
        }
        unusable.retain(|(_, logon)| !found.iter().any(|(_, s)| s.as_ref().is_some_and(|s| s.logon == *logon)));
        found.extend(unusable.into_iter().map(|(user, _)| user).chain(closed).map(|user| (user, None)));
        Ok(found)
    }
}

/// The people at the desktops of this PC.
fn desktops() -> Vec<OwnedHandle> {
        let (mut list, mut n) = (null_mut(), 0);
        // SAFETY: on success `list` has `n` entries. It is freed once.
        let ids: Vec<u32> = unsafe {
            if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut list, &mut n) == 0 {
                return vec![];
            }
            let ids = std::slice::from_raw_parts(list, n as usize).iter().map(|s| s.SessionId).collect();
            WTSFreeMemory(list.cast());
            ids
        };
        ids.into_iter().filter_map(|id| session_token(id).ok()).collect()
}

/// The other sign-in of somebody who may use administrator rights.
fn linked(token: &OwnedHandle) -> Option<OwnedHandle> {
    let l = info::<TokenLink>(token.as_raw_handle(), TokenLinkedToken).ok()?;
    // SAFETY: the query handed over ownership of this handle.
    Some(unsafe { OwnedHandle::from_raw_handle(l.0) })
}

/// Every program that runs: the SID of whose it is, and its number.
fn programs() -> io::Result<Vec<(String, u32)>> {
    let (mut list, mut n) = (null_mut(), 0);
    // SAFETY: on success `list` has `n` entries with valid SIDs or none. It is freed once.
    unsafe {
        if WTSEnumerateProcessesW(null_mut(), 0, 1, &mut list, &mut n) == 0 {
            return Err(io::Error::last_os_error());
        }
        let all = std::slice::from_raw_parts(list, n as usize).iter().filter(|p| !p.pUserSid.is_null());
        let all = all.filter_map(|p| Some((sid_text(p.pUserSid).ok()?, p.ProcessId))).collect();
        WTSFreeMemory(list.cast());
        Ok(all)
    }
}

fn process_token(id: u32) -> io::Result<OwnedHandle> {
    // SAFETY: both calls hand over ownership of the handle they return.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(process);
        let mut token = null_mut();
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// The token of whoever is signed in to a Windows session.
fn session_token(session: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: an out-pointer that receives an owned handle.
    match unsafe { WTSQueryUserToken(session, &mut token) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(unsafe { OwnedHandle::from_raw_handle(token) }),
    }
}

/// A copy of a token that a thread can take on.
fn to_act_with(token: &OwnedHandle) -> io::Result<OwnedHandle> {
    let mut own = null_mut();
    // SAFETY: a valid token, and an out-pointer that receives an owned handle.
    match unsafe { DuplicateToken(token.as_raw_handle(), SecurityImpersonation, &mut own) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(unsafe { OwnedHandle::from_raw_handle(own) }),
    }
}

/// Opens an image that mounts automatically, as the service itself. `owner` is the SID of the
/// administrator who set that up. Nobody else but SYSTEM and administrators may be able to
/// change the file, and its path has to lead there without a detour: whoever controls either
/// would decide what SYSTEM opens and reads.
pub fn open_automatic(path: &Path, write: bool, owner: Option<&str>) -> Result<File, String> {
    plain_path(path)?;
    let how = if write { For::Writing } else { For::Reading };
    let file = open_straight(path, write).map_err(|e| how.explain(&e))?;
    real_file(&file)?;
    only_admins_change(&file, path, owner)?;
    Ok(file)
}

/// Where `path` leads for the service, going by the disk its letter stands for now.
fn device_path(path: &Path) -> io::Result<String> {
    let text = path.to_string_lossy();
    let (letter, rest) = text.split_at_checked(2).ok_or(io::ErrorKind::InvalidInput)?;
    let disk = targets(letter)?.into_iter().next().ok_or(io::ErrorKind::NotFound)?;
    Ok(disk + rest)
}

/// Opens `path` for the service alone, as [`For::open`] does, but never by way of a link. Just
/// following one can do harm: it could make SYSTEM sign in to somebody's server.
fn open_straight(path: &Path, write: bool) -> io::Result<File> {
    let mut text: Vec<u16> = device_path(path)?.encode_utf16().collect();
    let bytes = u16::try_from(text.len() * 2).map_err(|_| io::ErrorKind::InvalidFilename)?;
    let name = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: text.as_mut_ptr() };
    let object = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let access = FILE_GENERIC_READ | if write { FILE_GENERIC_WRITE } else { 0 };
    let options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
    let (mut h, mut status) = (null_mut(), IO_STATUS_BLOCK::default());
    // SAFETY: everything pointed to outlives the call, and the new handle is owned by the file.
    unsafe {
        let e = NtCreateFile(&mut h, access, &object, &mut status, null(), 0, 0, FILE_OPEN, options, null(), 0);
        if e < 0 {
            return Err(io::Error::from_raw_os_error(RtlNtStatusToDosError(e) as i32));
        }
        Ok(File::from_raw_handle(h))
    }
}

fn act_as<T>(token: &OwnedHandle, f: impl FnOnce() -> T) -> io::Result<T> {
    // SAFETY: an impersonation token that stays open. If the caller allowed only
    // identification, Windows refuses every open that follows.
    if unsafe { SetThreadToken(null(), token.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _revert = Revert;
    Ok(f())
}

/// What an image is opened for.
#[derive(Clone, Copy)]
enum For {
    Writing,
    Reading,
    /// Reading a little, and then letting go of it.
    Looking,
    /// Its permissions and where it is, which works while it is mounted too.
    Checking,
}

impl For {
    fn open(self, path: &Path) -> io::Result<File> {
        let mut options = OpenOptions::new();
        match self {
            For::Writing => options.read(true).write(true).share_mode(0),
            For::Reading => options.read(true).share_mode(0),
            For::Looking => options.read(true).share_mode(FILE_SHARE_READ),
            For::Checking => options.access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES),
        };
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            // Should a drive letter of theirs lead to a pipe, its server learns who this is
            // and can't act as them.
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path)
    }

    fn explain(self, e: &io::Error) -> String {
        match (e.kind(), e.raw_os_error()) {
            (io::ErrorKind::NotFound, _) => "the image isn't there any more".into(),
            (io::ErrorKind::PermissionDenied, _) if matches!(self, For::Writing) => {
                "you don't have permission to change this image. Mount it without writing, or ask its owner".into()
            }
            (io::ErrorKind::PermissionDenied, _) => "you don't have permission to read this image".into(),
            (_, Some(e)) if e == ERROR_SHARING_VIOLATION as i32 => IN_USE.into(),
            _ => format!("the image can't be opened: {e}"),
        }
    }
}

pub const IN_USE: &str = "the image is in use by another program. Close it and try again";

/// TOKEN_LINKED_TOKEN with a default.
#[repr(transparent)]
struct TokenLink(HANDLE);

impl Default for TokenLink {
    fn default() -> Self {
        TokenLink(null_mut())
    }
}

/// Accepts only `C:\folder\file`, spelled the way Windows itself would. Shares, devices, streams
/// and the forms that skip Windows' own checks are all refused before anything is opened.
fn plain_path(path: &Path) -> Result<(), String> {
    const REFUSED: &str = "choose an image file on a disk of this PC, by its full path";
    let text = path.to_str().ok_or(REFUSED)?;
    let mut parts = path.components();
    let drive = matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)));
    let rooted = matches!(parts.next(), Some(Component::RootDir));
    // `components` tidies up, so the text itself is what gets checked.
    let tail = text.get(3..).filter(|t| drive && rooted && text.len() < 4096 && !t.is_empty()).ok_or(REFUSED)?;
    let plain = |name: &str| nixmount_image::host_component(name.as_bytes()).as_deref() == Some(name);
    if text.as_bytes()[2] != b'\\' || !tail.split('\\').all(plain) {
        return Err(REFUSED.into());
    }
    Ok(())
}

/// What was opened, whatever its name promised.
fn real_file(file: &File) -> Result<(), String> {
    const REFUSED: &str = "only an image file stored on a disk of this PC can be mounted";
    let h = file.as_raw_handle();
    // SAFETY: a valid file handle.
    if unsafe { GetFileType(h) } != FILE_TYPE_DISK {
        return Err(REFUSED.into());
    }
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let attributes = meta.file_attributes();
    if !meta.is_file() || attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err("choose the image file itself, and not a link or a folder".into());
    }
    if attributes & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0 {
        return Err("this image is stored online. Keep it on this device first".into());
    }
    // Only the volumes of this PC have this kind of name, which shares and pipes don't.
    let real = final_path(file, VOLUME_NAME_GUID);
    let volume = real.strip_prefix(r"\\?\").and_then(|r| r.split_once('\\')).map(|(volume, _)| volume);
    let volume = volume.filter(|v| v.starts_with("Volume{")).ok_or(REFUSED)?;
    let root = crate::wide(&format!(r"\\?\{volume}\"));
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    // SAFETY: `root` is NUL-terminated.
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, DRIVE_REMOVABLE | DRIVE_FIXED) {
        return Err(REFUSED.into());
    }
    Ok(())
}

/// Where the file really is, by the kind of name asked for. Empty if it has none.
fn final_path(file: &File, kind: GETFINALPATHNAMEBYHANDLE_FLAGS) -> String {
    let mut buf = vec![0u16; 0x8000];
    // SAFETY: a valid file handle, and a buffer sized by the length passed.
    let n = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, kind) };
    String::from_utf16_lossy(buf.get(..n as usize).unwrap_or_default())
}

/// Refuses a file that isn't at `path` itself, or that anybody but SYSTEM, administrators and
/// `owner` can change.
fn only_admins_change(file: &File, path: &Path, owner: Option<&str>) -> Result<(), String> {
    let there = device_path(path).unwrap_or_default();
    if final_path(file, VOLUME_NAME_NT).to_lowercase() != there.to_lowercase() {
        let real = final_path(file, VOLUME_NAME_DOS);
        return Err(format!(
            "to mount automatically, the image has to be chosen by its real path, on a disk with a drive letter. It is at {}",
            real.strip_prefix(r"\\?\").unwrap_or(&real)
        ));
    }
    match changed_by_others(file, owner) {
        Ok(false) => Ok(()),
        Ok(true) => Err("other people can change this image, and it would be opened with nobody watching. \
                         To mount it automatically, change the file's permissions so that only administrators can"
            .into()),
        Err(e) => Err(format!("the image's permissions can't be read: {e}")),
    }
}

/// Whether the file's permissions let anybody change it but SYSTEM, Administrators, Windows'
/// own installer and `owner`, a SID. Anything not understood counts as a yes.
fn changed_by_others(file: &File, owner: Option<&str>) -> io::Result<bool> {
    /// The rights that let someone change what is in a file, or give themselves that right. With
    /// FILE_WRITE_ATTRIBUTES a file can be turned into a link.
    const CHANGES: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
        | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    // SYSTEM, Administrators, TrustedInstaller, and whoever owns the file, who is checked too.
    const TRUSTED: [&str; 4] =
        ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-3-4"];
    const DENIALS: [u32; 4] = [
        ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
        ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE,
    ];
    // SAFETY: called with valid SIDs only.
    let trusted = |sid| unsafe { sid_text(sid) }.is_ok_and(|s| TRUSTED.contains(&s.as_str()) || owner == Some(&s));
    let (mut holder, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
    let which = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: on success `holder` and `dacl` point into `sd`, which is freed once, after them.
    // Windows has checked the list, so each entry is as long as its header says.
    unsafe {
        let e = GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, which, &mut holder, null_mut(), &mut dacl, null_mut(), &mut sd);
        if e != 0 {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        // No list at all lets everybody do everything.
        let mut open = dacl.is_null() || holder.is_null() || !trusted(holder);
        let entries = if open { 0 } else { u32::from((*dacl).AceCount) };
        for i in 0..entries {
            let mut ace = null_mut();
            open |= GetAce(dacl, i, &mut ace) == 0;
            if open {
                break;
            }
            let header = *ace.cast::<ACE_HEADER>();
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 || DENIALS.contains(&header.AceType.into()) {
                continue;
            }
            let plain = [ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE].contains(&header.AceType.into());
            let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
            open = !plain || ((*entry).Mask & CHANGES != 0 && !trusted((&raw mut (*entry).SidStart).cast()));
        }
        LocalFree(sd);
        Ok(open)
    }
}

/// # Safety
/// `sid` has to be a valid SID.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: the string is NUL-terminated and freed once.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = (0..).take_while(|i| *text.add(*i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(s)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    /// A drive letter that leads to a folder for as long as this lives. Tests that pick a free
    /// letter would get in each other's way, so there is one of these at a time.
    pub struct Letter {
        pub letter: char,
        _one: MutexGuard<'static, ()>,
    }

    impl Letter {
        /// `pick` chooses it once no other test has one.
        pub fn new(pick: impl FnOnce() -> char) -> Letter {
            static ONE: Mutex<()> = Mutex::new(());
            let one = ONE.lock().unwrap_or_else(|e| e.into_inner());
            let l = Letter { letter: pick(), _one: one };
            let to = crate::wide(r"C:\Windows");
            // SAFETY: NUL-terminated strings. The letter is removed again when this is dropped.
            unsafe { assert_ne!(DefineDosDeviceW(DDD_NO_BROADCAST_SYSTEM, l.name().as_ptr(), to.as_ptr()), 0) };
            l
        }

        fn name(&self) -> Vec<u16> {
            crate::wide(&format!("{}:", self.letter))
        }
    }

    impl Drop for Letter {
        fn drop(&mut self) {
            // SAFETY: a NUL-terminated string.
            unsafe { DefineDosDeviceW(DDD_NO_BROADCAST_SYSTEM | DDD_REMOVE_DEFINITION, self.name().as_ptr(), null()) };
        }
    }

    /// A letter that is free for the account running the tests.
    pub fn free() -> char {
        ('D'..='Z').rev().find(|l| !me().has_letter(*l)).unwrap()
    }

    /// The account running the tests, as if it had called.
    pub fn me() -> Caller {
        let (mut own, mut token) = (null_mut(), null_mut());
        // SAFETY: out-pointers that receive owned handles.
        unsafe {
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut own), 0);
            let own = OwnedHandle::from_raw_handle(own);
            assert_ne!(DuplicateToken(own.as_raw_handle(), SecurityImpersonation, &mut token), 0);
            Caller::new(OwnedHandle::from_raw_handle(token)).unwrap()
        }
    }

    #[test]
    fn only_plain_local_paths_are_taken() {
        for good in [r"C:\a.img", r"d:\Linux images\r\u{e9}sum\u{e9}.img", r"C:\a\b\c"] {
            assert_eq!(plain_path(Path::new(good)), Ok(()), "{good}");
        }
        for bad in [
            "", "a.img", r"C:", r"C:\", r"C:a.img", r"\a.img", "C:/a.img", r"C:\a/b.img", r"\\server\share\a.img",
            r"\\?\C:\a.img", r"\\.\PhysicalDrive0", r"\\.\C:", r"\\?\GLOBALROOT\Device\Harddisk0\Partition1", r"\??\C:\a.img",
            r"\\?\UNC\server\share\a.img", r"\\?\Volume{4e69784d-6f75-4e74-8c61-620000000001}\a.img",
            r"C:\a.img:stream", r"C:\a.img::$DATA", r"C:\a\..\b.img", r"C:\.\b.img", r"C:\a\\b.img", r"C:\a\", r"C:\a.img.",
            r"C:\a.img ", r"C:\NUL", r"C:\a\con.img", r"C:\COM1", r"C:\*.img", "C:\\a\u{1}.img", "C:\\a\0.img",
        ] {
            assert!(plain_path(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_image_is_opened_once_and_only_as_a_real_file() {
        let caller = me();
        assert!(caller.user.starts_with("S-1-") && caller.logon != 0);
        let dir = std::env::temp_dir().join(format!("nixmount-caller-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::path::PathBuf::from(dir.canonicalize().unwrap().to_str().unwrap().trim_start_matches(r"\\?\"));
        let image = dir.join("a.img");
        std::fs::write(&image, [0; 4096]).unwrap();
        let open = caller.open_image(&image, true).unwrap();
        assert!(caller.open_image(&image, false).unwrap_err().contains("in use"));
        drop(open);
        // Another reader could lock a part of it, and then the drive's reads would fail.
        let reader = caller.open_image(&image, false).unwrap();
        assert!(caller.open_image(&image, true).unwrap_err().contains("in use"));
        assert_eq!(File::open(&image).unwrap_err().raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
        drop(reader);
        let look = caller.look_at_image(&image).unwrap();
        caller.look_at_image(&image).unwrap();
        drop(look);
        assert!(caller.open_image(&dir, false).is_err());
        assert!(caller.open_image(&dir.join("missing.img"), false).unwrap_err().contains("isn't there"));
        let mut attributes = std::fs::metadata(&image).unwrap().permissions();
        attributes.set_readonly(true);
        std::fs::set_permissions(&image, attributes.clone()).unwrap();
        assert!(caller.open_image(&image, true).unwrap_err().contains("permission to change"));
        caller.open_image(&image, false).unwrap();
        #[allow(clippy::permissions_set_readonly_false)]
        attributes.set_readonly(false);
        std::fs::set_permissions(&image, attributes).unwrap();
        // Making a link takes a right that not every account has.
        if std::os::windows::fs::symlink_file(&image, dir.join("link.img")).is_ok() {
            assert!(caller.open_image(&dir.join("link.img"), false).unwrap_err().contains("link"));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Gives a file these permissions and this owner, in SDDL.
    fn protect(path: &Path, sddl: &str) {
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        let (path, sddl, mut sd) = (crate::wide(&path.to_string_lossy()), crate::wide(sddl), null_mut());
        // SAFETY: strings are NUL-terminated, and the descriptor is freed once.
        unsafe {
            assert_ne!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut()), 0);
            let ok = SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
            assert_ne!(ok, 0, "{}", io::Error::last_os_error());
            LocalFree(sd);
        }
    }

    #[test]
    fn only_an_image_nobody_else_can_change_mounts_automatically() {
        let who = me();
        let dir = std::env::temp_dir().join(format!("nixmount-automatic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::path::PathBuf::from(dir.canonicalize().unwrap().to_str().unwrap().trim_start_matches(r"\\?\"));
        let image = dir.join("a.img");
        std::fs::write(&image, [0; 4096]).unwrap();
        let owner = Some(who.user.as_str());
        let full = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", who.user);
        for good in ["", "(A;;FR;;;BU)", "(A;;0x1200a9;;;WD)", "(A;IO;FA;;;BU)", "(D;;FW;;;BU)", "(A;;FA;;;OW)"] {
            protect(&image, &format!("{full}{good}"));
            who.check_automatic(&image).unwrap();
            open_automatic(&image, false, owner).unwrap();
        }
        // The administrator who set it up is the only other person who may change it.
        protect(&image, &full);
        assert!(open_automatic(&image, false, Some("S-1-5-21-1-2-3-1001")).unwrap_err().contains("other people can change"));
        // Writing, adding to it, deleting it, giving oneself the right to, and making it a link.
        for bad in ["FW", "0x2", "0x4", "0x10", "0x100", "SD", "WD", "WO", "GA", "GW"] {
            for group in ["BU", "AU", "WD", "IU", "S-1-5-21-1-2-3-1001"] {
                protect(&image, &format!("{full}(A;;{bad};;;{group})"));
                assert!(open_automatic(&image, false, owner).unwrap_err().contains("other people can change"), "{bad} {group}");
                assert!(who.check_automatic(&image).is_err(), "{bad} {group}");
            }
        }
        protect(&image, "D:NO_ACCESS_CONTROL");
        assert!(open_automatic(&image, false, owner).unwrap_err().contains("other people can change"));
        protect(&image, &full);
        // It can be looked at while it is mounted.
        let mounted = open_automatic(&image, false, owner).unwrap();
        who.check_automatic(&image).unwrap();
        drop(mounted);
        // A folder on the way that leads somewhere else.
        let detour = dir.join("detour");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/j"]).arg(&detour).arg(&dir).output().unwrap();
        assert!(made.status.success());
        let e = open_automatic(&detour.join("a.img"), false, owner).unwrap_err();
        assert!(e.contains("can't be opened"), "{e}");
        let e = who.check_automatic(&detour.join("a.img")).unwrap_err();
        assert!(e.contains("real path") && e.ends_with(image.to_str().unwrap()), "{e}");
        let writable = open_automatic(&image, true, owner).unwrap();
        assert!(open_automatic(&image, false, owner).unwrap_err().contains("in use"));
        drop(writable);
        assert!(open_automatic(&dir.join("missing.img"), false, owner).unwrap_err().contains("isn't there"));
        assert!(open_automatic(&dir, false, owner).is_err());
        std::fs::remove_dir(&detour).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A letter in one logon only, as a network drive is.
    #[test]
    fn a_persons_own_letters_are_seen() {
        let who = me();
        let l = Letter::new(free);
        let (letter, seen) = (l.letter, who.has_letter(l.letter));
        drop(l);
        assert!(seen && !who.has_letter(letter));
        assert!(who.name().contains('\\'), "{}", who.name());
    }

    /// The one that these tests run in is found by its programs too, and only once.
    #[test]
    fn a_persons_sign_ins_are_found() {
        let who = me();
        let mine = logon_of(who.token.as_raw_handle()).unwrap();
        let found = Seat::of(std::slice::from_ref(&who.user)).unwrap();
        assert!(found.iter().all(|(user, _)| *user == who.user));
        assert_eq!(found.iter().flat_map(|(_, s)| s).filter(|s| s.logon == mine).count(), 1);
        assert!(Seat::of(&["S-1-5-21-1".into()]).unwrap().is_empty());
    }
}

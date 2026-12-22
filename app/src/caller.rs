//! Who is asking the service for something, and images opened with their rights.
//!
//! The service runs as SYSTEM, which can open nearly anything. So it never opens a path
//! somebody gave it as itself: it takes on that person's identity for the open, and then keeps
//! using that one handle. Windows decides what they may read and write, as it does everywhere.
use nixmount_drive::host::{Grant, VOLUME};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, Prefix};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SHARING_VIOLATION, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_MEDIUM_RID;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken, SetThreadToken};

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
        let user = with_sid(h, TokenUser, |sid| {
            let mut text = null_mut();
            // SAFETY: a valid SID. The string is NUL-terminated and freed once.
            unsafe {
                if ConvertSidToStringSidW(sid, &mut text) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let n = (0..).take_while(|i| *text.add(*i) != 0).count();
                let user = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
                LocalFree(text.cast());
                Ok(user)
            }
        })?;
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
        // Agreeing to use administrator rights makes a second logon, but the person's desktop
        // and Explorer stay in the first. That is the one that will use the drive.
        if info::<TOKEN_ELEVATION_TYPE>(h, TokenElevationType)? == TokenElevationTypeFull {
            let linked = info::<TokenLink>(h, TokenLinkedToken)?.0;
            // SAFETY: the query handed over ownership of this handle.
            let linked = unsafe { OwnedHandle::from_raw_handle(linked) };
            logon = logon_of(linked.as_raw_handle())?;
        }
        let admin = is_member(h, WinBuiltinAdministratorsSid)?;
        if !admin && !is_member(h, WinInteractiveSid)? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "only people signed in to this PC can use NixMount"));
        }
        Ok(Caller { token, user, logon, admin })
    }

    /// The write grant for a drive this caller asked for.
    pub fn grant(&self) -> Grant {
        if self.logon > LAST_SYSTEM_LOGON { Grant::Logon(self.logon) } else { Grant::Administrators }
    }

    /// Runs `f` with this caller's rights and nothing else.
    fn act<T>(&self, f: impl FnOnce() -> T) -> io::Result<T> {
        // SAFETY: an impersonation token that `self` keeps open. If the caller allowed only
        // identification, Windows refuses every open that follows.
        if unsafe { SetThreadToken(null_mut(), self.token.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Revert;
        Ok(f())
    }

    /// Opens an image file as this caller. Only a real file on a disk of this PC will do.
    pub fn open_image(&self, path: &Path, write: bool) -> Result<File, String> {
        plain_path(path)?;
        let open = || {
            OpenOptions::new()
                .read(true)
                .write(write)
                .share_mode(if write { 0 } else { FILE_SHARE_READ })
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                // Should a drive letter of theirs lead to a pipe, its server learns who this is
                // and can't act as them.
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(path)
        };
        let file = self.act(open).and_then(|r| r).map_err(|e| match (e.kind(), e.raw_os_error()) {
            (io::ErrorKind::NotFound, _) => "the image isn't there any more".into(),
            (io::ErrorKind::PermissionDenied, _) if write => {
                "you don't have permission to change this image. Mount it without writing, or ask its owner".into()
            }
            (io::ErrorKind::PermissionDenied, _) => "you don't have permission to read this image".into(),
            (_, Some(e)) if e == ERROR_SHARING_VIOLATION as i32 => {
                "the image is in use by another program. Close it and try again".into()
            }
            _ => format!("the image can't be opened: {e}"),
        })?;
        real_file(&file)?;
        Ok(file)
    }
}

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
    let mut buf = vec![0u16; 0x8000];
    // SAFETY: the buffer is sized by the length passed.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_GUID) } as usize;
    let real = String::from_utf16_lossy(buf.get(..n).unwrap_or_default());
    let volume = real.strip_prefix(r"\\?\").and_then(|r| r.split_once('\\')).map(|(volume, _)| volume);
    let volume = volume.filter(|v| v.starts_with("Volume{")).ok_or(REFUSED)?;
    if volume.eq_ignore_ascii_case(VOLUME) {
        return Err("this image is on a NixMount drive. Copy it to another disk first".into());
    }
    let root = crate::wide(&format!(r"\\?\{volume}\"));
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    // SAFETY: `root` is NUL-terminated.
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, DRIVE_REMOVABLE | DRIVE_FIXED) {
        return Err(REFUSED.into());
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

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
        let reader = caller.open_image(&image, false).unwrap();
        assert!(caller.open_image(&image, true).unwrap_err().contains("in use"));
        drop(reader);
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
}

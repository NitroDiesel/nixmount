//! Open or create one path. The service resolves the name and reserves the
//! handle in one step. Access policy is decided here, before it is asked, and
//! written back to the request: Windows never asks again once a handle exists.
use super::*;
use crate::queue::{begin_open, console_writer};
use nixmount_protocol::{
    reply::{CREATED, MAX_WRITE, NODE, OPENED, OPEN_REPLY},
    request::{
        OpenArgs, DELETE_ON_CLOSE, DIRECTORY_FILE, NON_DIRECTORY_FILE, OVERWRITE_IF, ROOT,
        TARGET_PARENT,
    },
};
use windows_sys::{
    Wdk::Foundation::{ACCESS_STATE, IO_SECURITY_CONTEXT},
    Win32::{
        Security::{
            SecurityImpersonation, TokenIntegrityLevel, TokenIsAppContainer, TOKEN_MANDATORY_LABEL,
            TOKEN_QUERY,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_READONLY, FILE_EXECUTE, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, WRITE_DAC, WRITE_OWNER,
        },
    },
};

// x64 WDK Create uses POINTER_ALIGNMENT for FileAttributes and EaLength.
#[repr(C)]
struct CreateArgs {
    context: *const IO_SECURITY_CONTEXT,
    options: u32,
    pad: u32,
    attributes: u16,
    share: u16,
    pad2: u32,
    ea_len: u32,
}
const _: () = {
    assert!(offset_of!(CreateArgs, options) == 8);
    assert!(offset_of!(CreateArgs, attributes) == 16);
    assert!(offset_of!(CreateArgs, share) == 18);
    assert!(offset_of!(CreateArgs, ea_len) == 24);
};

#[link(name = "ntoskrnl.exe", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    // Bound here because the generated binding names ntdll.dll.
    fn ZwQueryInformationToken(
        token: HANDLE,
        class: i32,
        out: *mut c_void,
        size: u32,
        needed: *mut u32,
    ) -> NTSTATUS;
    pub(super) fn ZwClose(handle: HANDLE) -> NTSTATUS;
}

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// Includes ACCESS_SYSTEM_SECURITY, which guards the audit list.
const SECURITY_RIGHTS: u32 = WRITE_DAC | WRITE_OWNER | 0x0100_0000;
const GENERIC_RIGHTS: u32 = 0xf000_0000;
/// Read, execute, attributes, EA, READ_CONTROL and SYNCHRONIZE.
const HARMLESS_RIGHTS: u32 = 0x0012_00a9;

const OVERWRITTEN: usize = 3;
const SUPERSEDED: usize = 0;

/// S-1-16-8192, the integrity of ordinary desktop programs.
const MEDIUM_INTEGRITY: u32 = 0x2000;

/// Neither an app container nor below medium integrity. Both keep the user and
/// the logon of the desktop they run in, so nothing else tells them apart.
unsafe fn trusted(token: *const c_void) -> bool {
    // SAFETY: at PASSIVE_LEVEL with a referenced token. The label's SID points
    // into the same buffer, and an integrity SID has one subauthority.
    unsafe {
        let mut handle = ptr::null_mut();
        if ObOpenObjectByPointer(
            token,
            OBJ_KERNEL_HANDLE,
            ptr::null(),
            TOKEN_QUERY,
            0,
            0,
            &mut handle,
        ) < 0
        {
            return false;
        }
        let mut n = 0;
        let mut container = 1u32;
        let mut label = [0u64; 12];
        let known = ZwQueryInformationToken(
            handle,
            TokenIsAppContainer,
            (&raw mut container).cast(),
            size_of::<u32>() as u32,
            &mut n,
        ) >= 0
            && ZwQueryInformationToken(
                handle,
                TokenIntegrityLevel,
                label.as_mut_ptr().cast(),
                size_of_val(&label) as u32,
                &mut n,
            ) >= 0;
        let _ = ZwClose(handle);
        if !known || container != 0 {
            return false;
        }
        let sid = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid
            .cast::<u8>();
        !sid.is_null() && *sid.add(1) == 1 && sid.add(8).cast::<u32>().read() >= MEDIUM_INTEGRITY
    }
}

/// Administrators may change the volume. So may the one desktop logon that
/// the binding names.
unsafe fn may_change(state: *const ACCESS_STATE, session: u64) -> bool {
    // SAFETY: the I/O manager keeps the captured subject alive for the create.
    unsafe {
        let subject = &(*state).SubjectSecurityContext;
        let token = if subject.ClientToken.is_null() {
            subject.PrimaryToken
        } else if subject.ImpersonationLevel < SecurityImpersonation {
            return false;
        } else {
            subject.ClientToken
        };
        if token.is_null() || SeTokenIsRestricted(token) || !trusted(token) {
            return false;
        }
        if SeTokenIsAdmin(token) {
            return true;
        }
        let mut id = LUID::default();
        SeQueryAuthenticationIdToken(token, &mut id) == STATUS_SUCCESS
            && console_writer(
                session,
                ((id.HighPart as u64) << 32) | u64::from(id.LowPart),
            )
    }
}

/// Opens of the bare volume device without data access skip the file system.
/// The I/O manager itself applies security changes on such a handle and never
/// asks the driver, so nobody gets one that allows them.
pub(crate) unsafe fn open_device(sp: *mut IO_STACK_LOCATION) -> NTSTATUS {
    // SAFETY: parameters of IRP_MJ_CREATE.
    unsafe {
        let args = &*(&raw const (*sp).Parameters).cast::<CreateArgs>();
        if args.context.is_null()
            || (*args.context).DesiredAccess & (SECURITY_RIGHTS | MAXIMUM_ALLOWED) != 0
        {
            return STATUS_ACCESS_DENIED;
        }
        STATUS_SUCCESS
    }
}

pub(super) unsafe fn create(
    irp: *const IRP,
    sp: *mut IO_STACK_LOCATION,
    fo: *mut FILE_OBJECT,
) -> Result<Done> {
    let Some((session, writable)) = begin_open() else {
        return Err(STATUS_DEVICE_NOT_CONNECTED);
    };
    // SAFETY: forwarded from the dispatch routine.
    let result = unsafe {
        let checked = (*irp).RequestorMode != 0 || (*sp).Flags as u32 & SL_FORCE_ACCESS_CHECK != 0;
        open(sp, fo, session, writable, checked)
    };
    if result.is_err() {
        end_open(session);
    }
    Ok((STATUS_SUCCESS, result?))
}

unsafe fn open(
    sp: *mut IO_STACK_LOCATION,
    fo: *mut FILE_OBJECT,
    session: u64,
    writable: bool,
    checked: bool,
) -> Result<usize> {
    // SAFETY: parameters of IRP_MJ_CREATE. Names are kernel copies.
    unsafe {
        let args = &*(&raw const (*sp).Parameters).cast::<CreateArgs>();
        let flags = (*sp).Flags as u32;
        if args.ea_len != 0 {
            return Err(STATUS_EAS_NOT_SUPPORTED);
        }
        if args.context.is_null()
            || flags & SL_OPEN_PAGING_FILE != 0
            || args.options & FILE_OPEN_BY_FILE_ID != 0
        {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let name = &(*fo).FileName;
        let len = name.Length as usize;
        if !len.is_multiple_of(2) || len > MAX_WRITE || (len != 0 && name.Buffer.is_null()) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let mut path = Bytes::new(len)?;
        if len != 0 {
            ptr::copy_nonoverlapping(name.Buffer.cast::<u8>(), path.0, len);
        }
        let base = if (*fo).RelatedFileObject.is_null() {
            ROOT
        } else {
            match opened((*fo).RelatedFileObject) {
                Some((fcb, ccb)) if fcb.session == session => ccb.handle,
                _ => return Err(STATUS_DEVICE_NOT_CONNECTED),
            }
        };
        if base != ROOT && path.get().starts_with(b"\\\0") {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }

        let disposition = args.options >> 24;
        let target_parent = flags & SL_OPEN_TARGET_DIRECTORY != 0;
        if disposition > OVERWRITE_IF as u32 || (target_parent && disposition != FILE_OPEN) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let asked = (*args.context).DesiredAccess;
        let state = (*args.context).AccessState;
        if state.is_null() {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let maximum = asked & MAXIMUM_ALLOWED != 0;
        let mut rights = asked & !MAXIMUM_ALLOWED;
        // Windows has compared every right with the device's own access list.
        // Never grant one that it left out.
        if checked && (*state).RemainingDesiredAccess & !MAXIMUM_ALLOWED != 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        // An empty name opens the device itself, on which the I/O manager
        // applies a security change without asking the driver. Nobody gets
        // such a handle, not even by opening another handle again.
        if len == 0 && (rights & SECURITY_RIGHTS != 0 || (maximum && base == ROOT)) {
            return Err(STATUS_ACCESS_DENIED);
        }
        // What "everything I may do" covers. Never more than this user could
        // ask for explicitly, and explicit rights are checked as such below.
        if maximum {
            let mut most = (*state).PreviouslyGrantedAccess & !SECURITY_RIGHTS;
            if !writable || !may_change(state, session) {
                most &= HARMLESS_RIGHTS;
            }
            rights |= most;
        }
        let mut packed = OpenArgs {
            rights,
            attributes: args.attributes,
            share: args.share as u8 & 7,
            disposition: if disposition == FILE_SUPERSEDE {
                OVERWRITE_IF
            } else {
                disposition as u8
            },
            flags: 0,
        };
        if target_parent {
            packed.flags = TARGET_PARENT;
        } else {
            if args.options & FILE_DIRECTORY_FILE != 0 {
                packed.flags |= DIRECTORY_FILE;
            }
            if args.options & FILE_NON_DIRECTORY_FILE != 0 {
                packed.flags |= NON_DIRECTORY_FILE;
            }
            if args.options & FILE_DELETE_ON_CLOSE != 0 {
                packed.flags |= DELETE_ON_CLOSE;
            }
        }
        // A create disposition can change the namespace even when the
        // resulting handle requests only read access (CreateDirectory).
        // Check the effective subject captured for this specific open.
        if (packed.mutating() || rights & SECURITY_RIGHTS != 0) && !may_change(state, session) {
            return Err(STATUS_ACCESS_DENIED);
        }
        if packed.mutating() && !writable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        // Security rights on a file are granted but change nothing, as on FAT:
        // CopyFile, ReplaceFile and the Shell insist on having them.
        if rights & GENERIC_RIGHTS != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }

        let ccb = Bytes::new(size_of::<Ccb>())?;
        const CONTENTS: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;
        let mut attempt = connect(sp, fo, session, writable, base, &packed, path.get(), &ccb);
        if matches!(attempt, Err(Refused { contents: true, .. }))
            && maximum
            && asked & CONTENTS == 0
            && packed.rights & CONTENTS != 0
        {
            // Everything this user may do does not include the contents of a
            // read-only file or a running program.
            packed.rights &= !CONTENTS;
            attempt = connect(sp, fo, session, writable, base, &packed, path.get(), &ccb);
        }
        let (fcb, result) = attempt.map_err(|refused| refused.status)?;
        let rights = packed.rights;
        (*fo).FsContext = fcb.cast();
        (*fo).FsContext2 = ccb.0.cast();
        core::mem::forget(ccb);
        if !(*fcb).dir {
            (*fo).SectionObjectPointer = (*fcb).sections().cast_mut();
        }
        // The handle gets exactly these rights. Windows adds nothing to them
        // and enforces them on mappings, which never reach this driver.
        (*state).PreviouslyGrantedAccess = rights;
        (*state).RemainingDesiredAccess = 0;
        let share = args.share as u32;
        (*fo).ReadAccess = rights & (FILE_READ_DATA | FILE_EXECUTE) != 0;
        (*fo).WriteAccess = rights & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0;
        (*fo).DeleteAccess = rights & DELETE != 0;
        (*fo).SharedRead = share & FILE_SHARE_READ != 0;
        (*fo).SharedWrite = share & FILE_SHARE_WRITE != 0;
        (*fo).SharedDelete = share & FILE_SHARE_DELETE != 0;
        if disposition == FILE_SUPERSEDE && result == OVERWRITTEN {
            return Ok(SUPERSEDED);
        }
        Ok(result)
    }
}

struct Refused {
    status: NTSTATUS,
    /// Whether the same open without writing contents could succeed.
    contents: bool,
}

impl From<NTSTATUS> for Refused {
    fn from(status: NTSTATUS) -> Self {
        Self {
            status,
            contents: false,
        }
    }
}

/// Opens the file in the service and fills in the context of its handle.
/// Leaves nothing behind when it fails.
#[allow(clippy::too_many_arguments)]
unsafe fn connect(
    sp: *mut IO_STACK_LOCATION,
    fo: *mut FILE_OBJECT,
    session: u64,
    writable: bool,
    base: u64,
    args: &OpenArgs,
    path: &[u8],
    ccb: &Bytes,
) -> Result<(*mut Fcb, usize), Refused> {
    let mut reply = [0; OPEN_REPLY];
    let (handle, _) =
        rpc(session, Op::Open, base, args.pack(), path, &mut reply).map_err(|status| Refused {
            status,
            contents: status == STATUS_ACCESS_DENIED,
        })?;
    let abandon = |e: Refused| {
        let _ = rpc(session, Op::Close, handle, 0, &[], &mut []);
        e
    };
    let (node, info) = reply[NODE..].split_at(8);
    let (Some(node), Some(info)) = (node.first_chunk(), FileInfo::decode(info)) else {
        return Err(abandon(STATUS_DATA_ERROR.into()));
    };
    let fcb = match Fcb::get(session, u64::from_le_bytes(*node), &info) {
        Ok(fcb) => fcb,
        Err(e) => return Err(abandon(e.into())),
    };
    // SAFETY: the caller allocated `ccb` for this. The reference to the file
    // from above keeps it alive.
    unsafe {
        ptr::write(
            ccb.0.cast(),
            Ccb {
                handle,
                rights: args.rights,
                writable,
                target_parent: args.flags & TARGET_PARENT != 0,
            },
        );
        let c = Context {
            irp: ptr::null_mut(),
            sp,
            fo,
            fcb: &*fcb,
            ccb: &*ccb.0.cast::<Ccb>(),
        };
        c.prepare(args, reply[0])
            .map(|result| (fcb, result))
            .map_err(|e| {
                Fcb::handle_closed(fcb);
                Fcb::release(fcb);
                abandon(e)
            })
    }
}

impl Context<'_> {
    /// What only the driver can decide about a file the service has opened:
    /// conflicts with running programs and mappings.
    fn prepare(&self, args: &OpenArgs, result: u8) -> Result<usize, Refused> {
        if self.fcb.dir || result == CREATED {
            return Ok(result as usize);
        }
        let changes = args.rights & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0 || args.overwrites();
        // SAFETY: at PASSIVE_LEVEL without locks. Drops an idle program image.
        unsafe {
            if changes && !MmFlushImageSection(self.fcb.sections(), MmFlushForWrite) {
                return Err(Refused {
                    status: STATUS_SHARING_VIOLATION,
                    contents: !args.overwrites(),
                });
            }
            if args.flags & DELETE_ON_CLOSE != 0
                && !MmFlushImageSection(self.fcb.sections(), MmFlushForDelete)
            {
                return Err(STATUS_CANNOT_DELETE.into());
            }
        }
        if result != OPENED || !args.overwrites() {
            return Ok(result as usize);
        }
        self.resize(0)?;
        if u32::from(args.attributes) & FILE_ATTRIBUTE_READONLY != 0 {
            let mut data = [0; 28];
            data[24..].copy_from_slice(&u32::from(args.attributes).to_le_bytes());
            self.rpc(Op::SetInfo, 0, &data, &mut [])?;
        }
        Ok(OVERWRITTEN)
    }
}

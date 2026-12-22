//! Open or create one path. The service resolves the name and reserves the
//! handle in one step. Access policy is decided here, before it is asked.
use super::*;
use crate::queue::{begin_open, console_writer};
use nixmount_protocol::{
    reply::{CREATED, MAX_WRITE, OPENED, OPEN_REPLY},
    request::{
        OpenArgs, DELETE_ON_CLOSE, DIRECTORY_FILE, NON_DIRECTORY_FILE, OVERWRITE_IF, ROOT,
        TARGET_PARENT,
    },
};
use windows_sys::{
    Wdk::Foundation::{ACCESS_STATE, IO_SECURITY_CONTEXT},
    Win32::{
        Security::SecurityImpersonation,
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

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// Includes ACCESS_SYSTEM_SECURITY, which guards the audit list.
const SECURITY_RIGHTS: u32 = WRITE_DAC | WRITE_OWNER | 0x0100_0000;
const GENERIC_RIGHTS: u32 = 0xf000_0000;
/// Read, execute, attributes, EA, READ_CONTROL and SYNCHRONIZE.
const HARMLESS_RIGHTS: u32 = 0x0012_00a9;

const OVERWRITTEN: usize = 3;
const SUPERSEDED: usize = 0;

/// Administrators may change the volume. So may the one desktop logon that
/// the binding names, but it can never change the security of the device.
unsafe fn may_change(state: *const ACCESS_STATE, session: u64, device_security: bool) -> bool {
    // SAFETY: the I/O manager keeps the captured subject alive for the create.
    unsafe {
        if state.is_null() {
            return false;
        }
        let subject = &(*state).SubjectSecurityContext;
        let token = if subject.ClientToken.is_null() {
            subject.PrimaryToken
        } else if subject.ImpersonationLevel < SecurityImpersonation {
            return false;
        } else {
            subject.ClientToken
        };
        if token.is_null() || SeTokenIsRestricted(token) {
            return false;
        }
        if SeTokenIsAdmin(token) {
            return true;
        }
        let mut id = LUID::default();
        !device_security
            && SeQueryAuthenticationIdToken(token, &mut id) == STATUS_SUCCESS
            && console_writer(
                session,
                ((id.HighPart as u64) << 32) | u64::from(id.LowPart),
            )
    }
}

/// Opens of the bare volume device without data access skip the file system.
/// The I/O manager itself applies security changes on such a handle.
pub(crate) unsafe fn open_device(sp: *mut IO_STACK_LOCATION) -> NTSTATUS {
    // SAFETY: parameters of IRP_MJ_CREATE.
    unsafe {
        let args = &*(&raw const (*sp).Parameters).cast::<CreateArgs>();
        if args.context.is_null() {
            return STATUS_NOT_SUPPORTED;
        }
        if (*args.context).DesiredAccess & SECURITY_RIGHTS == 0 {
            STATUS_SUCCESS
        } else if may_change((*args.context).AccessState, 0, true) {
            STATUS_NOT_SUPPORTED
        } else {
            STATUS_ACCESS_DENIED
        }
    }
}

pub(super) unsafe fn create(sp: *mut IO_STACK_LOCATION, fo: *mut FILE_OBJECT) -> Result<Done> {
    let Some((session, writable)) = begin_open() else {
        return Err(STATUS_DEVICE_NOT_CONNECTED);
    };
    // SAFETY: forwarded from the dispatch routine.
    let result = unsafe { open(sp, fo, session, writable) };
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
        let mut rights = (*args.context).DesiredAccess;
        let state = (*args.context).AccessState;
        // The check against the device's own ACL has already decided what
        // "everything I may do" covers. Never grant more than this user
        // could ask for explicitly.
        if rights & MAXIMUM_ALLOWED != 0 && !state.is_null() {
            rights = (*state).PreviouslyGrantedAccess & !SECURITY_RIGHTS;
            if !writable || !may_change(state, session, false) {
                rights &= HARMLESS_RIGHTS;
            }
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
        // An empty name opens the device itself. The I/O manager applies a
        // security change on that handle directly to the device object and
        // never asks the driver. Only administrators may hold such a handle,
        // whatever the desktop grant allows.
        let security = rights & SECURITY_RIGHTS != 0;
        let device_security = security && len == 0 && base == ROOT;
        // A create disposition can change the namespace even when the
        // resulting handle requests only read access (CreateDirectory).
        // Check the effective subject captured for this specific open.
        if (packed.mutating() || security) && !may_change(state, session, device_security) {
            return Err(STATUS_ACCESS_DENIED);
        }
        if packed.mutating() && !writable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        // On files these rights are granted but change nothing, as on FAT:
        // CopyFile, ReplaceFile and the Shell insist on having them.
        let refused = if device_security && rights & FILE_WRITE_DATA == 0 {
            GENERIC_RIGHTS | MAXIMUM_ALLOWED | WRITE_OWNER | WRITE_DAC
        } else if device_security {
            GENERIC_RIGHTS | MAXIMUM_ALLOWED | WRITE_OWNER
        } else {
            GENERIC_RIGHTS | MAXIMUM_ALLOWED
        };
        if rights & refused != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }

        let ccb = Bytes::new(size_of::<Ccb>())?;
        let mut reply = [0; OPEN_REPLY];
        let (handle, _) = rpc(
            session,
            Op::Open,
            base,
            packed.pack(),
            path.get(),
            &mut reply,
        )?;
        let abandon = |e: NTSTATUS| {
            let _ = rpc(session, Op::Close, handle, 0, &[], &mut []);
            e
        };
        let Some(info) = FileInfo::decode(&reply[8..]) else {
            return Err(abandon(STATUS_DATA_ERROR));
        };
        let fcb = match Fcb::get(session, &info) {
            Ok(fcb) => fcb,
            Err(e) => return Err(abandon(e)),
        };
        ptr::write(
            ccb.0.cast(),
            Ccb {
                handle,
                rights,
                writable,
                target_parent,
            },
        );
        let c = Context {
            irp: ptr::null_mut(),
            sp,
            fo,
            fcb: &*fcb,
            ccb: &*ccb.0.cast::<Ccb>(),
        };
        let result = match c.prepare(&packed, reply[0]) {
            Ok(result) => result,
            Err(e) => {
                Fcb::handle_closed(fcb);
                Fcb::release(fcb);
                return Err(abandon(e));
            }
        };
        (*fo).FsContext = fcb.cast();
        (*fo).FsContext2 = ccb.0.cast();
        core::mem::forget(ccb);
        if !(*fcb).dir {
            (*fo).SectionObjectPointer = (*fcb).sections().cast_mut();
        }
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

impl Context<'_> {
    /// What only the driver can decide about a file the service has opened:
    /// conflicts with running programs and mappings.
    fn prepare(&self, args: &OpenArgs, result: u8) -> Result<usize> {
        if self.fcb.dir || result == CREATED {
            return Ok(result as usize);
        }
        let changes = args.rights & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0 || args.overwrites();
        // SAFETY: at PASSIVE_LEVEL without locks. Drops an idle program image.
        unsafe {
            if changes && !MmFlushImageSection(self.fcb.sections(), MmFlushForWrite) {
                return Err(STATUS_SHARING_VIOLATION);
            }
            if args.flags & DELETE_ON_CLOSE != 0
                && !MmFlushImageSection(self.fcb.sections(), MmFlushForDelete)
            {
                return Err(STATUS_CANNOT_DELETE);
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

//! Lab-only file view. It translates Windows file requests for the service,
//! which owns the filesystem and decides everything about names, sharing and
//! deletion. The driver only checks access rights, keeps byte-range locks and
//! ties file mappings to the open file.
//! Never accept a disk path or a user pointer as a transport buffer.
#![allow(non_upper_case_globals)]
mod data;
mod info;
mod open;
pub(crate) use open::open_device;

use crate::queue::{end_open, live_session, rpc, Locked, Permit};
use core::{
    ffi::c_void,
    mem::{offset_of, size_of},
    ptr, slice,
};
use nixmount_protocol::{
    reply::{FileInfo, DIRECTORY},
    request::Op,
};
use windows_sys::{
    Wdk::{
        Foundation::{
            DEVICE_OBJECT, ERESOURCE, FAST_MUTEX, FILE_OBJECT, IO_STACK_LOCATION, IRP, MDL,
            OBJECT_ATTRIBUTES, SECTION_OBJECT_POINTERS,
        },
        Storage::FileSystem::*,
        System::SystemServices::*,
    },
    Win32::{
        Foundation::*,
        Storage::FileSystem::{DELETE, FILE_APPEND_DATA, FILE_READ_DATA, FILE_WRITE_DATA},
    },
};

// This object serves files, not raw disk sectors. Windows uses its type to
// classify file handles, including FileStream opens from managed applications.
pub const TYPE: u32 = 0x0000_0008; // FILE_DEVICE_DISK_FILE_SYSTEM
type Result<T, E = NTSTATUS> = core::result::Result<T, E>;
/// Status and byte count. A warning still returns its bytes.
type Done = (NTSTATUS, usize);

const TAG: u32 = u32::from_le_bytes(*b"NxMt");
const POOL_FLAG_NON_PAGED: u64 = 0x40;
const APC_LEVEL: u8 = 1;

fn allocate(size: usize) -> Result<*mut c_void> {
    // SAFETY: at or below APC_LEVEL. The memory comes zeroed.
    let p = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size, TAG) };
    if p.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(p)
}

/// Resident bytes. Windows keeps names in paged memory, which must not be
/// touched under the queue lock.
struct Bytes(*mut u8, usize);

impl Bytes {
    fn new(len: usize) -> Result<Self> {
        Ok(Self(allocate(if len == 0 { 1 } else { len })?.cast(), len))
    }

    fn get(&mut self) -> &mut [u8] {
        // SAFETY: an owned, initialized allocation of at least this length.
        unsafe { slice::from_raw_parts_mut(self.0, self.1) }
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        // SAFETY: allocated above, freed once.
        unsafe { ExFreePoolWithTag(self.0.cast(), TAG) };
    }
}

/// One file of a session, shared by all of its opens (FsContext). The memory
/// manager keeps its mappings here and reads the header that comes first.
#[repr(C)]
struct Fcb {
    header: FSRTL_ADVANCED_FCB_HEADER,
    header_lock: FAST_MUTEX,
    sections: SECTION_OBJECT_POINTERS,
    /// ERESOURCE with room to spare: the bindings omit one x64 field. The
    /// memory manager holds it while creating a mapping, we while writing.
    resource: [u64; 16],
    locks: *mut FILE_LOCK,
    session: u64,
    /// What the service calls this file. Never used again, unlike `object`.
    node: u64,
    object: u64,
    dir: bool,
    // The remaining fields belong to FILES.
    next: *mut Fcb,
    refs: u32,
    /// Handles that applications still hold.
    handles: u32,
    pass: u32,
}

/// One open file (FsContext2). Freed with the last reference of Windows to the
/// file object, which a mapping can hold long after the handle is gone.
struct Ccb {
    handle: u64,
    rights: u32,
    writable: bool,
    /// Opened by the I/O manager as the destination directory of a rename.
    target_parent: bool,
}

const BUCKETS: usize = 64;

struct Files {
    buckets: [*mut Fcb; BUCKETS],
    pass: u32,
}

static FILES: Locked<Files> = Locked::new(Files {
    buckets: [ptr::null_mut(); BUCKETS],
    pass: 0,
});

impl Files {
    fn bucket(&mut self, node: u64) -> &mut *mut Fcb {
        &mut self.buckets[(node ^ node >> 6) as usize % BUCKETS]
    }
}

impl Fcb {
    fn resource(&self) -> *mut ERESOURCE {
        (&raw const self.resource).cast_mut().cast()
    }

    fn sections(&self) -> *const SECTION_OBJECT_POINTERS {
        &raw const self.sections
    }

    /// Whether a mapping, or pages left from one, may hold file data.
    fn mapped(&self) -> bool {
        // SAFETY: the memory manager updates this field concurrently. A
        // mapping created after this read is not ordered with the caller.
        !unsafe { ptr::read_volatile(&raw const self.sections.DataSectionObject) }.is_null()
    }

    /// Adds a reference and a handle, released separately.
    fn get(session: u64, node: u64, info: &FileInfo) -> Result<*mut Fcb> {
        let new = allocate(size_of::<Fcb>())?.cast::<Fcb>();
        // SAFETY: fresh zeroed nonpaged memory, private until linked. Entries
        // in the table stay alive while it is locked.
        unsafe {
            (*new).session = session;
            (*new).node = node;
            (*new).object = info.object;
            (*new).dir = info.kind == DIRECTORY;
            (*new).refs = 1;
            (*new).handles = 1;
            (*new).locks = FsRtlAllocateFileLock(None, None);
            if (*new).locks.is_null() {
                ExFreePoolWithTag(new.cast(), TAG);
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            let resource = (*new).resource();
            ExInitializeResourceLite(resource);
            // As FsRtlSetupAdvancedHeader does. Nothing attaches contexts here.
            let header = &raw mut (*new).header;
            (*header).Base.NodeByteSize = size_of::<Fcb>() as i16;
            (*header).Base.Flags = FSRTL_FLAG_ADVANCED_HEADER as u8;
            (*header).Base._bitfield = (FSRTL_FCB_HEADER_V2 as u8) << 4;
            (*header).Base.Resource = resource;
            (*header).Base.PagingIoResource = resource;
            // The service fills holes itself, so no write ever extends this.
            (*header).Base.ValidDataLength = i64::MAX;
            (*header).FastMutex = &raw mut (*new).header_lock;
            let contexts = &raw mut (*header).FilterContexts;
            (*contexts).Flink = contexts;
            (*contexts).Blink = contexts;
            (*new).header_lock.Count = 1;
            KeInitializeEvent(&raw mut (*new).header_lock.Event, 1, false);
            let existing = FILES.with(|t| {
                let head = t.bucket(node);
                let mut f = *head;
                while !f.is_null() {
                    if (*f).session == session && (*f).node == node {
                        (*f).refs += 1;
                        (*f).handles += 1;
                        return f;
                    }
                    f = (*f).next;
                }
                (*new).next = *head;
                *head = new;
                ptr::null_mut()
            });
            if existing.is_null() {
                return Ok(new);
            }
            Self::free(new);
            Ok(existing)
        }
    }

    /// Returns whether this was the last handle.
    unsafe fn handle_closed(this: *mut Fcb) -> bool {
        FILES.with(|_| {
            // SAFETY: the caller still owns a reference.
            unsafe {
                (*this).handles -= 1;
                (*this).handles == 0
            }
        })
    }

    unsafe fn release(this: *mut Fcb) {
        // SAFETY: consumes one reference. The last one unlinks the entry
        // before anything else can find it.
        unsafe {
            let last = FILES.with(|t| {
                (*this).refs -= 1;
                if (*this).refs != 0 {
                    return false;
                }
                let mut link: *mut *mut Fcb = t.bucket((*this).node);
                while !(*link).is_null() && *link != this {
                    link = &raw mut (**link).next;
                }
                if !(*link).is_null() {
                    *link = (*this).next;
                }
                true
            });
            if last {
                Self::free(this);
            }
        }
    }

    unsafe fn free(this: *mut Fcb) {
        // SAFETY: unreachable from the table and from any file object.
        unsafe {
            ExDeleteResourceLite((*this).resource());
            FsRtlFreeFileLock((*this).locks);
            ExFreePoolWithTag(this.cast(), TAG);
        }
    }

    /// Write out and drop everything Windows keeps for this file, as far as no
    /// process still maps it. This can close file objects. Changes to a file
    /// of an ended session have nowhere to go. They are discarded, or else
    /// Windows would keep the file to try again.
    fn close_sections(&self) {
        // SAFETY: at PASSIVE_LEVEL. At most the lock of this file is held,
        // which these calls may take again. The caller's reference keeps the
        // section pointers alive.
        unsafe {
            if self.mapped() {
                if live_session() == self.session {
                    CcFlushCache(self.sections(), ptr::null(), 0, ptr::null_mut());
                } else {
                    CcPurgeCacheSection(self.sections(), ptr::null(), 0, 0);
                }
            }
            let image = ptr::read_volatile(&raw const self.sections.ImageSectionObject);
            if self.mapped() || !image.is_null() {
                MmForceSectionClosed(self.sections(), false);
            }
        }
    }
}

/// Files whose handles are all closed stay open while Windows remembers their
/// mapped pages, for example after a program has exited. This lets go of them
/// in the chosen sessions. The choice is made under a spin lock.
///
/// One thread at a time: whoever comes second also needs the files that the
/// first is still closing. The first never waits for the second, only for
/// answers of the service, and those end with its session at the latest.
pub(crate) fn close_idle(chosen: impl Fn(u64) -> bool) {
    // SAFETY: left again below. Otherwise a suspended thread could keep the
    // permit forever.
    unsafe { KeEnterCriticalRegion() };
    let permit = Permit::closing();
    let pass = FILES.with(|t| {
        t.pass = t.pass.wrapping_add(1);
        t.pass
    });
    loop {
        let found = FILES.with(|t| {
            let mut bucket = 0;
            while bucket < BUCKETS {
                let mut f = t.buckets[bucket];
                // SAFETY: entries stay alive while the table is locked.
                unsafe {
                    while !f.is_null() {
                        let unseen = (*f).pass != pass;
                        if chosen((*f).session) && (*f).handles == 0 && unseen {
                            (*f).pass = pass;
                            (*f).refs += 1;
                            return f;
                        }
                        f = (*f).next;
                    }
                }
                bucket += 1;
            }
            ptr::null_mut()
        });
        if found.is_null() {
            break;
        }
        // SAFETY: the reference taken above.
        unsafe {
            (*found).close_sections();
            Fcb::release(found);
        }
    }
    drop(permit);
    // SAFETY: entered above.
    unsafe { KeLeaveCriticalRegion() };
}

/// Everything about one request on an open file.
#[derive(Clone, Copy)]
struct Context<'a> {
    irp: *mut IRP,
    sp: *mut IO_STACK_LOCATION,
    fo: *mut FILE_OBJECT,
    fcb: &'a Fcb,
    ccb: &'a Ccb,
}

const MAPPED_TO_SYSTEM_VA: i16 = 1;
const SOURCE_IS_NONPAGED_POOL: i16 = 4;

impl Context<'_> {
    fn rpc(&self, op: Op, offset: u64, data: &[u8], out: &mut [u8]) -> Result<(u64, usize)> {
        rpc(self.fcb.session, op, self.ccb.handle, offset, data, out)
    }

    fn info(&self) -> Result<FileInfo> {
        let mut buf = [0; FileInfo::SIZE];
        self.rpc(Op::Info, 0, &[], &mut buf)?;
        let info = FileInfo::decode(&buf).ok_or(STATUS_DATA_ERROR)?;
        if info.object != self.fcb.object {
            return Err(STATUS_DATA_ERROR);
        }
        Ok(info)
    }

    fn paging(&self) -> bool {
        // SAFETY: the caller owns the IRP until completion.
        unsafe { (*self.irp).Flags & IRP_PAGING_IO != 0 }
    }

    /// Windows' own copy or mapping of the caller's buffer, never the user
    /// address. The caller may still change its contents at any time, so
    /// bytes are only ever copied, never checked and then used again.
    #[allow(clippy::mut_from_ref)]
    unsafe fn buffer(&self, len: usize) -> Result<&mut [u8]> {
        // SAFETY: an MDL in the IRP describes locked pages. The mapping is
        // released together with it.
        unsafe {
            let mdl = (*self.irp).MdlAddress;
            let p = if mdl.is_null() {
                (*self.irp).AssociatedIrp.SystemBuffer
            } else if len > (*mdl).ByteCount as usize {
                return Err(STATUS_INVALID_PARAMETER);
            } else {
                system_address(mdl)?
            };
            if p.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            Ok(slice::from_raw_parts_mut(p.cast(), len))
        }
    }
}

/// As MmGetSystemAddressForMdlSafe, which is a macro.
unsafe fn system_address(mdl: *mut MDL) -> Result<*mut c_void> {
    // SAFETY: the caller owns an MDL of locked pages.
    unsafe {
        if (*mdl).MdlFlags & (MAPPED_TO_SYSTEM_VA | SOURCE_IS_NONPAGED_POOL) != 0 {
            return Ok((*mdl).MappedSystemVa);
        }
        let priority = HighPagePriority as u32 | MdlMappingNoExecute;
        let p = MmMapLockedPagesSpecifyCache(mdl, 0, MmCached, ptr::null(), 0, priority);
        if p.is_null() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        Ok(p)
    }
}

fn smaller(x: usize, y: usize) -> usize {
    if x < y {
        x
    } else {
        y
    }
}

// WDK POINTER_ALIGNMENT is omitted by windows-sys on x64. Use the checked
// offsets for the fields that follow the first ULONG.
#[repr(C)]
struct TransferArgs {
    len: u32,
    pad: u32,
    key: u32,
    flags: u32,
    offset: i64,
}
#[repr(C)]
struct SetArgs {
    len: u32,
    pad: u32,
    class: i32,
    pad2: u32,
    object: *const FILE_OBJECT,
    replace: u8,
    advance_only: u8,
}
#[repr(C)]
struct QueryArgs {
    len: u32,
    pad: u32,
    class: i32,
}
const _: () = {
    assert!(offset_of!(TransferArgs, offset) == 16);
    assert!(offset_of!(QueryArgs, class) == 8);
    assert!(offset_of!(SetArgs, advance_only) == 25);
    assert!(offset_of!(SetArgs, object) == 16);
    assert!(offset_of!(FILE_OBJECT, FsContext) == 0x18);
    assert!(offset_of!(FILE_OBJECT, SectionObjectPointer) == 0x28);
    assert!(offset_of!(FILE_OBJECT, FileName) == 0x58);
    assert!(offset_of!(FILE_OBJECT, CurrentByteOffset) == 0x68);
    assert!(offset_of!(IRP, MdlAddress) == 8);
    assert!(offset_of!(FILE_LOCK, LockInformation) == 24);
    assert!(offset_of!(Fcb, header) == 0);
    assert!(offset_of!(FSRTL_ADVANCED_FCB_HEADER, FastMutex) == 48);
    assert!(size_of::<FAST_MUTEX>() == 56);
    assert!(size_of::<KSEMAPHORE>() == 32);
    assert!(size_of::<ERESOURCE>() <= 128);
};

/// Completes the request, or hands it to the lock package, which does.
pub unsafe fn request(irp: *mut IRP, sp: *mut IO_STACK_LOCATION) -> NTSTATUS {
    // SAFETY: Current stack location and file object live through completion.
    // A normal kernel APC must not suspend a thread that owns a request slot.
    unsafe {
        if KeGetCurrentIrql() > APC_LEVEL {
            return crate::complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        KeEnterCriticalRegion();
        let result = if (*sp).MajorFunction as u32 == IRP_MJ_LOCK_CONTROL {
            match opened((*sp).FileObject) {
                Some((fcb, _)) if !fcb.dir => {
                    let status = FsRtlProcessFileLock(fcb.locks, irp, ptr::null());
                    KeLeaveCriticalRegion();
                    return status;
                }
                _ => Err(STATUS_INVALID_PARAMETER),
            }
        } else {
            process(irp, sp)
        };
        KeLeaveCriticalRegion();
        match result {
            Ok((status, bytes)) => crate::complete(irp, status, bytes),
            Err(status) => crate::complete(irp, status, 0),
        }
    }
}

/// Both contexts live until IRP_MJ_CLOSE, which Windows sends last.
unsafe fn opened<'a>(fo: *const FILE_OBJECT) -> Option<(&'a Fcb, &'a Ccb)> {
    // SAFETY: only a successful create on this device sets either context.
    unsafe {
        if fo.is_null() || (*fo).FsContext.is_null() || (*fo).FsContext2.is_null() {
            return None;
        }
        Some((
            &*(*fo).FsContext.cast::<Fcb>(),
            &*(*fo).FsContext2.cast::<Ccb>(),
        ))
    }
}

unsafe fn process(irp: *mut IRP, sp: *mut IO_STACK_LOCATION) -> Result<Done> {
    // SAFETY: the caller owns this IRP until completion. Only read parameters
    // corresponding to its major function. No METHOD_NEITHER user buffers.
    unsafe {
        let major = (*sp).MajorFunction as u32;
        let fo = (*sp).FileObject;
        if fo.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if major == IRP_MJ_CREATE {
            return open::create(irp, sp, fo);
        }
        let Some((fcb, ccb)) = opened(fo) else {
            return if matches!(major, IRP_MJ_CLEANUP | IRP_MJ_CLOSE) {
                Ok((STATUS_SUCCESS, 0))
            } else {
                Err(STATUS_FILE_CLOSED)
            };
        };
        let c = Context {
            irp,
            sp,
            fo,
            fcb,
            ccb,
        };
        let count = match major {
            IRP_MJ_CLEANUP => {
                FsRtlFastUnlockAll(fcb.locks, fo, IoGetRequestorProcess(irp), ptr::null());
                // Data written through a mapping belongs to this handle's
                // work, so the service must have it before a pending deletion
                // or the next open.
                if Fcb::handle_closed((*fo).FsContext.cast()) && !fcb.dir {
                    fcb.close_sections();
                }
                // Windows cannot report a failure here. A failed write also
                // fails the next flush and the detach.
                let _ = c.rpc(Op::Cleanup, 0, &[], &mut []);
                (*fo).Flags |= FO_CLEANUP_COMPLETE;
                0
            }
            IRP_MJ_CLOSE => {
                let _ = c.rpc(Op::Close, 0, &[], &mut []);
                let session = fcb.session;
                let (fcb, ccb) = ((*fo).FsContext, (*fo).FsContext2);
                (*fo).FsContext = ptr::null_mut();
                (*fo).FsContext2 = ptr::null_mut();
                (*fo).SectionObjectPointer = ptr::null_mut();
                ExFreePoolWithTag(ccb, TAG);
                Fcb::release(fcb.cast());
                end_open(session);
                0
            }
            IRP_MJ_READ => c.read()?,
            IRP_MJ_WRITE => c.write()?,
            IRP_MJ_FLUSH_BUFFERS => c.flush()?,
            IRP_MJ_QUERY_INFORMATION => return c.query(),
            IRP_MJ_QUERY_VOLUME_INFORMATION => c.volume()?,
            IRP_MJ_SET_INFORMATION => c.set()?,
            IRP_MJ_DIRECTORY_CONTROL if (*sp).MinorFunction as u32 == IRP_MN_QUERY_DIRECTORY => {
                c.list()?
            }
            // Includes security, which Windows then answers like it does for
            // FAT: everyone may do anything, and a change has no effect.
            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        };
        Ok((STATUS_SUCCESS, count))
    }
}

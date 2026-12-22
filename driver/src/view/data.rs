//! File contents. Reads and writes go straight to the service. Nothing is
//! cached here, but a mapped file has pages of its own. They are written out
//! before a read, and a write updates them as well as the service.
use super::*;
use nixmount_protocol::{
    reply::{MAX_READ, MAX_WRITE},
    request::{APPEND, MAX_WRITE_REQUEST},
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// The lock of a file, which a new mapping needs exclusively.
struct Held<'a>(&'a Fcb);

impl<'a> Held<'a> {
    fn exclusive(fcb: &'a Fcb) -> Self {
        // SAFETY: normal kernel APCs are disabled for the whole request. The
        // memory manager may already own the resource when it calls from this
        // same thread, which is allowed.
        unsafe { ExAcquireResourceExclusiveLite(fcb.resource(), true) };
        Self(fcb)
    }

    /// Without a mapping, writers only keep new ones away. With one, they
    /// take turns, so that the pages end up like the file.
    fn to_write(fcb: &'a Fcb) -> Self {
        // SAFETY: as above.
        unsafe { ExAcquireResourceSharedLite(fcb.resource(), true) };
        let shared = Self(fcb);
        if !fcb.mapped() {
            return shared;
        }
        drop(shared);
        let held = Self::exclusive(fcb);
        // Pages that no process maps anymore are not worth updating.
        if fcb.mapped() && fcb.can_shrink(0) {
            fcb.close_sections();
        }
        held
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        // SAFETY: acquired above by this thread.
        unsafe { ExReleaseResourceLite(self.0.resource()) };
    }
}

impl Fcb {
    /// Whether no process maps data beyond the new end.
    fn can_shrink(&self, end: i64) -> bool {
        // SAFETY: at or below APC_LEVEL, with new mappings held off.
        unsafe { MmCanFileBeTruncated(self.sections(), &end) }
    }
}

/// The section of a mapped file, referenced for a moment.
struct Section(*mut c_void);

impl Section {
    fn of(fo: *const FILE_OBJECT) -> Result<Self> {
        const SECTION_MAP_WRITE_READ: u32 = 0x2 | 0x4;
        const SEC_COMMIT: u32 = 0x0800_0000;
        const PAGE_READWRITE: u32 = 4;
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            Attributes: OBJ_KERNEL_HANDLE,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        let mut section = ptr::null_mut();
        // SAFETY: an open file at PASSIVE_LEVEL. Its lock is held exclusively
        // by this thread, and the call takes it again. The kernel handle is
        // closed at once, the object keeps its own reference.
        unsafe {
            let status = FsRtlCreateSectionForDataScan(
                &mut handle,
                &mut section,
                ptr::null_mut(),
                fo,
                SECTION_MAP_WRITE_READ,
                &attributes,
                ptr::null(),
                PAGE_READWRITE,
                SEC_COMMIT,
                0,
            );
            if status < 0 {
                return Err(status);
            }
            super::open::ZwClose(handle);
        }
        Ok(Self(section))
    }
}

impl Drop for Section {
    fn drop(&mut self) {
        // SAFETY: the reference returned with the section.
        unsafe { ObfDereferenceObject(self.0) };
    }
}

/// A part of a section in system address space. Its pages may fail to load,
/// so they are only touched through [`Pages`].
struct Window(*mut c_void);

impl Window {
    /// Offsets must be multiples of this.
    const STEP: usize = 0x1_0000;
    const SIZE: usize = 16 * Self::STEP;

    fn new(section: &Section, at: i64, len: usize) -> Result<Self> {
        const REPORT_READ_ERRORS: usize = 1; // MM_SYSTEM_VIEW_EXCEPTIONS_FOR_INPAGE_ERRORS
        let mut base = ptr::null_mut();
        let (mut size, mut at) = (len, at);
        // SAFETY: a live section and local results, at PASSIVE_LEVEL.
        let status = unsafe {
            MmMapViewInSystemSpaceEx(section.0, &mut base, &mut size, &mut at, REPORT_READ_ERRORS)
        };
        if status < 0 {
            return Err(status);
        }
        Ok(Self(base))
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: mapped above, unmapped once.
        unsafe { MmUnmapViewInSystemSpace(self.0) };
    }
}

/// Loaded and locked pages of a window.
struct Pages(*mut IRP);

impl Pages {
    /// MmProbeAndLockPages raises an exception on failure, which this driver
    /// cannot catch. The I/O manager does while it prepares a direct read, so
    /// it prepares one that is never sent.
    fn lock(device: *const DEVICE_OBJECT, p: *mut c_void, len: usize) -> Result<Self> {
        // SAFETY: a range inside a live window. The device uses direct I/O,
        // so the buffer is locked for writing and described by an MDL.
        let irp = unsafe {
            IoBuildAsynchronousFsdRequest(IRP_MJ_READ, device, p, len as u32, &0, ptr::null())
        };
        if irp.is_null() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        Ok(Self(irp))
    }

    /// Where the kernel can use them until they are unlocked.
    fn address(&self) -> Result<*mut u8> {
        // SAFETY: the MDL describes locked pages.
        unsafe { Ok(system_address((*self.0).MdlAddress)?.cast()) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: never sent, so this still owns the IRP and its only MDL.
        // Unlocking marks the pages as changed.
        unsafe {
            let mdl = (*self.0).MdlAddress;
            if !mdl.is_null() {
                MmUnlockPages(mdl);
                IoFreeMdl(mdl);
            }
            IoFreeIrp(self.0);
        }
    }
}

/// Mapped pages that a write is about to make old. Everything that can fail
/// happens before the service changes the file. Afterwards the new bytes only
/// have to be copied, or a failed write would have changed the file and the
/// old pages could still replace it later.
struct Stale {
    // Fields are dropped in this order.
    parts: [Option<Part>; Self::PARTS],
    _section: Option<Section>,
}

struct Part {
    to: *mut u8,
    len: usize,
    _pages: Pages,
    _window: Window,
}

impl Stale {
    /// Enough for the largest write at any offset.
    const PARTS: usize = MAX_WRITE_REQUEST.div_ceil(Window::SIZE) + 1;
    const NONE: Self = Self {
        parts: [const { None }; Self::PARTS],
        _section: None,
    };

    /// Exactly the new bytes, since a process may be changing their neighbors.
    /// The pages count as changed afterwards, so if Windows was writing out an
    /// older state of them at the same time, it writes them again.
    fn update(self, src: &[u8]) {
        let mut done = 0;
        for part in &self.parts {
            let Some(part) = part else { return };
            let Some(src) = src.get(done..done + part.len) else {
                return;
            };
            // SAFETY: locked and mapped pages of this many bytes.
            unsafe { ptr::copy_nonoverlapping(src.as_ptr(), part.to, part.len) };
            done += part.len;
        }
    }
}

impl Context<'_> {
    fn transfer(&self) -> (usize, u32, i64) {
        // SAFETY: only called for IRP_MJ_READ and IRP_MJ_WRITE.
        unsafe {
            let args = (&raw const (*self.sp).Parameters).cast::<TransferArgs>();
            ((*args).len as usize, (*args).key, (*args).offset)
        }
    }

    /// Changed mapped pages in a range, or all of them without one.
    pub(super) fn write_back(&self, range: Option<(i64, usize)>) -> Result<()> {
        if !self.fcb.mapped() {
            return Ok(());
        }
        let mut result = IO_STATUS_BLOCK::default();
        // SAFETY: at PASSIVE_LEVEL without a request slot. This sends paging
        // writes back into this driver from the same thread. They take no
        // lock, and the call may take the lock of this file again.
        unsafe {
            match &range {
                Some((at, len)) => {
                    CcFlushCache(self.fcb.sections(), at, *len as u32, &mut result);
                }
                None => CcFlushCache(self.fcb.sections(), ptr::null(), 0, &mut result),
            }
            let status = result.Anonymous.Status;
            if status < 0 {
                Err(status)
            } else {
                Ok(())
            }
        }
    }

    /// Prepares the mapped pages for a write of `len` bytes at `at`. The lock
    /// of the file must be held, exclusively if it is mapped.
    fn stale(&self, at: i64, len: usize) -> Result<Stale> {
        const PAGE: i64 = 4096;
        if !self.fcb.mapped() {
            return Ok(Stale::NONE);
        }
        // Windows keeps no page that begins beyond the end of the file. The
        // write itself may move the end.
        let size = self.info()?.size as i64;
        let last = size.checked_add(PAGE - 1).ok_or(STATUS_DATA_ERROR)? & -PAGE;
        if at >= last {
            return Ok(Stale::NONE);
        }
        let len = smaller(len, (last - at) as usize);
        let section = Section::of(self.fo)?;
        // SAFETY: the device of the current request.
        let device = unsafe { (*self.sp).DeviceObject };
        let mut stale = Stale::NONE;
        let mut done = 0;
        for part in &mut stale.parts {
            if done == len {
                break;
            }
            let from = at + done as i64;
            let skip = from as usize % Window::STEP;
            let base = from - skip as i64;
            let len = smaller(len - done, Window::SIZE - skip);
            // A view must end with the section. Its last page is there as a
            // whole all the same.
            let view = smaller(skip + len, (size - base) as usize);
            let window = Window::new(&section, base, view)?;
            // SAFETY: inside the last page of the window at most.
            let p = unsafe { window.0.cast::<u8>().add(skip) };
            let pages = Pages::lock(device, p.cast(), len)?;
            *part = Some(Part {
                to: pages.address()?,
                len,
                _pages: pages,
                _window: window,
            });
            done += len;
        }
        if done != len {
            return Err(STATUS_DATA_ERROR);
        }
        stale._section = Some(section);
        Ok(stale)
    }

    fn move_position(&self, end: i64) {
        // SAFETY: Windows serializes requests on a synchronous file object.
        unsafe {
            if !self.paging() && (*self.fo).Flags & FO_SYNCHRONOUS_IO != 0 {
                (*self.fo).CurrentByteOffset = end;
            }
        }
    }

    pub(super) unsafe fn read(&self) -> Result<usize> {
        let (len, key, at) = self.transfer();
        let paging = self.paging();
        if self.fcb.dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if !paging && self.ccb.rights & FILE_READ_DATA == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        if len == 0 {
            return Ok(0);
        }
        if at < 0 || at.checked_add(len as i64).is_none() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: the current IRP describes this buffer.
        let dst = unsafe { self.buffer(len)? };
        if !paging {
            let length = len as i64;
            // SAFETY: the requestor of the current IRP.
            let free = unsafe {
                let process = IoGetRequestorProcess(self.irp) as *const c_void;
                FsRtlFastCheckLockForRead(self.fcb.locks, &at, &length, key, self.fo, process)
            };
            if !free {
                return Err(STATUS_FILE_LOCK_CONFLICT);
            }
            self.write_back(Some((at, len)))?;
        }
        let mut done = 0;
        while done < len {
            let end = smaller(done + MAX_READ, len);
            let part = dst.get_mut(done..end).ok_or(STATUS_DATA_ERROR)?;
            let (_, n) = self.rpc(Op::Read, at as u64 + done as u64, &[], part)?;
            done += n;
            if done < end {
                break;
            }
        }
        if done == 0 {
            return Err(STATUS_END_OF_FILE);
        }
        if paging && done < len {
            // The rest of the last page of a mapping. Slice::fill can pull
            // the user-mode exception handler into MSVC kernel builds.
            // SAFETY: within the buffer above.
            unsafe { ptr::write_bytes(dst.as_mut_ptr().add(done), 0, len - done) };
        }
        self.move_position(at + done as i64);
        Ok(done)
    }

    pub(super) unsafe fn write(&self) -> Result<usize> {
        let (len, key, at) = self.transfer();
        if !self.ccb.writable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        if self.fcb.dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if len == 0 {
            return Ok(0);
        }
        // SAFETY: the current IRP describes this buffer.
        let src: &[u8] = unsafe { self.buffer(len)? };
        if self.paging() {
            return self.write_pages(at, src);
        }
        let rights = self.ccb.rights;
        if rights & (FILE_WRITE_DATA | FILE_APPEND_DATA) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        // Append-only handles always write at the end, whatever they ask for.
        let append = at == -1 || rights & FILE_WRITE_DATA == 0;
        if !append && (at < 0 || at.checked_add(len as i64).is_none()) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: the lock package sets this field with the first lock.
        let locked =
            unsafe { !ptr::read_volatile(&raw const (*self.fcb.locks).LockInformation).is_null() };
        if locked {
            let start = if append { self.info()?.size as i64 } else { at };
            let length = len as i64;
            // SAFETY: the requestor of the current IRP.
            let free = unsafe {
                let process = IoGetRequestorProcess(self.irp) as *const c_void;
                let fo = self.fo as *const c_void;
                FsRtlFastCheckLockForWrite(self.fcb.locks, &start, &length, key, fo, process)
            };
            if !free {
                return Err(STATUS_FILE_LOCK_CONFLICT);
            }
        }
        let _permit = if len > MAX_WRITE {
            Some(crate::queue::Permit::large_write())
        } else {
            None
        };
        let held = Held::to_write(self.fcb);
        let mut done = 0;
        let mut end = 0;
        while done < len {
            let next = smaller(done + MAX_WRITE_REQUEST, len);
            let part = src.get(done..next).ok_or(STATUS_DATA_ERROR)?;
            // The end only stays where it is while this is the only writer,
            // which holds for every mapped file.
            let start = if !append {
                Some(at + done as i64)
            } else if self.fcb.mapped() {
                Some(self.info()?.size as i64)
            } else {
                None
            };
            let stale = match start {
                Some(start) => self.stale(start, part.len())?,
                None => Stale::NONE,
            };
            let to = match start {
                Some(start) if !append => start as u64,
                _ => APPEND,
            };
            end = self.write_part(to, part)? as i64;
            if end < part.len() as i64 || start.is_some_and(|s| s + part.len() as i64 != end) {
                return Err(STATUS_DATA_ERROR);
            }
            stale.update(part);
            done = next;
        }
        drop(held);
        // SAFETY: flags of the current request and its file object.
        let through = unsafe {
            (*self.fo).Flags & FO_WRITE_THROUGH != 0
                || (*self.sp).Flags as u32 & SL_WRITE_THROUGH != 0
        };
        if through {
            self.rpc(Op::Flush, 0, &[], &mut [])?;
        }
        self.move_position(end);
        Ok(len)
    }

    /// Applied as a whole or not at all: a failure must never leave a part
    /// that the application does not know about. Returns the end offset.
    fn write_part(&self, to: u64, src: &[u8]) -> Result<u64> {
        if src.len() <= MAX_WRITE {
            return Ok(self.rpc(Op::Write, to, src, &mut [])?.0);
        }
        let total = (src.len() as u32).to_le_bytes();
        let (token, _) = self.rpc(Op::BeginWrite, to, &total, &mut [])?;
        let session = self.fcb.session;
        let mut done = 0;
        loop {
            let next = smaller(done + MAX_WRITE, src.len());
            let part = src.get(done..next).ok_or(STATUS_DATA_ERROR)?;
            let (end, _) = rpc(session, Op::WritePart, token, done as u64, part, &mut [])?;
            if (end != 0) != (next == src.len()) {
                return Err(STATUS_DATA_ERROR);
            }
            if end != 0 {
                return Ok(end);
            }
            done = next;
        }
    }

    fn write_pages(&self, at: i64, src: &[u8]) -> Result<usize> {
        if at < 0 || at.checked_add(src.len() as i64).is_none() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut done = 0;
        while done < src.len() {
            let next = smaller(done + MAX_WRITE, src.len());
            let part = src.get(done..next).ok_or(STATUS_DATA_ERROR)?;
            match self.rpc(Op::WriteBack, at as u64 + done as u64, part, &mut []) {
                Ok(_) => {}
                // The file was deleted while a process still mapped it.
                Err(STATUS_OBJECT_NAME_NOT_FOUND) => break,
                Err(e) => return Err(e),
            }
            done = next;
        }
        Ok(src.len())
    }

    pub(super) fn flush(&self) -> Result<usize> {
        if self.ccb.writable {
            self.write_back(None)?;
            self.rpc(Op::Flush, 0, &[], &mut [])?;
        }
        Ok(0)
    }

    /// Fails while a process maps data beyond the new end.
    pub(super) fn resize(&self, size: u64) -> Result<()> {
        if self.fcb.dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        let _held = Held::exclusive(self.fcb);
        let shrinks = size < self.info()?.size;
        if shrinks && !self.fcb.can_shrink(size as i64) {
            return Err(STATUS_USER_MAPPED_FILE);
        }
        self.write_back(None)?;
        self.rpc(Op::Truncate, size, &[], &mut [])?;
        if shrinks && self.fcb.mapped() {
            // SAFETY: as in `write_back`. No process maps data beyond the new
            // end, and changes before it have been written out. Pages that a
            // process still maps stay.
            unsafe { CcPurgeCacheSection(self.fcb.sections(), ptr::null(), 0, 0) };
        }
        Ok(())
    }
}

//! File contents. Reads and writes go straight to the service. Nothing is
//! cached here, but a mapped file has pages of its own, which are written out
//! before a transfer and dropped after a write.
use super::*;
use nixmount_protocol::{
    reply::{MAX_READ, MAX_WRITE},
    request::{APPEND, MAX_WRITE_REQUEST},
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

impl Context<'_> {
    fn transfer(&self) -> (usize, u32, i64) {
        // SAFETY: only called for IRP_MJ_READ and IRP_MJ_WRITE.
        unsafe {
            let args = (&raw const (*self.sp).Parameters).cast::<TransferArgs>();
            ((*args).len as usize, (*args).key, (*args).offset)
        }
    }

    /// Changed mapped pages in a range, or all of them without one.
    fn write_back(&self, range: Option<(i64, usize)>) -> Result<()> {
        if !self.fcb.mapped() {
            return Ok(());
        }
        let mut result = IO_STATUS_BLOCK::default();
        // SAFETY: at PASSIVE_LEVEL, no slot or lock held. This sends paging
        // writes back into this driver from the same thread.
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

    /// Pages that a process still maps stay as they are. It sees the change
    /// once it maps the file again, as with unbuffered writes elsewhere.
    fn forget_pages(&self, range: Option<(i64, usize)>) {
        if !self.fcb.mapped() {
            return;
        }
        // SAFETY: as above. Written-out pages can be dropped at any time.
        unsafe {
            match &range {
                Some((at, len)) => {
                    CcPurgeCacheSection(self.fcb.sections(), at, *len as u32, 0);
                }
                None => {
                    CcPurgeCacheSection(self.fcb.sections(), ptr::null(), 0, 0);
                }
            }
        }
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
        self.write_back(if append { None } else { Some((at, len)) })?;
        let _permit = if len > MAX_WRITE {
            Some(crate::queue::Permit::large_write())
        } else {
            None
        };
        let mut done = 0;
        let mut end = 0;
        while done < len {
            let next = smaller(done + MAX_WRITE_REQUEST, len);
            let part = src.get(done..next).ok_or(STATUS_DATA_ERROR)?;
            let to = if append {
                APPEND
            } else {
                at as u64 + done as u64
            };
            end = self.write_part(to, part)? as i64;
            done = next;
        }
        self.forget_pages(if append { None } else { Some((at, len)) });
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
        self.write_back(None)?;
        // SAFETY: normal kernel APCs are disabled for the whole request. The
        // memory manager may already own the resource when it extends a file
        // for a mapping from this same thread, which is allowed.
        unsafe { ExAcquireResourceExclusiveLite(self.fcb.resource(), true) };
        let result = self.resize_locked(size);
        // SAFETY: acquired above by this thread.
        unsafe { ExReleaseResourceLite(self.fcb.resource()) };
        result
    }

    fn resize_locked(&self, size: u64) -> Result<()> {
        let shrinks = size < self.info()?.size;
        let end = size as i64;
        // SAFETY: at or below APC_LEVEL, with new mappings held off.
        if shrinks && !unsafe { MmCanFileBeTruncated(self.fcb.sections(), &end) } {
            return Err(STATUS_USER_MAPPED_FILE);
        }
        self.rpc(Op::Truncate, size, &[], &mut [])?;
        if shrinks {
            self.forget_pages(None);
        }
        Ok(())
    }
}

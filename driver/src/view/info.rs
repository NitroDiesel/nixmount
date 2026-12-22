//! Metadata, directory listings, renames and deletion.
use super::*;
use crate::volume::SERIAL;
use nixmount_protocol::{
    reply::MAX_READ,
    request::{ListArgs, MAX_NAME, ROOT},
};
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;

const LABEL: &[u8] = b"NixMount";

fn fit(dst: &mut [u8], size: usize) -> Result<&mut [u8]> {
    dst.get_mut(..size).ok_or(STATUS_BUFFER_TOO_SMALL)
}

fn put(dst: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    dst.get_mut(at..at + bytes.len())
        .ok_or(STATUS_BUFFER_TOO_SMALL)?
        .copy_from_slice(bytes);
    Ok(())
}

fn put_times(dst: &mut [u8], info: &FileInfo) -> Result<()> {
    let mut i = 0;
    while i < info.times.len() {
        put(dst, i * 8, &info.times[i].to_le_bytes())?;
        i += 1;
    }
    Ok(())
}

impl Context<'_> {
    fn args(&self) -> (usize, i32) {
        // SAFETY: only called for query and set requests, which share this
        // layout.
        unsafe {
            let args = (&raw const (*self.sp).Parameters).cast::<QueryArgs>();
            ((*args).len as usize, (*args).class)
        }
    }

    /// Cleared output, including all padding.
    #[allow(clippy::mut_from_ref)]
    unsafe fn output(&self, len: usize) -> Result<&mut [u8]> {
        // SAFETY: the current IRP describes a buffer of this length.
        unsafe {
            let dst = self.buffer(len)?;
            ptr::write_bytes(dst.as_mut_ptr(), 0, len);
            Ok(dst)
        }
    }

    /// Length and as much of the path as fits, starting at `base`.
    fn name(&self, dst: &mut [u8], base: usize) -> Result<Done> {
        let mut path = Bytes::new(MAX_READ)?;
        let (_, n) = self.rpc(Op::Name, 0, &[], path.get())?;
        put(dst, base, &(n as u32).to_le_bytes())?;
        let room = dst.get_mut(base + 4..).ok_or(STATUS_BUFFER_TOO_SMALL)?;
        let fits = smaller(n, room.len());
        put(room, 0, path.get().get(..fits).ok_or(STATUS_DATA_ERROR)?)?;
        let status = if fits < n {
            STATUS_BUFFER_OVERFLOW
        } else {
            STATUS_SUCCESS
        };
        Ok((status, base + 4 + fits))
    }

    fn put_standard(&self, dst: &mut [u8], info: &FileInfo) -> Result<()> {
        let b = fit(dst, 24)?;
        put(b, 0, &info.allocated.to_le_bytes())?;
        put(b, 8, &info.size.to_le_bytes())?;
        put(b, 16, &info.links.to_le_bytes())?;
        b[20] = info.deleting as u8;
        b[21] = self.fcb.dir as u8;
        Ok(())
    }

    pub(super) unsafe fn query(&self) -> Result<Done> {
        let (len, class) = self.args();
        // SAFETY: Windows supplies a system buffer of this length.
        let dst = unsafe { self.output(len)? };
        // SAFETY: only meaningful for synchronous files, read as a plain value.
        let position = unsafe { (*self.fo).CurrentByteOffset }.to_le_bytes();
        // Classes that need no metadata from the service.
        let fixed = match class {
            FilePositionInformation => {
                put(dst, 0, &position)?;
                8
            }
            FileEaInformation => fit(dst, 4)?.len(),
            FileNameInformation | FileNormalizedNameInformation => return self.name(dst, 0),
            FileInternalInformation => {
                put(dst, 0, &self.fcb.object.to_le_bytes())?;
                8
            }
            FileIdInformation => {
                let b = fit(dst, 24)?;
                put(b, 0, &u64::from(SERIAL).to_le_bytes())?;
                put(b, 8, &self.fcb.object.to_le_bytes())?;
                24
            }
            FileBasicInformation
            | FileStandardInformation
            | FileAttributeTagInformation
            | FileNetworkOpenInformation
            | FileAllInformation => 0,
            // What FAT answers. ReplaceFile takes it to mean that the file
            // has no streams or compression to carry over.
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        if fixed != 0 {
            return Ok((STATUS_SUCCESS, fixed));
        }
        let info = self.info()?;
        let attributes = info.attributes(self.ccb.writable).to_le_bytes();
        let n = match class {
            FileBasicInformation => {
                let b = fit(dst, 40)?;
                put_times(b, &info)?;
                put(b, 32, &attributes)?;
                40
            }
            FileStandardInformation => {
                self.put_standard(dst, &info)?;
                24
            }
            FileAttributeTagInformation => {
                put(fit(dst, 8)?, 0, &attributes)?;
                8
            }
            FileNetworkOpenInformation => {
                let b = fit(dst, 56)?;
                put_times(b, &info)?;
                put(b, 32, &info.allocated.to_le_bytes())?;
                put(b, 40, &info.size.to_le_bytes())?;
                put(b, 48, &attributes)?;
                56
            }
            _ => {
                let b = fit(dst, 100)?;
                put_times(b, &info)?;
                put(b, 32, &attributes)?;
                self.put_standard(&mut b[40..64], &info)?;
                put(b, 64, &self.fcb.object.to_le_bytes())?;
                put(b, 76, &self.ccb.rights.to_le_bytes())?;
                put(b, 80, &position)?;
                return self.name(dst, 96);
            }
        };
        Ok((STATUS_SUCCESS, n))
    }

    pub(super) unsafe fn volume(&self) -> Result<usize> {
        let (len, class) = self.args();
        // SAFETY: Windows supplies a system buffer of this length.
        let dst = unsafe { self.output(len)? };
        match class {
            FileFsDeviceInformation => {
                let b = fit(dst, 8)?;
                b[0] = 7; // FILE_DEVICE_DISK
                if !self.ccb.writable {
                    b[4] = 2; // FILE_READ_ONLY_DEVICE
                }
                Ok(8)
            }
            FileFsAttributeInformation => {
                let b = fit(dst, 12 + LABEL.len() * 2)?;
                // Case-sensitive search, case preserved, Unicode on disk.
                let flags = if self.ccb.writable { 7u32 } else { 0x0008_0007 };
                put(b, 0, &flags.to_le_bytes())?;
                b[4] = 255;
                b[8] = (2 * LABEL.len()) as u8;
                let mut i = 0;
                while i < LABEL.len() {
                    b[12 + i * 2] = LABEL[i];
                    i += 1;
                }
                Ok(b.len())
            }
            FileFsSizeInformation | FileFsFullSizeInformation => {
                let full = class == FileFsFullSizeInformation;
                let b = fit(dst, if full { 32 } else { 24 })?;
                let (total, free) = self.space()?;
                let free = (free / 4096).to_le_bytes();
                put(b, 0, &(total / 4096).to_le_bytes())?;
                put(b, 8, &free)?;
                let units = if full {
                    put(b, 16, &free)?;
                    24
                } else {
                    16
                };
                put(b, units, &8u32.to_le_bytes())?;
                put(b, units + 4, &512u32.to_le_bytes())?;
                Ok(b.len())
            }
            FileFsVolumeInformation => {
                // The service exports no volume label. The fixed header
                // includes zero VolumeLabelLength and SupportsObjects fields.
                put(fit(dst, 18)?, 8, &SERIAL.to_le_bytes())?;
                Ok(18)
            }
            _ => Err(STATUS_INVALID_INFO_CLASS),
        }
    }

    /// Total and free bytes.
    fn space(&self) -> Result<(u64, u64)> {
        let mut free = [0; 8];
        let (total, _) = rpc(self.fcb.session, Op::Volume, ROOT, 0, &[], &mut free)?;
        Ok((total, u64::from_le_bytes(free)))
    }

    /// The service fills the native structures and keeps the position.
    pub(super) unsafe fn list(&self) -> Result<usize> {
        if !self.fcb.dir {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: parameters of IRP_MN_QUERY_DIRECTORY. The pattern is a
        // kernel copy, possibly paged, so it moves to the stack first.
        unsafe {
            let q = &(*self.sp).Parameters.QueryDirectory;
            let mut pattern = [0u8; MAX_NAME];
            let mut len = 0;
            if !q.FileName.is_null() {
                let name = &*q.FileName;
                len = name.Length as usize;
                if len > MAX_NAME || !len.is_multiple_of(2) || (len != 0 && name.Buffer.is_null()) {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                if len != 0 {
                    ptr::copy_nonoverlapping(name.Buffer.cast::<u8>(), pattern.as_mut_ptr(), len);
                }
            }
            let class = q.FileInformationClass;
            if !(0..=255).contains(&class) {
                return Err(STATUS_INVALID_INFO_CLASS);
            }
            let capacity = smaller(q.Length as usize, MAX_READ);
            if capacity == 0 {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            let flags = (*self.sp).Flags as u32;
            let args = ListArgs {
                class: class as u8,
                restart: flags & SL_RESTART_SCAN != 0,
                single: flags & SL_RETURN_SINGLE_ENTRY != 0,
                capacity: capacity as u32,
            };
            let pattern = pattern.get(..len).ok_or(STATUS_OBJECT_NAME_INVALID)?;
            match self.rpc(Op::List, args.pack(), pattern, self.buffer(capacity)?) {
                Ok((_, n)) => Ok(n),
                Err(STATUS_NOT_SUPPORTED) => Err(STATUS_INVALID_INFO_CLASS),
                Err(e) => Err(e),
            }
        }
    }

    pub(super) unsafe fn set(&self) -> Result<usize> {
        let (len, class) = self.args();
        if !self.ccb.writable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        // SAFETY: Windows supplies an initialized system buffer of this
        // length, including when the memory manager resizes a file.
        let (src, args) = unsafe {
            (
                &*self.buffer(len)?,
                &*(&raw const (*self.sp).Parameters).cast::<SetArgs>(),
            )
        };
        match class {
            FileDispositionInformation | FileDispositionInformationEx => {
                self.disposition(class, src)?;
            }
            FileRenameInformation | FileRenameInformationEx => {
                // SAFETY: the I/O manager holds a reference to the target.
                unsafe { self.rename(class, args.object, src)? }
            }
            FileEndOfFileInformation | FileAllocationInformation => {
                let size = src.first_chunk().ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
                let size = u64::from_le_bytes(*size);
                if size > i64::MAX as u64 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if !self.paging() && self.ccb.rights & FILE_WRITE_DATA == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if class == FileAllocationInformation {
                    // A larger allocation is only a hint. Check that it could
                    // fit, but nothing is reserved.
                    let now = self.info()?.size;
                    if size >= now {
                        return if size - now > self.space()?.1 {
                            Err(STATUS_DISK_FULL)
                        } else {
                            Ok(0)
                        };
                    }
                } else if args.advance_only != 0 {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                self.resize(size)?;
            }
            FileBasicInformation => {
                if self.ccb.rights & FILE_WRITE_ATTRIBUTES == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let b = src.first_chunk::<40>().ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
                // Creation, access and write time, then the attributes. The
                // change time between them follows every change by itself.
                let mut data = [0; 28];
                data[..24].copy_from_slice(&b[..24]);
                data[24..].copy_from_slice(&b[32..36]);
                // Writing out changed pages later would set the time again.
                if data[..24] != [0; 24] {
                    self.write_back(None)?;
                }
                self.rpc(Op::SetInfo, 0, &data, &mut [])?;
            }
            _ => return Err(STATUS_NOT_SUPPORTED),
        }
        Ok(0)
    }

    fn check_delete_access(&self) -> Result<()> {
        if self.ccb.rights & DELETE == 0 || self.ccb.target_parent {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(())
    }

    fn disposition(&self, class: i32, src: &[u8]) -> Result<()> {
        self.check_delete_access()?;
        let flags = if class == FileDispositionInformation {
            u32::from(*src.first().ok_or(STATUS_INFO_LENGTH_MISMATCH)? != 0)
        } else {
            u32::from_le_bytes(*src.first_chunk().ok_or(STATUS_INFO_LENGTH_MISMATCH)?)
        };
        // Delete, POSIX semantics, image section check, ignore read-only. The
        // name of an open file always stays until its last handle is closed.
        if flags & !0x17 != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let delete = flags & 1 != 0;
        // SAFETY: at PASSIVE_LEVEL without locks. Drops an idle program image.
        if delete
            && !self.fcb.dir
            && !unsafe { MmFlushImageSection(self.fcb.sections(), MmFlushForDelete) }
        {
            return Err(STATUS_CANNOT_DELETE);
        }
        let mode = match (delete, flags & 0x10 != 0) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 3,
        };
        match self.rpc(Op::Disposition, mode, &[], &mut []) {
            Ok(_) => {}
            Err(STATUS_ACCESS_DENIED) => return Err(STATUS_CANNOT_DELETE),
            Err(e) => return Err(e),
        }
        // SAFETY: Windows only reads this field for its own diagnostics.
        unsafe { (*self.fo).DeletePending = delete };
        Ok(())
    }

    unsafe fn rename(&self, class: i32, target: *const FILE_OBJECT, src: &[u8]) -> Result<()> {
        self.check_delete_access()?;
        // x64 FILE_RENAME_INFORMATION. RootDirectory is a user handle, never
        // dereference it or resolve a drive letter supplied in the buffer.
        let (h, rest) = src
            .split_first_chunk::<20>()
            .ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
        // The classic structure has a one-byte Boolean followed by padding.
        let flags = if class == FileRenameInformationEx {
            u32::from_le_bytes([h[0], h[1], h[2], h[3]])
        } else {
            u32::from(h[0] != 0)
        };
        // Replace, POSIX semantics, storage hints, ignore read-only. An open
        // or read-only target is refused whatever the flags say.
        if flags & !0x7f != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let len = u32::from_le_bytes([h[16], h[17], h[18], h[19]]) as usize;
        let name = rest.get(..len).ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
        if !len.is_multiple_of(2) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let to = if target.is_null() {
            if h[8..16] != [0; 8] {
                return Err(STATUS_NOT_SUPPORTED);
            }
            0
        } else {
            // Windows opened the target directory itself, on this device.
            // SAFETY: a live file object of this driver.
            match unsafe { opened(target) } {
                Some((dir, ccb)) if dir.session == self.fcb.session && ccb.target_parent => {
                    ccb.handle
                }
                _ => return Err(STATUS_NOT_SAME_DEVICE),
            }
        };
        // Only the last component names the file.
        let mut start = len;
        while start >= 2 && name.get(start - 2..start) != Some(b"\\\0") {
            start -= 2;
        }
        let name = name.get(start..).ok_or(STATUS_OBJECT_NAME_INVALID)?;
        if (start != 0 && to == 0) || name.is_empty() || name.len() > MAX_NAME {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let op = if flags & 1 != 0 {
            Op::Replace
        } else {
            Op::Move
        };
        match self.rpc(op, to, name, &mut []) {
            Ok(_) => Ok(()),
            // The target may only be open because of pages left from an
            // earlier mapping, which another thread may be closing already.
            Err(STATUS_SHARING_VIOLATION) if op == Op::Replace => {
                close_idle(|session| session == self.fcb.session);
                self.rpc(op, to, name, &mut []).map(|_| ())
            }
            Err(e) => Err(e),
        }
    }
}

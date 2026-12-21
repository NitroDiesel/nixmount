//! Buffered writes are serialized with reads and metadata changes. Only
//! report bytes acknowledged by the worker. No service may return pointers.
use super::*;
use nixmount_protocol::reply::MAX_WRITE;

impl File {
    fn check_delete_access(self) -> Result<()> {
        if !self.editable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        if self.access.rights & DELETE == 0 || self.handle == ROOT || self.target_dir {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(())
    }

    pub(super) fn disposition(self, class: i32, src: &[u8]) -> Result<bool> {
        self.check_delete_access()?;
        let flags = if class == FileDispositionInformation {
            u32::from(*src.first().ok_or(STATUS_INFO_LENGTH_MISMATCH)?)
        } else {
            u32::from_le_bytes(*src.first_chunk().ok_or(STATUS_INFO_LENGTH_MISMATCH)?)
        };
        // Only an exclusive handle can be marked. No mapped sections or
        // surviving open descriptors are supported by this view.
        if flags & !7 != 0 || (flags & 1 == 0 && flags != 0) {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let pending = flags & 1 != 0;
        rpc(
            self.session,
            Op::Disposition,
            self.handle,
            pending as u64,
            &[],
            &mut [],
        )?;
        files(|id, table| {
            if id != self.session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            slot(table, self.key).ok_or(STATUS_FILE_CLOSED)?.pending = pending;
            Ok(pending)
        })
    }

    pub(super) fn rename(self, class: i32, target: usize, src: &[u8]) -> Result<usize> {
        self.check_delete_access()?;
        // x64 FILE_RENAME_INFORMATION. RootDirectory is a user handle, never
        // dereference it or resolve a drive letter supplied in the buffer.
        let h = src.first_chunk::<20>().ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
        // The classic structure has a one-byte Boolean followed by padding.
        let flags = if class == FileRenameInformationEx {
            u32::from_le_bytes([h[0], h[1], h[2], h[3]])
        } else {
            u32::from(h[0] != 0)
        };
        if flags & !3 != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let length = u32::from_le_bytes([h[16], h[17], h[18], h[19]]) as usize;
        if length == 0 || !length.is_multiple_of(2) || length > src.len() - 20 {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let to = if target == 0 {
            if u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]) != 0 {
                return Err(STATUS_NOT_SUPPORTED);
            }
            0
        } else {
            // Windows opened the target directory. Accept only a live
            // directory in this view, using the object pointer as a key.
            let dir = File::find(target).map_err(|_| STATUS_NOT_SAME_DEVICE)?;
            if dir.session != self.session || !dir.dir || !dir.target_dir {
                return Err(STATUS_NOT_SAME_DEVICE);
            }
            dir.handle
        };
        let mut name = [0u8; 255];
        let mut n = 0;
        for pair in src[20..20 + length].as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(*pair);
            if unit == 92 && to != 0 {
                n = 0;
            } else {
                if unit == 0 || unit > 127 || n >= name.len() {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                name[n] = unit as u8;
                n += 1;
            }
        }
        if !safe_name(&name[..n]) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        // The worker still refuses replacement of an open file, including
        // POSIX requests which would need to preserve the displaced inode.
        let op = if flags & 1 != 0 {
            Op::Replace
        } else {
            Op::Move
        };
        rpc(self.session, op, self.handle, to, &name[..n], &mut [])?;
        self.flush()
    }

    pub(super) fn flush(self) -> Result<usize> {
        if self.editable {
            rpc(self.session, Op::Flush, self.handle, 0, &[], &mut [])?;
            // Engine sync covers the whole session. The dispatch gate excludes
            // other writes between the acknowledgement and this update.
            files(|id, table| {
                if id == self.session {
                    for f in table {
                        f.dirty = false;
                    }
                }
            });
        }
        Ok(0)
    }

    fn changed(&mut self, size: u64) -> Result<()> {
        self.size = size;
        self.dirty = true;
        files(|id, table| {
            if id != self.session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            for f in table {
                if f.key != 0 && f.info.object == self.info.object {
                    f.size = size;
                    if f.key == self.key {
                        f.dirty = true;
                    }
                }
            }
            Ok(())
        })
    }

    pub(super) fn resize(&mut self, size: u64) -> Result<()> {
        if !self.editable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        if self.dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if self.access.rights & FILE_WRITE_DATA == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        if size > i64::MAX as u64 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        rpc(self.session, Op::Truncate, self.handle, size, &[], &mut [])?;
        self.changed(size)
    }

    pub(super) fn write(mut self, at: i64, src: &[u8], through: bool) -> Result<(usize, i64)> {
        if !self.editable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        if self.dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if self.access.rights & (FILE_WRITE_DATA | FILE_APPEND_DATA) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        // FILE_WRITE_TO_END_OF_FILE and append-only handles always use the
        // current size, even if the application supplied an explicit offset.
        let pos = if at == -1 || self.access.rights & FILE_WRITE_DATA == 0 {
            self.size
        } else {
            u64::try_from(at).map_err(|_| STATUS_INVALID_PARAMETER)?
        };
        if pos > i64::MAX as u64 - src.len() as u64 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // A failed later frame must not leave an unreported prefix. The
        // worker reserves one request and applies it in a single engine op.
        let op = if src.len() > MAX_WRITE {
            let total = (src.len() as u32).to_le_bytes();
            rpc(
                self.session,
                Op::BeginWrite,
                self.handle,
                pos,
                &total,
                &mut [],
            )?;
            Op::WritePart
        } else {
            Op::Write
        };
        let mut done = 0usize;
        while done < src.len() {
            let end = smaller(done + MAX_WRITE, src.len());
            let part = src.get(done..end).ok_or(STATUS_DATA_ERROR)?;
            let count = rpc(
                self.session,
                op,
                self.handle,
                pos + done as u64,
                part,
                &mut [],
            )?
            .0 as usize;
            if count != if end == src.len() { end } else { 0 } {
                return Err(STATUS_DATA_ERROR);
            }
            done = end;
        }
        let new_end = pos + done as u64;
        self.changed(if self.size > new_end {
            self.size
        } else {
            new_end
        })?;
        if through {
            self.flush()?;
        }
        Ok((done, (pos + done as u64) as i64))
    }

    pub(super) fn set(mut self, class: i32, src: &[u8], advance_only: bool) -> Result<usize> {
        if !self.editable {
            return Err(STATUS_MEDIA_WRITE_PROTECTED);
        }
        match class {
            FileEndOfFileInformation | FileAllocationInformation => {
                let size = u64::from_le_bytes(
                    src.first_chunk::<8>()
                        .copied()
                        .ok_or(STATUS_INFO_LENGTH_MISMATCH)?,
                );
                if size > i64::MAX as u64 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if class == FileAllocationInformation && size > self.size {
                    // Do not claim space has been reserved when it has not.
                    return Err(STATUS_NOT_SUPPORTED);
                }
                if advance_only {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                self.resize(size)?;
            }
            FileBasicInformation => {
                if self.access.rights & FILE_WRITE_ATTRIBUTES == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let b = src.first_chunk::<40>().ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
                let flags = u32::from_le_bytes([b[32], b[33], b[34], b[35]]);
                if flags
                    & !(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_DIRECTORY)
                    != 0
                {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                if self.handle == ROOT {
                    return Err(STATUS_ACCESS_DENIED);
                }
                rpc(
                    self.session,
                    Op::SetTimes,
                    self.handle,
                    0,
                    &b[..24],
                    &mut [],
                )?;
                self.changed(self.size)?;
            }
            _ => return Err(STATUS_NOT_SUPPORTED),
        }
        Ok(0)
    }
}

//! Buffered writes are serialized with reads and metadata changes. Only
//! report bytes acknowledged by the worker. No service may return pointers.
use super::*;
use nixmount_protocol::reply::MAX_WRITE;

impl File {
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
        let mut done = 0usize;
        while done < src.len() {
            // Finish the first partial block, then send whole blocks. Avoid
            // rewriting the same CoW block on both sides of a frame boundary.
            let room = MAX_WRITE - (pos as usize + done) % MAX_WRITE;
            let end = smaller(done + room, src.len());
            let part = src.get(done..end).ok_or(STATUS_DATA_ERROR)?;
            let count = rpc(
                self.session,
                Op::Write,
                self.handle,
                pos + done as u64,
                part,
                &mut [],
            )?
            .0 as usize;
            if count == 0 || count > part.len() {
                return Err(STATUS_DATA_ERROR);
            }
            done = done.checked_add(count).ok_or(STATUS_DATA_ERROR)?;
            let new_end = pos + done as u64;
            self.changed(if self.size > new_end {
                self.size
            } else {
                new_end
            })?;
        }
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

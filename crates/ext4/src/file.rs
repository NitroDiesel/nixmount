//! File contents: block mapping, reads, ordered writes and truncation.
use crate::extent::{Extent, Run};
use crate::inode::{set_size, Inode, F_ENCRYPT, F_EXTENTS, F_INLINE, I_BLOCK};
use crate::{Fs, Result};
use fscore::{FileKind, FsError};

/// Largest single device read, keeping buffers bounded for huge extents.
const MAX_IO: usize = 8 << 20;

impl Fs {
    pub fn map(&self, ino: u32, raw: &[u8], lblk: u64) -> Result<Run> {
        if raw.flags() & F_EXTENTS != 0 {
            if lblk > u32::MAX as u64 {
                return Ok(Run { phys: None, len: 1 << 32, unwritten: false });
            }
            self.ext_map(ino, raw, lblk as u32)
        } else {
            self.ind_map(raw, lblk)
        }
    }

    /// Reads file contents; holes and unwritten extents read as zeroes.
    pub fn read_data(&self, ino: u32, raw: &[u8], off: u64, buf: &mut [u8]) -> Result<usize> {
        let size = raw.size();
        if off >= size {
            return Ok(0);
        }
        let want = buf.len().min((size - off).min(usize::MAX as u64) as usize);
        if raw.flags() & F_ENCRYPT != 0 {
            return Err(FsError::Unsupported("file is encrypted".into()));
        }
        if raw.flags() & F_INLINE != 0 {
            return self.read_inline(raw, off, &mut buf[..want]);
        }
        let bs = self.g.bs as u64;
        let mut done = 0;
        while done < want {
            let pos = off + done as u64;
            let (lblk, in_blk) = (pos / bs, pos % bs);
            let run = self.map(ino, raw, lblk)?;
            let avail = run.len.saturating_mul(bs).saturating_sub(in_blk);
            let n = avail.min((want - done) as u64).min(MAX_IO as u64) as usize;
            let dst = &mut buf[done..done + n];
            match run.phys {
                Some(p) if !run.unwritten => {
                    self.check_block(p)?;
                    self.dev.read_at(p * bs + in_blk, dst)?;
                    // Read-only journal recovery may also have replayed file data.
                    if !self.overlay.is_empty() {
                        let mut at = 0;
                        while at < n {
                            let offset = in_blk as usize + at;
                            let lo = offset % self.g.bs;
                            let len = (self.g.bs - lo).min(n - at);
                            if let Some(l) = self.overlay.get(&(p + (offset / self.g.bs) as u64)) {
                                let block = self.logged(*l)?;
                                dst[at..at + len].copy_from_slice(&block[lo..lo + len]);
                            }
                            at += len;
                        }
                    }
                }
                _ => dst.fill(0),
            }
            done += n;
        }
        Ok(done)
    }

    fn read_inline(&self, raw: &[u8], off: u64, buf: &mut [u8]) -> Result<usize> {
        let mut data = raw[I_BLOCK..I_BLOCK + 60].to_vec();
        if let Some(v) = self.inline_xattr_data(raw)? {
            data.extend_from_slice(&v);
        }
        let s = (off as usize).min(data.len());
        let n = buf.len().min(data.len() - s);
        buf[..n].copy_from_slice(&data[s..s + n]);
        buf[n..].fill(0);
        Ok(buf.len())
    }

    /// Where to allocate the next blocks of a file: right after what precedes them.
    fn goal(&self, ino: u32, raw: &[u8], lblk: u64) -> u64 {
        if lblk > 0 {
            if let Ok(Run { phys: Some(p), .. }) = self.map(ino, raw, lblk - 1) {
                return p + 1;
            }
        }
        self.g.group_start(self.inode_group(ino))
    }

    /// Only a failed initial reservation permits a short write. Once a tree split or
    /// indirect update has begun, an error must roll back the entire operation.
    fn alloc_file(&mut self, ino: u32, raw: &mut [u8], lblk: u64, want: u64) -> Result<Option<(u64, u32)>> {
        let goal = self.goal(ino, raw, lblk);
        let extents = raw.flags() & F_EXTENTS != 0;
        let limit = if extents { u32::MAX } else { 1024 };
        let (p, n) = match self.alloc_blocks(goal, want.min(limit as u64) as u32) {
            Err(FsError::NoSpace) => return Ok(None),
            result => result?,
        };
        if extents {
            let e = Extent { lblk: lblk as u32, phys: p, len: n, unwritten: false };
            self.ext_insert(ino, raw, e)?;
        } else {
            for i in 0..n as u64 {
                self.ind_set(raw, lblk + i, p + i)?;
            }
        }
        self.add_i_blocks(raw, n as i64);
        Ok(Some((p, n)))
    }

    /// Maps a single new block and returns it.
    pub fn alloc_file_block(&mut self, ino: u32, raw: &mut [u8], lblk: u64) -> Result<u64> {
        Ok(self.alloc_file(ino, raw, lblk, 1)?.ok_or(FsError::NoSpace)?.0)
    }

    /// Writes `data` at `off`, allocating as needed. Data goes straight to its final
    /// location, ahead of the commit that publishes the metadata (ordered mode).
    /// With require_full, fail in the allocation pass so op rollback releases
    /// every reservation before any mapped data is overwritten.
    pub fn write_data(&mut self, ino: u32, raw: &mut [u8], off: u64, data: &[u8], require_full: bool) -> Result<usize> {
        let bs = self.g.bs as u64;
        let max = self.max_file_size(raw);
        if off.checked_add(data.len() as u64).is_none_or(|e| e > max) {
            return Err(FsError::Invalid("file would exceed the maximum size"));
        }
        let old = raw.size();
        if off > old {
            self.zero_tail(ino, raw, old)?;
        }
        let mut done = 0usize;
        // Indirect blocks and extent splits can still run out of metadata space
        // after a mapped prefix. Rollback cannot undo direct writes to that prefix.
        // Resolve all runs before changing any live bytes.
        let mut writes = Vec::new();
        while done < data.len() {
            let pos = off + done as u64;
            let (lblk, in_blk) = (pos / bs, (pos % bs) as usize);
            let want = (in_blk as u64 + (data.len() - done) as u64).div_ceil(bs);
            let run = self.map(ino, raw, lblk)?;
            let (phys, avail, fresh) = match run {
                Run { phys: Some(p), unwritten: false, len } => (p, len.min(want), false),
                Run { phys: Some(p), unwritten: true, len } => {
                    let n = len.min(want).min(u32::MAX as u64) as u32;
                    self.ext_mark_written(ino, raw, lblk as u32, n)?;
                    (p, n as u64, true)
                }
                Run { phys: None, len, .. } => match self.alloc_file(ino, raw, lblk, len.min(want))? {
                    Some((p, n)) => (p, n as u64, true),
                    None if done > 0 && !require_full => break,
                    None => return Err(FsError::NoSpace),
                },
            };
            let n = (avail * bs - in_blk as u64).min((data.len() - done) as u64) as usize;
            writes.push((phys, in_blk, &data[done..done + n], fresh));
            done += n;
        }
        for (phys, offset, bytes, fresh) in writes {
            self.write_blocks(phys, offset, bytes, fresh)?;
        }
        if off + done as u64 > raw.size() {
            set_size(raw, off + done as u64);
            if off + done as u64 >= 1 << 31 {
                self.mark_large_file();
            }
        }
        Ok(done)
    }

    fn mark_large_file(&mut self) {
        use fscore::{Le, LeMut};
        let v = self.sb.u32_at(0x64) | 2;
        self.sb.put_u32(0x64, v);
    }

    fn max_file_size(&self, raw: &[u8]) -> u64 {
        if raw.flags() & F_EXTENTS != 0 {
            return (1u64 << 32) * self.g.bs as u64;
        }
        let p = self.g.bs as u64 / 4;
        (12 + p + p * p + p * p * p).min(u32::MAX as u64) * self.g.bs as u64
    }

    /// Writes bytes at `in_blk` within the run at `phys`. Partial end blocks are merged
    /// with what's there, or zero-filled when the blocks are new.
    fn write_blocks(&mut self, phys: u64, in_blk: usize, data: &[u8], fresh: bool) -> Result<()> {
        let bs = self.g.bs;
        self.check_block(phys)?;
        let base = phys * bs as u64;
        if in_blk == 0 && data.len().is_multiple_of(bs) {
            return self.dev.write_at(base, data);
        }
        let total = (in_blk + data.len()).div_ceil(bs) * bs;
        let mut head = data;
        let mut pos = 0usize;
        let mut at = in_blk;
        while !head.is_empty() {
            let n = head.len().min(bs - at % bs);
            if at.is_multiple_of(bs) && n == bs {
                let whole = head.len() / bs * bs;
                self.dev.write_at(base + at as u64, &head[..whole])?;
                head = &head[whole..];
                pos += whole;
                at += whole;
                continue;
            }
            let blk = at / bs * bs;
            let mut b = vec![0u8; bs];
            if !fresh {
                self.dev.read_at(base + blk as u64, &mut b)?;
            }
            b[at % bs..at % bs + n].copy_from_slice(&head[..n]);
            self.dev.write_at(base + blk as u64, &b)?;
            head = &head[n..];
            pos += n;
            at += n;
        }
        debug_assert!(at <= total && pos == data.len());
        Ok(())
    }

    /// Clears bytes past `size` in the last block so old data can't reappear on extension.
    fn zero_tail(&mut self, ino: u32, raw: &[u8], size: u64) -> Result<()> {
        let bs = self.g.bs as u64;
        let in_blk = (size % bs) as usize;
        if in_blk == 0 {
            return Ok(());
        }
        if let Run { phys: Some(p), unwritten: false, .. } = self.map(ino, raw, size / bs)? {
            let zeros = vec![0u8; bs as usize - in_blk];
            self.dev.write_at(p * bs + in_blk as u64, &zeros)?;
        }
        Ok(())
    }

    /// A short symlink may have allocated sectors solely for external attributes.
    pub fn fast_symlink(&self, raw: &[u8]) -> bool {
        let attr_sectors = if raw.file_acl() != 0 { self.g.bs as u64 / 512 } else { 0 };
        raw.kind() == FileKind::Symlink && raw.flags() & (F_EXTENTS | F_INLINE) == 0
            && self.i_blocks(raw) == attr_sectors
    }

    /// Orphan recovery and unlink can encounter mappings even at i_size == 0.
    pub fn release_past_eof(&mut self, ino: u32, raw: &mut [u8], size: u64) -> Result<()> {
        if raw.flags() & F_INLINE != 0 || self.fast_symlink(raw)
            || !matches!(raw.kind(), FileKind::File | FileKind::Dir | FileKind::Symlink) {
            return Ok(());
        }
        let from = size.div_ceil(self.g.bs as u64);
        if raw.flags() & F_EXTENTS != 0 {
            if let Ok(from) = u32::try_from(from) {
                self.ext_truncate(ino, raw, from)?;
            }
        } else {
            self.ind_truncate(raw, from)?;
        }
        Ok(())
    }

    /// Sets the file size, releasing blocks when shrinking.
    pub fn truncate_to(&mut self, ino: u32, raw: &mut [u8], size: u64) -> Result<()> {
        if size > self.max_file_size(raw) {
            return Err(FsError::Invalid("file would exceed the maximum size"));
        }
        let bs = self.g.bs as u64;
        let old = raw.size();
        if size < old {
            // Never destroy bytes still reachable through the previous inode before
            // its new size commits. Include the partial block in the same journal entry.
            if !size.is_multiple_of(bs) {
                if let Run { phys: Some(p), unwritten: false, .. } = self.map(ino, raw, size / bs)? {
                    self.cache.remove(p); // direct file writes bypass the block cache
                    self.modify(p)?[(size % bs) as usize..].fill(0);
                    self.undo.as_mut().ok_or(FsError::Invalid("truncate outside operation"))?.staged_tail = true;
                }
            }
            self.release_past_eof(ino, raw, size)?;
        } else if size > old {
            self.zero_tail(ino, raw, old)?;
            if size >= 1 << 31 {
                self.mark_large_file();
            }
        }
        set_size(raw, size);
        Ok(())
    }
}

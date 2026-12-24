//! Scrub: reads every copy of all metadata and checksummed data, and rewrites bad copies
//! from a good one when the volume is writable. Metadata must also be the generation its
//! parent names, so a copy whose last write was lost counts as bad.
//!
//! Parity and superblocks are not covered, nor is data that has no checksums.
use crate::tree::*;
use crate::*;
use fscore::{CheckReport, Le};
use std::collections::BTreeSet;

/// Sectors read at once when checking data: a megabyte at the usual sector size.
const RUN: usize = 256;
/// Progress is reported each time this much more has been checked.
const STEP: u64 = 16 << 20;

/// One scrub in progress.
struct Pass<'a> {
    gate: &'a fscore::ScrubGate,
    rep: CheckReport,
    /// Bytes checked, counting a block once however many copies it has.
    done: u64,
    told: u64,
    total: u64,
    progress: &'a mut dyn FnMut(u64, u64),
    /// Tree blocks visited, with the generation and level they were expected at.
    seen: HashMap<u64, (u64, u8)>,
    /// Copies rewritten but not flushed, counted by the devices they were written to.
    mended: HashMap<BTreeSet<u64>, u64>,
}

impl Pass<'_> {
    fn advance(&mut self, len: usize, copies: usize) {
        self.rep.scanned_bytes += (len * copies) as u64;
        self.done += len as u64;
        if self.done - self.told >= STEP {
            self.told = self.done;
            (self.progress)(self.done.min(self.total), self.total);
        }
    }
}

impl Fs {
    /// Writes one copy of a logical range in place, returning the devices it went to.
    fn write_mirror(&self, logical: u64, data: &[u8], mirror: usize) -> Result<BTreeSet<u64>> {
        let mut devices = BTreeSet::new();
        let mut done = 0;
        while done < data.len() {
            let pos = logical + done as u64;
            let c = self.chunk_at(pos)?;
            if c.is_parity() {
                return Err(FsError::ReadOnly);
            }
            let off = pos - c.start;
            let (copies, span) = c.locate(off);
            let n = span.min((c.len - off).min((data.len() - done) as u64)) as usize;
            let (i, phys) = copies[mirror % copies.len()];
            let id = c.stripes[i].devid;
            self.devs.get(&id).ok_or(FsError::ReadOnly)?.write_at(phys, &data[done..done + n])?;
            devices.insert(id);
            done += n;
        }
        Ok(devices)
    }

    /// Rewrites a bad copy and reads it back.
    fn mend(&self, logical: u64, good: &[u8], mirror: usize) -> Result<BTreeSet<u64>> {
        let devices = self.write_mirror(logical, good, mirror)?;
        let mut back = vec![0u8; good.len()];
        self.read_mirror(logical, &mut back, mirror)?;
        if back != good {
            return bad("the device didn't keep what was written");
        }
        Ok(devices)
    }

    /// Checks each copy of a range and returns a good one. Parity profiles have one direct
    /// copy, so a bad block there is reported rather than repaired.
    fn scrub_range(&self, logical: u64, len: usize, ok: &dyn Fn(&[u8]) -> bool, pass: &mut Pass) -> Option<Vec<u8>> {
        let mirrors = match self.chunk_at(logical) {
            Ok(c) if c.is_parity() => 1,
            Ok(c) => c.mirrors(),
            Err(e) => {
                pass.rep.record_error(e.to_string());
                return None;
            }
        };
        let mut good: Option<Vec<u8>> = None;
        let mut bad_copies = vec![];
        for m in 0..mirrors {
            let mut b = vec![0u8; len];
            if self.read_mirror(logical, &mut b, m).is_ok() && ok(&b) {
                good.get_or_insert(b);
            } else {
                bad_copies.push(m);
            }
        }
        pass.advance(len, mirrors);
        let Some(good) = good else {
            pass.rep.record_error(format!("{logical:#x}: no good copy of {len} bytes"));
            return None;
        };
        for m in bad_copies {
            if self.read_only {
                pass.rep.record_error(format!("{logical:#x}: copy {m} is bad (mount read-write to repair)"));
                continue;
            }
            match self.mend(logical, &good, m) {
                Ok(devices) => *pass.mended.entry(devices).or_default() += 1,
                Err(e) => pass.rep.record_error(format!("{logical:#x}: copy {m} is bad and can't be repaired: {e}")),
            }
        }
        Some(good)
    }

    /// Checks a tree, leaving out what lies wholly before `from`.
    fn scrub_tree(&self, root: Root, from: Key, pass: &mut Pass) {
        let mut stack = vec![Link::from(root)];
        while let Some(at) = stack.pop() {
            if pass.gate.checkpoint().is_err() {
                return;
            }
            let logical = at.bytenr;
            if let Some(&known) = pass.seen.get(&logical) {
                if known != (at.gen, at.level) {
                    pass.rep.record_error(format!("{logical:#x}: two trees disagree about this block"));
                }
                continue;
            }
            pass.seen.insert(logical, (at.gen, at.level));
            let good = self.scrub_range(logical, self.nodesize, &|b| self.check_node(&at, b).is_ok(), pass);
            if at.level == 0 {
                continue;
            }
            // With parity, a block whose only direct copy is bad can still be rebuilt.
            let Some(b) = good.map(Arc::from).or_else(|| self.node(at).ok()) else {
                pass.rep.record_error(format!("{logical:#x}: nothing below this tree block could be checked"));
                continue;
            };
            let n = nritems(&b);
            stack.extend((0..n).rev().filter(|i| i + 1 == n || node_key(&b, i + 1) > from).map(|i| Link::child(&b, i, at.end)));
        }
    }

    /// Checks the last commit. The caller lands or drops any open transaction first, and
    /// keeps writers out until this returns.
    pub fn scrub_all(&self, progress: &mut dyn FnMut(u64, u64), gate: &fscore::ScrubGate) -> Result<CheckReport> {
        debug_assert!(!self.has_changes());
        let total = self.sb.u64_at(0x78).max(1);
        progress(0, total);
        let mut pass = Pass {
            gate,
            rep: CheckReport::default(),
            done: 0,
            told: 0,
            total,
            progress,
            seen: HashMap::new(),
            mended: HashMap::new(),
        };
        self.scrub_trees(&mut pass);
        if let Err(e) = self.scrub_data(&mut pass) {
            pass.rep.record_error(format!("the rest of the data wasn't checked: {e}"));
        }
        self.settle_repairs(&mut pass);
        gate.checkpoint()?;
        (pass.progress)(total, total);
        Ok(pass.rep)
    }

    fn scrub_trees(&self, pass: &mut Pass) {
        let start = Key::new(0, 0, 0);
        self.scrub_tree(self.chunk_tree, start, pass);
        self.scrub_tree(self.root_tree, start, pass);
        let mut roots = vec![];
        let listed = self.scan(self.root_tree, Key::new(0, K_ROOT_ITEM, 0), &mut |k, d| {
            pass.gate.checkpoint()?;
            if k.ty == K_ROOT_ITEM {
                // Linux deletes a subvolume bit by bit, noting how far it got: whatever
                // comes before that point is freed, and may belong to something else.
                let from = if d.u32_at(216) == 0 { key_at(d, 220) } else { start };
                roots.push((from, Root::from_item(d)));
            }
            Ok(true)
        });
        if let Err(e) = listed {
            pass.rep.record_error(format!("some trees weren't checked: {e}"));
        }
        // Trees being deleted go last, so blocks they share are visited in full.
        roots.sort_by_key(|r| r.0 != start);
        for (from, r) in roots {
            if pass.gate.checkpoint().is_err() {
                return;
            }
            self.scrub_tree(r, from, pass);
        }
    }

    fn scrub_data(&self, pass: &mut Pass) -> Result<()> {
        pass.gate.checkpoint()?;
        let (ss, cs) = (self.sectorsize, self.csum_size);
        let csums = self.tree(CSUM_TREE)?;
        // Checksums are taken a part at a time: a large volume has hundreds of megabytes.
        let mut next = Some(0);
        while let Some(from) = next.take() {
            let mut items: Vec<(u64, Vec<u8>)> = vec![];
            let mut held = 0;
            let listed = self.scan(csums, Key::new(CSUM_OBJECTID, K_EXTENT_CSUM, from), &mut |k, d| {
                if k.obj == CSUM_OBJECTID && k.ty == K_EXTENT_CSUM {
                    held += d.len();
                    items.push((k.off, d.to_vec()));
                    next = k.off.checked_add(1);
                }
                Ok(held < 1 << 20)
            });
            if items.is_empty() {
                return listed;
            }
            for (start, sums) in items {
                let mut done = 0;
                while done < sums.len() / cs {
                    pass.gate.checkpoint()?;
                    let at = start + (done * ss) as u64;
                    let c = match self.chunk_at(at) {
                        Ok(c) => c,
                        Err(e) => {
                            pass.rep.record_error(e.to_string());
                            break;
                        }
                    };
                    let room = ((c.start + c.len - at) / ss as u64).max(1) as usize;
                    let n = (sums.len() / cs - done).min(RUN).min(room);
                    self.scrub_sectors(at, &sums[done * cs..(done + n) * cs], pass)?;
                    done += n;
                }
            }
            listed?;
        }
        Ok(())
    }

    /// Checks a run of sectors inside one chunk against their checksums, reading each copy
    /// in one go. Only a sector that fails, or a run that won't read, is then gone over
    /// copy by copy, which is where a repair happens.
    fn scrub_sectors(&self, logical: u64, sums: &[u8], pass: &mut Pass) -> Result<()> {
        let (ss, cs) = (self.sectorsize, self.csum_size);
        let c = self.chunk_at(logical)?;
        let mirrors = if c.is_parity() { 1 } else { c.mirrors() };
        let mut bad = vec![false; sums.len() / cs];
        let mut buf = vec![0u8; bad.len() * ss];
        for m in 0..mirrors {
            if self.read_mirror(logical, &mut buf, m).is_err() {
                bad.fill(true);
                break;
            }
            for (i, (sector, sum)) in buf.chunks(ss).zip(sums.chunks(cs)).enumerate() {
                bad[i] |= !self.csum_matches(sector, sum);
            }
        }
        for (i, sum) in sums.chunks(cs).enumerate() {
            if bad[i] {
                self.scrub_range(logical + (i * ss) as u64, ss, &|b| self.csum_matches(b, sum), pass);
            } else {
                pass.advance(ss, mirrors);
            }
        }
        Ok(())
    }

    /// Flushes the devices that were repaired. Only what they confirm counts as repaired.
    fn settle_repairs(&self, pass: &mut Pass) {
        let mut unsure = BTreeSet::new();
        for id in pass.mended.keys().flatten().copied().collect::<BTreeSet<u64>>() {
            if let Some(Err(e)) = self.devs.get(&id).map(|d| d.flush()) {
                pass.rep.record_error(format!("repairs to device {id} may not have been saved: {e}"));
                unsure.insert(id);
            }
        }
        pass.rep.repaired = pass.mended.iter().filter(|(ids, _)| ids.is_disjoint(&unsure)).map(|(_, n)| n).sum();
    }
}

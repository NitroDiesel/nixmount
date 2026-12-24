//! A mirror can lose writes and still hold blocks with sound checksums from an earlier
//! commit. Those must never be read, and a scrub must replace them for good.
use btrfs::Btrfs;
use flate2::read::GzDecoder;
use fscore::testkit::{assert_same, walk, Tree};
use fscore::{BlockDev, CheckReport, Filesystem, FsError, MemDev, MountOpts, NewNode, Owner, Result};
use std::collections::HashSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

const NODE: usize = 16384;

/// A disk that can drop metadata writes without saying so, and refuse to flush.
struct Disk {
    mem: MemDev,
    /// Drop every metadata write, or only the first copy of each block.
    lose_all: AtomicBool,
    lose_first: AtomicBool,
    refuse_flush: AtomicBool,
    seen: Mutex<HashSet<Vec<u8>>>,
    /// Where the lost copy of each block belongs, and where the copy that landed is.
    pairs: Mutex<Vec<(usize, usize)>>,
    flushes: AtomicU64,
}

fn disk(v: Vec<u8>) -> Arc<Disk> {
    Arc::new(Disk {
        mem: MemDev::new(v),
        lose_all: AtomicBool::new(false),
        lose_first: AtomicBool::new(false),
        refuse_flush: AtomicBool::new(false),
        seen: Mutex::default(),
        pairs: Mutex::default(),
        flushes: AtomicU64::new(0),
    })
}

impl BlockDev for Disk {
    fn read_at(&self, at: u64, b: &mut [u8]) -> Result<()> {
        self.mem.read_at(at, b)
    }
    fn write_at(&self, at: u64, d: &[u8]) -> Result<()> {
        if d.len() == NODE {
            if self.lose_all.load(SeqCst) {
                return Ok(());
            }
            if self.lose_first.load(SeqCst) {
                let mut pairs = self.pairs.lock().unwrap();
                if self.seen.lock().unwrap().insert(d[..0x60].to_vec()) {
                    pairs.push((at as usize, 0));
                    return Ok(());
                }
                pairs.last_mut().unwrap().1 = at as usize;
            }
        }
        self.mem.write_at(at, d)
    }
    fn flush(&self) -> Result<()> {
        self.flushes.fetch_add(1, SeqCst);
        if self.refuse_flush.load(SeqCst) {
            return Err(FsError::Corrupt("flush refused".into()));
        }
        Ok(())
    }
    fn len(&self) -> u64 {
        self.mem.len()
    }
}

fn open(disks: &[Arc<Disk>], write: bool) -> Result<Btrfs> {
    Btrfs::open(disks.iter().map(|d| d.clone() as Arc<dyn BlockDev>).collect(), MountOpts { write, cache_bytes: 0 })
}

/// A volume where one copy of every block from the last few commits was lost, where the
/// lost and surviving copies belong, and what it should contain.
fn half_stale() -> (Vec<u8>, Vec<(usize, usize)>, Tree) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/btrfs-default.img.gz");
    let mut v = vec![];
    GzDecoder::new(std::fs::File::open(path).unwrap()).read_to_end(&mut v).unwrap();
    let d = disk(v);
    let fs = open(std::slice::from_ref(&d), true).unwrap();
    let owner = Owner { mode: 0o644, uid: 0, gid: 0 };
    for round in 0..28 {
        // The early rounds leave sound old blocks where the later ones will be lost.
        d.lose_first.store(round >= 12, SeqCst);
        for i in 0..20 {
            let f = fs.create(fs.root(), format!("{round}-{i}").as_bytes(), NewNode::File, owner).unwrap();
            fs.write(f, 0, b"x").unwrap();
        }
        fs.sync().unwrap();
    }
    let want = walk(&fs).unwrap();
    fs.unmount().unwrap();
    let pairs = std::mem::take(&mut *d.pairs.lock().unwrap());
    assert!(pairs.len() > 100 && pairs.iter().all(|p| p.1 != 0));
    (d.mem.snapshot(), pairs, want)
}

fn u16_at(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize
}
fn u32_at(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize
}

/// Turns a DUP chunk item into RAID1 with its second copy on device 2.
fn mirror_chunk(item: &mut [u8]) {
    if item[24] & 0x20 != 0 {
        assert_eq!(u16_at(item, 44), 2);
        item[24] = item[24] & !0x20 | 0x10;
        item[48 + 32] = 2;
    }
}

/// Splits a DUP volume into a RAID1 pair: the first copy of metadata is read from one
/// disk and the second from the other.
fn raid1(img: &[u8]) -> [Vec<u8>; 2] {
    let mut img = img.to_vec();
    let fsid = img[0x10020..0x10030].to_vec();
    let sign = |b: &mut [u8]| {
        let c = crc32c::crc32c(&b[0x20..]);
        b[..4].copy_from_slice(&c.to_le_bytes());
    };
    for b in img.as_chunks_mut::<NODE>().0 {
        // Leaves of the chunk tree.
        if b[0x20..0x30] != fsid[..] || b[0x58] != 3 || b[0x64] != 0 {
            continue;
        }
        for i in 0..u32_at(b, 0x60) {
            let o = 0x65 + i * 25;
            if b[o + 8] == 228 {
                let (at, len) = (0x65 + u32_at(b, o + 17), u32_at(b, o + 21));
                mirror_chunk(&mut b[at..at + len]);
            }
        }
        sign(b);
    }
    [1, 2].map(|id| {
        let mut img = img.clone();
        for at in [0x1_0000, 0x400_0000] {
            let Some(sb) = img.get_mut(at..at + 4096).filter(|sb| &sb[0x40..0x48] == b"_BHRfS_M") else { continue };
            sb[0x88] = 2;
            sb[0xC9] = id;
            let (mut o, end) = (0x32B, 0x32B + u32_at(sb, 0xA0));
            while o < end {
                let len = 48 + 32 * u16_at(sb, o + 17 + 44);
                mirror_chunk(&mut sb[o + 17..o + 17 + len]);
                o += 17 + len;
            }
            sign(sb);
        }
        img
    })
}

fn scrub(fs: &Btrfs) -> CheckReport {
    let mut last = 0;
    let rep = fs
        .scrub(&mut |done, total| {
            assert!(done >= last && done <= total, "progress went from {last} to {done} of {total}");
            last = done;
        })
        .unwrap();
    assert!(rep.error_count >= rep.errors.len() as u64);
    rep
}

#[test]
fn a_stale_copy_is_passed_over_and_replaced() {
    let (img, pairs, want) = half_stale();
    let d = disk(img);
    let fs = open(std::slice::from_ref(&d), true).unwrap();
    assert!(!fs.info().read_only, "{:?}", fs.info().ro_reasons);
    assert_same(&walk(&fs).unwrap(), &want, "stale copies present");

    let flushed = d.flushes.load(SeqCst);
    let rep = scrub(&fs);
    assert!(rep.repaired > 0 && rep.errors.is_empty(), "{:?}", rep.errors);
    assert!(d.flushes.load(SeqCst) > flushed, "repairs were counted before they were flushed");
    let rep = scrub(&fs);
    assert_eq!((rep.repaired, rep.error_count), (0, 0), "{:?}", rep.errors);
    drop(fs);

    // The mended copies stand on their own: wipe every surviving twin.
    let mut img = d.mem.snapshot();
    for (_, kept) in pairs {
        img[kept..kept + NODE].fill(0);
    }
    assert_same(&walk(&open(&[disk(img)], false).unwrap()).unwrap(), &want, "only mended copies");
}

/// With no up-to-date copy left there is nothing to fall back on, and an old tree must not
/// be offered in its place.
#[test]
fn two_stale_copies_are_an_error() {
    let (mut img, pairs, want) = half_stale();
    for (lost, kept) in pairs {
        img.copy_within(lost..lost + NODE, kept);
    }
    for write in [false, true] {
        let d = disk(img.clone());
        if let Ok(fs) = open(std::slice::from_ref(&d), write) {
            assert!(walk(&fs).map_or(true, |got| got == want), "an old tree was served");
            let rep = scrub(&fs);
            assert!(rep.error_count > 0);
        }
        assert!(d.mem.snapshot() == img, "wrote to a volume with no sound copy");
    }
}

#[test]
fn unflushed_repairs_are_not_counted() {
    let (img, _, want) = half_stale();
    let d = disk(img);
    let fs = open(std::slice::from_ref(&d), true).unwrap();
    d.refuse_flush.store(true, SeqCst);
    let rep = scrub(&fs);
    assert_eq!((rep.repaired, rep.error_count), (0, 1), "{:?}", rep.errors);
    assert!(rep.errors[0].contains("may not have been saved"), "{:?}", rep.errors);
    d.refuse_flush.store(false, SeqCst);
    assert_same(&walk(&fs).unwrap(), &want, "after a refused flush");
}

#[test]
fn a_disk_that_drops_repairs_is_reported() {
    let d = disk(half_stale().0);
    let fs = open(std::slice::from_ref(&d), true).unwrap();
    d.lose_all.store(true, SeqCst);
    let rep = scrub(&fs);
    assert!(rep.repaired == 0 && rep.error_count > 0, "{:?}", rep.errors);
}

#[test]
fn raid1_prefers_the_disk_that_kept_up() {
    let (img, _, want) = half_stale();
    let disks = raid1(&img).map(disk);
    let ro = open(&disks, false).unwrap();
    assert_same(&walk(&ro).unwrap(), &want, "raid1 read-only");
    let rep = scrub(&ro);
    assert!(rep.repaired == 0 && rep.error_count > 0);
    drop(ro);

    let before = disks[1].mem.snapshot();
    let fs = open(&disks, true).unwrap();
    assert!(!fs.info().read_only, "{:?}", fs.info().ro_reasons);
    let rep = scrub(&fs);
    assert!(rep.repaired > 0 && rep.error_count == 0, "{:?}", rep.errors);
    assert_eq!((disks[0].flushes.load(SeqCst), disks[1].flushes.load(SeqCst)), (1, 0), "only the mended disk is flushed");
    assert!(disks[1].mem.snapshot() == before, "the good disk was written to");
    drop(fs);

    // The disk that fell behind now carries the volume alone.
    let alone = open(&disks[..1], true).unwrap();
    assert!(alone.info().read_only);
    assert_same(&walk(&alone).unwrap(), &want, "mended disk alone");
}

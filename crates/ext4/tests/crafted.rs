//! Images made to use up the memory or the time of whoever mounts them. Almost everything in
//! them is a hole, so they are tiny files, and they get past every checksum.
mod common;
use common::*;
use ext4::Ext4;
use fscore::testkit::SparseDev;
use fscore::{BlockDev, Filesystem, FsError, Ino, LeMut, MountOpts, NewNode, Owner, Result, SetAttr};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;

/// Memory in use by this test program, and the most there was.
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

struct Metered;

// SAFETY: this only counts what it passes on to the system's allocator.
unsafe impl GlobalAlloc for Metered {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        // SAFETY: the caller's promises are the ones the system's allocator needs.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static METERED: Metered = Metered;

/// More than all the tests here together need, and less than any of these images asks for.
fn assert_modest() {
    let most = MOST.load(Relaxed);
    assert!(most < 400 << 20, "used {} MiB", most >> 20);
}

fn open(d: SparseDev, write: bool) -> (Arc<SparseDev>, Result<Ext4>) {
    let d = Arc::new(d);
    let fs = Ext4::open(d.clone(), MountOpts { write, cache_bytes: 1 << 20 });
    assert_modest();
    (d, fs)
}

fn assert_corrupt<T>(r: Result<T>) {
    match r {
        Err(FsError::Corrupt(_)) => {}
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("accepted"),
    }
}

#[test]
fn the_volumes_built_here_are_sound() {
    let (_, fs) = open(volume(1000), true);
    let fs = fs.unwrap();
    assert!(!fs.info().read_only, "{:?}", fs.info().ro_reasons);
}

/// Their descriptors can be a quarter of an image that is nothing but holes.
#[test]
fn group_descriptors_cannot_use_up_the_memory() {
    let geometry = |blocks: u32, per_group: u32| {
        let d = SparseDev::new(blocks as u64 * 1024);
        let mut sb = vec![0u8; 1024];
        sb.put_u32(0, (blocks - 1).div_ceil(per_group));
        sb.put_u32(4, blocks);
        sb.put_u32(0x14, 1);
        sb.put_u32(0x20, per_group);
        sb.put_u32(0x28, 1);
        sb.put_u16(0x38, 0xEF53);
        sb.put_u16(0x3A, 1);
        sb.put_u32(0x4C, 1);
        sb.put_u32(0x54, 11);
        sb.put_u16(0x58, 1024);
        sb.put_u32(0x60, 0xC0);
        sb.put_u16(0xFE, 1024); // descriptor size
        d.put(1024, &sb);
        d
    };
    assert!(matches!(open(geometry(1 << 25, 256), false).1, Err(FsError::Unsupported(_))));
    // The most there can be, which is slow at worst.
    open(geometry(1 << 24, 256), false).1.unwrap();
    // Smaller groups than mke2fs makes.
    assert!(matches!(open(geometry(1 << 10, 128), false).1, Err(FsError::Unsupported(_))));
}

const JOURNAL: u64 = 100;

/// A volume whose journal is all holes but for descriptors, each of which names more than 8000
/// blocks to restore. `shared` has the journal repeat one descriptor instead of having its own.
fn journaled(descriptors: u32, shared: bool) -> SparseDev {
    const TAGS: u32 = (BS as u32 - 12 - 16) / 8;
    let be = |d: &SparseDev, block: u64, words: &[(u64, u32)]| {
        words.iter().for_each(|(o, v)| d.put(block * BS + o, &v.to_be_bytes()));
    };
    let len = 2 + descriptors * (1 + TAGS);
    let d = volume(8 * BS as u32);
    superblock(&d, 0x60, 0x46);
    superblock(&d, 0x5C, 4);
    superblock(&d, 0xE0, 8);
    let descriptor = |d: &SparseDev, at: u64, first: u32| {
        be(d, at, &[(0, 0xC03B_3998), (4, 1), (8, 7)]);
        let mut tags = vec![0u8; TAGS as usize * 8 + 16];
        for i in 0..TAGS as usize {
            let o = i * 8 + if i > 0 { 16 } else { 0 };
            let flags = if i > 0 { 2 } else { 0 } | if i + 1 == TAGS as usize { 8 } else { 0 };
            tags[o..o + 4].copy_from_slice(&(first + i as u32).to_be_bytes());
            tags[o + 6..o + 8].copy_from_slice(&(flags as u16).to_be_bytes());
        }
        d.put(at * BS + 12, &tags);
    };
    let mut leaf = vec![(0, JOURNAL, 1)];
    for i in 0..descriptors {
        let at = 1 + i * (1 + TAGS);
        let block = JOURNAL + if shared { 1 } else { at as u64 };
        leaf.push((at, block, 1));
        leaf.push((at + 1, JOURNAL + 1 + if shared { 1 } else { at as u64 }, TAGS as u16));
        descriptor(&d, block, 300_000 + if shared { 0 } else { i * TAGS });
    }
    leaf.push((len - 1, JOURNAL + len as u64, 1));
    be(&d, JOURNAL + len as u64, &[(0, 0xC03B_3998), (4, 2), (8, 7)]);
    be(&d, JOURNAL, &[(0, 0xC03B_3998), (4, 4), (0xC, BS as u32), (0x10, len), (0x14, 1), (0x18, 7), (0x1C, 1)]);
    d.put(FREE * BS, &node(0, NODE_ROOM, &leaf));
    inode(&d, 8, 0o100600, 1, len as u64 * BS, EXTENTS, &node(1, 4, &[(0, FREE, 0)]));
    d
}

/// Half a gigabyte to restore for every block of the journal that is really there.
#[test]
fn a_journal_cannot_use_up_the_memory() {
    let (_, fs) = open(journaled(4, false), false);
    let info = fs.unwrap().info();
    assert!(info.notes.iter().any(|n| n.contains("32752 journal blocks")), "{:?}", info.notes);
    // More than any journal holds. Going through it could take as long as somebody likes.
    for shared in [false, true] {
        let (d, fs) = open(journaled(12, shared), false);
        assert!(matches!(fs, Err(FsError::Unsupported(_))), "{:?}", fs.err());
        assert!(d.reads.load(Relaxed) < 100);
    }
}

/// Makes inode 12 a deleted file that mounting has to finish deleting.
fn orphan(d: &SparseDev, size: u64, flags: u32, map: &[u8]) {
    superblock(d, 0xE8, 12);
    inode(d, 12, 0o100600, 0, size, flags, map);
}

/// Five levels in which every entry leads to the same block below: 5461^4 leaves to visit.
#[test]
fn an_extent_tree_that_shares_its_nodes_is_refused() {
    let d = volume(1000);
    for depth in 0..5u16 {
        let all: Vec<_> = (0..NODE_ROOM as u32).map(|i| (i, if depth == 0 { 500 } else { FREE + depth as u64 - 1 }, 1)).collect();
        d.put((FREE + depth as u64) * BS, &node(depth, NODE_ROOM, &all));
    }
    orphan(&d, 0, EXTENTS, &node(5, 4, &[(0, FREE + 4, 0), (1, FREE + 4, 0)]));
    let (d, fs) = open(d, true);
    assert_corrupt(fs);
    assert!(d.reads.load(Relaxed) < 100);
}

/// The same with the block map of ext2, which has no keys to tell.
#[test]
fn a_block_map_that_shares_its_blocks_is_refused() {
    let d = volume(1000);
    for (i, to) in [500, FREE, FREE + 1].into_iter().enumerate() {
        d.put((FREE + i as u64) * BS, &(to as u32).to_le_bytes().repeat(BS as usize / 4));
    }
    let mut map = [0u8; 60];
    map.put_u32(56, FREE as u32 + 2);
    orphan(&d, 0, 0, &map);
    assert_corrupt(open(d, true).1);
}

#[test]
fn deleted_files_that_lead_to_each_other_are_refused() {
    let d = volume(1000);
    orphan(&d, 0, EXTENTS, &node(0, 4, &[]));
    for (ino, next) in [(12u64, 13u32), (13, 12)] {
        inode(&d, ino, 0o100600, 1, 0, EXTENTS, &node(0, 4, &[]));
        d.put(TABLE * BS + (ino - 1) * 256 + 0x14, &next.to_le_bytes());
    }
    let (d, fs) = open(d, true);
    assert_corrupt(fs);
    assert!(d.reads.load(Relaxed) < 100);
}

/// Sizes cost nothing to make up, and holes cost nothing to have.
#[test]
fn a_directory_of_holes_ends() {
    let list = |size: u64| {
        let d = volume(1000);
        inode(&d, 2, 0o40755, 2, size, 0, &[]);
        let fs = open(d, false).1.unwrap();
        fs.read_dir(fs.root(), 0, &mut |_, _| true)
    };
    assert_corrupt(list(1 << 60));
    list(2 << 30).unwrap();
}

/// A block of attributes that all have the same 60 KB as their value.
#[test]
fn attributes_cannot_use_up_the_memory() {
    let d = volume(1000);
    let mut b = vec![0u8; BS as usize];
    b.put_u32(0, 0xEA02_0000);
    for i in 0..2000 {
        let o = 32 + i * 16;
        b.put_u8(o + 1, 1);
        b.put_u32(o + 8, 60_000);
        b.put_u8(o, 0);
        b.put_u16(o + 2, 1);
    }
    d.put(FREE * BS, &b);
    inode(&d, 2, 0o40755, 2, BS, 0, &[]);
    d.put(TABLE * BS + 256 + 0x68, &(FREE as u32).to_le_bytes());
    let fs = open(d, false).1.unwrap();
    assert_corrupt(fs.list_xattrs(fs.root()));
    assert_modest();
}

/// Extents of 32768 blocks one after another, from `first` times that on.
fn long_extents(first: u32, count: u32) -> Vec<(u32, u64, u16)> {
    (0..count).map(|i| (i * 32768, (first + i) as u64 * 32768, 32768)).collect()
}

/// A volume with groups as small as they can be, room for 128 long extents, and a journal of 64
/// blocks if `journaled`. Each extent is in 128 groups, so in as many bitmaps.
fn many_groups(journaled: bool) -> SparseDev {
    let d = grouped(130 * 32768, 256);
    if journaled {
        journal(&d, 100, 64);
    }
    d
}

/// Freeing these extents changes 1 GiB of bitmaps, all of it holes.
#[test]
fn freeing_space_cannot_use_up_the_memory() {
    for journaled in [false, true] {
        for deleted in [true, false] {
            let d = many_groups(journaled);
            d.put(FREE * BS, &node(0, NODE_ROOM, &long_extents(1, 128)));
            let map = node(1, 4, &[(0, FREE, 0)]);
            let size = 128 * 32768 * BS;
            if deleted {
                orphan(&d, size, EXTENTS, &map);
            } else {
                inode(&d, 12, 0o100600, 1, size, EXTENTS, &map);
            }
            let (disk, result) = open(d, true);
            if deleted {
                assert!(matches!(result, Err(FsError::Unsupported(ref msg)) if msg.contains("block groups")));
                // The orphan must still be present on the next recovery attempt.
                let mut head = [0; 4];
                disk.read_at(1024 + 0xE8, &mut head).unwrap();
                assert_eq!(u32::from_le_bytes(head), 12);
            } else {
                let fs = result.unwrap();
                let ino = Ino { tree: 0, id: 12 };
                let resize = SetAttr { size: Some(0), ..Default::default() };
                assert!(matches!(fs.set_attr(ino, &resize), Err(FsError::Unsupported(ref msg)) if msg.contains("block groups")));
                assert_eq!(fs.stat(ino).unwrap().size, size);
                fs.unmount().unwrap();
                let reopened = Ext4::open(disk, MountOpts::default()).unwrap();
                assert_eq!(reopened.stat(ino).unwrap().size, size);
            }
            assert_modest();
        }
    }
}

/// Fails every write after so many, as a disk that is pulled out does.
struct Failing(Arc<SparseDev>, AtomicUsize);

impl BlockDev for Failing {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read_at(off, buf)
    }
    fn write_at(&self, off: u64, buf: &[u8]) -> Result<()> {
        if self.1.load(Relaxed) == 0 {
            return Err(FsError::Io(std::io::Error::other("no more writes")));
        }
        self.1.fetch_sub(1, Relaxed);
        self.0.write_at(off, buf)
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// They are deleted over several commits, and it can stop after any of them.
#[test]
fn an_interrupted_cleanup_goes_on_at_the_next_mount() {
    // The first file of each group, whose inode is in a block of its own.
    const GROUPS: std::ops::Range<u64> = 1..20;
    let bitmap = |g: u64| (FREE + g) * BS;
    let build = || {
        let d = many_groups(true);
        for g in GROUPS {
            d.put(BS + g * 32 + 4, &(FREE as u32 + g as u32).to_le_bytes());
            d.put(BS + g * 32 + 8, &(TABLE as u32 + g as u32).to_le_bytes());
            d.put(bitmap(g), &[0xFF; 32]);
            let ino = g * 256 + 1;
            // Sixteen groups fit in one transaction. The list still needs many commits.
            let extent = [(0, g * 32768, 4096)];
            inode(&d, ino, 0o100600, 0, 4096 * BS, EXTENTS, &node(0, 4, &extent));
            let next = if g + 1 < GROUPS.end { ino as u32 + 256 } else { 0 };
            d.put(TABLE * BS + (ino - 1) * 256 + 0x14, &next.to_le_bytes());
        }
        superblock(&d, 0xE8, 257);
        Arc::new(d)
    };
    let word = |d: &SparseDev, at: u64| {
        let mut b = [0u8; 4];
        d.read_at(at, &mut b).unwrap();
        u32::from_le_bytes(b)
    };
    let (mut partly, mut writes) = (0, 1);
    loop {
        let d = build();
        let opts = || MountOpts { write: true, cache_bytes: 1 << 20 };
        let whole = Ext4::open(Arc::new(Failing(d.clone(), writes.into())), opts()).is_ok();
        partly += (word(&d, 1024 + 0xE8) > 257) as u32;
        let fs = Ext4::open(d.clone(), opts()).unwrap();
        assert!(!fs.info().read_only, "after {writes} writes: {:?}", fs.info().ro_reasons);
        fs.unmount().unwrap();
        assert_eq!(word(&d, 1024 + 0xE8), 0);
        for g in GROUPS {
            // Neither its number nor its extent is in use any more.
            assert_eq!(word(&d, bitmap(g)), !1, "after {writes} writes");
            assert_eq!(word(&d, (TABLE + g) * BS + 0x28) >> 16, 0, "after {writes} writes");
        }
        // What follows is only free space.
        if whole || writes > 200 {
            break;
        }
        writes += 3;
    }
    assert!(partly > 0);
}

#[test]
fn many_deleted_files_are_one_note() {
    let d = volume(1000);
    for ino in 12..=250u64 {
        inode(&d, ino, 0o100600, 0, 0, EXTENTS, &node(0, 4, &[]));
        let next = if ino < 250 { ino as u32 + 1 } else { 0 };
        d.put(TABLE * BS + (ino - 1) * 256 + 0x14, &next.to_le_bytes());
    }
    superblock(&d, 0xE8, 12);
    let notes = open(d, true).1.unwrap().info().notes;
    assert!(matches!(&notes[..], [n] if n.contains("239 files")), "{notes:?}");
}

/// 2 GiB to go through for a name that isn't there, from an image of 600 KB.
#[test]
fn a_directory_that_repeats_a_block_is_not_searched_for_long() {
    let d = volume(1000);
    repeating_directory(&d, (2 << 30) / BS as u32);
    let fs = open(d, true).1.unwrap();
    let root = fs.root();
    fs.lookup(root, b"n042").unwrap();
    let owner = Owner { mode: 0o600, uid: 0, gid: 0 };
    let refused = |r: Result<()>| assert!(matches!(r, Err(FsError::Unsupported(_))), "{r:?}");
    refused(fs.lookup(root, b"missing").map(drop));
    refused(fs.create(root, b"missing", NewNode::File, owner).map(drop));
    refused(fs.unlink(root, b"missing"));
    refused(fs.read_dir(root, 0, &mut |_, _| true));
    // Whoever takes a part at a time still gets to the end.
    let mut last = vec![];
    fs.read_dir(root, (2 << 30) - (100 << 20), &mut |_, e| {
        last = e.name;
        true
    })
    .unwrap();
    assert_eq!(last, b"last");
}

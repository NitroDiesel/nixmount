//! Images made to use up the memory or the time of whoever mounts them. Almost everything in
//! them is a hole, so they are tiny files, and they get past every checksum.
use ext4::Ext4;
use fscore::testkit::SparseDev;
use fscore::{Filesystem, FsError, LeMut, MountOpts, Result};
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

const BS: u64 = 65536;
/// Where the builder puts the inode table, and the first block it leaves alone.
const TABLE: u64 = 4;
const FREE: u64 = 16;

/// A volume with one block group in blocks of 64 KiB, and nothing in it.
fn volume(blocks: u32) -> SparseDev {
    let d = SparseDev::new(blocks as u64 * BS);
    let mut sb = vec![0u8; 1024];
    sb.put_u32(0, 256); // inodes
    sb.put_u32(4, blocks);
    sb.put_u32(0x18, 6); // block size
    sb.put_u32(0x20, 8 * BS as u32); // blocks per group
    sb.put_u32(0x28, 256); // inodes per group
    sb.put_u16(0x38, 0xEF53);
    sb.put_u16(0x3A, 1); // clean
    sb.put_u32(0x4C, 1);
    sb.put_u32(0x54, 11); // first inode
    sb.put_u16(0x58, 256); // inode size
    sb.put_u32(0x60, 0x42); // filetype, extents
    d.put(1024, &sb);
    let mut gd = [0u8; 32];
    for (i, v) in [2, 3, TABLE as u32].into_iter().enumerate() {
        gd.put_u32(i * 4, v);
    }
    d.put(BS, &gd);
    d.put(2 * BS, &[0xFF; 32]);
    d.put(3 * BS, &[0xFF; 32]);
    inode(&d, 2, 0o40755, 2, BS, 0, &[]);
    d
}

/// Writes an inode with the given contents of its block map.
fn inode(d: &SparseDev, ino: u64, mode: u16, links: u16, size: u64, flags: u32, map: &[u8]) {
    let mut b = vec![0u8; 256];
    b.put_u16(0, mode);
    b.put_u32(4, size as u32);
    b.put_u16(0x1A, links);
    b.put_u32(0x20, flags);
    b[0x28..0x28 + map.len()].copy_from_slice(map);
    b.put_u32(0x6C, (size >> 32) as u32);
    d.put(TABLE * BS + (ino - 1) * 256, &b);
}

const EXTENTS: u32 = 0x80000;

/// A node of an extent tree: entries of (first logical block, block, length or 0 for an index).
fn node(depth: u16, room: usize, entries: &[(u32, u64, u16)]) -> Vec<u8> {
    let mut b = vec![0u8; 12 + entries.len() * 12];
    b.put_u16(0, 0xF30A);
    b.put_u16(2, entries.len() as u16);
    b.put_u16(4, room as u16);
    b.put_u16(6, depth);
    for (i, (lblk, block, len)) in entries.iter().enumerate() {
        let o = 12 + i * 12;
        b.put_u32(o, *lblk);
        if depth == 0 {
            b.put_u16(o + 4, *len);
            b.put_u32(o + 8, *block as u32);
        } else {
            b.put_u32(o + 4, *block as u32);
        }
    }
    b
}

/// What a full node has room for.
const NODE_ROOM: usize = (BS as usize - 12) / 12;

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

/// 2^30 groups of one block each. Their descriptors would take 1 TiB, as large as the image.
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
    assert!(matches!(open(geometry(1 << 30, 1), false).1, Err(FsError::Unsupported(_))));
    // The most there can be, which is slow at worst.
    open(geometry(1 << 17, 2), false).1.unwrap();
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
    let mut sb = [0u8; 4];
    sb.put_u32(0, 0x46);
    d.put(1024 + 0x60, &sb);
    sb.put_u32(0, 4);
    d.put(1024 + 0x5C, &sb);
    sb.put_u32(0, 8);
    d.put(1024 + 0xE0, &sb);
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
    let mut head = [0u8; 4];
    head.put_u32(0, 12);
    d.put(1024 + 0xE8, &head);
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

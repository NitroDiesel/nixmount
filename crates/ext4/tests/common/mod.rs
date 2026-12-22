//! Builds small images by hand, for what no tool would make.
#![allow(dead_code)] // Shared by several test programs.
use fscore::testkit::SparseDev;
use fscore::LeMut;

pub const BS: u64 = 65536;
/// Where the builder puts the inode table, and the first block it leaves alone.
pub const TABLE: u64 = 40;
pub const FREE: u64 = 64;

/// A volume with one block group in blocks of 64 KiB, and nothing in it.
pub fn volume(blocks: u32) -> SparseDev {
    grouped(blocks, 8 * BS as u32)
}

/// The same with groups of `per_group` blocks. All but the first one's have a block bitmap at the
/// end of the volume, and nothing else of their own.
pub fn grouped(blocks: u32, per_group: u32) -> SparseDev {
    let groups = blocks.div_ceil(per_group);
    let d = SparseDev::new(blocks as u64 * BS);
    let mut sb = vec![0u8; 1024];
    sb.put_u32(0, 256 * groups); // inodes
    sb.put_u32(4, blocks);
    sb.put_u32(0x18, 6); // block size
    sb.put_u32(0x20, per_group);
    sb.put_u32(0x28, 256); // inodes per group
    sb.put_u16(0x38, 0xEF53);
    sb.put_u16(0x3A, 1); // clean
    sb.put_u32(0x4C, 1);
    sb.put_u32(0x54, 11); // first inode
    sb.put_u16(0x58, 256); // inode size
    sb.put_u32(0x60, 0x42); // filetype, extents
    d.put(1024, &sb);
    let mut gds = vec![0u8; groups as usize * 32];
    for g in 0..groups {
        let bitmap = if g == 0 { TABLE as u32 - 2 } else { blocks - g };
        for (i, v) in [bitmap, TABLE as u32 - 1, TABLE as u32]
            .into_iter()
            .enumerate()
        {
            gds.put_u32((g as usize * 8 + i) * 4, v);
        }
    }
    assert!(gds.len() as u64 <= (TABLE - 3) * BS);
    d.put(BS, &gds);
    d.put((TABLE - 2) * BS, &[0xFF; 32]);
    d.put((TABLE - 1) * BS, &[0xFF; 32]);
    inode(&d, 2, 0o40755, 2, BS, 0, &[]);
    d
}

/// Sets a word of the superblock.
pub fn superblock(d: &SparseDev, at: u64, v: u32) {
    d.put(1024 + at, &v.to_le_bytes());
}

/// Writes an inode with the given contents of its block map.
pub fn inode(d: &SparseDev, ino: u64, mode: u16, links: u16, size: u64, flags: u32, map: &[u8]) {
    let mut b = vec![0u8; 256];
    b.put_u16(0, mode);
    b.put_u32(4, size as u32);
    b.put_u16(0x1A, links);
    b.put_u32(0x20, flags);
    b[0x28..0x28 + map.len()].copy_from_slice(map);
    b.put_u32(0x6C, (size >> 32) as u32);
    d.put(TABLE * BS + (ino - 1) * 256, &b);
}

pub const EXTENTS: u32 = 0x80000;

/// A node of an extent tree: entries of (first logical block, block, length or 0 for an index).
pub fn node(depth: u16, room: usize, entries: &[(u32, u64, u16)]) -> Vec<u8> {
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
pub const NODE_ROOM: usize = (BS as usize - 12) / 12;

/// Gives the volume an empty journal of `len` blocks, from `at` on.
pub fn journal(d: &SparseDev, at: u64, len: u16) {
    superblock(d, 0x5C, 4);
    superblock(d, 0xE0, 8);
    inode(
        d,
        8,
        0o100600,
        1,
        len as u64 * BS,
        EXTENTS,
        &node(0, 4, &[(0, at, len)]),
    );
    for (o, v) in [
        (0, 0xC03B_3998),
        (4, 4),
        (0xC, BS as u32),
        (0x10, len as u32),
        (0x14, 1),
        (0x18, 1),
    ] {
        d.put(at * BS + o, &v.to_be_bytes());
    }
}

/// Makes the root a directory in which every block is the same one, full of names like `n000` and
/// `n4bc`. Only the last one has just the name `last`.
pub fn repeating_directory(d: &SparseDev, blocks: u32) {
    let entry = |b: &mut Vec<u8>, name: &[u8], rec: usize| {
        let o = b.len();
        b.resize(o + rec, 0);
        b.put_u32(o, 12);
        b.put_u16(o + 4, rec as u16);
        b.put_u8(o + 6, name.len() as u8);
        b.put_u8(o + 7, 1);
        b[o + 8..o + 8 + name.len()].copy_from_slice(name);
    };
    let mut names = vec![];
    while names.len() + 24 < BS as usize {
        let name = format!("n{:03x}", names.len() / 12 % 4096);
        entry(&mut names, name.as_bytes(), 12);
    }
    let rest = BS as usize - names.len();
    entry(&mut names, b"tail", rest);
    d.put(FREE * BS, &names);
    let mut one = vec![];
    entry(&mut one, b"last", BS as usize - 4);
    d.put((FREE + 1) * BS, &one);
    let all: Vec<_> = (0..blocks)
        .map(|i| (i, FREE + (i + 1 == blocks) as u64, 1))
        .collect();
    let mut top = vec![];
    for (i, part) in all.chunks(NODE_ROOM).enumerate() {
        let at = FREE + 2 + i as u64;
        d.put(at * BS, &node(0, NODE_ROOM, part));
        top.push((part[0].0, at, 0));
    }
    d.put((FREE + 50) * BS, &node(1, NODE_ROOM, &top));
    inode(
        d,
        2,
        0o40755,
        2,
        blocks as u64 * BS,
        EXTENTS,
        &node(2, 4, &[(0, FREE + 50, 0)]),
    );
    inode(d, 12, 0o100600, 1, 0, EXTENTS, &node(0, 4, &[]));
}

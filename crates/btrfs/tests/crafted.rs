//! A volume made to keep whoever mounts it busy forever. Every checksum in it is right.
use btrfs::Btrfs;
use fscore::testkit::SparseDev;
use fscore::{FsError, LeMut, MountOpts};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

const NODE: usize = 4096;
const HDR: usize = 0x65;
/// The one chunk, whose addresses are those of the device.
const START: u64 = 1 << 20;
const LEN: u64 = 64 << 20;
const WIDTH: u64 = 60;
const FSID: [u8; 16] = [7; 16];

fn at(level: u8, i: u64) -> u64 {
    START + (level as u64 * WIDTH + i) * NODE as u64
}

fn put_key(b: &mut [u8], o: usize, i: u64) {
    b.put_u64(o, 256);
    b.put_u8(o + 8, 228);
    b.put_u64(o + 9, LEN * (i + 1));
}

fn chunk(offset: u64) -> [u8; 80] {
    let mut c = [0u8; 80];
    c.put_u64(0, LEN);
    c.put_u64(8, 2);
    c.put_u64(16, 65536);
    c.put_u64(24, 2);
    c.put_u16(44, 1);
    c.put_u16(46, 1);
    c.put_u64(48, 1);
    c.put_u64(56, offset);
    c
}

fn sign(b: &mut [u8]) {
    let c = crc32c::crc32c(&b[0x20..]);
    b[..4].copy_from_slice(&c.to_le_bytes());
}

fn block(d: &SparseDev, level: u8, i: u64, items: u32, fill: impl FnOnce(&mut [u8])) {
    let mut b = vec![0u8; NODE];
    b[0x20..0x30].copy_from_slice(&FSID);
    b.put_u64(0x30, at(level, i));
    b.put_u64(0x50, 1);
    b.put_u64(0x58, 3);
    b.put_u32(0x60, items);
    b.put_u8(0x64, level);
    fill(&mut b);
    sign(&mut b);
    d.put(at(level, i), &b);
}

/// Seven levels of nodes over leaves with one chunk each. Node i of a level leads to nodes i, i + 1
/// and so on of the one below, which start where it says they do. With `shared` it leads to all of them,
/// and so to the same leaves in hundreds of millions of ways, and otherwise only to the first.
fn volume(shared: bool) -> SparseDev {
    let d = SparseDev::new(128 << 20);
    for i in 0..WIDTH {
        block(&d, 0, i, 1, |b| {
            put_key(b, HDR, i);
            b.put_u32(HDR + 17, (NODE - HDR - 80) as u32);
            b.put_u32(HDR + 21, 80);
            b[NODE - 80..].copy_from_slice(&chunk(0));
        });
        for level in 1..8 {
            // The root has them all either way.
            let n = if shared || level == 7 { WIDTH - i } else { 1 };
            block(&d, level, i, n as u32, |b| {
                for k in 0..n {
                    let o = HDR + k as usize * 33;
                    put_key(b, o, i + k);
                    b.put_u64(o + 17, at(level - 1, i + k));
                    b.put_u64(o + 25, 1);
                }
            });
        }
    }
    let mut sb = vec![0u8; 4096];
    sb[0x20..0x30].copy_from_slice(&FSID);
    sb.put_u64(0x30, 0x10000);
    sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
    sb.put_u64(0x48, 1);
    sb.put_u64(0x50, at(7, 0));
    sb.put_u64(0x58, at(7, 0));
    sb.put_u64(0x70, 128 << 20);
    sb.put_u64(0x88, 1);
    sb.put_u32(0x90, 4096);
    sb.put_u32(0x94, NODE as u32);
    sb.put_u32(0xA0, 97);
    sb.put_u64(0xA4, 1);
    sb.put_u8(0xC6, 7);
    sb.put_u8(0xC7, 7);
    sb.put_u64(0xC9, 1);
    sb.put_u64(0x32B, 256);
    sb.put_u8(0x32B + 8, 228);
    sb.put_u64(0x32B + 9, START);
    sb[0x32B + 17..0x32B + 97].copy_from_slice(&chunk(START));
    sign(&mut sb);
    d.put(0x10000, &sb);
    d
}

#[test]
fn a_tree_that_shares_its_nodes_is_refused() {
    let open = |shared| {
        let d = Arc::new(volume(shared));
        let fs = Btrfs::open(vec![d.clone()], MountOpts::default());
        assert!(d.reads.load(Relaxed) < 2000);
        fs
    };
    // The same volume without the sharing has nothing wrong with its chunk tree.
    let fs = open(false);
    assert!(fs.is_ok(), "{:?}", fs.err());
    match open(true) {
        Err(FsError::Corrupt(e)) => assert!(e.contains("belong to the next one"), "{e}"),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("accepted"),
    }
}

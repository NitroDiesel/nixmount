//! What stands against writing to a partition, besides what its engine says. An image file is
//! somebody's copy. A partition is what a Linux really runs from, and that one may only be asleep.
use fscore::part::{self, Partition};
use fscore::{BlockDev, DirEntry, FileKind, Filesystem, Ino, VolumeInfo};

pub const SPREAD: &str = "It spans several disks, and NixMount only writes to volumes that are on a single one";
pub const PROTECTED: &str = "The disk is write-protected";
pub const HIBERNATED: &str = "Linux is hibernated on this PC, and may be using this volume. Start Linux and shut it down fully first";
const UNCLOSED: &str = "Linux didn't close this volume. It is hibernated or still using it, or it crashed. \
    Start Linux and shut it down fully first. If this stays, run e2fsck on it there";
pub const RAID: &str = "It is one disk of a Linux RAID, and writing to it alone would damage the RAID";
const AMBIGUOUS: &str = "It has the marks of two filesystems, so it isn't certain what is on it";

/// Why nothing should be written to `dev`, going by what is on it. `info` is what the engine says,
/// and `ours` the last mount of this PC, which is safe to pick up again if it was cut off.
pub fn objections(dev: &dyn BlockDev, info: &VolumeInfo, ours: Option<&str>) -> Vec<String> {
    let mut found = vec![];
    if info.unclosed.as_deref().is_some_and(|mount| Some(mount) != ours) {
        found.push(UNCLOSED);
    }
    if part::raid_member(dev) {
        found.push(RAID);
    }
    let mut btrfs = [0; 8];
    if info.fs_type.starts_with("ext") && dev.read_at(0x1_0040, &mut btrfs).is_ok() && &btrfs == b"_BHRfS_M" {
        found.push(AMBIGUOUS);
    }
    found.into_iter().map(String::from).collect()
}

/// Whether the partition from `start` on, as Windows knows it, is in the disk's own table, and has
/// that space to itself. A table that was changed behind Windows' back is only noticed here.
pub fn in_table(table: &[Partition], start: u64, len: u64) -> bool {
    let end = start.saturating_add(len);
    let mut same = 0;
    for p in table {
        if p.start == start && p.len == len {
            same += 1;
        } else if p.start < end && start < p.start.saturating_add(p.len) {
            return false;
        }
    }
    same == 1
}

/// How much of a volume is searched for swap files.
const MOST_FOLDERS: usize = 256;
const MOST_ENTRIES: usize = 4096;
const MOST_FILES: usize = 64;

/// Whether a swap file on `fs` holds a hibernated Linux. It looks where `etc/fstab` says and for
/// names with "swap" in them: at the top, in the folders there, which are Btrfs subvolumes on many
/// systems, and in folders with such a name.
pub fn hibernated_in_file(fs: &dyn Filesystem) -> bool {
    let list = |dir: Ino| {
        let mut all: Vec<DirEntry> = vec![];
        let _ = fs.read_dir(dir, 0, &mut |_, e| {
            all.push(e);
            all.len() < MOST_ENTRIES
        });
        all
    };
    let mut files = vec![];
    let tops = list(fs.root()).into_iter().filter(|e| e.kind == FileKind::Dir).map(|e| e.ino).take(MOST_FOLDERS);
    for top in std::iter::once(fs.root()).chain(tops) {
        for e in list(top) {
            if e.name.to_ascii_lowercase().windows(4).any(|w| w == b"swap") {
                match e.kind {
                    FileKind::File => files.push(e.ino),
                    FileKind::Dir => files.extend(list(e.ino).into_iter().filter(|e| e.kind == FileKind::File).map(|e| e.ino)),
                    _ => {}
                }
            }
        }
        files.extend(from_fstab(fs, top));
    }
    files.into_iter().take(MOST_FILES).any(|ino| {
        part::hibernated(&mut |off, buf| match fs.read(ino, off, buf)? {
            n if n == buf.len() => Ok(()),
            _ => Err(fscore::FsError::Invalid("too short")),
        })
    })
}

/// The swap files that the system installed in `top` uses.
fn from_fstab(fs: &dyn Filesystem, top: Ino) -> Vec<Ino> {
    let find = |path: &str| path.split('/').filter(|p| !p.is_empty()).try_fold(top, |dir, name| fs.lookup(dir, name.as_bytes()).ok());
    let mut text = vec![0; 64 << 10];
    let Some(n) = find("etc/fstab").and_then(|ino| fs.read(ino, 0, &mut text).ok()) else { return vec![] };
    let text = String::from_utf8_lossy(&text[..n]);
    let swaps = text.lines().filter_map(|l| {
        let mut words = l.split_whitespace();
        let (what, _, kind) = (words.next()?, words.next()?, words.next()?);
        (what.starts_with('/') && !what.starts_with("/dev/") && kind == "swap").then_some(what)
    });
    swaps.filter_map(find).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fscore::{MemDev, MountOpts, NewNode, Owner};
    use std::io::Read;
    use std::sync::Arc;

    const OWNER: Owner = Owner { mode: 0o755, uid: 0, gid: 0 };

    fn image(gz: &[u8]) -> Vec<u8> {
        let mut b = vec![];
        flate2::read::GzDecoder::new(gz).read_to_end(&mut b).unwrap();
        b
    }

    fn ext4() -> Vec<u8> {
        image(include_bytes!("../../../tests/fixtures/ext4-default.img.gz"))
    }

    fn btrfs() -> Vec<u8> {
        image(include_bytes!("../../../tests/fixtures/btrfs-default.img.gz"))
    }

    fn open(dev: &Arc<MemDev>, write: bool) -> Arc<dyn Filesystem> {
        crate::volumes::open_devices(vec![dev.clone()], MountOpts { write, cache_bytes: 0 }, None, None).unwrap().0
    }

    fn said(dev: &Arc<MemDev>, ours: Option<&str>) -> Vec<String> {
        objections(dev.as_ref(), &open(dev, false).info(), ours)
    }

    /// A mount that was cut off is only picked up again by the PC whose mount it was.
    #[test]
    fn an_unclosed_volume_is_left_to_whoever_had_it() {
        let dev = Arc::new(MemDev::new(ext4()));
        assert!(said(&dev, None).is_empty());
        let fs = open(&dev, true);
        let ours = fs.info().unclosed.unwrap();
        // As it is after the disk was unplugged, or while Linux is hibernated.
        let cut = Arc::new(MemDev::new(dev.snapshot()));
        assert_eq!(said(&cut, None), [UNCLOSED]);
        assert_eq!(said(&cut, Some("0@0")), [UNCLOSED]);
        assert!(said(&cut, Some(&ours)).is_empty());
        // Another mount of it, which was cut off as well, is not the same one any more.
        let other = open(&cut, true);
        assert_ne!(other.info().unclosed.as_deref(), Some(&*ours));
        assert_eq!(said(&cut, Some(&ours)), [UNCLOSED]);
        // Closed properly, there is nothing to say.
        other.unmount().unwrap();
        assert!(said(&cut, None).is_empty() && other.info().unclosed.is_none());
        fs.unmount().unwrap();
    }

    #[test]
    fn a_disk_of_a_raid_is_recognized_by_its_end() {
        let clean = ext4();
        let sectors = clean.len() / 512;
        for at in [(sectors - 16) & !7, (sectors & !127) - 128] {
            let mut b = clean.clone();
            b[at * 512..][..4].copy_from_slice(&0xA92B4EFCu32.to_le_bytes());
            assert_eq!(said(&Arc::new(MemDev::new(b)), None), [RAID]);
        }
        assert!(!part::raid_member(&MemDev::new(vec![0; 512])));
        assert!(said(&Arc::new(MemDev::new(btrfs())), None).is_empty());
    }

    #[test]
    fn a_partition_has_to_be_in_the_table_and_alone_there() {
        let p = |index, start, len| Partition { index, start, len, name: String::new() };
        let table = [p(1, 1 << 20, 4 << 20), p(2, 5 << 20, 8 << 20)];
        assert!(in_table(&table, 1 << 20, 4 << 20) && in_table(&table, 5 << 20, 8 << 20));
        // Moved, grown or gone since Windows read the table.
        assert!(!in_table(&table, 2 << 20, 4 << 20) && !in_table(&table, 5 << 20, 9 << 20) && !in_table(&[], 1 << 20, 4 << 20));
        assert!(!in_table(&[p(1, 1 << 20, 4 << 20), p(2, 3 << 20, 1 << 20)], 1 << 20, 4 << 20));
        assert!(!in_table(&[p(1, 1 << 20, 4 << 20), p(2, 1 << 20, 4 << 20)], 1 << 20, 4 << 20));
        assert!(!in_table(&[p(1, 1 << 20, 4 << 20), p(2, u64::MAX - 8, 8)], u64::MAX - 4, 100));
    }

    #[test]
    fn hibernation_is_found_in_swap_partitions_and_files() {
        let suspended = |page: usize| {
            let mut b = vec![0; 128 << 10];
            b[page - 10..page].copy_from_slice(b"S1SUSPEND\0");
            b
        };
        let swap = {
            let mut b = vec![0; 128 << 10];
            b[4086..4096].copy_from_slice(b"SWAPSPACE2");
            b
        };
        let asleep = |b: &[u8]| {
            let dev = MemDev::new(b.to_vec());
            assert!(part::probe(&dev) == part::FsKind::Swap);
            part::hibernated(&mut |off, buf| dev.read_at(off, buf))
        };
        assert!(asleep(&suspended(4096)) && asleep(&suspended(16384)) && asleep(&suspended(65536)) && !asleep(&swap));

        for clean in [ext4(), btrfs()] {
            for (folders, name, fstab) in [
                (&[][..], "swapfile", None),
                (&["swap"][..], "file", None),
                (&["root"], "swap.img", None),
                (&["root", "Swap"], "file", None),
                (&["root", "var", "lib"], "paging", Some("# made by hand\n/dev/sda1 / ext4 defaults 0 1\n/var/lib/paging none swap sw 0 0\n")),
            ] {
                let fs = open(&Arc::new(MemDev::new(clean.clone())), true);
                let dir = folders.iter().fold(fs.root(), |d, n| fs.create(d, n.as_bytes(), NewNode::Dir, OWNER).unwrap());
                let ino = fs.create(dir, name.as_bytes(), NewNode::File, OWNER).unwrap();
                fs.write(ino, 0, &suspended(4096)).unwrap();
                if let Some(text) = fstab {
                    assert!(!hibernated_in_file(&*fs));
                    let top = fs.lookup(fs.root(), b"root").unwrap();
                    let etc = fs.create(top, b"etc", NewNode::Dir, OWNER).unwrap();
                    let ino = fs.create(etc, b"fstab", NewNode::File, OWNER).unwrap();
                    fs.write(ino, 0, text.as_bytes()).unwrap();
                }
                assert!(hibernated_in_file(&*fs), "{folders:?} {name}");
                fs.write(ino, 0, &swap).unwrap();
                assert!(!hibernated_in_file(&*fs));
            }
        }
    }
}

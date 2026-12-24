//! What sessions keep of the names in large folders. Alone in its program, because it counts
//! every allocation.
use fscore::*;
use nixmount_drive::budget::{Budget, Room};
use nixmount_drive::Session;
use nixmount_protocol::reply::Status;
use nixmount_protocol::request::{OpenArgs, OPEN, READ_DATA};
use std::alloc::{GlobalAlloc, Layout, System};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

/// Windows' heap works in steps of 16 bytes and has a header of 16 for each block.
fn real(l: Layout) -> usize {
    l.size().next_multiple_of(16) + 16
}

// SAFETY: passes everything on to the system.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(real(l), Relaxed) + real(l), Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(real(l), Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const ROOT: Ino = Ino { tree: 5, id: 256 };

/// Folders `f0`, `f1` and so on, with `count` files each. Their names are a number and filling.
struct Endless {
    count: u64,
    length: usize,
}

impl Endless {
    fn name(&self, n: u64) -> Vec<u8> {
        let mut name = format!("File{n:07}").into_bytes();
        name.resize(self.length, b'x');
        name
    }
}

fn no<T>() -> Result<T> {
    Err(FsError::Unsupported("not here".into()))
}

impl Filesystem for Endless {
    fn info(&self) -> VolumeInfo {
        VolumeInfo::default()
    }
    fn root(&self) -> Ino {
        ROOT
    }
    fn lookup(&self, dir: Ino, name: &[u8]) -> Result<Ino> {
        let text = std::str::from_utf8(name).map_err(|_| FsError::NotFound)?;
        if dir == ROOT {
            let n: u64 = text.strip_prefix('f').and_then(|n| n.parse().ok()).ok_or(FsError::NotFound)?;
            return Ok(Ino { tree: 5, id: 1000 + n });
        }
        let n: u64 = text.strip_prefix("File").and_then(|n| n.get(..7)?.parse().ok()).ok_or(FsError::NotFound)?;
        if n < self.count && self.name(n) == name { Ok(Ino { tree: 5, id: 1_000_000 + n }) } else { Err(FsError::NotFound) }
    }
    fn stat(&self, ino: Ino) -> Result<Stat> {
        let kind = if ino.id < 1_000_000 { FileKind::Dir } else { FileKind::File };
        Ok(Stat { ino, kind, mode: 0o600, uid: 0, gid: 0, nlink: 1, size: 0, alloc: 0, atime: Time::default(), mtime: Time::default(), ctime: Time::default(), crtime: Time::default() })
    }
    fn read_dir(&self, dir: Ino, start: u64, out: &mut dyn FnMut(u64, DirEntry) -> bool) -> Result<()> {
        assert_ne!(dir, ROOT, "always asked for as it is");
        for n in start..self.count {
            if !out(n + 1, DirEntry { name: self.name(n), ino: Ino { tree: 5, id: 1_000_000 + n }, kind: FileKind::File }) {
                break;
            }
        }
        Ok(())
    }
    fn read(&self, _: Ino, _: u64, _: &mut [u8]) -> Result<usize> {
        no()
    }
    fn read_link(&self, _: Ino) -> Result<Vec<u8>> {
        no()
    }
    fn list_xattrs(&self, _: Ino) -> Result<Vec<Vec<u8>>> {
        no()
    }
    fn get_xattr(&self, _: Ino, _: &[u8]) -> Result<Vec<u8>> {
        no()
    }
    fn create(&self, _: Ino, _: &[u8], _: NewNode, _: Owner) -> Result<Ino> {
        no()
    }
    fn link(&self, _: Ino, _: Ino, _: &[u8]) -> Result<()> {
        no()
    }
    fn unlink(&self, _: Ino, _: &[u8]) -> Result<()> {
        no()
    }
    fn rmdir(&self, _: Ino, _: &[u8]) -> Result<()> {
        no()
    }
    fn rename(&self, _: Ino, _: &[u8], _: Ino, _: &[u8], _: bool) -> Result<()> {
        no()
    }
    fn write(&self, _: Ino, _: u64, _: &[u8]) -> Result<usize> {
        no()
    }
    fn set_attr(&self, _: Ino, _: &SetAttr) -> Result<Stat> {
        no()
    }
    fn sync(&self) -> Result<()> {
        Ok(())
    }
    fn unmount(&self) -> Result<()> {
        Ok(())
    }
}

fn found(s: &Session, path: &str) -> bool {
    let args = OpenArgs { rights: READ_DATA, attributes: 0, share: 7, disposition: OPEN, flags: 0 };
    match s.direct().open(&path.encode_utf16().collect::<Vec<_>>(), args) {
        Ok(f) => s.direct().close(f.handle).is_ok(),
        Err(e) => {
            assert_eq!(e, Status::Missing);
            false
        }
    }
}

/// Eight drives with folders of every size, and names from short to the longest there are.
#[test]
fn names_take_no_more_memory_than_a_person_may_use() {
    for length in [11, 255] {
        let room = Room { names: Budget::new(64 << 20), paths: Budget::new(1 << 20) };
        let (before, since) = (NOW.load(Relaxed), std::time::Instant::now());
        MOST.store(before, Relaxed);
        let mut sessions = vec![];
        for drive in 0..8 {
            let count = [1_000, 40_000, 150_000][drive % 3];
            let fs: Arc<dyn Filesystem> = Arc::new(Endless { count, length });
            let mut s = Session::new(fs, NonZeroU64::MIN, false);
            s.draw_from(&room);
            for folder in 0..2 {
                // In another case, which takes a look at every name.
                let name = |n: u64| format!(r"f{folder}\file{n:07}{}", "X".repeat(length - 11));
                assert!(found(&s, &name(count - 1)) && found(&s, &name(0)) && !found(&s, &name(count)));
            }
            sessions.push(s);
        }
        let (most, left) = (MOST.load(Relaxed) - before, room.names.left());
        println!("names of {length}, {:.1} s: at most {:.1} MiB, {:.1} of 64 MiB counted", since.elapsed().as_secs_f32(), most as f64 / 1048576., 64. - left as f64 / 1048576.);
        assert!(most < 66 << 20, "{most}");
        assert!(left < 40 << 20, "it does keep some");
        drop(sessions);
        assert_eq!(room.names.left(), 64 << 20);
        assert_eq!(room.paths.left(), 1 << 20);
    }
}

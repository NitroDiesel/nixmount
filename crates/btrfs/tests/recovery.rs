use btrfs::Btrfs;
use fscore::*;
use std::io::Read;
use std::sync::{
    atomic::{AtomicI64, Ordering::SeqCst},
    Arc,
};
const O: Owner = Owner {
    mode: 0o644,
    uid: 0,
    gid: 0,
};
fn img() -> Vec<u8> {
    let mut v = vec![];
    flate2::read::GzDecoder::new(
        std::fs::File::open("../../tests/fixtures/btrfs-default.img.gz").unwrap(),
    )
    .read_to_end(&mut v)
    .unwrap();
    v
}
struct FaultDisk {
    m: MemDev,
    fail: AtomicI64,
}
fn dev(v: Vec<u8>) -> Arc<FaultDisk> {
    Arc::new(FaultDisk {
        m: MemDev::new(v),
        fail: AtomicI64::new(i64::MIN),
    })
}
impl BlockDev for FaultDisk {
    fn read_at(&self, o: u64, b: &mut [u8]) -> Result<()> {
        if self.fail.load(SeqCst) > i64::MIN {
            let f = self.fail.fetch_sub(1, SeqCst);
            if f == 0 || f == -1 {
                return Err(FsError::Corrupt("injected".into()));
            }
        }
        self.m.read_at(o, b)
    }
    fn write_at(&self, o: u64, d: &[u8]) -> Result<()> {
        self.m.write_at(o, d)
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn len(&self) -> u64 {
        self.m.len()
    }
}
fn open(d: &Arc<FaultDisk>, w: bool) -> Result<Btrfs> {
    Btrfs::open(
        vec![d.clone() as Arc<dyn BlockDev>],
        MountOpts {
            write: w,
            cache_bytes: 0,
        },
    )
}
#[test]
fn scrub_commits_dirty_roots_before_checking() {
    let d = dev(img());
    let fs = open(&d, true).unwrap();
    for i in 0..200 {
        fs.create_subvolume(fs.root(), format!("s{i}").as_bytes())
            .unwrap();
    }
    let a = fs.scrub(&mut |_, _| {}).unwrap();
    fs.sync().unwrap();
    let b = fs.scrub(&mut |_, _| {}).unwrap();
    println!(
        "uncommitted: {} {:?}\nafter sync: {}",
        a.errors.len(),
        a.errors.first(),
        b.errors.len()
    );
    assert!(
        a.errors.is_empty() && b.errors.is_empty(),
        "spurious errors on a healthy fixture"
    );
}
#[test]
fn interrupted_chunk_creation_is_recoverable() {
    // Fail each read in turn, until the writes finish without reaching the fault.
    let (mut failures, mut stopped) = (0, 0);
    for k in 0i64.. {
        let d = dev(img());
        let fs = open(&d, true).unwrap();
        let f = fs.create(fs.root(), b"big", NewNode::File, O).unwrap();
        fs.unmount().unwrap();
        drop(fs);
        let buf = vec![1u8; 1 << 20];
        let mut at = 0;
        let fs = open(&d, true).unwrap();
        d.fail.store(k, SeqCst);
        let mut e = None;
        for _ in 0..8 {
            match fs.write(f, at, &buf) {
                Ok(n) => at += n as u64,
                Err(x) => {
                    e = Some(x);
                    break;
                }
            }
        }
        let reached = d.fail.load(SeqCst) < 0;
        d.fail.store(i64::MIN, SeqCst);
        assert_eq!(e.is_some(), reached);
        // Failing before anything changed is harmless. Past that, writing must stop.
        let read_only = fs.info().read_only;
        assert!(reached || !read_only);
        assert_eq!(fs.unmount().is_err(), read_only);
        drop(fs);
        failures += reached as u32;
        stopped += read_only as u32;
        let fs = open(&d, true).unwrap();
        let mut at = fs.stat(f).unwrap().size;
        for _ in 0..8 {
            let n = fs.write(f, at, &buf).unwrap();
            assert_eq!(n, buf.len());
            at += n as u64;
        }
        fs.sync().unwrap();
        assert!(!fs.info().read_only);
        assert_eq!(fs.scrub(&mut |_, _| {}).unwrap().error_count, 0);
        if !reached {
            break;
        }
    }
    assert!(failures > 2 && stopped > 0, "{failures} failures, {stopped} stopped writing");
    println!("{failures} failures, {stopped} stopped writing");
}
#[test]
fn failed_replacement_leaves_both_names_and_link_counts_intact() {
    let d = dev(img());
    let fs = open(&d, true).unwrap();
    let r = fs.root();
    let dir = fs.create(r, b"d", NewNode::Dir, O).unwrap();
    let i = fs.create(r, b"precious", NewNode::File, O).unwrap();
    fs.write(i, 0, b"data").unwrap();
    let mut n = 0;
    loop {
        let nm = format!("{:0>240}", n);
        match fs.link(i, dir, nm.as_bytes()) {
            Ok(()) => n += 1,
            Err(e) => {
                println!("{n} links then {e:?}");
                break;
            }
        }
    }
    let dst = fs.create(dir, &[b'z'; 240], NewNode::File, O).unwrap();
    fs.write(dst, 0, b"original destination").unwrap();
    fs.sync().unwrap();
    let e = fs.rename(r, b"precious", dir, &[b'z'; 240], true);
    assert!(matches!(e, Err(FsError::TooManyLinks)));
    fs.unmount().unwrap();
    drop(fs);
    let fs = open(&d, false).unwrap();
    assert_eq!(fs.lookup(r, b"precious").unwrap(), i);
    assert_eq!(fs.lookup(dir, &[b'z'; 240]).unwrap(), dst);
    assert_eq!(fs.stat(i).unwrap().nlink, n + 1);
    for (ino, bytes) in [
        (i, b"data".as_slice()),
        (dst, b"original destination".as_slice()),
    ] {
        let mut buf = vec![0; bytes.len()];
        assert_eq!(fs.read(ino, 0, &mut buf).unwrap(), bytes.len());
        assert_eq!(buf, bytes);
    }
}

#[test]
fn space_freed_by_unlink_is_reused_without_manual_sync() {
    let d = dev(img());
    let fs = open(&d, true).unwrap();
    let f = fs.create(fs.root(), b"ballast", NewNode::File, O).unwrap();
    let b = vec![1u8; 1 << 20];
    let mut at = 0;
    loop {
        match fs.write(f, at, &b) {
            Ok(n) if n > 0 => at += n as u64,
            Err(FsError::NoSpace) => break,
            result => panic!("expected a full volume, got {result:?}"),
        }
    }
    fs.sync().unwrap();
    println!("filled {} MB", at >> 20);
    fs.unlink(fs.root(), b"ballast").unwrap();
    let g = fs.create(fs.root(), b"new", NewNode::File, O).unwrap();
    assert_eq!(fs.write(g, 0, &b).unwrap(), b.len());
    fs.sync().unwrap();
}

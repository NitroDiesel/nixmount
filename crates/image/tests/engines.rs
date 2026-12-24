use fscore::*;
use std::{
    io::Read,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
};
struct Dev {
    mem: MemDev,
    fail: AtomicBool,
}
impl BlockDev for Dev {
    fn len(&self) -> u64 {
        self.mem.len()
    }
    fn read_at(&self, o: u64, b: &mut [u8]) -> Result<()> {
        self.mem.read_at(o, b)
    }
    fn write_at(&self, o: u64, b: &[u8]) -> Result<()> {
        self.mem.write_at(o, b)
    }
    fn flush(&self) -> Result<()> {
        if self.fail.load(SeqCst) {
            return Err(FsError::Io(std::io::Error::other("test flush failure")));
        }
        Ok(())
    }
}
fn image(kind: &str) -> Arc<Dev> {
    let mut v = vec![];
    flate2::read::GzDecoder::new(
        std::fs::File::open(format!("../../tests/fixtures/{kind}-default.img.gz")).unwrap(),
    )
    .read_to_end(&mut v)
    .unwrap();
    Arc::new(Dev {
        mem: MemDev::new(v),
        fail: AtomicBool::new(false),
    })
}
fn open(kind: &str, d: Arc<Dev>, write: bool) -> Box<dyn Filesystem> {
    let opts = MountOpts {
        write,
        cache_bytes: 0,
    };
    if kind == "ext4" {
        Box::new(ext4::Ext4::open(d, opts).unwrap())
    } else {
        Box::new(btrfs::Btrfs::open(vec![d], opts).unwrap())
    }
}
fn create(f: &dyn Filesystem) {
    let ino = f
        .create(
            f.root(),
            b"review",
            NewNode::File,
            Owner {
                uid: 0,
                gid: 0,
                mode: 0o644,
            },
        )
        .unwrap();
    f.write(ino, 0, &[42; 32768]).unwrap();
}
#[test]
fn failed_flush_survives_sync_and_detach() {
    for k in ["ext4", "btrfs"] {
        let d = image(k);
        let f = open(k, d.clone(), true);
        create(&*f);
        d.fail.store(true, SeqCst);
        assert!(f.sync().is_err());
        d.fail.store(false, SeqCst);
        assert!(f.info().read_only);
        assert!(f.sync().is_err());
        assert!(f.unmount().is_err());
        drop(f);
        let ro = open(k, d, false);
        assert!(matches!(
            ro.lookup(ro.root(), b"review"),
            Err(FsError::NotFound)
        ));
        ro.unmount().unwrap();
    }
}

#[test]
fn clean_sync_and_stat_do_not_wait_for_verification() {
    use std::{sync::mpsc, thread, time::Duration};
    for kind in ["btrfs", "ext4"] {
        for write in [false, true] {
            let f: Arc<dyn Filesystem> = open(kind, image(kind), write).into();
            let (tx, rx) = mpsc::channel();
            let (resume, wait) = mpsc::channel();
            let a = f.clone();
            let scrub = thread::spawn(move || {
                let mut pause = true;
                a.scrub(&mut |_, _| {
                    if pause {
                        pause = false;
                        tx.send(()).unwrap();
                        wait.recv_timeout(Duration::from_secs(10)).unwrap();
                    }
                })
                .unwrap()
            });
            rx.recv_timeout(Duration::from_secs(10)).unwrap();
            let (done, check) = mpsc::channel();
            let io = thread::spawn(move || {
                f.sync().unwrap();
                f.stat(f.root()).unwrap();
                done.send(()).unwrap();
            });
            let result = check.recv_timeout(Duration::from_secs(3));
            resume.send(()).unwrap();
            assert_eq!(scrub.join().unwrap().error_count, 0);
            io.join().unwrap();
            result.unwrap();
        }
    }
}

#[test]
fn failed_partial_truncate_preserves_committed_bytes() {
    let d = image("ext4");
    let f = open("ext4", d.clone(), true);
    create(&*f);
    f.sync().unwrap();
    let ino = f.lookup(f.root(), b"review").unwrap();
    let resize = |f: &dyn Filesystem, size| {
        f.set_attr(
            ino,
            &SetAttr {
                size: Some(size),
                ..Default::default()
            },
        )
    };
    d.fail.store(true, SeqCst);
    assert!(resize(&*f, 7).is_err());
    drop(f);
    d.fail.store(false, SeqCst);
    let f = open("ext4", d.clone(), true);
    let mut buf = vec![0; 32768];
    assert_eq!(f.read(ino, 0, &mut buf).unwrap(), buf.len());
    assert!(buf.iter().all(|b| *b == 42));
    resize(&*f, 7).unwrap();
    resize(&*f, 4096).unwrap();
    f.write(ino, 0, b"changed").unwrap();
    resize(&*f, 5).unwrap();
    resize(&*f, 4096).unwrap();
    f.unmount().unwrap();
    drop(f);
    let f = open("ext4", d, false);
    assert_eq!(f.read(ino, 0, &mut buf).unwrap(), 4096);
    assert_eq!(&buf[..5], b"chang");
    assert!(buf[5..4096].iter().all(|b| *b == 0));
}
struct NoPublish(Arc<Dev>);
impl BlockDev for NoPublish {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn read_at(&self, o: u64, b: &mut [u8]) -> Result<()> {
        self.0.read_at(o, b)
    }
    fn write_at(&self, o: u64, b: &[u8]) -> Result<()> {
        if [65536, 67108864, 274877906944].contains(&o) {
            return Err(FsError::Io(std::io::Error::other(
                "test superblock write failure",
            )));
        }
        self.0.write_at(o, b)
    }
    fn flush(&self) -> Result<()> {
        self.0.flush()
    }
}
#[test]
fn failed_publication_restores_committed_roots() {
    let d = image("btrfs");
    let f = btrfs::Btrfs::open(
        vec![Arc::new(NoPublish(d.clone()))],
        MountOpts {
            write: true,
            cache_bytes: 0,
        },
    )
    .unwrap();
    create(&f);
    assert!(f.sync().is_err());
    assert!(matches!(
        f.lookup(f.root(), b"review"),
        Err(FsError::NotFound)
    ));
    drop(f);
    let r = open("btrfs", d, false);
    assert!(matches!(
        r.lookup(r.root(), b"review"),
        Err(FsError::NotFound)
    ));
}

// A contending write should cancel verification at a safe checkpoint. On the
// small fixtures the first progress notification must precede the first scan.
#[test]
fn verification_yields_to_a_writer() {
    use std::{sync::mpsc, thread, time::Duration};
    for kind in ["btrfs", "ext4"] {
        let f: Arc<dyn Filesystem> = open(kind, image(kind), true).into();
        let (tx, rx) = mpsc::channel();
        let worker = f.clone();
        let writer = thread::spawn(move || {
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
            create(&*worker);
        });
        let mut start = Some(tx);
        let result = f.scrub(&mut |done, _| {
            if let Some(tx) = start.take() {
                assert_eq!(done, 0);
                tx.send(()).unwrap();
                thread::sleep(Duration::from_millis(100));
            }
        });
        writer.join().unwrap();
        assert!(matches!(result, Err(FsError::Invalid(_))));
        assert_eq!(f.scrub(&mut |_, _| {}).unwrap().error_count, 0);
        f.unmount().unwrap();
    }
}

// It would keep the volume, and an encrypted one's key, long after the unmount.
#[test]
fn verification_does_not_begin_after_the_unmount() {
    for kind in ["btrfs", "ext4"] {
        for write in [false, true] {
            let f = open(kind, image(kind), write);
            f.unmount().unwrap();
            let mut begun = false;
            assert!(f.scrub(&mut |_, _| begun = true).is_err() && !begun, "{kind}");
        }
    }
}

#[test]
fn failure_to_mark_ext4_clean_is_sticky() {
    let d = image("ext4");
    let f = open("ext4", d.clone(), true);
    d.fail.store(true, SeqCst);
    assert!(f.unmount().is_err());
    d.fail.store(false, SeqCst);
    assert!(f.info().read_only);
    assert!(f.sync().is_err());
    assert!(f.unmount().is_err());
}

#[test]
fn reserved_device_names_are_escaped() {
    for name in ["NUL", "aux .log", "CoM\u{b9}", "LPT\u{b2}.txt", "CONOUT$"] {
        assert_ne!(
            nixmount_image::host_component(name.as_bytes()).as_deref(),
            Some(name)
        );
    }
}

#[test]
fn sparse_overwrite_across_four_gib_preserves_snapshot_and_neighbors() -> Result<()> {
    const CUT: u64 = 4 << 30;
    const END: u64 = 50 << 30;
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let reopen = |w| open(kind, dev.clone(), w);
        let fs = reopen(true);
        create(&*fs);
        let file = fs.lookup(fs.root(), b"review")?;
        let original: Vec<_> = (0..32768).map(|i| (i % 239) as u8).collect();
        let base = CUT - 16384;
        assert_eq!(fs.write(file, base, &original)?, original.len());
        assert_eq!(fs.write(file, END - 4, b"tail")?, 4);
        fs.sync()?;
        if kind == "btrfs" {
            fs.snapshot(fs.root(), fs.root(), b"locked", true)?;
        }
        fs.unmount()?;
        drop(fs);

        let fs = reopen(true);
        let file = fs.lookup(fs.root(), b"review")?;
        let mut expected = original.clone();
        let patch = [0xbd; 8195];
        expected[12287..12287 + patch.len()].copy_from_slice(&patch);
        assert_eq!(fs.write(file, CUT - 4097, &patch)?, patch.len());
        fs.unmount()?;
        drop(fs);

        let fs = reopen(true);
        let file = fs.lookup(fs.root(), b"review")?;
        let mut data = vec![0; 32768];
        assert_eq!(fs.read(file, base, &mut data)?, data.len());
        assert_eq!(data, expected);
        assert_eq!(fs.stat(file)?.size, END);
        assert_eq!(fs.read(file, 0, &mut data)?, data.len());
        assert_eq!(data, [42; 32768]);
        assert_eq!(fs.read(file, END - 8, &mut data)?, 8);
        assert_eq!(&data[..8], b"\0\0\0\0tail");
        for size in [CUT - 19, END] {
            fs.set_attr(
                file,
                &SetAttr {
                    size: Some(size),
                    ..Default::default()
                },
            )?;
        }
        fs.unmount()?;
        drop(fs);

        let fs = reopen(true);
        let file = fs.lookup(fs.root(), b"review")?;
        expected[16384 - 19..].fill(0);
        assert_eq!(fs.read(file, base, &mut data)?, data.len());
        assert_eq!(data, expected);
        assert_eq!(fs.read(file, END - 8, &mut data)?, 8);
        assert_eq!(&data[..8], &[0; 8]);
        fs.unlink(fs.root(), b"review")?;
        fs.unmount()?;
        drop(fs);

        let fs = reopen(false);
        assert!(matches!(
            fs.lookup(fs.root(), b"review"),
            Err(FsError::NotFound)
        ));
        if kind == "btrfs" {
            let frozen = fs.lookup(fs.root(), b"locked")?;
            let prior = fs.lookup(frozen, b"review")?;
            assert_eq!(fs.stat(prior)?.size, END);
            assert_eq!(fs.read(prior, base, &mut data)?, data.len());
            assert_eq!(data, original);
            assert_eq!(fs.read(prior, END - 4, &mut data)?, 4);
            assert_eq!(&data[..4], b"tail");
        }
        assert_eq!(fs.scrub(&mut |_, _| {})?.error_count, 0);
        fs.unmount()?;
    }
    Ok(())
}

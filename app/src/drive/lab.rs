//! What becomes of a drive when something goes wrong inside it. Runs by hand in the lab VM, with
//! the lab driver started: `nixmount-<hash>.exe --ignored --test-threads=1 drive::lab`.
use super::*;
use fscore::*;
use nixmount_drive::host::targets;
use std::io::Read;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

/// An engine that crashes when it is told to.
struct Faulty {
    fs: Arc<dyn Filesystem>,
    sync: AtomicBool,
    stat: AtomicBool,
    crashes: AtomicUsize,
}

impl Faulty {
    fn trip(&self, fault: &AtomicBool) {
        if fault.load(Ordering::Acquire) {
            self.crashes.fetch_add(1, Ordering::AcqRel);
            panic!("injected");
        }
    }
}

impl Filesystem for Faulty {
    fn info(&self) -> VolumeInfo { self.fs.info() }
    fn root(&self) -> Ino { self.fs.root() }
    fn lookup(&self, dir: Ino, name: &[u8]) -> Result<Ino> { self.fs.lookup(dir, name) }
    fn stat(&self, ino: Ino) -> Result<Stat> {
        self.trip(&self.stat);
        self.fs.stat(ino)
    }
    fn read_dir(&self, dir: Ino, start: u64, out: &mut dyn FnMut(u64, DirEntry) -> bool) -> Result<()> { self.fs.read_dir(dir, start, out) }
    fn read(&self, ino: Ino, off: u64, buf: &mut [u8]) -> Result<usize> { self.fs.read(ino, off, buf) }
    fn read_link(&self, ino: Ino) -> Result<Vec<u8>> { self.fs.read_link(ino) }
    fn list_xattrs(&self, ino: Ino) -> Result<Vec<Vec<u8>>> { self.fs.list_xattrs(ino) }
    fn get_xattr(&self, ino: Ino, name: &[u8]) -> Result<Vec<u8>> { self.fs.get_xattr(ino, name) }
    fn create(&self, dir: Ino, name: &[u8], node: NewNode, owner: Owner) -> Result<Ino> { self.fs.create(dir, name, node, owner) }
    fn link(&self, ino: Ino, dir: Ino, name: &[u8]) -> Result<()> { self.fs.link(ino, dir, name) }
    fn unlink(&self, dir: Ino, name: &[u8]) -> Result<()> { self.fs.unlink(dir, name) }
    fn rmdir(&self, dir: Ino, name: &[u8]) -> Result<()> { self.fs.rmdir(dir, name) }
    fn rename(&self, from: Ino, name: &[u8], to: Ino, new_name: &[u8], replace: bool) -> Result<()> { self.fs.rename(from, name, to, new_name, replace) }
    fn write(&self, ino: Ino, off: u64, data: &[u8]) -> Result<usize> { self.fs.write(ino, off, data) }
    fn write_full(&self, ino: Ino, off: u64, data: &[u8]) -> Result<()> { self.fs.write_full(ino, off, data) }
    fn set_attr(&self, ino: Ino, attr: &SetAttr) -> Result<Stat> { self.fs.set_attr(ino, attr) }
    fn sync(&self) -> Result<()> {
        self.trip(&self.sync);
        self.fs.sync()
    }
    fn unmount(&self) -> Result<()> { self.fs.unmount() }
}

fn engine() -> Arc<Faulty> {
    let mut image = vec![];
    let packed = include_bytes!("../../../tests/fixtures/ext4-default.img.gz");
    flate2::read::GzDecoder::new(&packed[..]).read_to_end(&mut image).unwrap();
    let opts = MountOpts { write: true, cache_bytes: 0 };
    let fs = Arc::new(ext4::Ext4::open(Arc::new(MemDev::new(image)), opts).unwrap());
    Arc::new(Faulty { fs, sync: AtomicBool::default(), stat: AtomicBool::default(), crashes: AtomicUsize::default() })
}

const LETTER: char = 'S';

fn mapped() -> bool {
    !targets(&format!("{LETTER}:")).unwrap().is_empty()
}

/// Starts a drive and gives what `on_loss` counts up.
fn start(fs: Arc<Faulty>, flag: &Arc<AtomicBool>) -> (std::result::Result<Drive, String>, Arc<AtomicUsize>) {
    let losses = Arc::new(AtomicUsize::new(0));
    let count = losses.clone();
    let claim = Claim::take(flag).expect("the last drive still has the driver");
    ready().unwrap();
    let on_loss = move || {
        count.fetch_add(1, Ordering::AcqRel);
    };
    (Drive::start(claim, fs, LETTER, Grant::Administrators, Arc::default(), Arc::new(|| FAILED.into()), on_loss), losses)
}

fn until(what: &str, limit: u64, f: impl Fn() -> bool) {
    let began = Instant::now();
    while !f() {
        assert!(began.elapsed() < Duration::from_secs(limit), "waited in vain until {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
    println!("{what} after {} ms", began.elapsed().as_millis());
}

/// A drive that works, to show that nothing of the last one is left.
fn healthy(flag: &Arc<AtomicBool>) {
    let (drive, losses) = start(engine(), flag);
    let drive = drive.unwrap();
    let file = format!("{LETTER}:\\healthy.txt");
    for i in 0..20 {
        assert!(mapped(), "its letter went away");
        std::fs::write(&file, i.to_string()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(drive.lost().is_none() && losses.load(Ordering::Acquire) == 0);
    assert!(release(&drive.control(), Duration::from_secs(10)).unwrap());
    drive.finish(Duration::from_secs(30)).unwrap();
    until("the driver was free again", 10, || !flag.load(Ordering::Acquire));
    assert!(!mapped());
}

#[test]
#[ignore = "needs the lab driver, in the lab VM only"]
fn a_commit_that_crashes_takes_its_drive_down() {
    let flag = Arc::<AtomicBool>::default();
    let fs = engine();
    let (drive, losses) = start(fs.clone(), &flag);
    let drive = drive.unwrap();
    // Only a commit crashes, and there is one because something was written.
    fs.sync.store(true, Ordering::Release);
    std::fs::write(format!("{LETTER}:\\a.txt"), "a").unwrap();
    until("the drive was given up", 30, || drive.lost().is_some());
    until("its letter was gone", 10, || !mapped());
    until("its owner could hear of it", 10, || losses.load(Ordering::Acquire) == 1);
    until("the driver was free again", 30, || !flag.load(Ordering::Acquire));
    assert!(fs.crashes.load(Ordering::Acquire) > 0);
    assert_eq!(drive.finish(Duration::from_secs(5)), Err(FAILED.into()));
    healthy(&flag);
}

/// Windows looks at a drive while it gets its letter, and that is when this one crashes.
#[test]
#[ignore = "needs the lab driver, in the lab VM only"]
fn a_drive_lost_while_it_starts_leaves_the_next_one_alone() {
    let flag = Arc::<AtomicBool>::default();
    let mut lost = 0;
    for _ in 0..10 {
        let fs = engine();
        fs.stat.store(true, Ordering::Release);
        let watch = flag.clone();
        let early = Arc::new(AtomicUsize::new(0));
        let seen = early.clone();
        let going = &AtomicBool::new(true);
        let (drive, _) = std::thread::scope(|s| {
            s.spawn(move || {
                // Once the driver is free, no letter may turn up any more.
                until("the drive had the driver", 30, || watch.load(Ordering::Acquire) || !going.load(Ordering::Acquire));
                while going.load(Ordering::Acquire) {
                    if !watch.load(Ordering::Acquire) && mapped() {
                        seen.fetch_add(1, Ordering::AcqRel);
                    }
                }
            });
            let out = start(fs.clone(), &flag);
            // A look at it, in case Windows hasn't had one yet.
            let _ = std::fs::read_dir(format!("{LETTER}:\\"));
            until("the driver was free again", 60, || !flag.load(Ordering::Acquire));
            std::thread::sleep(Duration::from_millis(200));
            going.store(false, Ordering::Release);
            out
        });
        assert!(fs.crashes.load(Ordering::Acquire) > 0, "nothing crashed");
        assert_eq!(early.load(Ordering::Acquire), 0, "the letter was there after the drive had gone");
        lost += usize::from(drive.map_or(true, |d| d.lost().is_some()));
        healthy(&flag);
    }
    assert_eq!(lost, 10);
}

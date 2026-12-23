//! Notices when somebody else has written to a disk that is in use here.
//!
//! No other program in this Windows can write to a partition that is locked. But Windows can sleep
//! or hibernate, which "Shut down" also does on many PCs, while Linux starts from the same disk or
//! a USB drive visits another PC. And a virtual machine that was given the whole disk doesn't ask.
//! An engine that carried on with what it remembers would destroy the volume then. Every program
//! that writes to a volume changes its superblock, so that is what is compared.
use fscore::part::{probe, FsKind};
use fscore::{BlockDev, FsError, Result};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

pub const CHANGED: &str = "Something else wrote to the disk while it was mounted here, such as Linux while Windows was asleep. \
    NixMount wrote nothing after that. Changes that weren't saved before are lost";

/// The clocks differ by this much at most without the PC having slept between two looks at them.
const JITTER: u64 = 200;
/// How old a comparison may get before the next write, in milliseconds.
const OFTEN: u64 = 1000;
/// How long writing waits for the PC to fall asleep, in milliseconds. Windows' SMB client
/// gives up on an answer after 60 seconds.
const HOLD: u64 = 10_000;

/// Milliseconds that this PC has been awake since Windows started.
fn awake() -> u64 {
    let mut t = 0;
    // SAFETY: a valid out-pointer.
    unsafe { QueryUnbiasedInterruptTime(&mut t) };
    t / 10_000
}

/// Milliseconds that it has slept since then.
fn asleep() -> u64 {
    let awake = awake();
    // SAFETY: no arguments.
    unsafe { GetTickCount64() }.saturating_sub(awake)
}

/// Held for each write, so that [`hold`] can wait until none is under way.
static WRITING: RwLock<()> = RwLock::new(());
/// Until when writing waits, in time awake. Zero means that it doesn't.
static HELD: AtomicU64 = AtomicU64::new(0);

/// Stops writing to disks because this PC is about to sleep: a write that was already on its way
/// would reach the disk after waking up, before anybody could look at it. Writing goes on as soon
/// as it has slept, or in a while if it doesn't.
pub fn hold() {
    HELD.store(awake() + HOLD, Ordering::Release);
    drop(WRITING.write());
}

/// Lets writing go on.
pub fn release() {
    HELD.store(0, Ordering::Release);
}

/// A partition whose superblock is compared before each change to it, before any other write if
/// that was a while ago, and before anything else after this PC has slept. Once it isn't what this
/// wrote or read last, everything fails.
pub struct Watched {
    dev: Arc<dyn BlockDev>,
    at: u64,
    /// The superblock as it has to be on the disk. None if there is none to go by.
    known: Mutex<Option<Vec<u8>>>,
    /// When it was last compared, in time awake.
    compared: AtomicU64,
    /// How long the PC had slept when the superblock was last compared.
    slept: AtomicU64,
    changed: AtomicBool,
    asleep: fn() -> u64,
}

impl Watched {
    pub fn new(dev: Arc<dyn BlockDev>) -> Result<Watched> {
        Watched::by_clock(dev, asleep)
    }

    fn by_clock(dev: Arc<dyn BlockDev>, asleep: fn() -> u64) -> Result<Watched> {
        let slept = AtomicU64::new(asleep());
        let place = match probe(dev.as_ref()) {
            FsKind::Ext(_) => Some((1024, 1024)),
            FsKind::Btrfs => Some((0x1_0000, 4096)),
            _ => None,
        };
        let (at, known) = match place {
            Some((at, n)) => {
                let mut b = vec![0; n];
                dev.read_at(at, &mut b)?;
                (at, Some(b))
            }
            None => (0, None),
        };
        let (compared, changed) = (AtomicU64::new(awake()), AtomicBool::new(false));
        Ok(Watched { dev, at, known: Mutex::new(known), compared, slept, changed, asleep })
    }

    /// Whether somebody else has written here.
    pub fn changed(&self) -> bool {
        self.changed.load(Ordering::Acquire)
    }

    fn known(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn compare(&self, known: &Option<Vec<u8>>) -> Result<()> {
        self.compared.store(awake(), Ordering::Release);
        if let Some(want) = known {
            let mut got = vec![0; want.len()];
            self.dev.read_at(self.at, &mut got)?;
            if got != *want {
                self.changed.store(true, Ordering::Release);
            }
        }
        self.verdict()
    }

    fn verdict(&self) -> Result<()> {
        if self.changed() { Err(FsError::Unsupported(CHANGED.into())) } else { Ok(()) }
    }

    /// Compares if the PC has slept since the last time.
    fn look(&self) -> Result<()> {
        self.verdict()?;
        if self.has_slept() {
            let known = self.known();
            let now = (self.asleep)();
            self.compare(&known)?;
            self.slept.store(now, Ordering::Release);
        }
        Ok(())
    }

    fn has_slept(&self) -> bool {
        (self.asleep)().abs_diff(self.slept.load(Ordering::Acquire)) > JITTER
    }

    /// Runs `f` while the PC isn't about to sleep.
    fn writing<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        loop {
            let guard = WRITING.read().unwrap_or_else(|e| e.into_inner());
            if awake() >= HELD.load(Ordering::Acquire) || self.has_slept() {
                self.look()?;
                return f();
            }
            drop(guard);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl BlockDev for Watched {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.look()?;
        self.dev.read_at(off, buf)
    }

    fn write_at(&self, off: u64, data: &[u8]) -> Result<()> {
        self.writing(|| {
            let mut known = self.known();
            let end = off.saturating_add(data.len() as u64);
            let last = self.at + known.as_ref().map_or(0, |b| b.len() as u64);
            let elsewhere = end <= self.at || off >= last;
            if !elsewhere || awake().saturating_sub(self.compared.load(Ordering::Acquire)) >= OFTEN {
                self.compare(&known)?;
            }
            if elsewhere {
                drop(known);
                return self.dev.write_at(off, data);
            }
            let written = self.dev.write_at(off, data);
            if written.is_err() {
                // It can be there or not, or half of it. Nothing is left to compare with.
                *known = None;
            } else if let Some(b) = &mut *known {
                let (from, to) = (off.max(self.at), end.min(last));
                b[(from - self.at) as usize..(to - self.at) as usize]
                    .copy_from_slice(&data[(from - off) as usize..(to - off) as usize]);
            }
            written
        })
    }

    fn flush(&self) -> Result<()> {
        if !self.writable() {
            return self.look();
        }
        self.writing(|| self.dev.flush())
    }

    fn len(&self) -> u64 {
        self.dev.len()
    }

    fn writable(&self) -> bool {
        self.dev.writable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fscore::{Filesystem, MemDev, MountOpts, NewNode, Owner};
    use std::io::Read;

    const OWNER: Owner = Owner { mode: 0o644, uid: 0, gid: 0 };
    const WRITE: MountOpts = MountOpts { write: true, cache_bytes: 0 };

    fn images() -> [Arc<MemDev>; 2] {
        [
            include_bytes!("../../../tests/fixtures/ext4-default.img.gz").as_slice(),
            include_bytes!("../../../tests/fixtures/btrfs-default.img.gz").as_slice(),
        ]
        .map(|gz| {
            let mut b = vec![];
            flate2::read::GzDecoder::new(gz).read_to_end(&mut b).unwrap();
            Arc::new(MemDev::new(b))
        })
    }

    fn open(dev: Arc<dyn BlockDev>) -> Arc<dyn Filesystem> {
        crate::volumes::open_devices(vec![dev], WRITE, None, None).unwrap().0
    }

    fn put(fs: &dyn Filesystem, name: &[u8]) -> Result<()> {
        let ino = fs.create(fs.root(), name, NewNode::File, OWNER)?;
        fs.write(ino, 0, name)?;
        fs.sync()
    }

    /// What this writes itself, however often, is never taken for somebody else's.
    #[test]
    fn its_own_changes_are_expected() {
        for image in images() {
            let watched = Arc::new(Watched::new(image.clone()).unwrap());
            let fs = open(watched.clone());
            for name in [b"one", b"two"] {
                put(&*fs, name).unwrap();
            }
            fs.unmount().unwrap();
            assert!(!watched.changed());
            let again = open(image);
            assert!(again.lookup(again.root(), b"two").is_ok() && again.info().ro_reasons.is_empty());
        }
    }

    /// As when Linux had the disk while Windows was hibernated: not one byte is written after it.
    #[test]
    fn nothing_is_written_after_somebody_else_wrote() {
        for image in images() {
            let watched = Arc::new(Watched::new(image.clone()).unwrap());
            let fs = open(watched.clone());
            put(&*fs, b"ours").unwrap();
            // The same engine on a copy, put in place of the disk.
            let theirs = {
                let copy = Arc::new(MemDev::new(image.snapshot()));
                let linux = open(copy.clone());
                put(&*linux, b"theirs").unwrap();
                linux.unmount().unwrap();
                copy.snapshot()
            };
            image.write_at(0, &theirs).unwrap();
            std::thread::sleep(Duration::from_millis(OFTEN + 50));
            assert!(put(&*fs, b"late").is_err());
            assert!(fs.sync().is_err() && watched.changed() && put(&*fs, b"later").is_err());
            let _ = fs.unmount();
            assert!(watched.read_at(0, &mut [0; 512]).is_err());
            assert!(image.snapshot() == theirs);
        }
    }

    /// After a sleep even a read looks first, and so does the write of a file's contents.
    #[test]
    fn a_disk_is_looked_at_again_after_a_sleep() {
        static SLEPT: AtomicU64 = AtomicU64::new(0);
        for image in images() {
            let clock = || SLEPT.load(Ordering::Relaxed);
            let watched = Watched::by_clock(image.clone(), clock).unwrap();
            let at = watched.at;
            let mut b = [0; 512];
            SLEPT.fetch_add(60_000, Ordering::Relaxed);
            watched.read_at(0, &mut b).unwrap();
            watched.write_at(0x20_0000, &b).unwrap();
            image.write_at(at + 0x30, &[0xEE; 8]).unwrap();
            // Without a sleep there is nothing to look for yet.
            watched.read_at(0, &mut b).unwrap();
            SLEPT.fetch_add(60_000, Ordering::Relaxed);
            let before = image.snapshot();
            assert!(watched.write_at(0x20_0000, &[1; 512]).is_err());
            assert!(watched.changed() && watched.read_at(0, &mut b).is_err() && watched.flush().is_err());
            assert!(image.snapshot() == before);
        }
    }

    #[test]
    fn the_clocks_agree_while_the_pc_is_awake() {
        let before = asleep();
        std::thread::sleep(Duration::from_millis(300));
        assert!(asleep().abs_diff(before) <= JITTER);
    }

    /// Writing waits while Windows gets ready to sleep, and reading doesn't.
    #[test]
    fn writing_waits_until_the_pc_has_slept() {
        let [image, _] = images();
        let watched = Watched::new(image.clone()).unwrap();
        hold();
        std::thread::scope(|scope| {
            let write = scope.spawn(|| watched.write_at(0x20_0000, &[7; 512]).unwrap());
            std::thread::sleep(Duration::from_millis(200));
            assert!(!write.is_finished());
            watched.read_at(0, &mut [0; 512]).unwrap();
            assert_ne!(image.snapshot()[0x20_0000..][..512], [7; 512]);
            release();
            write.join().unwrap();
        });
        assert_eq!(image.snapshot()[0x20_0000..][..512], [7; 512]);
    }
}

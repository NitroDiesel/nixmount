//! Work on an image that somebody else may be holding up, and how to end it.
//!
//! Whoever may open an image can also make opening it take forever, for example by not
//! answering when Windows asks them to let go of it. So the service waits for an image only as
//! long as it wants to, and can be told to stop.
use fscore::{BlockDev, FsError, Result};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

/// How long an image may take to open.
pub const OPEN_LIMIT: Duration = Duration::from_secs(10);
/// How long it may take to find out what is in one, for a list.
pub const LOOK_LIMIT: Duration = Duration::from_secs(30);

pub const CANCELLED: &str = "it was cancelled";
const LATE: &str = "another program is holding on to the image. Close it and try again";

/// One attempt to get at an image. [`Attempt::cancel`] ends it from another thread.
#[derive(Default)]
pub struct Attempt {
    cancelled: AtomicBool,
    /// The time for what is under way is over.
    late: AtomicBool,
    /// What was opened is in use now, so its reads and writes are no longer interrupted.
    settled: AtomicBool,
    lock: Mutex<()>,
    changed: Condvar,
}

/// This thread, for others to interrupt.
fn this_thread() -> std::io::Result<OwnedHandle> {
    let mut own = null_mut();
    // SAFETY: turns the pseudo handle into one that means this thread everywhere. It is owned.
    unsafe {
        let process = GetCurrentProcess();
        if DuplicateHandle(process, GetCurrentThread(), process, &mut own, 0, 0, DUPLICATE_SAME_ACCESS) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(own))
    }
}

/// Says that the work is over, also when it panics.
struct Over<'a>(&'a Attempt, &'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        let _guard = self.0.lock();
        self.1.store(true, Ordering::Release);
        self.0.changed.notify_all();
    }
}

impl Attempt {
    fn lock(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn cancel(&self) {
        let _guard = self.lock();
        self.cancelled.store(true, Ordering::Release);
        self.changed.notify_all();
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Runs `f` on this thread. Once `limit` has passed or somebody cancels, whatever `f` waits
    /// for in Windows fails, and so does everything it tries after that.
    pub fn run<T>(&self, limit: Option<Duration>, f: impl FnOnce() -> std::result::Result<T, String>) -> std::result::Result<T, String> {
        if self.cancelled() {
            return Err(CANCELLED.into());
        }
        let shortage = |e: std::io::Error| format!("Windows is short of something: {e}");
        let thread = this_thread().map_err(shortage)?;
        let over = AtomicBool::new(false);
        let deadline = limit.map(|l| Instant::now() + l);
        let result = std::thread::scope(|scope| {
            let watch = || {
                let mut guard = self.lock();
                while !over.load(Ordering::Acquire) {
                    let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
                    if self.cancelled() || left.is_some_and(|l| l.is_zero()) {
                        self.late.store(!self.cancelled(), Ordering::Release);
                        // Under the lock, so never once the work is over. And again and again:
                        // it only ends what is being waited for at this moment.
                        // SAFETY: a valid thread handle. If nothing is under way it does nothing.
                        unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
                    }
                    let nap = match left {
                        _ if self.cancelled() || self.late.load(Ordering::Acquire) => Some(Duration::from_millis(20)),
                        left => left,
                    };
                    guard = match nap {
                        Some(t) => self.changed.wait_timeout(guard, t).unwrap_or_else(|e| e.into_inner()).0,
                        None => self.changed.wait(guard).unwrap_or_else(|e| e.into_inner()),
                    };
                }
            };
            std::thread::Builder::new().spawn_scoped(scope, watch).map_err(shortage)?;
            let _over = Over(self, &over);
            f()
        });
        // It may have worked out at the last moment.
        let late = self.late.swap(false, Ordering::AcqRel);
        result.map_err(|e| match () {
            () if self.cancelled() => CANCELLED.into(),
            () if late => LATE.into(),
            () => e,
        })
    }

    /// From now on [`Attempt::cancel`] leaves the devices alone.
    pub fn settle(&self) {
        self.settled.store(true, Ordering::Release);
    }

    /// `dev`, which fails once this attempt is cancelled or out of time. Reads that Windows has
    /// the answer to right away would otherwise go on.
    pub fn guard(self: &Arc<Self>, dev: Arc<dyn BlockDev>) -> Arc<dyn BlockDev> {
        Arc::new(Guarded { dev, attempt: self.clone() })
    }
}

/// As [`Attempt::run`], for something nobody can cancel. `f` gets the attempt, to guard devices.
pub fn within<T>(limit: Duration, f: impl FnOnce(&Arc<Attempt>) -> std::result::Result<T, String>) -> std::result::Result<T, String> {
    let attempt = Arc::<Attempt>::default();
    attempt.run(Some(limit), || f(&attempt))
}

struct Guarded {
    dev: Arc<dyn BlockDev>,
    attempt: Arc<Attempt>,
}

impl Guarded {
    fn check(&self) -> Result<()> {
        if self.attempt.settled.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.attempt.cancelled() {
            return Err(FsError::Unsupported(CANCELLED.into()));
        }
        if self.attempt.late.load(Ordering::Acquire) {
            return Err(FsError::Unsupported("it took too long to read".into()));
        }
        Ok(())
    }
}

impl BlockDev for Guarded {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.check()?;
        self.dev.read_at(off, buf)
    }

    fn write_at(&self, off: u64, data: &[u8]) -> Result<()> {
        self.check()?;
        self.dev.write_at(off, data)
    }

    fn flush(&self) -> Result<()> {
        self.check()?;
        self.dev.flush()
    }

    fn len(&self) -> u64 {
        self.dev.len()
    }

    fn writable(&self) -> bool {
        self.dev.writable()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    use windows_sys::Win32::System::Ioctl::FSCTL_REQUEST_BATCH_OPLOCK;
    use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

    /// A file that everybody else waits for: Windows asks this handle to let go, and it never
    /// answers.
    pub struct Held(File, Box<OVERLAPPED>);

    impl Held {
        pub fn new(path: &Path) -> Held {
            let file = OpenOptions::new().read(true).share_mode(7).custom_flags(FILE_FLAG_OVERLAPPED).open(path).unwrap();
            let mut o = Box::new(OVERLAPPED::default());
            // SAFETY: the OVERLAPPED is on the heap and lives until the request has ended.
            let ok = unsafe {
                DeviceIoControl(file.as_raw_handle(), FSCTL_REQUEST_BATCH_OPLOCK, std::ptr::null(), 0, null_mut(), 0, null_mut(), &mut *o)
            };
            let e = std::io::Error::last_os_error().raw_os_error();
            assert!(ok == 0 && e == Some(ERROR_IO_PENDING as i32), "no oplock: {e:?}");
            Held(file, o)
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
            // SAFETY: waits until Windows no longer writes to the OVERLAPPED.
            unsafe {
                CancelIoEx(self.0.as_raw_handle(), &*self.1);
                GetOverlappedResult(self.0.as_raw_handle(), &*self.1, &mut 0, 1);
            }
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("nixmount-{name}-{}", std::process::id()));
        std::fs::write(&p, [0; 4096]).unwrap();
        p
    }

    fn open(p: &Path) -> std::result::Result<File, String> {
        File::open(p).map_err(|e| e.to_string())
    }

    #[test]
    fn a_file_nobody_lets_go_of_is_not_waited_for_forever() {
        let p = scratch("held");
        let held = Held::new(&p);
        let start = Instant::now();
        assert_eq!(within(Duration::from_millis(300), |_| open(&p)).unwrap_err(), LATE);
        assert!(start.elapsed() >= Duration::from_millis(300) && start.elapsed() < Duration::from_secs(5));
        drop(held);
        within(Duration::from_secs(5), |_| open(&p)).unwrap();
        std::fs::remove_file(&p).unwrap();
    }

    /// Windows has what is read here at once, so there is nothing to interrupt.
    #[test]
    fn work_without_waiting_ends_in_time_too() {
        let start = Instant::now();
        let r = within(Duration::from_millis(100), |attempt| -> std::result::Result<(), String> {
            let dev = attempt.guard(Arc::new(fscore::MemDev::new(vec![0; 4096])));
            while start.elapsed() < Duration::from_secs(20) {
                dev.read_at(0, &mut [0; 512]).map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        assert_eq!(r.unwrap_err(), LATE);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn somebody_else_can_end_the_wait() {
        let p = scratch("cancelled");
        let held = Held::new(&p);
        let attempt = Attempt::default();
        std::thread::scope(|s| {
            let waiting = s.spawn(|| attempt.run(None, || open(&p)));
            std::thread::sleep(Duration::from_millis(200));
            assert!(!waiting.is_finished());
            attempt.cancel();
            assert_eq!(waiting.join().unwrap().unwrap_err(), CANCELLED);
        });
        // And nothing new begins after that.
        assert_eq!(attempt.run(None, || Ok(())), Err(CANCELLED.into()));
        drop(held);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn a_device_fails_once_cancelled_until_it_is_in_use() {
        let attempt = Arc::<Attempt>::default();
        let dev = attempt.guard(Arc::new(fscore::MemDev::new(vec![0; 4096])));
        let read = || dev.read_at(0, &mut [0; 512]).is_ok();
        assert!(read());
        attempt.cancel();
        assert!(!read() && dev.write_at(0, &[1]).is_err() && dev.flush().is_err());
        attempt.settle();
        assert!(read() && dev.write_at(0, &[1]).is_ok());
    }
}

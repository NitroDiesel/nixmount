//! A drive letter served through the NixMount driver, which passes what programs do there to
//! this process. Unlike a projection it is a real drive, and can be written to. The driver
//! serves one at a time. It is started separately, and never by this program.
use crate::mounts::Stats;
use fscore::Filesystem;
use nixmount_drive::host::{self, Control, Device, Grant, Mapping, View};
use nixmount_drive::Refusal;
use nixmount_protocol::request::{Op, Request};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;

pub const MISSING: &str = "the NixMount driver isn't running, so there are no writable drives";
const ELSEWHERE: &str = "the NixMount driver is in use by another program";
/// Why a drive ended by itself, for whoever had it.
pub type Why = Arc<dyn Fn() -> String + Send + Sync>;
pub const FAILED: &str = "Its image can't be reached any more. The disk it is on may have been unplugged";
pub const DISK_FAILED: &str = "Its disk can't be reached any more. It may have been unplugged";

/// The right to the driver's one drive. Held from before the volume in the image is opened, which
/// can already change it, until after it is closed again.
pub struct Claim(Arc<AtomicBool>);

impl Claim {
    pub fn take(flag: &Arc<AtomicBool>) -> Option<Claim> {
        (!flag.swap(true, Ordering::AcqRel)).then(|| Claim(flag.clone()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Whether the driver that serves drives is running.
pub fn running() -> bool {
    Device::open().is_ok()
}

/// Checks that the driver will take a drive, and removes a letter that a service which was
/// killed left behind.
pub fn ready() -> Result<(), String> {
    host::clear().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => MISSING.into(),
        _ => refused(&e),
    })
}

fn refused(e: &io::Error) -> String {
    match e.to_string() {
        s if s == format!("{:?}", Refusal::Busy) => ELSEWHERE.into(),
        s if s == format!("{:?}", Refusal::Invalid) => "the NixMount driver is a different version".into(),
        s => format!("the NixMount driver refused: {s}"),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Shared {
    /// Ends the workers. They set it themselves when one of them fails.
    stop: AtomicBool,
    mapping: Mutex<Option<Mapping>>,
    /// Why the drive ended without being asked to.
    lost: Mutex<Option<String>>,
    why: Why,
}

impl Shared {
    fn lose(&self) {
        lock(&self.lost).get_or_insert_with(|| (self.why)());
    }
}

pub struct Drive {
    shared: Arc<Shared>,
    control: Arc<Mutex<Control>>,
    done: mpsc::Receiver<Result<(), String>>,
}

impl Drive {
    /// Gives `fs` the letter. On an error it is unmounted again. If the drive ends by itself,
    /// `on_loss` runs once its letter is gone and [`Drive::lost`] says why, which `why` knows.
    pub fn start(
        claim: Claim,
        fs: Arc<dyn Filesystem>,
        letter: char,
        grant: Grant,
        stats: Arc<Stats>,
        why: Why,
        on_loss: impl FnOnce() + Send + 'static,
    ) -> Result<Drive, String> {
        let bound = View::bind(fs.clone(), grant).and_then(|v| Ok((v.control()?, v.control()?, v)));
        let (control, own, view) = bound.map_err(|e| {
            let e = refused(&e);
            fs.unmount().map_or_else(|c| format!("{e}. Closing the volume also failed: {c}"), |()| e.clone())
        })?;
        drop(fs);
        let shared = Arc::new(Shared { stop: AtomicBool::new(false), mapping: Mutex::default(), lost: Mutex::default(), why });
        // Held until the letter is there or has been taken back. Should the drive end by itself
        // meanwhile, that waits for this, and so does the claim. Otherwise the letter could be
        // taken back only once the driver has its next drive, and it would be that one's.
        let held = shared.clone();
        let mut mapping = lock(&held.mapping);
        let (send, done) = mpsc::channel();
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("drive".into())
            .spawn(move || {
                let _claim = claim;
                let result = serve(view, &own, &worker, &stats, on_loss);
                let _ = send.send(result);
            })
            .map_err(|e| format!("could not serve the drive: {e}"))?;
        let drive = Drive { shared, control: Arc::new(Mutex::new(control)), done };
        // Windows looks at a new drive as soon as it has a letter, so it is served first.
        let mapped = Mapping::new(letter).map(|m| *mapping = Some(m));
        drop(mapping);
        if let Err(e) = mapped {
            let lost = drive.finish(Duration::from_secs(30)).err();
            return Err(lost.unwrap_or_else(|| format!("could not assign {letter}: {e}")));
        }
        Ok(drive)
    }

    /// Why the drive ended by itself, if it did.
    pub fn lost(&self) -> Option<String> {
        lock(&self.shared.lost).clone()
    }

    /// Gives the drive up because its image or disk is gone.
    pub fn fail(&self) {
        self.shared.lose();
        self.shared.stop.store(true, Ordering::Release);
    }

    pub fn control(&self) -> Arc<Mutex<Control>> {
        self.control.clone()
    }

    /// Removes the letter, commits and closes the image. Whatever is still open there fails from
    /// now on, so [`release`] comes first. After `limit` the rest happens in the background.
    pub fn finish(self, limit: Duration) -> Result<(), String> {
        let unmapped = lock(&self.shared.mapping).take().map_or(Ok(()), |mut m| m.remove());
        self.shared.stop.store(true, Ordering::Release);
        self.done.recv_timeout(limit).unwrap_or_else(|_| Err("the disk is taking too long to finish writing".into()))?;
        unmapped.map_err(|e| format!("the drive letter could not be removed: {e}"))
    }
}

/// Waits until nothing on the drive is in use and then keeps it that way. False if something
/// still is after `patience`.
pub fn release(control: &Mutex<Control>, patience: Duration) -> Result<bool, String> {
    lock(control).seal_within(patience).map_err(|e| format!("the driver refused: {e}"))
}

/// The life of a drive once it is bound.
fn serve(view: View, control: &Control, shared: &Shared, stats: &Stats, on_loss: impl FnOnce()) -> Result<(), String> {
    let count = |frame: &[u8]| {
        let Some(r) = Request::decode(frame) else { return };
        match r.op {
            Op::Read => {
                stats.reads.fetch_add(1, Ordering::Relaxed);
                stats.read_bytes.fetch_add(r.length.into(), Ordering::Relaxed);
            }
            Op::Write | Op::WritePart | Op::WriteBack => {
                stats.writes.fetch_add(1, Ordering::Relaxed);
                stats.written_bytes.fetch_add(r.data.len() as u64, Ordering::Relaxed);
            }
            _ => {}
        }
    };
    // However it ends, unless it was asked to, the drive is lost: the letter has to go, and its
    // owner has to hear of it.
    let result = catch_unwind(AssertUnwindSafe(|| view.run(&shared.stop, &count)));
    if !matches!(result, Ok(Ok(_))) {
        shared.lose();
    }
    let lost = lock(&shared.lost).clone();
    if lost.is_some() {
        // Programs must not wait until a broken image has been closed, which can take long.
        let _ = control.cancel();
        lock(&shared.mapping).take();
        on_loss();
    }
    let closed = catch_unwind(AssertUnwindSafe(|| view.detach())).unwrap_or_else(|_| Err(io::Error::other("internal error")));
    if let Some(e) = lost {
        return Err(e);
    }
    let _ = control.cancel();
    closed.map_err(|e| format!("the last changes could not be saved: {e}"))
}

#[cfg(test)]
mod lab;

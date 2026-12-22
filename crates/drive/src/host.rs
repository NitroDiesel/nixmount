//! The Windows side of a drive: the driver's control device, the workers that
//! answer it, and the drive letter. The driver has one session at a time.
use crate::{Refusal, Session};
use fscore::Filesystem;
use nixmount_protocol::{
    broker::{
        ANSWER, CANCEL, LAB_BIND, LAB_BIND_CONSOLE_WRITE, LAB_BIND_WRITE, LAB_QUIESCE, LAB_WAIT,
    },
    reply::FRAME,
    VERSION,
};
use std::{
    cell::OnceCell,
    fs::{File, OpenOptions},
    io,
    num::NonZeroU64,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING,
    },
    Storage::FileSystem::{QueryDosDeviceW, FILE_FLAG_OVERLAPPED},
    System::{
        Threading::CreateEventW,
        IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED},
    },
};

/// The NT path of the volume device: one leading backslash, one separator.
pub const TARGET: &str = r"\Device\NixMountLabView";
/// The volume name that Windows gives every disk volume. There is one such
/// device, so its name is fixed.
pub const VOLUME: &str = "Volume{4e69784d-6f75-4e74-8c61-620000000001}";

/// One control file. Dropping it closes the file, which ends its session.
pub struct Device(File);

impl Device {
    /// NotFound means that the driver is not running.
    pub fn open() -> io::Result<Self> {
        // Vendor functions require both read and write access on the handle.
        // Without the flag Windows would run its requests one at a time.
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(r"\\?\GLOBALROOT\Device\NixMountLab")
            .map(Self)
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => {
                    io::Error::new(e.kind(), "the NixMountLab driver is not running")
                }
                _ => e,
            })
    }

    /// The same control file, never a second connection.
    fn share(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub fn send(&self, code: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, Refusal> {
        let mut output = vec![0; capacity];
        let returned = self.exchange(code, input, &mut output)?.len();
        output.truncate(returned);
        Ok(output)
    }

    /// Several threads may wait for requests on one control file.
    pub fn exchange<'a>(
        &self,
        code: u32,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Refusal> {
        thread_local! {
            static EVENT: OnceCell<OwnedHandle> = const { OnceCell::new() };
        }
        let last = || io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        let event = EVENT.with(|cell| {
            if cell.get().is_none() {
                // SAFETY: no arguments, the new handle is owned by this thread.
                let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
                if event.is_null() {
                    return Err(Refusal::Os(last()));
                }
                // SAFETY: just created, and owned by nothing else.
                let _ = cell.set(unsafe { OwnedHandle::from_raw_handle(event) });
            }
            cell.get().map(|e| e.as_raw_handle()).ok_or(Refusal::Os(-1))
        })?;
        let capacity = output.len();
        let size = |n: usize| u32::try_from(n).map_err(|_| Refusal::Invalid);
        let (input_size, output_size) = (size(input.len())?, size(capacity)?);
        let mut returned = 0;
        // SAFETY: input, output and the OVERLAPPED remain live and distinct
        // until the wait below has seen the request complete. Empty buffers
        // are passed as null with a zero length.
        let ok = unsafe {
            let mut pending = OVERLAPPED {
                hEvent: event,
                ..Default::default()
            };
            let started = DeviceIoControl(
                self.0.as_raw_handle(),
                code,
                if input.is_empty() {
                    ptr::null()
                } else {
                    input.as_ptr().cast()
                },
                input_size,
                if capacity == 0 {
                    ptr::null_mut()
                } else {
                    output.as_mut_ptr().cast()
                },
                output_size,
                &mut returned,
                &mut pending,
            );
            if started != 0 || last() == ERROR_IO_PENDING as i32 {
                GetOverlappedResult(self.0.as_raw_handle(), &pending, &mut returned, 1)
            } else {
                0
            }
        };
        if ok == 0 {
            let error = last();
            // The driver's NTSTATUS values as Win32 translates them.
            return Err(match u32::try_from(error) {
                Ok(ERROR_ACCESS_DENIED) => Refusal::Denied,
                Ok(ERROR_BUSY) => Refusal::Busy,
                Ok(ERROR_INVALID_PARAMETER) => Refusal::Invalid,
                Ok(ERROR_INSUFFICIENT_BUFFER) => Refusal::Short,
                Ok(ERROR_INVALID_FUNCTION) => Refusal::Unsupported,
                _ => Refusal::Os(error),
            });
        }
        output.get(..returned as usize).ok_or(Refusal::Os(-1))
    }
}

/// Who may write to a drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    ReadOnly,
    /// SYSTEM and elevated administrators.
    Administrators,
    /// Those, and one logon by its authentication LUID.
    Logon(u64),
}

fn bind(link: &Device, grant: Grant) -> Result<u64, Refusal> {
    let version = VERSION.to_le_bytes();
    let id = match grant {
        Grant::ReadOnly => link.send(LAB_BIND, &version, 8)?,
        Grant::Administrators => link.send(LAB_BIND_WRITE, &version, 8)?,
        Grant::Logon(logon) => {
            let mut payload = [0; 10];
            payload[..2].copy_from_slice(&version);
            payload[2..].copy_from_slice(&logon.to_le_bytes());
            link.send(LAB_BIND_CONSOLE_WRITE, &payload, 8)?
        }
    };
    let id = id.as_slice().try_into().map_err(|_| Refusal::Invalid)?;
    Ok(u64::from_le_bytes(id))
}

/// Removes the letter that a killed service left behind. Refused with Busy
/// while another process has the session, whose letter then stays.
pub fn clear() -> io::Result<()> {
    let link = Device::open()?;
    let id = bind(&link, Grant::ReadOnly)?;
    let result = delete_points();
    link.send(CANCEL, &id.to_le_bytes(), 0)?;
    result
}

/// Requests answered at the same time.
const WORKERS: usize = 8;

/// An engine bound to the driver. Every request fails until [`View::run`]
/// answers it. Dropping this without [`View::detach`] skips the final commit.
pub struct View {
    link: Device,
    id: u64,
    service: Session,
}

impl View {
    /// A writable engine takes only a writable grant and a read-only engine
    /// only the read-only one.
    pub fn bind(fs: impl Into<Arc<dyn Filesystem>>, grant: Grant) -> io::Result<Self> {
        let fs = fs.into();
        let writable = grant != Grant::ReadOnly;
        if fs.info().read_only == writable {
            return Err(io::Error::other(format!(
                "an engine with read_only={} cannot take a writable={writable} bind",
                fs.info().read_only
            )));
        }
        let link = Device::open()?;
        let id = bind(&link, grant)?;
        let session = NonZeroU64::new(id).ok_or(io::Error::other("session 0"))?;
        Ok(Self {
            link,
            id,
            service: Session::new(fs, session, writable),
        })
    }

    /// Shares the binding while the workers continue serving replies.
    pub fn control(&self) -> io::Result<Control> {
        Ok(Control {
            link: self.link.share()?,
            session: self.id,
            sealed: false,
        })
    }

    /// Answers every request the driver supplies until stopped, and returns
    /// their number. A protocol error or a failed image ends it with an error,
    /// and sets `stop` as well. `seen` gets each request before its answer.
    pub fn run(&self, stop: &AtomicBool, seen: &(dyn Fn(&[u8]) + Sync)) -> io::Result<usize> {
        let id = self.id.to_le_bytes();
        let answer = || -> io::Result<usize> {
            let mut request = [0; FRAME];
            let mut response = [0; FRAME];
            // LAB_WAIT idles in the driver for a short bounded time.
            until_stopped(stop, || {
                if self.service.failed() {
                    return Err(io::Error::other("the image failed"));
                }
                match self.link.exchange(LAB_WAIT, &id, &mut request) {
                    Ok(frame) => {
                        let reply = self
                            .service
                            .serve(frame, &mut response)
                            .map_err(|e| io::Error::other(format!("serve: {e:?}")))?;
                        seen(frame);
                        self.link
                            .exchange(ANSWER, reply, &mut [])
                            .map_err(|e| io::Error::other(format!("answer: {e:?}")))?;
                        Ok(true)
                    }
                    Err(Refusal::Busy) => Ok(false),
                    Err(e) => Err(io::Error::other(format!("LAB_WAIT: {e:?}"))),
                }
            })
        };
        work(stop, &answer, Duration::from_secs(1), &|| {
            self.service.tick()
        })
    }

    /// The final unmount, and a writable engine's last write.
    pub fn detach(self) -> io::Result<()> {
        self.service
            .detach()
            .map_err(|e| io::Error::other(format!("detach session {}: {e}", self.id)))
    }
}

/// Calls `next`, which says whether there was a request, until `stop` is set,
/// and returns the number of requests. The flag is looked at after every call:
/// a program that never pauses can't keep the drive from ending.
fn until_stopped(
    stop: &AtomicBool,
    mut next: impl FnMut() -> io::Result<bool>,
) -> io::Result<usize> {
    let mut served = 0;
    while !stop.load(Ordering::Acquire) {
        served += usize::from(next()?);
    }
    Ok(served)
}

/// Runs `answer` on several threads until each has returned, and `tick` on
/// another one every `period` meanwhile. A failure or a panic in any of them
/// sets `stop` and is the result: without the ticks nothing would be committed
/// any more, while everything still looked fine.
fn work(
    stop: &AtomicBool,
    answer: &(dyn Fn() -> io::Result<usize> + Sync),
    period: Duration,
    tick: &(dyn Fn() + Sync),
) -> io::Result<usize> {
    /// One failed thread stops the others, even by a panic.
    struct Finished<'a>(&'a AtomicBool, bool);
    impl Drop for Finished<'_> {
        fn drop(&mut self) {
            if !self.1 {
                self.0.store(true, Ordering::Release);
            }
        }
    }
    let crashed = |what: &str| Err(io::Error::other(format!("{what} crashed")));
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| {
                    let mut finished = Finished(stop, false);
                    let result = answer();
                    finished.1 = result.is_ok();
                    result
                })
            })
            .collect();
        let ticker = scope.spawn(|| {
            let mut finished = Finished(stop, false);
            let mut next = Instant::now() + period;
            while !done.load(Ordering::Acquire) {
                let now = Instant::now();
                if now < next {
                    thread::park_timeout(next - now);
                } else {
                    next = now + period;
                    tick();
                }
            }
            finished.1 = true;
        });
        let mut result = Ok(0);
        for worker in workers {
            let one = worker.join().unwrap_or_else(|_| crashed("a request"));
            result = result.and_then(|all| Ok(all + one?));
        }
        done.store(true, Ordering::Release);
        ticker.thread().unpark();
        // Joined here, or its panic would go on in this thread.
        let ticked = ticker.join().or_else(|_| crashed("a commit").map(drop));
        result.and_then(|all| ticked.map(|()| all))
    })
}

/// Ends the use of a drive while its workers keep answering.
pub struct Control {
    link: Device,
    session: u64,
    sealed: bool,
}

impl Control {
    pub fn session(&self) -> u64 {
        self.session
    }

    /// Succeeds once no file is open any more, and lets none be opened again.
    pub fn seal(&mut self) -> io::Result<bool> {
        if self.sealed {
            return Ok(true);
        }
        match self.link.send(LAB_QUIESCE, &self.session.to_le_bytes(), 0) {
            Ok(_) => {
                self.sealed = true;
                Ok(true)
            }
            Err(Refusal::Busy) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// As [`Control::seal`], but Windows can close a file object a moment after
    /// its last handle, for example while a virus scanner still holds it.
    pub fn seal_within(&mut self, patience: Duration) -> io::Result<bool> {
        let deadline = Instant::now() + patience;
        while !self.seal()? {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(50));
        }
        Ok(true)
    }

    /// Ends the session, so that waiting requests fail. After a failure this
    /// comes before [`View::detach`]: nobody answers any more, and unmounting a
    /// broken image can take long. Applications should not wait for that.
    pub fn cancel(&self) -> io::Result<()> {
        self.link
            .send(CANCEL, &self.session.to_le_bytes(), 0)
            .map(drop)
            .map_err(|e| io::Error::other(format!("cancel session {}: {e:?}", self.session)))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Every target of a DOS device name, most recent first. Empty when unused.
pub fn targets(name: &str) -> io::Result<Vec<String>> {
    let name = wide(name);
    let mut buf = vec![0u16; 4096];
    // SAFETY: NUL-terminated name, buffer length in characters.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::NotFound => Ok(vec![]),
            _ => Err(e),
        };
    }
    Ok(buf[..n as usize]
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect())
}

const CREATE_POINT: u32 = 0x6d_c000;
const DELETE_POINTS: u32 = 0x6d_c004;
const VOLUME_ARRIVAL: u32 = 0x6d_402c;

/// The mount manager owns drive letters. Going through it, rather than only
/// defining a DOS name, lets Windows find the letter of an open file.
fn mount_manager(code: u32, input: &[u8]) -> io::Result<()> {
    let manager = OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\MountPointManager")?;
    let mut out = [0u32; 1024];
    let mut n = 0;
    // SAFETY: synchronous handle, both buffers outlive the call.
    let ok = unsafe {
        DeviceIoControl(
            manager.as_raw_handle(),
            code,
            input.as_ptr().cast(),
            input.len() as u32,
            out.as_mut_ptr().cast(),
            size_of_val(&out) as u32,
            &mut n,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// MOUNTMGR_CREATE_POINT_INPUT.
fn create_point(link: &str) -> io::Result<()> {
    let (link, device) = (utf16(link), utf16(TARGET));
    let mut input = vec![];
    for field in [8, link.len(), 8 + link.len(), device.len()] {
        input.extend((field as u16).to_le_bytes());
    }
    input.extend(link);
    input.extend(device);
    mount_manager(CREATE_POINT, &input)
}

/// Every name of the volume, including any that a killed service left. A
/// name holds the volume device, so the driver cannot unload before this.
/// MOUNTMGR_MOUNT_POINT with only the unique identifier filled in, which
/// works even when the device itself is already gone.
pub fn delete_points() -> io::Result<()> {
    let id = utf16(TARGET);
    let mut input = vec![0; 24];
    input[8..12].copy_from_slice(&24u32.to_le_bytes());
    input[12..14].copy_from_slice(&(id.len() as u16).to_le_bytes());
    input.extend(id);
    loop {
        match mount_manager(DELETE_POINTS, &input) {
            // The device is gone: one name was deleted, there may be more.
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {}
            // The mount manager does not know the volume.
            Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => return Ok(()),
            result => return result,
        }
    }
}

/// A drive letter for the volume alone. Dropping it removes it again.
pub struct Mapping {
    letter: char,
    active: bool,
}

impl Mapping {
    /// Windows looks at the new volume at once, so the workers must be running.
    /// The caller holds the only session, so nothing else uses the names of
    /// the volume, and any old ones go.
    pub fn new(letter: char) -> io::Result<Self> {
        delete_points()?;
        let name = format!("{letter}:");
        if !targets(&name)?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("{name} is already in use"),
            ));
        }
        let mapping = Self {
            letter,
            active: true,
        };
        // Named before it arrives, so that it is not given another letter.
        create_point(&format!(r"\DosDevices\{name}"))?;
        create_point(&format!(r"\??\{VOLUME}"))?;
        let device = utf16(TARGET);
        let mut arrival = (device.len() as u16).to_le_bytes().to_vec();
        arrival.extend(device);
        mount_manager(VOLUME_ARRIVAL, &arrival)?;
        mapping.verify()?;
        for other in ('A'..='Z').filter(|other| *other != letter) {
            if targets(&format!("{other}:"))?.iter().any(|t| t == TARGET) {
                return Err(io::Error::other(format!("also mapped to {other}:")));
            }
        }
        Ok(mapping)
    }

    /// The letter of a session in another process, which also removes it.
    pub fn of_session(letter: char) -> io::Result<Self> {
        let mapping = Self {
            letter,
            active: false,
        };
        mapping.verify()?;
        Ok(mapping)
    }

    pub fn name(&self) -> String {
        format!("{}:", self.letter)
    }

    pub fn root(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }

    pub fn path(&self, rest: &str) -> PathBuf {
        self.root().join(rest)
    }

    /// The letter names the volume and nothing else.
    pub fn verify(&self) -> io::Result<()> {
        let found = targets(&self.name())?;
        if found != [TARGET] {
            return Err(io::Error::other(format!(
                "{} maps to {found:?}, not only {TARGET}",
                self.name()
            )));
        }
        Ok(())
    }

    pub fn remove(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        delete_points()?;
        self.active = false;
        if targets(&self.name())?.iter().any(|target| target == TARGET) {
            return Err(io::Error::other("the drive letter is still there"));
        }
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const PERIOD: Duration = Duration::from_millis(5);

    /// Stands in for a worker: it looks at the flag as often as the driver lets it.
    fn idle(stop: &AtomicBool) -> io::Result<usize> {
        while !stop.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        Ok(1)
    }

    #[test]
    fn a_commit_that_panics_ends_the_drive_with_an_error() {
        let stop = AtomicBool::new(false);
        let result = work(&stop, &|| idle(&stop), PERIOD, &|| panic!("injected"));
        assert_eq!(result.unwrap_err().to_string(), "a commit crashed");
        assert!(stop.load(Ordering::Acquire));
    }

    #[test]
    fn a_request_that_panics_or_fails_does_too() {
        for panics in [true, false] {
            let (stop, first) = (AtomicBool::new(false), AtomicBool::new(true));
            let answer = || {
                if first.swap(false, Ordering::AcqRel) {
                    assert!(!panics, "injected");
                    return Err(io::Error::other("a request failed"));
                }
                idle(&stop)
            };
            let e = work(&stop, &answer, PERIOD, &|| {}).unwrap_err();
            let expected = if panics {
                "a request crashed"
            } else {
                "a request failed"
            };
            assert_eq!(e.to_string(), expected);
        }
    }

    #[test]
    fn constant_requests_dont_keep_a_drive_from_ending() {
        let (stop, all) = (AtomicBool::new(false), AtomicUsize::new(0));
        let next = || {
            let n = all.fetch_add(1, Ordering::AcqRel);
            assert!(n < 1000, "still serving after it was stopped");
            if n == 100 {
                stop.store(true, Ordering::Release);
            }
            Ok(true)
        };
        let served = work(&stop, &|| until_stopped(&stop, next), PERIOD, &|| {}).unwrap();
        assert_eq!(served, all.load(Ordering::Acquire));
    }

    #[test]
    fn a_drive_that_is_stopped_ends_well() {
        let (stop, ticks) = (AtomicBool::new(false), AtomicUsize::new(0));
        let tick = || {
            if ticks.fetch_add(1, Ordering::AcqRel) == 3 {
                stop.store(true, Ordering::Release);
            }
        };
        assert_eq!(
            work(&stop, &|| idle(&stop), PERIOD, &tick).unwrap(),
            WORKERS
        );
        assert!(ticks.load(Ordering::Acquire) > 3);
    }
}

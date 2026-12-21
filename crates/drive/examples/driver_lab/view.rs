//! `--view-checks`: each fixture served to the lab view device and read back
//! through a temporary drive letter with ordinary Windows file APIs.
//!
//! The source is always a read-only fixture in memory. The only write-access opens are
//! OPEN_EXISTING on the mapped letter, made only after the letter is confirmed
//! to name the lab view. The copy target is a new delete-on-close temp file.
use super::{fixture, LabDevice, Link, Refusal, FIXTURES};
use fscore::Filesystem;
use nixmount_drive::Session;
use nixmount_protocol::{
    broker::{ANSWER, CANCEL, FETCH, LAB_BIND},
    reply::FRAME,
    VERSION,
};
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{
        DefineDosDeviceW, GetLogicalDrives, QueryDosDeviceW, DDD_EXACT_MATCH_ON_REMOVE,
        DDD_NO_BROADCAST_SYSTEM, DDD_RAW_TARGET_PATH, DDD_REMOVE_DEFINITION, DELETE,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
    },
};

/// The NT path of the lab view: one leading backslash, one separator.
const TARGET: &str = r"\Device\NixMountLabView";
const HELLO: &[u8] = b"hello from linux\n";
const LARGE: usize = 200_000;

pub fn run() -> io::Result<()> {
    for (name, compressed) in FIXTURES {
        let fs = fixture(name, compressed)?;
        let served = check(fs)?;
        println!("{name} view passed, {served} requests served");
    }
    disconnect_checks()
}

// Leave an open directory and an unanswered open request across service loss.
// No fixture is needed. The root is local, every child needs a service reply.
fn disconnect_checks() -> io::Result<()> {
    use nixmount_protocol::broker::{LAB_POST, LAB_TAKE};
    use std::time::Instant;

    let mut owner = LabDevice::open()?;
    let bind = |device: &mut LabDevice| -> io::Result<Vec<u8>> {
        let id = device.call(LAB_BIND, &VERSION.to_le_bytes())?;
        assert_eq!(id.len(), 8);
        assert_eq!(device.call(LAB_POST, &[1]), Err(Refusal::Denied));
        assert_eq!(device.call(LAB_TAKE, &[1]), Err(Refusal::Denied));
        Ok(id)
    };
    let mut id = bind(&mut owner)?;
    let drive = Mapping::new()?;
    let open_root = || {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(drive.root())
    };
    let handles = (0..64)
        .map(|_| open_root())
        .collect::<io::Result<Vec<_>>>()?;
    assert_eq!(
        open_root().unwrap_err().raw_os_error(),
        Some(windows_sys::Win32::Foundation::ERROR_TOO_MANY_OPEN_FILES as i32)
    );
    drop(handles);
    println!("64-handle limit and cleanup passed");
    for stall in [false, true] {
        drive.verify()?;
        let root = open_root()?;
        assert!(root.metadata()?.is_dir());
        let child = drive.path("hello.txt");
        let start = Instant::now();
        let open = thread::spawn(move || fs::File::open(child));
        loop {
            match owner.call(FETCH, &id) {
                Ok(_) => break,
                Err(Refusal::Busy) if start.elapsed() < Duration::from_secs(3) => {
                    thread::sleep(Duration::from_millis(1));
                }
                other => return Err(io::Error::other(format!("waiting for open: {other:?}"))),
            }
        }
        let error = if stall {
            let result = open.join().unwrap().unwrap_err();
            assert_eq!(owner.call(FETCH, &id), Err(Refusal::Denied));
            drop(owner);
            result
        } else {
            drop(owner);
            open.join().unwrap().unwrap_err()
        };
        use windows_sys::Win32::Foundation::{ERROR_DEVICE_NOT_CONNECTED, ERROR_SEM_TIMEOUT};
        let expected = if stall {
            ERROR_SEM_TIMEOUT
        } else {
            ERROR_DEVICE_NOT_CONNECTED
        };
        assert_eq!(error.raw_os_error(), Some(expected as i32));
        assert!(start.elapsed() < Duration::from_secs(5));
        println!(
            "pending open failed after {:?} (stall={stall}): {error}",
            start.elapsed()
        );
        assert!(fs::File::open(drive.path("hello.txt")).is_err());
        owner = LabDevice::open()?;
        let fresh = bind(&mut owner)?;
        assert_ne!(id, fresh);
        assert_eq!(owner.call(FETCH, &id), Err(Refusal::Invalid));
        assert!(root.metadata().is_err(), "old handle survived reconnect");
        id = fresh;
    }
    owner.call(CANCEL, &id)?;
    let letter = drive.name();
    drop(drive);
    assert!(!targets(&letter)?.iter().any(|t| t == TARGET));
    println!("disconnect, timeout, rebind and mapping cleanup passed");
    Ok(())
}

/// Sets the flag when dropped, so a failed check still stops the worker
/// before the scope joins it.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn check(fs: Box<dyn Filesystem>) -> io::Result<usize> {
    let stop = AtomicBool::new(false);
    let (bound, session) = mpsc::channel();
    thread::scope(|scope| {
        let worker = scope.spawn(|| serve(fs, &stop, bound));
        let checks = (|| {
            let _stop = Stop(&stop);
            let session = session
                .recv()
                .map_err(|_| io::Error::other("the view worker exited before binding"))??;
            println!("bound view session {session}");
            // Dropped before _stop: the letter goes before the service does.
            let drive = Mapping::new()?;
            println!("mapped {} to {TARGET}", drive.root().display());
            paths(&drive)
        })();
        let served = worker.join().expect("view worker panicked");
        checks?;
        served
    })
}

/// Binds the view, then answers every request the driver supplies until
/// stopped. A protocol error ends the service. The session is cancelled on
/// every exit after a successful bind.
fn serve(
    fs: Box<dyn Filesystem>,
    stop: &AtomicBool,
    bound: mpsc::Sender<io::Result<u64>>,
) -> io::Result<usize> {
    assert!(fs.info().read_only);
    let bind = || -> io::Result<_> {
        let mut link = LabDevice::open()?;
        let id = link.call(LAB_BIND, &VERSION.to_le_bytes())?;
        let session = u64::from_le_bytes(
            id.as_slice()
                .try_into()
                .map_err(|_| io::Error::other("LAB_BIND returned no session ID"))?,
        );
        Ok((link, session))
    };
    let (mut link, session) = match bind() {
        Ok(bound) => bound,
        Err(e) => {
            let _ = bound.send(Err(io::Error::new(e.kind(), e.to_string())));
            return Err(e);
        }
    };
    let id = session.to_le_bytes();
    let mut service = Session::new(
        fs,
        NonZeroU64::new(session).ok_or(io::Error::other("session 0"))?,
        false,
    );
    let _ = bound.send(Ok(session));
    let mut response = [0; FRAME];
    let mut served = 0;
    let result = loop {
        match link.call(FETCH, &id) {
            Ok(frame) => {
                let reply = match service.serve_read_only(&frame, &mut response) {
                    Ok(reply) => reply,
                    Err(e) => break Err(io::Error::other(format!("serve: {e:?}"))),
                };
                if let Err(e) = link.call(ANSWER, reply) {
                    break Err(e.into());
                }
                served += 1;
            }
            Err(Refusal::Busy) if stop.load(Ordering::Acquire) => break Ok(served),
            Err(Refusal::Busy) => thread::sleep(Duration::from_millis(1)),
            Err(e) => break Err(e.into()),
        }
    };
    let cancelled = link.call(CANCEL, &id).map_err(io::Error::from);
    let served = result?;
    cancelled?;
    Ok(served)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Every target of a DOS device name, most recent first. Empty when unused.
fn targets(name: &str) -> io::Result<Vec<String>> {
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

/// A drive letter defined for the lab view alone. Dropping it removes exactly
/// this definition.
struct Mapping {
    letter: char,
}

impl Mapping {
    fn new() -> io::Result<Self> {
        // SAFETY: no arguments.
        let used = unsafe { GetLogicalDrives() };
        for letter in ('M'..='Z').rev() {
            let name = format!("{letter}:");
            if used & (1 << (letter as u32 - 'A' as u32)) != 0 || !targets(&name)?.is_empty() {
                continue;
            }
            let (device, target) = (wide(&name), wide(TARGET));
            // SAFETY: NUL-terminated strings.
            if unsafe {
                DefineDosDeviceW(
                    DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM,
                    device.as_ptr(),
                    target.as_ptr(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mapping = Self { letter };
            // Another definition stacked beneath ours means the letter was
            // taken meanwhile: removing only ours restores it.
            mapping.verify()?;
            return Ok(mapping);
        }
        Err(io::Error::other("no unused drive letter from M: to Z:"))
    }

    fn name(&self) -> String {
        format!("{}:", self.letter)
    }

    fn root(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }

    fn path(&self, rest: &str) -> PathBuf {
        self.root().join(rest)
    }

    /// The letter names the lab view and nothing else.
    fn verify(&self) -> io::Result<()> {
        let found = targets(&self.name())?;
        if found != [TARGET] {
            return Err(io::Error::other(format!(
                "{} maps to {found:?}, not only {TARGET}",
                self.name()
            )));
        }
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        let (device, target) = (wide(&self.name()), wide(TARGET));
        // SAFETY: NUL-terminated strings naming the exact definition we added.
        let ok = unsafe {
            DefineDosDeviceW(
                DDD_RAW_TARGET_PATH
                    | DDD_REMOVE_DEFINITION
                    | DDD_EXACT_MATCH_ON_REMOVE
                    | DDD_NO_BROADCAST_SYSTEM,
                device.as_ptr(),
                target.as_ptr(),
            )
        };
        if ok == 0 {
            eprintln!(
                "could not remove {} -> {TARGET}: {}",
                self.name(),
                io::Error::last_os_error()
            );
        }
    }
}

fn paths(drive: &Mapping) -> io::Result<()> {
    listing(drive)?;
    reads(drive)?;
    copy_out(drive, "hello.txt", HELLO)?;
    copy_out(drive, r"docs\nested\large.txt", &vec![b'x'; LARGE])?;
    println!("copy-out passed");
    refusals(drive)?;
    thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| -> io::Result<()> {
                    for _ in 0..4 {
                        assert_eq!(fs::read(drive.path("hello.txt"))?, HELLO);
                    }
                    Ok(())
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap()?;
        }
        Ok::<_, io::Error>(())
    })?;
    println!("concurrent reads passed");
    // Refusals changed nothing.
    assert_eq!(fs::read(drive.path("hello.txt"))?, HELLO);
    Ok(())
}

fn names(dir: &Path) -> io::Result<Vec<(String, fs::FileType)>> {
    fs::read_dir(dir)?
        .map(|e| {
            let e = e?;
            Ok((e.file_name().to_string_lossy().into_owned(), e.file_type()?))
        })
        .collect()
}

fn listing(drive: &Mapping) -> io::Result<()> {
    assert!(fs::metadata(drive.root())?.is_dir());
    println!("root metadata passed");
    let root = names(&drive.root())?;
    let find = |name| root.iter().find(|(n, _)| n == name).map(|(_, t)| *t);
    assert!(find("hello.txt").expect("hello.txt listed").is_file());
    assert!(find("docs").expect("docs listed").is_dir());
    assert!(find("wide").expect("wide listed").is_dir());
    let mut root_names: Vec<_> = root.iter().map(|(n, _)| n.as_str()).collect();
    root_names.sort_unstable();
    let len = root_names.len();
    root_names.dedup();
    assert_eq!(root_names.len(), len, "duplicate root entries");
    println!("root lists {root_names:?}");
    // More entries than one frame holds: the listing pages.
    let wide = names(&drive.path("wide"))?;
    let mut files: Vec<_> = wide
        .iter()
        .inspect(|(_, t)| assert!(t.is_file()))
        .map(|(n, _)| n.clone())
        .collect();
    files.sort_unstable();
    let mut expected: Vec<_> = (1..=300).map(|i| format!("file-{i}")).collect();
    expected.sort_unstable();
    assert_eq!(files, expected);
    println!("listing passed, wide holds {}", files.len());
    Ok(())
}

fn reads(drive: &Mapping) -> io::Result<()> {
    let path = drive.path("hello.txt");
    let meta = fs::metadata(&path)?;
    assert!(meta.is_file() && !meta.is_dir());
    assert_eq!(meta.len(), HELLO.len() as u64);
    assert!(fs::metadata(drive.path("docs"))?.is_dir());
    let large = fs::metadata(drive.path(r"docs\nested\large.txt"))?;
    assert!(large.is_file());
    assert_eq!(large.len(), LARGE as u64);

    let mut file = fs::File::open(&path)?;
    assert_eq!(file.metadata()?.len(), HELLO.len() as u64);
    let mut all = vec![];
    file.read_to_end(&mut all)?;
    assert_eq!(all, HELLO);
    let mut buf = [0; 64];
    // At EOF, then past it.
    assert_eq!(file.read(&mut buf)?, 0);
    file.seek(SeekFrom::Start(6))?;
    let n = file.read(&mut buf)?;
    assert_eq!(&buf[..n], b"from linux\n");
    file.seek(SeekFrom::Start(HELLO.len() as u64))?;
    assert_eq!(file.read(&mut buf)?, 0);
    file.seek(SeekFrom::Start(100))?;
    assert_eq!(file.read(&mut buf)?, 0);
    println!("open, metadata, read and EOF passed");
    Ok(())
}

/// Copies through std::io::copy into a new delete-on-close temp file, then
/// reads the copy back through the same handle.
fn copy_out(drive: &Mapping, name: &str, expected: &[u8]) -> io::Result<()> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp =
        std::env::temp_dir().join(format!("nixmount-view-{}-{stamp}.tmp", std::process::id()));
    let mut copy = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(&temp)?;
    let mut source = fs::File::open(drive.path(name))?;
    let n = io::copy(&mut source, &mut copy)?;
    assert_eq!(n, expected.len() as u64, "{name}");
    copy.flush()?;
    copy.seek(SeekFrom::Start(0))?;
    let mut back = Vec::with_capacity(expected.len());
    copy.read_to_end(&mut back)?;
    assert!(back == expected, "{name}: the copy differs");
    drop(copy);
    assert!(
        !temp.exists(),
        "{} was not deleted on close",
        temp.display()
    );
    Ok(())
}

fn refusals(drive: &Mapping) -> io::Result<()> {
    // Write access is only ever requested on a confirmed lab view letter,
    // and never with a disposition that creates or truncates.
    let open_existing_for_write = |rest: &str| -> io::Result<io::Result<fs::File>> {
        drive.verify()?;
        Ok(fs::OpenOptions::new().write(true).open(drive.path(rest)))
    };
    for rest in ["hello.txt", "created.txt", r"docs\created.txt"] {
        match open_existing_for_write(rest)? {
            Ok(_) => panic!("{rest} opened for write"),
            Err(e) => assert_eq!(
                e.raw_os_error(),
                Some(windows_sys::Win32::Foundation::ERROR_WRITE_PROTECT as i32),
                "{rest}: {e}"
            ),
        }
    }
    assert_eq!(
        fs::File::open(drive.path("missing"))
            .map(drop)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    for rest in [
        "HELLO.TXT",
        "Hello.txt",
        "h\u{e9}llo.txt",
        "hello.txt:stream",
        r"hello.txt\child",
        r"missing\hello.txt",
    ] {
        match fs::File::open(drive.path(rest)) {
            Ok(_) => panic!("unsupported path {rest} opened"),
            Err(e) => println!("open of {rest} refused: {e}"),
        }
    }
    println!("write and unsupported path refusals passed");
    Ok(())
}

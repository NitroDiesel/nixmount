//! `--view-checks`: each fixture served to the lab view device and read back
//! through a temporary drive letter with ordinary Windows file APIs.
//!
//! The source is always a read-only fixture in memory. The only write-access opens are
//! OPEN_EXISTING on the mapped letter, made only after the letter is confirmed
//! to name the lab view. The copy target is a new delete-on-close temp file.
//! The letter and the worker here are shared with the writable checks.
use super::{fixture, LabDevice, Link, Refusal, FIXTURES};
use fscore::Filesystem;
pub(super) use nixmount_drive::host::{delete_points, Control, Mapping};
use nixmount_drive::{
    host::{targets, Grant, View, TARGET},
    Session,
};
use nixmount_protocol::{
    broker::{ANSWER, CANCEL, FETCH, LAB_BIND, LAB_QUIESCE, LAB_WAIT},
    reply::FRAME,
    VERSION,
};
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
    os::windows::fs::OpenOptionsExt,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{
        GetLogicalDrives, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
    },
};

pub(super) const HELLO: &[u8] = b"hello from linux\n";
pub(super) const LARGE: usize = 200_000;

pub fn run() -> io::Result<()> {
    for (name, compressed) in FIXTURES {
        let fs = fixture(name, compressed)?;
        let served = check(fs, false, paths)?;
        println!("{name} view passed, {served} requests served");
    }
    disconnect_checks()
}

// Leave open directories and unanswered requests across service loss.
fn disconnect_checks() -> io::Result<()> {
    use nixmount_protocol::broker::{LAB_POST, LAB_TAKE, SLOTS};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{ERROR_DEVICE_NOT_CONNECTED, ERROR_SEM_TIMEOUT};

    let (name, compressed) = FIXTURES[0];
    let bind = || -> io::Result<(LabDevice, Vec<u8>, Session)> {
        let mut device = LabDevice::open()?;
        let id = device.call(LAB_BIND, &VERSION.to_le_bytes())?;
        assert_eq!(device.call(LAB_POST, &[1]), Err(Refusal::Denied));
        assert_eq!(device.call(LAB_TAKE, &[1]), Err(Refusal::Denied));
        let session = u64::from_le_bytes(id.as_slice().try_into().unwrap());
        let session = NonZeroU64::new(session).unwrap();
        Ok((
            device,
            id,
            Session::new(fixture(name, compressed)?, session, false),
        ))
    };
    let probe = |link: &mut LabDevice, session: &[u8]| link.call_with(LAB_QUIESCE, session, 0);
    let drive = mapping(None)?;
    let open_root = || {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(drive.root())
    };
    let (mut owner, mut id, mut service) = bind()?;
    assert_eq!(probe(&mut LabDevice::open()?, &id), Err(Refusal::Denied));
    assert_eq!(probe(&mut owner, &[0; 8]), Err(Refusal::Invalid));
    assert_eq!(probe(&mut owner, &id[..7]), Err(Refusal::Invalid));
    // Serves whatever a client does on another thread, then stops answering.
    fn serving<T: Send>(
        link: &LabDevice,
        id: &[u8],
        service: &Session,
        client: impl FnOnce() -> T + Send,
    ) -> T {
        thread::scope(|scope| {
            let client = scope.spawn(client);
            let (mut request, mut response) = ([0; FRAME], [0; FRAME]);
            while !client.is_finished() {
                match link.exchange(LAB_WAIT, id, &mut request) {
                    Ok(frame) => {
                        let reply = service.serve(frame, &mut response).unwrap();
                        link.exchange(ANSWER, reply, &mut []).unwrap();
                    }
                    Err(e) => assert_eq!(e, Refusal::Busy),
                }
            }
            client.join().unwrap()
        })
    }
    let handles = serving(&owner, &id, &service, || {
        (0..500)
            .map(|_| open_root())
            .collect::<io::Result<Vec<_>>>()
    })?;
    assert_eq!(probe(&mut owner, &id), Err(Refusal::Busy));
    serving(&owner, &id, &service, move || drop(handles));
    println!("500 open handles and their cleanup passed");
    // Anyone with a control handle can use up a wake-up. The request behind it
    // must still be answered, long before the driver gives up on the service.
    let start = Instant::now();
    let done = AtomicBool::new(false);
    let strangers: Vec<_> = (0..4)
        .map(|_| LabDevice::open())
        .collect::<io::Result<_>>()?;
    thread::scope(|scope| -> io::Result<()> {
        let _done = Stop(&done);
        for mut stranger in strangers {
            let (done, id) = (&done, &id);
            scope.spawn(move || {
                while !done.load(Ordering::Acquire) {
                    assert_eq!(stranger.call(LAB_WAIT, id), Err(Refusal::Denied));
                }
            });
        }
        serving(&owner, &id, &service, || {
            (0..5).try_for_each(|_| open_root().map(drop))
        })
    })?;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(15), "{took:?}");
    println!("requests survived stolen wake-ups for {took:?}");
    for stall in [false, true] {
        drive.verify()?;
        let root = serving(&owner, &id, &service, || -> io::Result<_> {
            let root = open_root()?;
            assert!(root.metadata()?.is_dir());
            Ok(root)
        })?;
        // More requests than the driver has slots, so some are still queued.
        let start = Instant::now();
        let opens: Vec<_> = (0..SLOTS * 2 + 8)
            .map(|_| {
                let child = drive.path("hello.txt");
                thread::spawn(move || fs::File::open(child))
            })
            .collect();
        let mut fetched = 0;
        while fetched < SLOTS {
            match owner.call(LAB_WAIT, &id) {
                Ok(_) => fetched += 1,
                Err(Refusal::Busy) if start.elapsed() < Duration::from_secs(5) => {}
                other => return Err(io::Error::other(format!("waiting for opens: {other:?}"))),
            }
        }
        assert_eq!(probe(&mut owner, &id), Err(Refusal::Busy));
        let mut old = Some(owner);
        if !stall {
            drop(old.take());
        }
        let errors: Vec<_> = opens
            .into_iter()
            .map(|open| open.join().unwrap().unwrap_err().raw_os_error().unwrap() as u32)
            .collect();
        let took = start.elapsed();
        if let Some(old) = &mut old {
            assert_eq!(old.call(FETCH, &id), Err(Refusal::Denied));
            assert!(errors.contains(&ERROR_SEM_TIMEOUT));
        }
        drop(old);
        let limit = if stall { 40 } else { 5 };
        assert!(took < Duration::from_secs(limit), "{took:?}");
        for error in &errors {
            assert!(
                *error == ERROR_DEVICE_NOT_CONNECTED || (stall && *error == ERROR_SEM_TIMEOUT),
                "{error}"
            );
        }
        println!(
            "{} pending opens failed after {took:?} (stall={stall})",
            errors.len()
        );
        assert!(fs::File::open(drive.path("hello.txt")).is_err());
        let (fresh, fresh_id, fresh_service) = bind()?;
        assert_ne!(id, fresh_id);
        assert!(root.metadata().is_err(), "old handle survived reconnect");
        (owner, service) = (fresh, fresh_service);
        assert_eq!(owner.call(FETCH, &id), Err(Refusal::Invalid));
        id = fresh_id;
        drop(root);
    }
    probe(&mut owner, &id)?;
    probe(&mut owner, &id)?;
    assert!(open_root().is_err());
    assert_eq!(
        LabDevice::open()?.call(LAB_BIND, &VERSION.to_le_bytes()),
        Err(Refusal::Busy)
    );
    owner.call(CANCEL, &id)?;
    println!("dismount authorization, pending I/O and sealed view passed");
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

/// Serves `fs` on the lab view, read-only or through the writable lab bind,
/// runs `checks` against a fresh drive letter, then stops the worker. When
/// this returns the session is cancelled and detached: the engine unmounted.
pub(super) fn check(
    fs: Box<dyn Filesystem>,
    writable: bool,
    checks: impl FnOnce(&Mapping) -> io::Result<()>,
) -> io::Result<usize> {
    managed(fs, writable, None, None, &|_| {}, |drive, _, _| {
        checks(drive)
    })
}

/// The letter to use: `preferred`, or the last free one from M: on.
fn letter(preferred: Option<char>) -> io::Result<char> {
    // SAFETY: no arguments.
    let used = unsafe { GetLogicalDrives() };
    if used == 0 {
        return Err(io::Error::last_os_error());
    }
    for letter in ('M'..='Z').rev() {
        if preferred.is_none_or(|want| want == letter)
            && used & (1 << (letter as u32 - 'A' as u32)) == 0
            && targets(&format!("{letter}:"))?.is_empty()
        {
            return Ok(letter);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "requested lab drive letter unavailable",
    ))
}

/// Maps the view of the one session, which the caller holds.
fn mapping(preferred: Option<char>) -> io::Result<Mapping> {
    delete_points()?;
    Mapping::new(letter(preferred)?)
}

pub(super) fn managed(
    fs: Box<dyn Filesystem>,
    writable: bool,
    preferred: Option<char>,
    writer: Option<u64>,
    before_reply: &(dyn Fn(&[u8]) + Sync),
    checks: impl FnOnce(&Mapping, &mut Control, &AtomicBool) -> io::Result<()>,
) -> io::Result<usize> {
    let grant = match writer {
        Some(_) if !writable => {
            return Err(io::Error::other("desktop grant requires writable engine"))
        }
        Some(logon) => Grant::Logon(logon),
        None if writable => Grant::Administrators,
        None => Grant::ReadOnly,
    };
    let view = View::bind(fs, grant)?;
    let mut control = view.control()?;
    println!("bound view session {}", control.session());
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let stop = &stop;
        let worker = scope.spawn(move || {
            let control = view.control()?;
            let result = view.run(stop, before_reply);
            let failed = result.is_err().then(|| control.cancel());
            let detached = view.detach();
            let cancelled = failed.unwrap_or_else(|| control.cancel());
            let served = result?;
            cancelled?;
            detached?;
            Ok(served)
        });
        let checks = (|| {
            let _stop = Stop(stop);
            // Dropped before _stop: the letter goes before the service does.
            let mut drive = mapping(preferred)?;
            println!("mapped {} to {TARGET}", drive.root().display());
            checks(&drive, &mut control, stop)?;
            drive.verify()?;
            if !control.seal_within(Duration::from_secs(10))? {
                return Err(io::Error::other("view busy at shutdown"));
            }
            drive.remove()
        })();
        let served = worker.join().expect("view worker panicked");
        checks?;
        served
    })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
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
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW},
    };
    // The Shell probes individual children through a directory search.
    // On the wide fixture a failure to filter would return another file.
    for name in ["file-273", "missing"] {
        let path = wide(&drive.path(&format!(r"wide\{name}")).to_string_lossy());
        let mut data = WIN32_FIND_DATAW::default();
        // SAFETY: the path is terminated and data is writable for both calls.
        unsafe {
            let h = FindFirstFileW(path.as_ptr(), &mut data);
            if h == INVALID_HANDLE_VALUE {
                let e = io::Error::last_os_error();
                if name != "missing" || e.raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32) {
                    return Err(e);
                }
                continue;
            }
            let first = data.cFileName;
            let more = FindNextFileW(h, &mut data);
            let end = io::Error::last_os_error();
            FindClose(h);
            assert_ne!(name, "missing");
            assert!(first.starts_with(&wide(name)));
            assert_eq!(more, 0);
            assert_eq!(end.raw_os_error(), Some(ERROR_NO_MORE_FILES as i32));
        }
    }
    println!("exact directory searches passed");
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
    for rest in [r"hello.txt\child", r"missing\hello.txt"] {
        assert_eq!(
            fs::File::open(drive.path(rest)).unwrap_err().raw_os_error(),
            Some(windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND as i32),
            "{rest}"
        );
    }
    assert_eq!(fs::read(drive.path("HELLO.TXT"))?, HELLO);
    for rest in ["h\u{e9}llo.txt", "hello.txt:stream"] {
        match fs::File::open(drive.path(rest)) {
            Ok(_) => panic!("unsupported path {rest} opened"),
            Err(e) => println!("open of {rest} refused: {e}"),
        }
    }
    println!("write and unsupported path refusals passed");
    Ok(())
}

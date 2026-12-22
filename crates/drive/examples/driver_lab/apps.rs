//! What Windows applications expect from a drive beyond plain files: every
//! Linux name reachable under one spelling, long paths, byte-range locks,
//! share modes, mapped files, running programs, atomic saves and several
//! transfers at once. Everything happens in directories created here, on a
//! fresh exclusive scratch image that the caller remounts and compares.
use super::{
    gate::Closed,
    view::Mapping,
    write::{create_new, guard, mkdir, on, pattern, reopen, same, win_ok, Node, Step, Tree},
};
use fscore::{Filesystem, NewNode, Owner};
use nixmount_drive::names;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileExt, OpenOptionsExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    ptr,
    sync::Barrier,
    thread,
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INVALID_NAME,
        ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE,
    },
    Storage::FileSystem::{
        FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW, LockFileEx,
        ReplaceFileW, SetFileInformationByHandle, UnlockFile, BY_HANDLE_FILE_INFORMATION, DELETE,
        FILE_DISPOSITION_INFO, FILE_FLAG_DELETE_ON_CLOSE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
        VOLUME_NAME_NONE,
    },
    System::{
        Memory::{
            CreateFileMappingW, FlushViewOfFile, MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ,
            FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READONLY, PAGE_READWRITE,
        },
        Threading::CREATE_SUSPENDED,
        IO::OVERLAPPED,
    },
};

/// Created by the engine, as a Linux system would. Each file holds its name.
const ODD: &str = "odd";
const NAMES: [&[u8]; 20] = [
    b"a:b",
    b"back\\slash",
    b"star*",
    b"what?",
    b"\"quoted\"",
    b"<angle>",
    b"p|q",
    b"dot.",
    b"dot",
    b"space ",
    b"space",
    b"CON",
    b"nul.txt",
    b"tab\there",
    b"\xff\xfe",
    b"Case",
    b"case",
    b"CASE",
    "na\u{ef}ve \u{65e5}\u{672c}\u{8a9e} \u{1f980}".as_bytes(),
    "e\u{301}".as_bytes(),
];
const HOME: &str = "apps";
/// One file, which the engine creates and the checks delete.
const LINKS: [&str; 2] = ["first link", "second link"];

pub(super) fn seed(fs: &dyn Filesystem, added: &mut Tree) -> io::Result<()> {
    let owner = |mode| Owner {
        mode,
        uid: 0,
        gid: 0,
    };
    let make = || -> fscore::Result<()> {
        let dir = fs.create(fs.root(), ODD.as_bytes(), NewNode::Dir, owner(0o755))?;
        for name in NAMES {
            let ino = fs.create(dir, name, NewNode::File, owner(0o644))?;
            fs.write_full(ino, 0, name)?;
        }
        let [first, second] = LINKS.map(str::as_bytes);
        let ino = fs.create(fs.root(), first, NewNode::File, owner(0o644))?;
        fs.link(ino, fs.root(), second)?;
        fs.sync()
    };
    make().map_err(io::Error::other)?;
    added.insert(ODD.into(), Node::Dir);
    for name in NAMES {
        let path = format!("{ODD}/{}", String::from_utf8_lossy(name));
        added.insert(path, Node::File(name.to_vec()));
    }
    Ok(())
}

pub(super) fn checks(name: &str, drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    mkdir(drive, HOME, added)?;
    linux_names(drive)?;
    long_paths(drive, added)?;
    locks(drive, added)?;
    sharing(drive)?;
    mapped(drive, added)?;
    written_while_mapped(name, drive, added)?;
    failed_while_mapped(drive)?;
    times_while_mapped(drive, added)?;
    deleted_while_mapped(drive, added)?;
    hard_links(drive)?;
    program(drive, added)?;
    saves(drive, added)?;
    parallel_saves(drive)?;
    temporary(drive)?;
    transfers(name, drive, added)
}

fn code<T>(result: io::Result<T>, want: &[u32], step: &str) -> io::Result<()> {
    match result {
        Ok(_) => Err(io::Error::other(format!("{step}: must be refused"))),
        Err(e) if e.raw_os_error().is_some_and(|c| want.contains(&(c as u32))) => Ok(()),
        Err(e) => Err(e).at(format_args!("{step}: not one of the codes {want:?}")),
    }
}

/// The path as given, without Win32 rewriting reserved names or trailing dots.
fn verbatim(path: &Path) -> PathBuf {
    let mut out = std::ffi::OsString::from(r"\\?\");
    out.push(path);
    out.into()
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn shown(name: &[u8]) -> std::ffi::OsString {
    std::ffi::OsString::from_wide(&names::to_windows(name))
}

fn linux_names(drive: &Mapping) -> io::Result<()> {
    let dir = drive.path(ODD);
    let mut listed: Vec<_> = fs::read_dir(&dir)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<_>>()?;
    let mut expected: Vec<_> = NAMES.iter().map(|n| shown(n)).collect();
    listed.sort();
    expected.sort();
    ensure!(listed == expected, "listed {listed:?}, not {expected:?}");
    for name in NAMES {
        // The listed spelling works in ordinary paths, without \\?\.
        let path = dir.join(shown(name));
        let mut file = File::open(&path).at(format_args!("open {path:?}"))?;
        let mut data = vec![];
        file.read_to_end(&mut data)?;
        same(&data, name, format_args!("{path:?}"))?;
        let mut buf = [0u16; 512];
        // SAFETY: open handle, buffer length in characters.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_NONE,
            )
        } as usize;
        ensure!(n != 0, "{path:?}: {}", io::Error::last_os_error());
        let full = std::ffi::OsString::from_wide(&buf[..n.min(buf.len())]);
        ensure!(
            Path::new(&full) == Path::new(r"\").join(ODD).join(shown(name)),
            "{path:?} calls itself {full:?}"
        );
        // Needs the drive letter as well, which the mount manager supplies.
        let real = fs::canonicalize(&path).at(format_args!("canonicalize {path:?}"))?;
        ensure!(real == verbatim(&path), "{path:?} resolves to {real:?}");
    }
    // Spellings Windows was never given, and one that could be three files.
    for raw in ["dot.", "space ", "CON", "nul.txt", "star*", "p|q"] {
        code(
            File::open(verbatim(&dir.join(raw))),
            &[ERROR_INVALID_NAME],
            raw,
        )?;
    }
    code(
        File::open(dir.join("cASE")),
        &[ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS],
        "ambiguous case",
    )?;
    println!("{} Linux names each had one working spelling", NAMES.len());
    Ok(())
}

fn long_paths(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    // Each component is 255 bytes on Linux but far fewer characters here.
    let part = "\u{65e5}".repeat(85);
    guard(drive, "long paths")?;
    let mut rel = format!("{HOME}/{}", "n".repeat(255));
    let mut dirs = vec![rel.clone()];
    for _ in 0..9 {
        rel = format!("{rel}/{part}");
        dirs.push(rel.clone());
    }
    fs::create_dir_all(verbatim(&on(drive, &rel))).at("create long path")?;
    let file = format!("{rel}/end.txt");
    let path = verbatim(&on(drive, &file));
    ensure!(path.as_os_str().encode_wide().count() > 1000, "short path");
    fs::write(&path, b"deep").at("write at a long path")?;
    same(&fs::read(&path)?, b"deep", "long path")?;
    let too_long = on(drive, &format!("{HOME}/{part}x"));
    ensure!(
        File::create_new(verbatim(&too_long)).is_err(),
        "a 256-byte Linux name was accepted"
    );
    for dir in dirs {
        added.insert(dir, Node::Dir);
    }
    added.insert(file, Node::File(b"deep".to_vec()));
    println!("paths beyond 260 characters passed");
    Ok(())
}

fn lock(file: &File, at: u32, len: u32, flags: u32) -> io::Result<()> {
    let mut place = OVERLAPPED::default();
    place.Anonymous.Anonymous.Offset = at;
    // SAFETY: synchronous handle, so the request is over when this returns.
    match unsafe { LockFileEx(file.as_raw_handle(), flags, 0, len, 0, &mut place) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn unlock(file: &File, at: u32, len: u32) -> io::Result<()> {
    // SAFETY: an open handle.
    win_ok(
        unsafe { UnlockFile(file.as_raw_handle(), at, 0, len, 0) },
        "UnlockFile",
    )
}

fn open_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

fn locks(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    const TRY: u32 = LOCKFILE_FAIL_IMMEDIATELY;
    let rel = format!("{HOME}/locked.bin");
    let mut model = pattern(40, 8192);
    let a = create_new(drive, &rel)?;
    a.seek_write(&model, 0)?;
    let b = open_rw(&on(drive, &rel))?;
    let mut buf = [0; 16];
    let busy = &[ERROR_LOCK_VIOLATION];

    lock(&a, 100, 100, LOCKFILE_EXCLUSIVE_LOCK | TRY)?;
    code(b.seek_read(&mut buf, 190), busy, "read in a locked range")?;
    code(b.seek_write(&buf, 90), busy, "write into a locked range")?;
    code(lock(&b, 199, 1, TRY), busy, "conflicting lock")?;
    b.seek_read(&mut buf, 200)?;
    same(&buf, &model[200..216], "read beside a lock")?;
    b.seek_write(b"beside", 94)?;
    a.seek_write(b"owner", 120)?;
    model[94..100].copy_from_slice(b"beside");
    model[120..125].copy_from_slice(b"owner");

    // Waits until the owner unlocks, and other requests go on meanwhile.
    thread::scope(|scope| -> io::Result<()> {
        let waiter = scope.spawn(|| lock(&b, 150, 10, LOCKFILE_EXCLUSIVE_LOCK));
        thread::sleep(Duration::from_millis(300));
        ensure!(!waiter.is_finished(), "a conflicting lock did not wait");
        a.seek_read(&mut [0; 16], 0)?;
        unlock(&a, 100, 100)?;
        waiter.join().expect("lock thread panicked")
    })?;
    code(a.seek_read(&mut buf, 150), busy, "read after the handover")?;
    unlock(&b, 150, 10)?;

    lock(&a, 0, 50, TRY)?;
    lock(&b, 0, 50, TRY).at("second shared lock")?;
    b.seek_read(&mut buf, 0)?;
    code(b.seek_write(&buf, 0), busy, "write into a shared range")?;
    // Closing a handle releases its locks.
    drop(a);
    unlock(&b, 0, 50)?;
    lock(&b, 0, 50, LOCKFILE_EXCLUSIVE_LOCK | TRY).at("lock after close")?;
    drop(b);
    reopen(drive, &rel, &model, "locks")?;
    added.insert(rel, Node::File(model));
    println!("byte-range locks passed");
    Ok(())
}

fn sharing(drive: &Mapping) -> io::Result<()> {
    let rel = format!("{HOME}/shared.bin");
    let path = on(drive, &rel);
    drop(create_new(drive, &rel)?);
    let busy = &[ERROR_SHARING_VIOLATION];
    let alone = OpenOptions::new().read(true).share_mode(0).open(&path)?;
    code(File::open(&path), busy, "open beside an exclusive handle")?;
    fs::metadata(&path).at("attributes beside an exclusive handle")?;
    drop(alone);
    let reader = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let second = File::open(&path)?;
    code(open_rw(&path), busy, "write beside a read-sharing handle")?;
    code(fs::remove_file(&path), busy, "delete beside it")?;
    drop((reader, second));
    let writer = open_rw(&path)?;
    let strict = || {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
    };
    code(strict(), busy, "deny-write open beside a writer")?;
    drop(writer);
    drop(strict()?);
    fs::remove_file(&path)?;
    println!("share modes passed");
    Ok(())
}

/// A mapped view, removed when dropped.
pub(super) struct Mapped(MEMORY_MAPPED_VIEW_ADDRESS, usize);

impl Mapped {
    pub(super) fn new(file: &File, len: usize, write: bool) -> io::Result<Self> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        let (page, access) = if write {
            (PAGE_READWRITE, FILE_MAP_WRITE)
        } else {
            (PAGE_READONLY, FILE_MAP_READ)
        };
        // SAFETY: an open file. The view keeps the section alive on its own,
        // and its length is what the section was created with.
        unsafe {
            let section = CreateFileMappingW(
                file.as_raw_handle(),
                ptr::null(),
                page,
                0,
                len as u32,
                ptr::null(),
            );
            if section.is_null() {
                return Err(io::Error::last_os_error());
            }
            let section = OwnedHandle::from_raw_handle(section);
            let view = MapViewOfFile(section.as_raw_handle(), access, 0, 0, len);
            if view.Value.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(view, len))
        }
    }

    pub(super) fn copy(&self) -> Vec<u8> {
        // SAFETY: `len` readable bytes until the view is dropped. No other
        // thread writes to it.
        unsafe { std::slice::from_raw_parts(self.0.Value.cast(), self.1) }.to_vec()
    }

    pub(super) fn put(&self, at: usize, data: &[u8]) {
        assert!(at + data.len() <= self.1);
        // SAFETY: inside the writable view, checked above.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), self.0.Value.cast::<u8>().add(at), data.len())
        }
    }

    pub(super) fn flush(&self) -> io::Result<()> {
        // SAFETY: a live view.
        win_ok(
            unsafe { FlushViewOfFile(self.0.Value, 0) },
            "FlushViewOfFile",
        )
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: mapped by `new` and not used afterwards.
        unsafe { UnmapViewOfFile(self.0) };
    }
}

fn mapped(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{HOME}/mapped.bin");
    let mut model = pattern(41, 100_001);
    let mut file = create_new(drive, &rel)?;
    file.write_all(&model)?;
    let view = Mapped::new(&file, model.len(), true).at("map for writing")?;
    same(&view.copy(), &model, "mapped contents")?;
    view.put(70_000, b"through memory");
    model[70_000..70_014].copy_from_slice(b"through memory");
    view.flush()?;
    file.sync_all()?;
    reopen(drive, &rel, &model, "after FlushViewOfFile")?;
    code(
        file.set_len(10),
        &[ERROR_USER_MAPPED_FILE],
        "truncate a mapped file",
    )?;
    // Unmapping is enough for the open file to see the last changes.
    view.put(0, b"unflushed");
    model[..9].copy_from_slice(b"unflushed");
    drop(view);
    let mut back = vec![];
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut back)?;
    same(&back, &model, "read after unmapping")?;
    // And a new view sees what was written to the file in between.
    file.seek(SeekFrom::Start(5000))?;
    file.write_all(b"through the file")?;
    model[5000..5016].copy_from_slice(b"through the file");
    let view = Mapped::new(&file, model.len(), true).at("map again")?;
    same(&view.copy(), &model, "second mapping")?;
    // The last dirty page is written after the handle is gone.
    view.put(99_999, b"zz");
    model[99_999..].copy_from_slice(b"zz");
    drop(file);
    drop(view);
    reopen(drive, &rel, &model, "after unmapping")?;
    // A section larger than the file extends it.
    let file = open_rw(&on(drive, &rel))?;
    let view = Mapped::new(&file, 120_000, true).at("map beyond the end")?;
    model.resize(120_000, 0);
    same(&view.copy(), &model, "extended mapping")?;
    view.put(119_990, b"the end");
    model[119_990..119_997].copy_from_slice(b"the end");
    drop(view);
    drop(file);
    let file = File::open(on(drive, &rel))?;
    let view = Mapped::new(&file, model.len(), false).at("map read-only")?;
    same(&view.copy(), &model, "read-only mapping")?;
    drop((view, file));
    reopen(drive, &rel, &model, "mapped file")?;
    added.insert(rel, Node::File(model));
    println!("mapped files passed");
    Ok(())
}

/// A mapping and the file it belongs to are the same data, whichever way it is
/// changed and even if both happen at once.
fn written_while_mapped(name: &str, drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{HOME}/both-ways.bin");
    // Beyond one MiB the driver updates a mapping in several steps.
    let size = if name == "ext4" { 300_001 } else { 3_000_001 };
    let mut model = pattern(42, size);
    let mut file = create_new(drive, &rel)?;
    file.write_all(&model)?;
    let other = open_rw(&on(drive, &rel))?;
    let view = Mapped::new(&file, size, true).at("map for writing")?;
    let reader = Mapped::new(&other, size, false).at("map for reading")?;
    let mut change = |at: usize, data: &[u8], mapped: bool| -> io::Result<()> {
        if mapped {
            view.put(at, data);
        } else {
            other.seek_write(data, at as u64)?;
        }
        model[at..at + data.len()].copy_from_slice(data);
        let step = format!("{} bytes at {at}, mapped: {mapped}", data.len());
        same(&view.copy(), &model, format_args!("writable view, {step}"))?;
        same(&reader.copy(), &model, format_args!("other view, {step}"))
    };
    // Unflushed changes beside, before and after written ones on one page.
    change(1, b"memory", true)?;
    change(100, b"file", false)?;
    change(90, b"memory again", true)?;
    change(95, b"file again", false)?;
    // Across many pages, some of which the mapping has changed.
    change(70_000, &pattern(43, 5000), true)?;
    change(33_333, &pattern(44, size - 50_000), false)?;
    change(size - 3, b"end", false)?;
    let mut back = vec![];
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut back)?;
    same(&back, &model, "read beside a mapping")?;
    view.flush()?;
    reopen(drive, &rel, &model, "after both kinds of changes")?;

    // Growing the file, with a changed last page.
    view.put(size - 2, b"!");
    model[size - 2] = b'!';
    let mut log = OpenOptions::new().append(true).open(on(drive, &rel))?;
    for part in [&pattern(45, 30)[..], &pattern(46, 9000)] {
        log.write_all(part)?;
        model.extend_from_slice(part);
        let longer = Mapped::new(&file, model.len(), false).at("map the longer file")?;
        same(&longer.copy(), &model, "appended to a mapped file")?;
    }
    drop(log);

    // Both at once, in turns of 64 bytes, so that they share every page.
    let part = |i: usize, round: u8| [round ^ i as u8; 64];
    let parts = 65_536 / 64;
    let rounds = 1..=30u8;
    thread::scope(|scope| -> io::Result<()> {
        let writer = scope.spawn(|| -> io::Result<()> {
            for round in rounds.clone() {
                for i in (1..parts).step_by(2) {
                    other.seek_write(&part(i, round), i as u64 * 64)?;
                }
            }
            Ok(())
        });
        for round in rounds.clone() {
            for i in (0..parts).step_by(2) {
                view.put(i * 64, &part(i, round));
            }
            view.flush()?;
        }
        writer.join().expect("writer panicked")
    })?;
    for i in 0..parts {
        model[i * 64..][..64].copy_from_slice(&part(i, 30));
    }
    same(
        &view.copy(),
        &model[..size],
        "view after simultaneous changes",
    )?;
    drop((view, reader, other, file));
    reopen(drive, &rel, &model, "after simultaneous changes")?;

    // Into pages that no one has loaded yet, so the driver has to.
    for round in 0..10 {
        let file = open_rw(&on(drive, &rel))?;
        let view = Mapped::new(&file, model.len(), true).at("map without reading")?;
        for (i, len) in [5usize, 4096, 70_000].into_iter().enumerate() {
            let at = round * 3000 + i * 100_000 + 77;
            let data = pattern((60 + round * 3 + i) as u64, len);
            file.seek_write(&data, at as u64)?;
            model[at..at + len].copy_from_slice(&data);
        }
        same(&view.copy(), &model, "written before it was loaded")?;
    }
    reopen(drive, &rel, &model, "after writing beside unloaded pages")?;
    added.insert(rel, Node::File(model));
    println!("writing to a mapped file passed");
    Ok(())
}

/// A write that Windows reports as failed must not have changed the file. Here
/// the pages of the mapping cannot be loaded in the middle of it.
fn failed_while_mapped(drive: &Mapping) -> io::Result<()> {
    let rel = format!("{HOME}/failed.bin");
    let path = on(drive, &rel);
    let mut model = pattern(50, 1_300_000);
    create_new(drive, &rel)?.write_all(&model)?;
    let file = open_rw(&path)?;
    let view = Mapped::new(&file, model.len(), true).at("map without touching")?;
    // Within a page, whole pages, several parts, and beyond the end.
    let writes = [
        (1000, 500),
        (65_536, 8192),
        (300_001, 900_000),
        (model.len() - 100, 70_000),
    ];
    for (i, (at, len)) in writes.into_iter().enumerate() {
        let new = pattern(51 + i as u64, len);
        let closed = Closed::new();
        let result = file.seek_write(&new, at as u64);
        drop(closed);
        ensure!(result.is_err(), "write {i} worked without its pages");
        same(&fs::read(&path)?, &model, "file after a failed write")?;
    }
    same(&view.copy(), &model, "view after failed writes")?;
    for (i, (at, len)) in writes.into_iter().enumerate() {
        let new = pattern(61 + i as u64, len);
        ensure!(file.seek_write(&new, at as u64)? == len, "short write");
        if model.len() < at + len {
            model.resize(at + len, 0);
        }
        model[at..at + len].copy_from_slice(&new);
        let old = view.copy();
        same(&old, &model[..old.len()], "view after a write")?;
    }
    same(&fs::read(&path)?, &model, "file after the writes")?;
    drop((view, file));
    // The fixtures are small.
    fs::remove_file(path)?;
    println!("failed writes to a mapped file passed");
    Ok(())
}

/// Copy and sync tools set the time of a file after writing it. Pages that a
/// mapping keeps must not replace it later with the same bytes.
fn times_while_mapped(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{HOME}/dated.bin");
    let path = on(drive, &rel);
    let model = pattern(49, 50_000);
    create_new(drive, &rel)?.write_all(&pattern(48, 50_000))?;
    let reader = File::open(&path)?;
    let view = Mapped::new(&reader, model.len(), false).at("map for reading")?;
    ensure!(view.copy() != model, "the old contents are already new");
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let mut writer = open_rw(&path)?;
    writer.write_all(&model)?;
    writer.set_modified(time)?;
    drop(writer);
    // Each of these writes out what is left in the pages.
    let step = |what: &str| -> io::Result<()> {
        let now = fs::metadata(&path)?.modified()?;
        ensure!(now == time, "{what}: modified {now:?}, not {time:?}");
        Ok(())
    };
    step("after closing")?;
    same(&fs::read(&path)?, &model, "read beside the mapping")?;
    step("after reading")?;
    open_rw(&path)?.sync_all()?;
    step("after a flush")?;
    same(&view.copy(), &model, "view of a dated file")?;
    drop((view, reader));
    step("after unmapping")?;
    added.insert(rel, Node::File(model));
    println!("times of a mapped file passed");
    Ok(())
}

/// Windows keeps files open that were mapped until a moment ago. Saves that
/// replace such files at the same time all have to wait until they are closed.
fn parallel_saves(drive: &Mapping) -> io::Result<()> {
    let save = |i: u64| -> io::Result<()> {
        let rel = |what: &str| format!("{HOME}/{what}-{i}");
        let (draft, target) = (rel("side draft"), rel("side target"));
        create_new(drive, &target)?.write_all(&pattern(i, 30_000))?;
        for round in 0..60 {
            let old = open_rw(&on(drive, &target))?;
            let view = Mapped::new(&old, 30_000, true)?;
            view.put(100, b"changed");
            drop((view, old));
            let model = pattern(100 + i + round, 30_000);
            create_new(drive, &draft)?.write_all(&model)?;
            fs::rename(on(drive, &draft), on(drive, &target))
                .at(format_args!("replace {target} in round {round}"))?;
            same(&fs::read(on(drive, &target))?, &model, "saved file")?;
        }
        fs::remove_file(on(drive, &target))
    };
    thread::scope(|scope| {
        let threads: Vec<_> = (0..8).map(|i| scope.spawn(move || save(i))).collect();
        threads
            .into_iter()
            .try_for_each(|t| t.join().expect("saving panicked"))
    })?;
    println!("simultaneous saves over mapped files passed");
    Ok(())
}

/// The filesystem may give a new file the number of a deleted one at once,
/// while a process still maps the old contents.
fn deleted_while_mapped(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{HOME}/successor.bin");
    let old = pattern(47, 20_000);
    let mut model = pattern(48, 20_000);
    let pair = || -> io::Result<(Mapped, File, bool)> {
        guard(drive, "delete a mapped file")?;
        let mut file = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
            .create_new(true)
            .write(true)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(on(drive, &format!("{HOME}/predecessor.bin")))?;
        file.write_all(&old)?;
        let view = Mapped::new(&file, old.len(), true).at("map a temporary file")?;
        same(&view.copy(), &old, "temporary file")?;
        let number = file_number(&file)?;
        drop(file);
        let mut file = create_new(drive, &rel)?;
        file.write_all(&model)?;
        let reused = file_number(&file)? == number;
        Ok((view, file, reused))
    };
    // Without a reused number this would not test anything.
    let mut found = None;
    for _ in 0..50 {
        let (view, file, reused) = pair()?;
        if reused {
            found = Some((view, file));
            break;
        }
        drop((view, file));
        fs::remove_file(on(drive, &rel))?;
    }
    let (view, file) = found.ok_or(io::Error::other("no new file reused a number"))?;
    let new = Mapped::new(&file, model.len(), true).at("map its successor")?;
    same(&new.copy(), &model, "successor")?;
    view.put(5000, b"must go nowhere");
    let _ = view.flush();
    new.put(9000, b"its own");
    model[9000..9007].copy_from_slice(b"its own");
    drop(view);
    same(&new.copy(), &model, "successor, after the old view")?;
    drop((new, file));
    reopen(drive, &rel, &model, "successor")?;
    added.insert(rel, Node::File(model));
    println!("deleting a mapped file whose number is reused passed");
    Ok(())
}

/// Two names of one file, both marked for deletion before either goes.
fn hard_links(drive: &Mapping) -> io::Result<()> {
    let mut open = vec![];
    for name in LINKS {
        guard(drive, "delete a hard link")?;
        let file = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(drive.path(name))?;
        open.push(file);
    }
    ensure!(
        file_number(&open[0])? == file_number(&open[1])?,
        "not the same file"
    );
    for file in &open {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: an open handle and an initialized structure of this size.
        win_ok(
            unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const info).cast(),
                    size_of_val(&info) as u32,
                )
            },
            "mark a hard link for deletion",
        )?;
    }
    drop(open);
    for name in LINKS {
        ensure!(!drive.path(name).try_exists()?, "{name} is still there");
    }
    println!("deleting two hard links at once passed");
    Ok(())
}

fn file_number(file: &File) -> io::Result<u64> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an open handle and a writable result.
    win_ok(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) },
        "GetFileInformationByHandle",
    )?;
    Ok((info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64)
}

/// Programs run from the drive and cannot be changed or removed meanwhile.
fn program(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{HOME}/whoami.exe");
    let path = on(drive, &rel);
    let source = Path::new(r"C:\Windows\System32\whoami.exe");
    guard(drive, "copy a program")?;
    fs::copy(source, &path).at("copy a program")?;
    let image = fs::read(source)?;
    let mut held = Command::new(&path)
        .creation_flags(CREATE_SUSPENDED)
        .spawn()
        .at("start a program")?;
    let write = code(
        open_rw(&path),
        &[ERROR_SHARING_VIOLATION],
        "write to a running program",
    );
    let delete = code(
        fs::remove_file(&path),
        &[ERROR_ACCESS_DENIED],
        "delete a running program",
    );
    held.kill()?;
    held.wait()?;
    write?;
    delete?;
    let out = Command::new(&path).output().at("run a program")?;
    ensure!(
        out.status.success() && out.stdout.contains(&b'\\'),
        "{:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    reopen(drive, &rel, &image, "after running")?;
    added.insert(rel, Node::File(image));
    println!("running a program passed");
    Ok(())
}

/// The ways editors replace a document with a finished draft.
fn saves(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let doc = format!("{HOME}/document.txt");
    let draft = format!("{HOME}/~draft.tmp");
    let backup = format!("{HOME}/document.bak");
    let put = |rel: &str, data: &[u8]| -> io::Result<()> {
        let mut file = create_new(drive, rel)?;
        file.write_all(data)?;
        file.sync_all()
    };
    let replace = |backup: Option<&str>| {
        let backup = backup.map(|rel| wide(&on(drive, rel)));
        // SAFETY: NUL-terminated paths, reserved arguments null.
        win_ok(
            unsafe {
                ReplaceFileW(
                    wide(&on(drive, &doc)).as_ptr(),
                    wide(&on(drive, &draft)).as_ptr(),
                    backup.as_ref().map_or(ptr::null(), |b| b.as_ptr()),
                    0,
                    ptr::null(),
                    ptr::null(),
                )
            },
            "ReplaceFileW",
        )
    };
    put(&doc, b"first")?;
    put(&draft, b"second")?;
    replace(Some(&backup)).at("with a backup")?;
    reopen(drive, &doc, b"second", "saved")?;
    reopen(drive, &backup, b"first", "backup")?;
    put(&draft, b"third")?;
    replace(None).at("without a backup")?;
    reopen(drive, &doc, b"third", "saved again")?;
    ensure!(!on(drive, &draft).try_exists()?, "the draft is still there");
    added.insert(doc, Node::File(b"third".to_vec()));
    added.insert(backup, Node::File(b"first".to_vec()));
    println!("atomic saves passed");
    Ok(())
}

fn temporary(drive: &Mapping) -> io::Result<()> {
    let path = drive.path(HOME).join("temporary.tmp");
    guard(drive, "delete on close")?;
    let mut file = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
        .create_new(true)
        .write(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(&path)
        .at("temporary file")?;
    file.write_all(b"short-lived")?;
    drop(file);
    ensure!(!path.try_exists()?, "delete-on-close left the file");
    println!("delete-on-close passed");
    Ok(())
}

/// Several copies in both directions at once, then the same amount one after
/// another for comparison.
fn transfers(name: &str, drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    const JOBS: usize = 4;
    const CHUNK: usize = 1024 * 1024;
    let size = if name == "ext4" { CHUNK / 4 } else { 8 * CHUNK };
    let data: Vec<_> = (0..JOBS).map(|i| pattern(50 + i as u64, size)).collect();
    guard(drive, "simultaneous transfers")?;
    let write = |rel: &str, data: &[u8]| -> io::Result<()> {
        let mut file = File::create_new(on(drive, rel))?;
        for part in data.chunks(CHUNK) {
            file.write_all(part)?;
        }
        file.sync_all()
    };
    let rel = |i: usize| format!("{HOME}/transfer-{i}.bin");
    let rate = |t: Duration| (JOBS * size) as f64 / t.as_secs_f64() / CHUNK as f64;

    let started = Instant::now();
    for (i, data) in data.iter().enumerate() {
        write(&rel(i), data).at("one transfer")?;
    }
    let alone = started.elapsed();
    for i in 0..JOBS {
        fs::remove_file(on(drive, &rel(i)))?;
    }
    let all = |job: &(dyn Fn(usize) -> io::Result<()> + Sync)| -> io::Result<Duration> {
        let ready = Barrier::new(JOBS);
        let started = Instant::now();
        thread::scope(|scope| {
            let jobs: Vec<_> = (0..JOBS)
                .map(|i| {
                    let ready = &ready;
                    scope.spawn(move || {
                        ready.wait();
                        job(i)
                    })
                })
                .collect();
            jobs.into_iter()
                .try_for_each(|j| j.join().expect("transfer panicked"))
        })?;
        Ok(started.elapsed())
    };
    let together = all(&|i| write(&rel(i), &data[i]))?;
    let read = all(&|i| same(&fs::read(on(drive, &rel(i)))?, &data[i], rel(i)))?;
    // Readers beside writers, each checking what it can know.
    let mixed = all(&|i| {
        let path = on(drive, &rel(i));
        if i % 2 == 0 {
            let file = open_rw(&path)?;
            for (n, part) in data[i].chunks(65_536).enumerate() {
                file.seek_write(part, n as u64 * 65_536)?;
            }
            Ok(())
        } else {
            same(&fs::read(path)?, &data[i], "read beside writers")
        }
    })?;
    println!(
        "{name}: {JOBS} files of {size} bytes, MiB/s: {:.0} written in turn, {:.0} written at once, {:.0} read at once, {:.0} mixed",
        rate(alone),
        rate(together),
        rate(read),
        rate(mixed)
    );
    for (i, data) in data.into_iter().enumerate() {
        reopen(drive, &rel(i), &data, "transfer")?;
        added.insert(rel(i), Node::File(data));
    }
    Ok(())
}

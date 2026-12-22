//! Serve a disposable fixture to the lab view through LAB_BIND_WRITE.
//! Verify the result after detach and remount. The sparse test checks ranges
//! separately to avoid allocating a buffer the size of its logical file.
//!
//! All writable checks require a guest marker and a verified lab mapping.
//! Disk, namespace and shell checks use only newly created, exclusive,
//! delete-on-close files. The namespace checks are in namespace.rs, the
//! Windows Shell checks in shell.rs.
//! Capture is optional and never overwrites a previous result.
use super::{
    decompress, mount,
    view::{check, Mapping, HELLO, LARGE},
    Fixture, FIXTURES,
};
use fscore::{BlockDev, FileDev, FileKind, Filesystem, MemDev};
use std::{
    collections::BTreeMap,
    fmt::Display,
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_EXISTS, HANDLE},
    Storage::FileSystem::{
        CopyFileW, FlushFileBuffers, GetFileSizeEx, ReadFile, SetEndOfFile, SetFilePointerEx,
        WriteFile, FILE_BEGIN,
    },
};

/// Present only on a disposable lab guest.
const MARKER: &str = r"C:\NixMount-Lab\lab-sign.id";
/// Final images are saved here for Linux validation, only if it already exists.
pub(super) const CAPTURE: &str = r"C:\NixMount-Lab\capture";
/// Directory for the write and copy test trees.
pub(super) const BASE: &str = "nixmount-lab";
/// More than 4 MiB, and not a multiple of any frame or page size.
const BIG: usize = 4 * 1024 * 1024 + 1237;
const COPY: usize = 1024 * 1024 + 333;
const CREATED: &[u8] = b"created through the NixMount lab view\n";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Write,
    Copy,
    Semantics,
    Pressure,
    Disk,
    Namespace,
    Shell,
    Windows,
}

pub fn run(mode: Mode) -> io::Result<()> {
    marker()?;
    println!("disposable guest marker {MARKER} present");
    for (name, compressed) in FIXTURES {
        image(mode, name, compressed).map_err(|e| prefix(e, name))?;
    }
    Ok(())
}

/// A failed step keeps its error kind and names the step, the error and its
/// OS code.
pub(super) trait Step<T> {
    fn at(self, step: impl Display) -> io::Result<T>;
}

impl<T> Step<T> for io::Result<T> {
    fn at(self, step: impl Display) -> io::Result<T> {
        self.map_err(|e| {
            let code = e
                .raw_os_error()
                .map_or_else(|| "none".to_owned(), |c| c.to_string());
            io::Error::new(e.kind(), format!("{step}: {e} [os code {code}]"))
        })
    }
}

fn prefix(e: io::Error, name: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{name}: {e}"))
}

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(io::Error::other(format!($($arg)+)));
        }
    };
}

pub(super) fn marker() -> io::Result<()> {
    let meta = fs::symlink_metadata(MARKER).at(format_args!(
        "disposable guest marker {MARKER} (refusing to write without it)"
    ))?;
    ensure!(meta.is_file(), "{MARKER} is not a regular file");
    Ok(())
}

/// Recheck the mapping before acquiring a writable handle by name.
pub(super) fn guard(drive: &Mapping, step: &str) -> io::Result<()> {
    marker().at(format_args!("before {step}"))?;
    drive.verify().at(format_args!("before {step}"))
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Node {
    Dir,
    File(Vec<u8>),
    Link(Vec<u8>),
    Other(FileKind),
}

/// Slash-separated paths from the volume root.
pub(super) type Tree = BTreeMap<String, Node>;

/// The guest supplies no path or image contents. Keep the original handle
/// from creation through final readback so path replacement cannot redirect I/O.
fn scratch(name: &str, bytes: &[u8]) -> io::Result<FileDev> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    marker()?;
    let dir = Path::new(r"C:\NixMount-Lab");
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "refusing redirected lab directory"
    );
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let path = dir.join(format!("scratch-{name}-{stamp:x}.img"));
    let dev = FileDev::scratch_image(&path, bytes.len() as u64).map_err(io::Error::other)?;
    dev.write_at(0, bytes).map_err(io::Error::other)?;
    dev.flush().map_err(io::Error::other)?;
    println!(
        "{name}: seeded exclusive guest scratch file {}",
        path.display()
    );
    Ok(dev)
}

fn image(mode: Mode, name: &str, compressed: &[u8]) -> io::Result<()> {
    let bytes = decompress(compressed)?;
    let pristine = walk(&*mount(name, Arc::new(Fixture(bytes.clone())), false)?)?;
    let dev: Arc<dyn BlockDev> = if matches!(
        mode,
        Mode::Disk | Mode::Namespace | Mode::Shell | Mode::Windows
    ) {
        Arc::new(scratch(name, &bytes)?)
    } else {
        Arc::new(MemDev::new(bytes))
    };
    let mut fs = mount(name, dev.clone(), true)?;
    let mut added = Tree::new();
    if mode == Mode::Windows {
        super::apps::seed(&*fs, &mut added)?;
        fs = Box::new(super::gate::Gate(fs));
    }
    let info = fs.info();
    ensure!(
        !info.read_only,
        "the engine opened the disposable copy read-only: {:?}",
        info.ro_reasons
    );
    println!(
        "{name}: disposable copy writable, {} of {} bytes free",
        info.free_bytes, info.total_bytes
    );
    let served = if mode == Mode::Semantics {
        super::semantics::run(fs)?
    } else {
        check(fs, true, |drive| match mode {
            Mode::Write => writes(drive, &mut added),
            Mode::Copy => copies(drive, &mut added),
            Mode::Semantics => unreachable!(),
            Mode::Pressure => pressure(name, drive, &mut added),
            Mode::Disk => {
                writes(drive, &mut added)?;
                pressure(name, drive, &mut added)
            }
            Mode::Namespace => super::namespace::checks(name, drive, &mut added),
            Mode::Shell => super::shell::checks(name, drive, &mut added),
            Mode::Windows => super::apps::checks(name, drive, &mut added),
        })?
    };
    ensure!(
        Arc::strong_count(&dev) == 1,
        "the engine still holds the image after detach"
    );
    if mode == Mode::Semantics {
        return super::semantics::verify(&*mount(name, dev, false)?);
    }
    let mut image = vec![0; usize::try_from(dev.len()).map_err(io::Error::other)?];
    dev.read_at(0, &mut image).map_err(io::Error::other)?;
    drop(dev);
    verify(name, &pristine, &image, &added)?;
    println!("{name}: {served} requests served, remounted image verified independently");
    match mode {
        Mode::Write | Mode::Disk => capture(name, name, &image, &added, || legend(name))?,
        // The namespace checks already printed what the image must hold.
        Mode::Namespace => capture(name, &format!("{name}-namespace"), &image, &added, || {})?,
        Mode::Shell => capture(name, &format!("{name}-shell"), &image, &added, || {})?,
        Mode::Windows => capture(name, &format!("{name}-windows"), &image, &added, || {})?,
        Mode::Copy | Mode::Semantics | Mode::Pressure => {}
    }
    Ok(())
}

/// Fill only the tiny ext4 fixture. On Btrfs force several COW commits over
/// a longer sequential transfer. Compare the exact stored prefix on
/// this drive and on a fresh independent remount.
fn pressure(name: &str, drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_DISK_FULL;
    const MIB: usize = 1024 * 1024;
    let data = pattern(10, if name == "ext4" { 12 * MIB } else { 32 * MIB });
    let mut file = create_new(drive, "transfer.bin")?;
    let mut written = 0;
    let mut full = false;
    let started = std::time::Instant::now();
    while written < data.len() {
        let end = (written + 4 * MIB).min(data.len());
        match file.write(&data[written..end]) {
            Ok(n) => {
                ensure!(
                    n == end - written,
                    "short successful WriteFile at {written}, returned {n}"
                );
                written += n;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_DISK_FULL as i32) => {
                full = true;
                break;
            }
            Err(e) => return Err(prefix(e, &format!("pressure write after {written} bytes"))),
        }
        if written % (4 * MIB) == 0 {
            file.sync_all().at("pressure sync")?;
        }
    }
    file.sync_all().at("pressure last sync")?;
    // The failed request must not extend the file by even one frame.
    let stored = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    ensure!(
        stored == written,
        "unexpected length {stored} after {written} acknowledged bytes"
    );
    drop(file);
    println!(
        "{name}: {written} bytes acknowledged, {stored} stored in {:?}, disk full={full}",
        started.elapsed()
    );
    ensure!(
        full == (name == "ext4") && written >= 4 * MIB,
        "unexpected pressure limit"
    );
    reopen(drive, "transfer.bin", &data[..stored], "pressure")?;
    let mut data = data;
    data.truncate(stored);
    added.insert("transfer.bin".to_owned(), Node::File(data));
    Ok(())
}

/// The whole tree, file contents included. The fixtures are small.
pub(super) fn walk(fs: &dyn Filesystem) -> io::Result<Tree> {
    let err = |what: &str, path: &str, e: fscore::FsError| {
        io::Error::other(format!("remount {what} of /{path}: {e}"))
    };
    let mut tree = Tree::new();
    let mut dirs = vec![(String::new(), fs.root())];
    while let Some((dir, ino)) = dirs.pop() {
        let mut entries = vec![];
        fs.read_dir(ino, 0, &mut |_, e| {
            entries.push(e);
            true
        })
        .map_err(|e| err("listing", &dir, e))?;
        for e in entries {
            let name = String::from_utf8_lossy(&e.name);
            let path = if dir.is_empty() {
                name.into_owned()
            } else {
                format!("{dir}/{name}")
            };
            let node = match e.kind {
                FileKind::Dir => {
                    dirs.push((path.clone(), e.ino));
                    Node::Dir
                }
                FileKind::File => {
                    let size = fs.stat(e.ino).map_err(|x| err("stat", &path, x))?.size;
                    let mut data = vec![0; usize::try_from(size).map_err(io::Error::other)?];
                    let mut at = 0;
                    while at < data.len() {
                        let n = fs
                            .read(e.ino, at as u64, &mut data[at..])
                            .map_err(|x| err("read", &path, x))?;
                        ensure!(n > 0, "/{path}: EOF at {at} of {size}");
                        at += n;
                    }
                    Node::File(data)
                }
                FileKind::Symlink => {
                    Node::Link(fs.read_link(e.ino).map_err(|x| err("readlink", &path, x))?)
                }
                kind => Node::Other(kind),
            };
            ensure!(
                tree.insert(path.clone(), node).is_none(),
                "/{path} listed twice"
            );
        }
    }
    Ok(tree)
}

/// Mounts the final image again on a read-only device of its own and compares
/// it with the pristine tree plus exactly the expected additions.
fn verify(name: &str, pristine: &Tree, image: &[u8], added: &Tree) -> io::Result<()> {
    let remounted = walk(&*mount(name, Arc::new(Fixture(image.to_vec())), false)?)?;
    let mut expected = pristine.clone();
    for (path, node) in added {
        ensure!(
            expected.insert(path.clone(), node.clone()).is_none(),
            "/{path} was expected as new but is in the pristine fixture"
        );
    }
    let mut problems = vec![];
    for (path, want) in &expected {
        match remounted.get(path) {
            None => problems.push(format!("/{path} is missing")),
            Some(got) if got != want => problems.push(format!(
                "/{path}: {} where {} was expected",
                describe(got, Some(want)),
                describe(want, None)
            )),
            Some(_) => {}
        }
    }
    for path in remounted.keys().filter(|p| !expected.contains_key(*p)) {
        problems.push(format!("/{path} is unexpected"));
    }
    ensure!(
        problems.is_empty(),
        "remounted image differs in {} entries: {}",
        problems.len(),
        problems
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    );
    let originals = pristine.len();
    println!(
        "{name}: {originals} original entries untouched, {} new entries exact",
        added.len()
    );
    Ok(())
}

fn describe(node: &Node, other: Option<&Node>) -> String {
    match node {
        Node::Dir => "a directory".into(),
        Node::Link(t) => format!("a symlink to {:?}", String::from_utf8_lossy(t)),
        Node::Other(k) => format!("a {k:?}"),
        Node::File(data) => match other {
            Some(Node::File(want)) => format!(
                "{} bytes (first difference at {})",
                data.len(),
                first_difference(data, want)
            ),
            _ => format!("{} bytes", data.len()),
        },
    }
}

fn first_difference(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()))
}

pub(super) fn same(got: &[u8], want: &[u8], what: impl Display) -> io::Result<()> {
    ensure!(
        got == want,
        "{what}: {} bytes where {} were expected, first difference at {}",
        got.len(),
        want.len(),
        first_difference(got, want)
    );
    Ok(())
}

/// Byte i is little-endian byte i % 8 of splitmix64((seed << 48) ^ (i / 8)).
/// Every 8-byte word differs, so a misplaced frame cannot match.
pub(super) fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let word = |i: u64| {
        let mut z = ((seed << 48) ^ i).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let mut out: Vec<u8> = (0..len.div_ceil(8) as u64)
        .flat_map(|i| word(i).to_le_bytes())
        .collect();
    out.truncate(len);
    out
}

/// FNV-1a 64, printed so the captured images can be checked elsewhere.
pub(super) fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

pub(super) fn on(drive: &Mapping, rel: &str) -> PathBuf {
    drive.path(&rel.replace('/', "\\"))
}

fn expect_exists<T>(result: io::Result<T>, step: &str) -> io::Result<()> {
    match result {
        Ok(_) => Err(io::Error::other(format!(
            "{step}: succeeded, must be refused"
        ))),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            println!("{step} refused: {e}");
            Ok(())
        }
        Err(e) => Err(e).at(format_args!("{step}: refused, but not as already existing")),
    }
}

pub(super) fn mkdir(drive: &Mapping, rel: &str, added: &mut Tree) -> io::Result<()> {
    let step = format!("mkdir {rel}");
    guard(drive, &step)?;
    fs::create_dir(on(drive, rel)).at(&step)?;
    ensure!(
        fs::metadata(on(drive, rel)).at(&step)?.is_dir(),
        "{step}: not a directory afterwards"
    );
    added.insert(rel.to_owned(), Node::Dir);
    Ok(())
}

/// A new file opened for read and write. Never an existing one.
pub(super) fn create_new(drive: &Mapping, rel: &str) -> io::Result<fs::File> {
    let step = format!("create_new {rel}");
    guard(drive, &step)?;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(on(drive, rel))
        .at(step)
}

/// An existing file, never created or truncated by the open.
fn open_existing(drive: &Mapping, rel: &str, append: bool) -> io::Result<fs::File> {
    let step = format!("open existing {rel} (append={append})");
    guard(drive, &step)?;
    let mut options = fs::OpenOptions::new();
    if append {
        options.append(true);
    } else {
        options.read(true).write(true);
    }
    options.open(on(drive, rel)).at(step)
}

/// A fresh open and a whole read, compared with the model.
pub(super) fn reopen(drive: &Mapping, rel: &str, want: &[u8], step: &str) -> io::Result<()> {
    let got = fs::read(on(drive, rel)).at(format_args!("{step}: reopen {rel}"))?;
    same(&got, want, format_args!("{step}: {rel}"))?;
    let len = fs::metadata(on(drive, rel)).at(step)?.len();
    ensure!(
        len == want.len() as u64,
        "{step}: {rel} reports {len} bytes"
    );
    Ok(())
}

fn writes(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let root = format!("{BASE}/write");
    mkdir(drive, BASE, added)?;
    mkdir(drive, &root, added)?;
    guard(drive, "duplicate mkdir")?;
    expect_exists(fs::create_dir(on(drive, &root)), "duplicate mkdir")?;
    created(drive, &root, added)?;
    edited(drive, &root, added)?;
    win32(drive, &root, added)?;
    nested(drive, &root, added)?;
    large(drive, &root, added)?;
    // The originals still read through the view, and the scratch directory
    // lists exactly what was written.
    same(&fs::read(drive.path("hello.txt"))?, HELLO, "hello.txt")?;
    same(
        &fs::read(drive.path(r"docs\nested\large.txt"))?,
        &vec![b'x'; LARGE],
        "docs/nested/large.txt",
    )?;
    let mut listed: Vec<_> = fs::read_dir(on(drive, &root))
        .at("list scratch directory")?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<_>>()
        .at("list scratch directory")?;
    listed.sort_unstable();
    let prefix = format!("{root}/");
    let mut expected: Vec<_> = added
        .keys()
        .filter_map(|p| p.strip_prefix(&prefix))
        .filter(|p| !p.contains('/'))
        .map(str::to_owned)
        .collect();
    expected.sort_unstable();
    ensure!(
        listed == expected,
        "scratch directory lists {listed:?}, expected {expected:?}"
    );
    println!("write checks passed through {}", drive.root().display());
    Ok(())
}

/// create_new, duplicate refusal open and closed, flush, reopen.
fn created(drive: &Mapping, root: &str, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{root}/created.txt");
    let mut f = create_new(drive, &rel)?;
    f.write_all(CREATED).at("write created.txt")?;
    f.sync_all().at("flush created.txt")?;
    f.seek(SeekFrom::Start(0)).at("rewind created.txt")?;
    let mut back = vec![];
    f.read_to_end(&mut back).at("read back created.txt")?;
    same(&back, CREATED, "created.txt on its own handle")?;
    guard(drive, "duplicate create_new")?;
    expect_exists(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(on(drive, &rel)),
        "duplicate create_new while open",
    )?;
    drop(f);
    guard(drive, "duplicate create_new")?;
    expect_exists(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(on(drive, &rel)),
        "duplicate create_new after close",
    )?;
    reopen(drive, &rel, CREATED, "created.txt")?;
    added.insert(rel, Node::File(CREATED.to_vec()));
    println!("create_new, duplicate refusal, flush and reopen passed");
    Ok(())
}

/// Overwrites, truncation, extension with zero fill, a hole and appends, each
/// stage closed, reopened and compared with the model.
fn edited(drive: &Mapping, root: &str, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{root}/edited.bin");
    let mut model = pattern(1, 10_000);
    let mut f = create_new(drive, &rel)?;
    f.write_all(&model).at("write edited.bin")?;
    f.seek(SeekFrom::Start(3000)).at("seek edited.bin")?;
    f.write_all(&[0xab; 500]).at("overwrite edited.bin")?;
    model[3000..3500].fill(0xab);
    // An overwrite that crosses the end of file.
    f.seek(SeekFrom::Start(9990)).at("seek edited.bin")?;
    f.write_all(b"crosses the end").at("overwrite past EOF")?;
    model.truncate(9990);
    model.extend_from_slice(b"crosses the end");
    f.sync_all().at("flush edited.bin")?;
    drop(f);
    reopen(drive, &rel, &model, "overwrite")?;

    let f = open_existing(drive, &rel, false)?;
    f.set_len(6000).at("truncate edited.bin to 6000")?;
    f.sync_all().at("flush edited.bin")?;
    drop(f);
    model.truncate(6000);
    reopen(drive, &rel, &model, "truncate")?;

    let mut f = open_existing(drive, &rel, false)?;
    f.set_len(9000).at("extend edited.bin to 9000")?;
    f.seek(SeekFrom::Start(12_000)).at("seek past EOF")?;
    f.write_all(b"tail").at("write past EOF")?;
    f.sync_all().at("flush edited.bin")?;
    drop(f);
    model.resize(12_000, 0);
    model.extend_from_slice(b"tail");
    reopen(drive, &rel, &model, "extend and hole")?;

    let mut f = open_existing(drive, &rel, true)?;
    for line in [&b"appended once\n"[..], b"appended twice\n"] {
        f.write_all(line).at("append to edited.bin")?;
        model.extend_from_slice(line);
    }
    f.sync_all().at("flush edited.bin")?;
    drop(f);
    reopen(drive, &rel, &model, "append")?;

    // Partial reads on one handle.
    let mut f = fs::File::open(on(drive, &rel)).at("open edited.bin")?;
    for (at, len) in [(0, 10), (2995, 10), (5995, 10), (11_998, 6), (12_004, 20)] {
        f.seek(SeekFrom::Start(at)).at("seek edited.bin")?;
        let mut buf = vec![0; len];
        f.read_exact(&mut buf)
            .at(format_args!("read {len} at {at}"))?;
        same(
            &buf,
            &model[at as usize..at as usize + len],
            format_args!("edited.bin at {at}"),
        )?;
    }
    added.insert(rel, Node::File(model));
    println!("seek, overwrite, truncate, zero-filled extend, hole and append passed");
    Ok(())
}

fn handle(f: &fs::File) -> HANDLE {
    f.as_raw_handle()
}

pub(super) fn win_ok(ok: i32, step: impl Display) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error()).at(step)
    } else {
        Ok(())
    }
}

fn win_seek(f: &fs::File, at: u64) -> io::Result<()> {
    let mut now = 0;
    // SAFETY: open synchronous handle, valid out pointer.
    let ok = unsafe { SetFilePointerEx(handle(f), at as i64, &mut now, FILE_BEGIN) };
    win_ok(ok, format_args!("SetFilePointerEx {at}"))?;
    ensure!(
        now as u64 == at,
        "SetFilePointerEx moved to {now}, not {at}"
    );
    Ok(())
}

fn win_write(f: &fs::File, data: &[u8]) -> io::Result<()> {
    let mut done = 0;
    // SAFETY: open synchronous handle, the buffer outlives the call.
    let ok = unsafe {
        WriteFile(
            handle(f),
            data.as_ptr(),
            u32::try_from(data.len()).map_err(io::Error::other)?,
            &mut done,
            std::ptr::null_mut(),
        )
    };
    win_ok(ok, format_args!("WriteFile {} bytes", data.len()))?;
    ensure!(
        done as usize == data.len(),
        "WriteFile wrote {done} of {}",
        data.len()
    );
    Ok(())
}

/// ReadFile until `len` bytes or end of file.
fn win_read(f: &fs::File, len: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0; len];
    let mut at = 0;
    while at < len {
        let mut done = 0;
        // SAFETY: open synchronous handle, the buffer outlives the call.
        let ok = unsafe {
            ReadFile(
                handle(f),
                out[at..].as_mut_ptr(),
                u32::try_from(len - at).map_err(io::Error::other)?,
                &mut done,
                std::ptr::null_mut(),
            )
        };
        win_ok(ok, format_args!("ReadFile {} bytes", len - at))?;
        if done == 0 {
            break;
        }
        at += done as usize;
    }
    out.truncate(at);
    Ok(out)
}

fn win_size(f: &fs::File) -> io::Result<u64> {
    let mut size = 0;
    // SAFETY: open handle, valid out pointer.
    win_ok(
        unsafe { GetFileSizeEx(handle(f), &mut size) },
        "GetFileSizeEx",
    )?;
    Ok(size as u64)
}

fn win_set_end(f: &fs::File, len: u64) -> io::Result<()> {
    win_seek(f, len)?;
    // SAFETY: open handle.
    win_ok(
        unsafe { SetEndOfFile(handle(f)) },
        format_args!("SetEndOfFile {len}"),
    )?;
    ensure!(win_size(f)? == len, "size after SetEndOfFile {len}");
    Ok(())
}

fn win_flush(f: &fs::File) -> io::Result<()> {
    // SAFETY: open handle.
    win_ok(unsafe { FlushFileBuffers(handle(f)) }, "FlushFileBuffers")
}

/// The same kinds of changes through raw Win32 calls on one handle.
fn win32(drive: &Mapping, root: &str, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{root}/win32.bin");
    let mut model = pattern(2, 20_000);
    let f = create_new(drive, &rel)?;
    for chunk in model.chunks(7001) {
        win_write(&f, chunk)?;
    }
    win_flush(&f)?;
    ensure!(win_size(&f)? == 20_000, "win32.bin size after writes");
    win_seek(&f, 5000)?;
    win_write(&f, b"WIN32")?;
    model[5000..5005].copy_from_slice(b"WIN32");
    win_set_end(&f, 15_000)?;
    model.truncate(15_000);
    win_set_end(&f, 18_000)?;
    model.resize(18_000, 0);
    win_flush(&f)?;
    win_seek(&f, 0)?;
    same(&win_read(&f, 64 * 1024)?, &model, "win32.bin by ReadFile")?;
    ensure!(win_read(&f, 1)?.is_empty(), "ReadFile at EOF returned data");
    drop(f);
    reopen(drive, &rel, &model, "win32")?;
    added.insert(rel, Node::File(model));
    println!("WriteFile, SetFilePointerEx, SetEndOfFile, FlushFileBuffers and ReadFile passed");
    Ok(())
}

/// Nested directories with a file at every level.
fn nested(drive: &Mapping, root: &str, added: &mut Tree) -> io::Result<()> {
    let deepest = format!("{root}/deep/a/b/c");
    guard(drive, "create_dir_all")?;
    fs::create_dir_all(on(drive, &deepest)).at("create_dir_all deep/a/b/c")?;
    let mut dir = root.to_owned();
    for (level, part) in ["deep", "a", "b", "c"].into_iter().enumerate() {
        dir = format!("{dir}/{part}");
        ensure!(
            fs::metadata(on(drive, &dir)).at(&dir)?.is_dir(),
            "{dir} is not a directory"
        );
        added.insert(dir.clone(), Node::Dir);
        let rel = format!("{dir}/level-{level}.txt");
        let data = format!("nested level {level}\n").into_bytes();
        let mut f = create_new(drive, &rel)?;
        f.write_all(&data).at(format_args!("write {rel}"))?;
        f.sync_all().at(format_args!("flush {rel}"))?;
        drop(f);
        reopen(drive, &rel, &data, "nested")?;
        added.insert(rel, Node::File(data));
    }
    let listed: Vec<_> = fs::read_dir(on(drive, &deepest))
        .at("list deep/a/b/c")?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<_>>()
        .at("list deep/a/b/c")?;
    ensure!(listed == ["level-3.txt"], "deep/a/b/c lists {listed:?}");
    guard(drive, "mkdir below a file")?;
    let below_file = fs::create_dir(on(drive, &format!("{root}/created.txt/below")));
    ensure!(below_file.is_err(), "a directory was created below a file");
    println!("nested mkdir and files passed");
    Ok(())
}

/// A deterministic transfer of many frames, written in uneven chunks.
fn large(drive: &Mapping, root: &str, added: &mut Tree) -> io::Result<()> {
    let rel = format!("{root}/large.bin");
    let data = pattern(3, BIG);
    let mut f = create_new(drive, &rel)?;
    let mut at = 0;
    for size in [1, 4095, 4096, 4097, 65_536, 300_001].into_iter().cycle() {
        if at == data.len() {
            break;
        }
        let end = (at + size).min(data.len());
        f.write_all(&data[at..end])
            .at(format_args!("write large.bin at {at}"))?;
        at = end;
    }
    f.sync_all().at("flush large.bin")?;
    ensure!(
        f.metadata().at("large.bin metadata")?.len() == BIG as u64,
        "large.bin size on its handle"
    );
    drop(f);
    reopen(drive, &rel, &data, "large")?;
    let f = fs::File::open(on(drive, &rel)).at("open large.bin")?;
    for at in [0, 4095, 4096, 4097, (1 << 20) - 3, BIG - 9000] {
        win_seek(&f, at as u64)?;
        let got = win_read(&f, 1 << 20)?;
        let end = (at + (1 << 20)).min(BIG);
        same(
            &got,
            &data[at..end],
            format_args!("large.bin ReadFile at {at}"),
        )?;
    }
    added.insert(rel, Node::File(data));
    println!("{BIG}-byte multi-frame transfer passed");
    Ok(())
}

/// A new local directory for copy sources and targets. Dropping it removes
/// the paths recorded in it, newest first, then the directory, and nothing
/// else. Directories are removed only when empty.
pub(super) struct Local {
    pub(super) dir: PathBuf,
    paths: Vec<PathBuf>,
}

impl Local {
    pub(super) fn new(label: &str) -> io::Result<Self> {
        marker()?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nixmount-lab-{label}-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&dir).at(format_args!("create {}", dir.display()))?;
        Ok(Self { dir, paths: vec![] })
    }

    /// A path in the directory that does not exist yet, recorded for removal.
    /// Record a parent before its children.
    pub(super) fn fresh(&mut self, name: &str) -> io::Result<PathBuf> {
        let path = self.dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    path.display().to_string(),
                ))
            }
        }
        self.paths.push(path.clone());
        Ok(path)
    }
}

impl Drop for Local {
    fn drop(&mut self) {
        for path in self.paths.iter().rev() {
            let removed = match fs::symlink_metadata(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => Err(e),
                Ok(meta) if meta.is_dir() => fs::remove_dir(path),
                Ok(_) => fs::remove_file(path),
            };
            if let Err(e) = removed {
                eprintln!("could not remove {}: {e}", path.display());
            }
        }
        if let Err(e) = fs::remove_dir(&self.dir) {
            eprintln!("could not remove {}: {e}", self.dir.display());
        }
    }
}

fn copy_file_w(from: &Path, to: &Path, step: &str) -> io::Result<()> {
    let wide = |p: &Path| -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        p.as_os_str().encode_wide().chain([0]).collect()
    };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: NUL-terminated paths. Fail if the target exists.
    win_ok(unsafe { CopyFileW(from.as_ptr(), to.as_ptr(), 1) }, step)
}

/// std::fs::copy (CopyFileExW) and CopyFileW in both directions.
fn copies(drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let root = format!("{BASE}/copy");
    let data = pattern(7, COPY);
    let mut local = Local::new("copy")?;
    let source = local.fresh("source.bin")?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&source)
        .at("create local source")?;
    f.write_all(&data).at("write local source")?;
    f.sync_all().at("flush local source")?;
    drop(f);
    mkdir(drive, BASE, added)?;
    mkdir(drive, &root, added)?;

    // Into the view. Targets are new names in a directory created here.
    let into = format!("{root}/in-std.bin");
    guard(drive, "std::fs::copy into the view")?;
    ensure!(
        fs::symlink_metadata(on(drive, &into)).is_err(),
        "{into} exists before the copy"
    );
    let n = fs::copy(&source, on(drive, &into)).at("std::fs::copy into the view")?;
    ensure!(n == COPY as u64, "std::fs::copy reported {n} bytes");
    reopen(drive, &into, &data, "copy in")?;
    added.insert(into.clone(), Node::File(data.clone()));
    let local_time = fs::metadata(&source)?.modified()?;
    let view_time = fs::metadata(on(drive, &into))?.modified()?;
    ensure!(
        local_time == view_time,
        "last write time {view_time:?} on the view, {local_time:?} at the source"
    );
    let win = format!("{root}/in-win32.bin");
    guard(drive, "CopyFileW into the view")?;
    copy_file_w(&source, &on(drive, &win), "CopyFileW into the view")?;
    reopen(drive, &win, &data, "CopyFileW in")?;
    added.insert(win, Node::File(data.clone()));
    guard(drive, "CopyFileW over an existing file")?;
    match copy_file_w(
        &source,
        &on(drive, &into),
        "CopyFileW over an existing file",
    ) {
        Err(e)
            if e.raw_os_error() == Some(ERROR_FILE_EXISTS as i32)
                || e.kind() == io::ErrorKind::AlreadyExists =>
        {
            println!("CopyFileW over an existing file refused: {e}")
        }
        Err(e) => return Err(e),
        Ok(()) => return Err(io::Error::other("CopyFileW replaced an existing file")),
    }
    reopen(drive, &into, &data, "after refused CopyFileW")?;
    println!("copy into the view passed");

    // Out of the view into new local files.
    let large = vec![b'x'; LARGE];
    for (i, (rel, want)) in [
        ("hello.txt", HELLO),
        ("docs/nested/large.txt", &large[..]),
        (into.as_str(), &data[..]),
    ]
    .into_iter()
    .enumerate()
    {
        let out = local.fresh(&format!("out-{i}.bin"))?;
        let n = fs::copy(on(drive, rel), &out).at(format_args!("std::fs::copy {rel} out"))?;
        ensure!(n == want.len() as u64, "copy of {rel} reported {n} bytes");
        same(
            &fs::read(&out).at("read local copy")?,
            want,
            format_args!("local copy of {rel}"),
        )?;
    }
    let out = local.fresh("out-win32.bin")?;
    copy_file_w(&on(drive, &into), &out, "CopyFileW out of the view")?;
    same(&fs::read(&out)?, &data, "CopyFileW copy out")?;
    drop(local);
    println!("copy out of the view passed");
    Ok(())
}

/// Saves the final image as `{file}.img`, only into an existing capture
/// directory and never over an existing file. Then prints what a validator
/// should find in it: the `legend`, then every added entry.
fn capture(
    name: &str,
    file: &str,
    image: &[u8],
    added: &Tree,
    legend: impl FnOnce(),
) -> io::Result<()> {
    match fs::symlink_metadata(CAPTURE) {
        Ok(meta) if meta.is_dir() => {}
        _ => {
            println!("{name}: no {CAPTURE} directory, image not saved");
            return Ok(());
        }
    }
    marker()?;
    let path = Path::new(CAPTURE).join(format!("{file}.img"));
    let step = format!("save {}", path.display());
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .at(&step)?;
    f.write_all(image).at(&step)?;
    f.sync_all().at(&step)?;
    println!(
        "{name}: saved {} ({} bytes, fnv1a64 {:016x})",
        path.display(),
        image.len(),
        fnv(image)
    );
    legend();
    for (path, node) in added {
        match node {
            Node::File(data) => println!(
                "{name}:   /{path}  {} bytes  fnv1a64 {:016x}",
                data.len(),
                fnv(data)
            ),
            _ => println!("{name}:   /{path}/"),
        }
    }
    Ok(())
}

/// What the write and disk checks leave behind.
fn legend(name: &str) {
    println!("{name}: pattern(seed, n) byte i = little-endian byte i%8 of splitmix64((seed<<48) ^ (i/8))");
    println!(
        "{name}: created.txt = {:?}",
        String::from_utf8_lossy(CREATED)
    );
    println!("{name}: edited.bin = pattern(1, 10000), [3000..3500) = 0xab, \"crosses the end\" at 9990, truncated to 6000, extended to 9000, \"tail\" at 12000, then \"appended once\\n\" and \"appended twice\\n\"");
    println!("{name}: win32.bin = pattern(2, 20000), \"WIN32\" at 5000, truncated to 15000, extended to 18000");
    println!("{name}: deep/.../level-N.txt = \"nested level N\\n\"; large.bin = pattern(3, {BIG})");
}

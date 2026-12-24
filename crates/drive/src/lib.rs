//! Per-volume service dispatcher. It owns the engine for the lifetime of the
//! session and may serve several requests at once. Only an explicitly writable
//! binding accepts write frames. The driver checks each handle's access rights.
//! Everything about names, sharing and pending deletions is decided here.
#![deny(unsafe_code)]
pub mod budget;
pub mod direct;
mod folded;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod host;
mod list;
pub mod names;
mod transport;
use budget::{Part, Room};
use fscore::{FileKind, Filesystem, FsError, Ino, NewNode, Owner, SetAttr, Time};
use nixmount_protocol::{
    reply::{
        FileInfo, Status, CREATED, DIRECTORY, DOES_NOT_EXIST, EXISTS, FILE, NODE, OPENED,
        OPEN_REPLY,
    },
    request::*,
};
use std::{
    collections::HashMap,
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        Arc, Mutex, MutexGuard, RwLock,
    },
};
pub use transport::Refusal;

const MAX_HANDLES: usize = 65536;
/// Bytes for each UTF-16 unit in their paths. Whoever watches a folder keeps its path once more.
const PATH: usize = 4;
/// Data accepted but not yet part of a complete write.
const MAX_STAGED: usize = 256 * 1024 * 1024;
const SEPARATOR: u16 = b'\\' as u16;
const READ_ONLY_ATTRIBUTE: u32 = 1;
const WRITE_BITS: u32 = 0o222;

/// In a disposition, which only [`direct`] can ask for: the name seems gone as soon as this handle
/// is closed, and not only with the last one.
const EARLY: u64 = 4;

/// A name in a directory.
type Link = (Ino, Vec<u8>);

/// A refusal the client sees as such, or an engine error.
#[derive(Debug)]
enum Fail {
    Status(Status),
    Fs(FsError),
}

impl From<FsError> for Fail {
    fn from(e: FsError) -> Self {
        Fail::Fs(e)
    }
}

type Result<T> = std::result::Result<T, Fail>;

fn refuse<T>(status: Status) -> Result<T> {
    Err(Fail::Status(status))
}

impl Fail {
    fn status(&self) -> Status {
        match self {
            Fail::Status(s) => *s,
            Fail::Fs(e) => match e {
                FsError::NotFound => Status::Missing,
                FsError::NotEmpty => Status::NotEmpty,
                FsError::CrossDevice => Status::CrossDevice,
                FsError::Invalid(_) => Status::Invalid,
                FsError::NotDir => Status::NotDir,
                FsError::IsDir => Status::IsDir,
                FsError::Exists => Status::Exists,
                FsError::NoSpace => Status::NoSpace,
                FsError::ReadOnly => Status::ReadOnly,
                FsError::NameTooLong => Status::BadName,
                FsError::Unsupported(_) => Status::Unsupported,
                _ => Status::Io,
            },
        }
    }
}

struct Open {
    /// None once the last link is gone, so a surviving file mapping can never
    /// reach an unrelated file that reuses the inode number.
    ino: Option<Ino>,
    parent: Ino,
    name: Vec<u8>,
    /// Below the volume root, with a leading separator except for the root.
    path: Vec<u16>,
    rights: u32,
    share: u8,
    delete_on_close: bool,
    /// The application still holds this handle.
    live: bool,
    scan: Mutex<list::Scan>,
}

impl Open {
    fn uses(&self) -> u8 {
        sharing(self.rights)
    }

    fn link(&self) -> Link {
        (self.parent, self.name.clone())
    }
}

/// FILE_SHARE_READ, WRITE and DELETE bits another handle must permit.
fn sharing(rights: u32) -> u8 {
    u8::from(rights & (READ_DATA | EXECUTE) != 0)
        | u8::from(rights & (WRITE_DATA | APPEND_DATA) != 0) << 1
        | u8::from(rights & DELETE != 0) << 2
}

/// A name that goes with the last live handle opened by it.
struct Deletion {
    ino: Ino,
    /// Handles that want it to seem gone as soon as one of them is closed.
    early: Vec<u64>,
    /// And now it does. Whoever still has the file open can go on using it.
    hidden: bool,
}

impl Deletion {
    fn of(ino: Ino) -> Self {
        Self {
            ino,
            early: vec![],
            hidden: false,
        }
    }
}

struct State {
    handles: HashMap<u64, Open>,
    /// How long their paths are together.
    paths: usize,
    /// For those, and for one that is being opened.
    room: Part,
    /// Live handles of each inode.
    live: HashMap<Ino, Vec<u64>>,
    pending: HashMap<Link, Deletion>,
    /// Node of each inode with handles, live or not, and their number. A new
    /// file that reuses the number of a deleted one gets another node.
    nodes: HashMap<Ino, (u64, usize)>,
}

impl State {
    /// Sets room aside for paths of this length together. Follow it with [`State::settle`].
    fn fits(&mut self, paths: usize) -> bool {
        self.room.hold(paths * PATH)
    }

    /// Gives back what the paths don't need.
    fn settle(&mut self) {
        self.room.hold(self.paths * PATH);
    }

    /// Whether this name on the disk is one that nobody may find any more.
    fn hides(&self, dir: Ino, name: &[u8]) -> bool {
        !self.pending.is_empty()
            && self.pending.get(&(dir, name.to_vec())).is_some_and(|d| d.hidden)
    }

    fn get(&self, handle: u64) -> Result<(&Open, Ino)> {
        let Some(open) = self.handles.get(&handle) else {
            return refuse(Status::Invalid);
        };
        match open.ino {
            Some(ino) => Ok((open, ino)),
            None => refuse(Status::Missing),
        }
    }
}

struct StagedWrite {
    handle: u64,
    offset: u64,
    total: usize,
    data: Vec<u8>,
}

pub struct Session {
    fs: Arc<dyn Filesystem>,
    id: NonZeroU64,
    writable: bool,
    /// Shared by data and metadata requests, exclusive for anything that
    /// opens, closes or moves a name.
    state: RwLock<State>,
    folded: Mutex<folded::Folded>,
    staged: Mutex<HashMap<u64, StagedWrite>>,
    /// Orders appends with every other change of a file's size.
    writes: Mutex<()>,
    last_id: AtomicU64,
    failed: AtomicBool,
    dirty: AtomicBool,
    /// Changes so far, and how many ticks have seen uncommitted ones.
    changes: AtomicU64,
    waited: Mutex<(u64, u32)>,
}

fn io(message: &'static str) -> FsError {
    FsError::Io(std::io::Error::other(message))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn units(bytes: &[u8]) -> Vec<u16> {
    let pairs = bytes.as_chunks::<2>().0.iter();
    pairs.map(|p| u16::from_le_bytes(*p)).collect()
}

fn from_filetime(bytes: &[u8]) -> Result<Option<Time>> {
    let ticks = i64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| Fail::Status(Status::Invalid))?,
    );
    // Control values for automatic updates carry no timestamp to store.
    match ticks {
        -2..=0 => Ok(None),
        1.. => Ok(Some(Time {
            sec: ticks / 10_000_000 - 11_644_473_600,
            nsec: ((ticks % 10_000_000) * 100) as u32,
        })),
        _ => refuse(Status::Invalid),
    }
}

fn filetime(t: Time) -> u64 {
    let ticks = (i128::from(t.sec) + 11_644_473_600) * 10_000_000 + i128::from(t.nsec / 100);
    ticks.clamp(0, i128::from(i64::MAX)) as u64
}

/// Exact, or refused: two inodes may never share a Windows file ID.
fn object(ino: Ino) -> Result<u64> {
    if ino.id == 0 || ino.id >> 40 != 0 || ino.tree >> 24 != 0 {
        return refuse(Status::Unsupported);
    }
    Ok(ino.tree << 40 | ino.id)
}

/// The space of deleted files only becomes available with the next commit. An
/// engine that runs out commits and undoes the change, which may then fit.
fn with_freed<T>(change: impl Fn() -> fscore::Result<T>) -> fscore::Result<T> {
    match change() {
        Err(FsError::NoSpace) => change(),
        result => result,
    }
}

impl Session {
    /// The transport must issue a fresh ID on each attach. Write permission
    /// comes from service policy and the opened engine, never a request flag.
    pub fn new(fs: impl Into<Arc<dyn Filesystem>>, id: NonZeroU64, allow_write: bool) -> Self {
        let fs = fs.into();
        let root = fs.root();
        let room = Room::default();
        let mut state = State {
            handles: HashMap::new(),
            paths: 0,
            room: room.paths.part(),
            live: HashMap::new(),
            pending: HashMap::new(),
            nodes: HashMap::new(),
        };
        state.handles.insert(
            ROOT,
            Open {
                ino: Some(root),
                parent: root,
                name: vec![],
                path: vec![],
                rights: 0,
                share: 7,
                delete_on_close: false,
                live: true,
                scan: Mutex::default(),
            },
        );
        Self {
            writable: allow_write && !fs.info().read_only,
            fs,
            id,
            state: RwLock::new(state),
            folded: Mutex::new(folded::Folded::new(room.names.part())),
            staged: Mutex::default(),
            writes: Mutex::default(),
            last_id: AtomicU64::new(ROOT),
            failed: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
            changes: AtomicU64::new(0),
            waited: Mutex::default(),
        }
    }

    /// Takes memory from this instead of from a limit of its own.
    pub fn draw_from(&mut self, room: &Room) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        state.room = room.paths.part();
        state.settle();
        *self.folded.get_mut().unwrap_or_else(|e| e.into_inner()) =
            folded::Folded::new(room.names.part());
    }

    pub fn writable(&self) -> bool {
        self.writable
    }

    /// A change or commit failed, so none is accepted any more. The service
    /// should end the session: the image may be gone, and a new mount starts
    /// from the last commit.
    pub fn failed(&self) -> bool {
        self.failed.load(SeqCst)
    }

    /// Returns the reply value and the payload length. An engine error may
    /// leave a partial change, so it is never retried here. Running out of
    /// space is the exception, see [`with_freed`].
    fn execute(&self, r: &Request<'_>, out: &mut [u8]) -> Result<(u64, usize)> {
        use Op::*;
        let mutation = match r.op {
            Open => OpenArgs::unpack(r.offset).is_none_or(OpenArgs::mutating),
            _ => !matches!(r.op, Read | List | Info | Name | Volume | Cleanup | Close),
        };
        if mutation && !self.writable {
            return Err(FsError::ReadOnly.into());
        }
        if mutation && self.failed() {
            return Err(io("a prior write or flush failed").into());
        }
        let result = match r.op {
            Open | Move | Replace | Disposition | Cleanup | Close => {
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                self.exclusive(&mut state, r, out)
            }
            _ => {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                self.shared(&state, r, out)
            }
        };
        let fatal = matches!(&result, Err(Fail::Fs(FsError::Io(_) | FsError::Corrupt(_))));
        // A late flush must never turn an earlier media failure into a
        // successful durability acknowledgement.
        if (fatal && (mutation || r.op == Cleanup)) || (r.op == Flush && result.is_err()) {
            self.failed.store(true, SeqCst);
        }
        result
    }

    fn changed(&self) {
        self.changes.fetch_add(1, SeqCst);
        self.dirty.store(true, SeqCst);
    }

    fn sync(&self) -> Result<()> {
        // Cleared first: a change made meanwhile needs another commit.
        self.dirty.store(false, SeqCst);
        Ok(self.fs.sync()?)
    }

    /// Call once a second. Commits after a second without changes, or after
    /// five seconds of continuous ones, so that finished work soon survives
    /// an unplugged drive even if the application never asked for a flush.
    pub fn tick(&self) {
        let changes = self.changes.load(SeqCst);
        let mut waited = lock(&self.waited);
        if !self.dirty.load(SeqCst) || self.failed() {
            *waited = (changes, 0);
            return;
        }
        waited.1 += 1;
        if waited.0 != changes && waited.1 < 5 {
            waited.0 = changes;
            return;
        }
        *waited = (changes, 0);
        if self.sync().is_err() {
            self.failed.store(true, SeqCst);
        }
    }

    fn info(&self, ino: Ino) -> Result<FileInfo> {
        let st = self.fs.stat(ino)?;
        let kind = match st.kind {
            FileKind::File => FILE,
            FileKind::Dir => DIRECTORY,
            _ => return refuse(Status::Unsupported),
        };
        Ok(FileInfo {
            kind,
            // Windows gives this attribute no such meaning on directories.
            read_only: kind == FILE && st.mode & WRITE_BITS == 0,
            deleting: false,
            links: st.nlink,
            object: object(ino)?,
            size: if kind == FILE { st.size } else { 0 },
            allocated: st.alloc,
            times: [st.crtime, st.atime, st.mtime, st.ctime].map(filetime),
        })
    }

    fn file(&self, ino: Ino) -> Result<u64> {
        let st = self.fs.stat(ino)?;
        match st.kind {
            FileKind::File => Ok(st.size),
            _ => refuse(Status::IsDir),
        }
    }

    /// Writes everything or nothing and returns the end of the written range.
    fn write(&self, ino: Ino, offset: u64, data: &[u8]) -> Result<(u64, usize)> {
        let _order = lock(&self.writes);
        let size = self.file(ino)?;
        let at = if offset == APPEND { size } else { offset };
        let end = at.checked_add(data.len() as u64);
        let Some(end) = end.filter(|&end| end <= i64::MAX as u64) else {
            return refuse(Status::Invalid);
        };
        self.changed();
        with_freed(|| self.fs.write_full(ino, at, data))?;
        Ok((end, 0))
    }

    fn shared(&self, state: &State, r: &Request<'_>, out: &mut [u8]) -> Result<(u64, usize)> {
        if r.op == Op::WritePart {
            return self.write_part(state, r);
        }
        let (open, ino) = state.get(r.handle)?;
        match r.op {
            Op::Read => {
                self.file(ino)?;
                let out = out.get_mut(..r.length as usize);
                let out = out.ok_or(Fail::Status(Status::Invalid))?;
                Ok((0, self.fs.read(ino, r.offset, out)?))
            }
            Op::Write => self.write(ino, r.offset, r.data),
            Op::WriteBack => {
                let _order = lock(&self.writes);
                let left = self.file(ino)?.saturating_sub(r.offset);
                let data = &r.data[..left.min(r.data.len() as u64) as usize];
                if !data.is_empty() {
                    self.changed();
                    with_freed(|| self.fs.write_full(ino, r.offset, data))?;
                }
                Ok((0, 0))
            }
            Op::BeginWrite => {
                self.file(ino)?;
                let total = r.write_size().ok_or(Fail::Status(Status::Invalid))?;
                let mut staged = lock(&self.staged);
                let mut data = vec![];
                if staged.values().map(|w| w.total).sum::<usize>() + total > MAX_STAGED
                    || data.try_reserve_exact(total).is_err()
                {
                    return refuse(Status::NoSpace);
                }
                let token = self.last_id.fetch_add(1, SeqCst) + 1;
                let write = StagedWrite {
                    handle: r.handle,
                    offset: r.offset,
                    total,
                    data,
                };
                staged.insert(token, write);
                Ok((token, 0))
            }
            Op::Truncate => {
                let _order = lock(&self.writes);
                self.file(ino)?;
                self.changed();
                let attr = SetAttr {
                    size: Some(r.offset),
                    ..Default::default()
                };
                self.fs.set_attr(ino, &attr)?;
                Ok((0, 0))
            }
            Op::SetInfo => {
                let (times, attributes) = r.data.split_at(24);
                let mut attr = SetAttr {
                    crtime: from_filetime(&times[..8])?,
                    atime: from_filetime(&times[8..16])?,
                    mtime: from_filetime(&times[16..])?,
                    ..Default::default()
                };
                let attributes = u32::from_le_bytes(attributes.try_into().unwrap_or_default());
                let st = self.fs.stat(ino)?;
                let read_only = attributes & READ_ONLY_ATTRIBUTE != 0;
                // Zero means unchanged. Linux has no counterpart for the rest.
                if attributes != 0
                    && st.kind == FileKind::File
                    && read_only != (st.mode & WRITE_BITS == 0)
                {
                    attr.mode = Some(if read_only {
                        st.mode & !WRITE_BITS
                    } else {
                        st.mode | 0o200
                    });
                }
                self.changed();
                self.fs.set_attr(ino, &attr)?;
                Ok((0, 0))
            }
            Op::Flush => self.sync().map(|()| (0, 0)),
            Op::List => {
                let args = ListArgs::unpack(r.offset).ok_or(Fail::Status(Status::Invalid))?;
                self.list(state, open, ino, &args, r.data, out).map(|n| (0, n))
            }
            Op::Info => {
                let mut info = self.info(ino)?;
                info.deleting = state.pending.contains_key(&open.link());
                let info = info.encode();
                out[..info.len()].copy_from_slice(&info);
                Ok((0, info.len()))
            }
            Op::Name => {
                let path = if open.path.is_empty() {
                    &[SEPARATOR]
                } else {
                    &open.path[..]
                };
                if path.len() * 2 > nixmount_protocol::reply::MAX_READ {
                    return refuse(Status::BadName);
                }
                for (dst, unit) in out.as_chunks_mut::<2>().0.iter_mut().zip(path) {
                    *dst = unit.to_le_bytes();
                }
                Ok((0, path.len() * 2))
            }
            Op::Volume => {
                let info = self.fs.info();
                out[..8].copy_from_slice(&info.free_bytes.to_le_bytes());
                Ok((info.total_bytes, 8))
            }
            _ => refuse(Status::Unsupported),
        }
    }

    /// Any wrong continuation discards the write. Staged bytes are never
    /// visible through the filesystem.
    fn write_part(&self, state: &State, r: &Request<'_>) -> Result<(u64, usize)> {
        let complete = {
            let mut staged = lock(&self.staged);
            let Some(mut w) = staged.remove(&r.handle) else {
                return refuse(Status::Invalid);
            };
            let left = w.total - w.data.len();
            if r.offset != w.data.len() as u64
                || r.data.len() != left.min(nixmount_protocol::reply::MAX_WRITE)
            {
                return refuse(Status::Invalid);
            }
            w.data.extend_from_slice(r.data);
            if w.data.len() < w.total {
                staged.insert(r.handle, w);
                return Ok((0, 0));
            }
            w
        };
        self.write(
            state.get(complete.handle)?.1,
            complete.offset,
            &complete.data,
        )
    }

    fn exclusive(
        &self,
        state: &mut State,
        r: &Request<'_>,
        out: &mut [u8],
    ) -> Result<(u64, usize)> {
        match r.op {
            Op::Open => {
                let (handle, result, node, info) = self.open(state, r)?;
                let (head, rest) = out[..OPEN_REPLY].split_at_mut(NODE);
                head.fill(0);
                head[0] = result;
                rest[..8].copy_from_slice(&node.to_le_bytes());
                rest[8..].copy_from_slice(&info.encode());
                return Ok((handle, OPEN_REPLY));
            }
            Op::Move | Op::Replace => self.rename(state, r)?,
            Op::Disposition => self.disposition(state, r)?,
            _ => {
                if r.op == Op::Close {
                    if let Some(f) = state.handles.get_mut(&r.handle) {
                        f.delete_on_close = false;
                    }
                }
                let result = self.cleanup(state, r.handle);
                if r.op == Op::Close {
                    let old = state.handles.remove(&r.handle);
                    state.paths -= old.as_ref().map_or(0, |f| f.path.len());
                    state.settle();
                    let ino = old.and_then(|f| f.ino);
                    if let Some((ino, (_, handles))) =
                        ino.and_then(|i| Some((i, state.nodes.get_mut(&i)?)))
                    {
                        *handles -= 1;
                        if *handles == 0 {
                            state.nodes.remove(&ino);
                        }
                    }
                }
                result?;
            }
        }
        Ok((0, 0))
    }

    fn directory(&self, state: &State, ino: Ino) -> Result<()> {
        if state.pending.values().any(|d| d.ino == ino) {
            return refuse(Status::Pending);
        }
        match self.fs.stat(ino)?.kind {
            FileKind::Dir => Ok(()),
            _ => refuse(Status::NotDir),
        }
    }

    /// The stored name and inode behind a Windows name: the exact match, else
    /// the only one that differs in case. More than one is never guessed.
    fn resolve(&self, state: &State, dir: Ino, name: &[u16]) -> Result<Option<(Vec<u8>, Ino)>> {
        let Some(exact) = names::from_windows(name) else {
            return refuse(Status::BadName);
        };
        match self.fs.lookup(dir, &exact) {
            Ok(_) if state.hides(dir, &exact) => {}
            Ok(ino) => return Ok(Some((exact, ino))),
            Err(FsError::NotFound | FsError::NameTooLong) => {}
            Err(e) => return Err(e.into()),
        }
        let hidden = |name: &[u8]| state.hides(dir, name);
        let found = lock(&self.folded).find(&*self.fs, dir, name, &hidden)?;
        match &found[..] {
            [] => Ok(None),
            [one] => Ok(Some((one.clone(), self.fs.lookup(dir, one)?))),
            _ => refuse(Status::Exists),
        }
    }

    fn open(&self, state: &mut State, r: &Request<'_>) -> Result<(u64, u8, u64, FileInfo)> {
        // A path is never longer than the name it was opened with and a separator.
        let path = state.get(r.handle)?.0.path.len() + r.data.len() / 2 + 1;
        if state.handles.len() >= MAX_HANDLES || !state.fits(state.paths + path) {
            return refuse(Status::NoSpace);
        }
        let opened = self.open_path(state, r);
        state.settle();
        opened
    }

    fn open_path(&self, state: &mut State, r: &Request<'_>) -> Result<(u64, u8, u64, FileInfo)> {
        let args = OpenArgs::unpack(r.offset).ok_or(Fail::Status(Status::Invalid))?;
        let (base, mut dir) = state.get(r.handle)?;
        let mut path = units(r.data);
        if path.first() == Some(&SEPARATOR) {
            path.remove(0);
        }
        let trailing = path.last() == Some(&SEPARATOR);
        if trailing {
            path.pop();
        }
        let wants_dir = args.flags & DIRECTORY_FILE != 0;
        let not_dir = args.flags & NON_DIRECTORY_FILE != 0;
        if wants_dir && (not_dir || args.overwrites()) {
            return refuse(Status::Invalid);
        }
        let mut full = base.path.clone();
        let (mut parent, mut name) = (base.parent, base.name.clone());
        let mut target = Some(dir);
        let mut parts = path.split(|&c| c == SEPARATOR).peekable();
        if path.is_empty() {
            if args.flags & TARGET_PARENT != 0 || !matches!(args.disposition, OPEN | OPEN_IF) {
                return refuse(Status::Denied);
            }
            parts.next();
        }
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            match self.directory(state, dir) {
                Err(Fail::Status(Status::NotDir)) => return refuse(Status::NoPath),
                other => other?,
            }
            let found = self.resolve(state, dir, part)?;
            if last && args.flags & TARGET_PARENT != 0 {
                let result = if found.is_some() {
                    EXISTS
                } else {
                    DOES_NOT_EXIST
                };
                return self.publish(state, dir, parent, name, full, args, result);
            }
            if found.is_none() && !last {
                return refuse(Status::NoPath);
            }
            parent = dir;
            (name, target) = match found {
                Some((name, ino)) => (name, Some(ino)),
                None => match names::from_windows(part) {
                    Some(name) => (name, None),
                    None => return refuse(Status::BadName),
                },
            };
            full.push(SEPARATOR);
            full.extend(names::to_windows(&name));
            dir = target.unwrap_or(dir);
        }
        let Some(ino) = target else {
            if matches!(args.disposition, OPEN | OVERWRITE) {
                return refuse(Status::Missing);
            }
            if trailing && !wants_dir {
                return refuse(Status::NotDir);
            }
            let ino = self.create(state, parent, &name, wants_dir, args.attributes)?;
            return self.publish(state, ino, parent, name, full, args, CREATED);
        };
        let info = self.info(ino)?;
        if trailing && (info.kind == FILE || not_dir) {
            return refuse(if info.kind == FILE {
                Status::NotDir
            } else {
                Status::IsDir
            });
        }
        if args.disposition == CREATE {
            return refuse(Status::Exists);
        }
        if state.pending.contains_key(&(parent, name.clone())) {
            return refuse(Status::Pending);
        }
        if info.kind == DIRECTORY && (not_dir || args.overwrites()) {
            return refuse(Status::IsDir);
        }
        if info.kind == FILE && wants_dir {
            return refuse(Status::NotDir);
        }
        let changes = args.rights & (WRITE_DATA | APPEND_DATA) != 0
            || args.overwrites()
            || args.flags & DELETE_ON_CLOSE != 0;
        if info.read_only && changes {
            return refuse(Status::Denied);
        }
        self.publish(state, ino, parent, name, full, args, OPENED)
    }

    fn create(
        &self,
        state: &mut State,
        dir: Ino,
        name: &[u8],
        is_dir: bool,
        attributes: u16,
    ) -> Result<Ino> {
        self.vacate(state, dir, name)?;
        let owner = self.fs.stat(dir)?;
        let (node, mut mode) = if is_dir {
            (NewNode::Dir, 0o700)
        } else {
            (NewNode::File, 0o600)
        };
        if !is_dir && u32::from(attributes) & READ_ONLY_ATTRIBUTE != 0 {
            mode &= !WRITE_BITS;
        }
        self.changed();
        let owner = Owner {
            uid: owner.uid,
            gid: owner.gid,
            mode,
        };
        let ino = with_freed(|| self.fs.create(dir, name, node.clone(), owner))?;
        lock(&self.folded).added(dir, name);
        Ok(ino)
    }

    #[allow(clippy::too_many_arguments)]
    fn publish(
        &self,
        state: &mut State,
        ino: Ino,
        parent: Ino,
        name: Vec<u8>,
        path: Vec<u16>,
        args: OpenArgs,
        result: u8,
    ) -> Result<(u64, u8, u64, FileInfo)> {
        let info = self.info(ino)?;
        // Overwriting changes the data even if the handle cannot write.
        let uses = sharing(args.rights) | u8::from(args.overwrites()) << 1;
        for other in state.live.get(&ino).into_iter().flatten() {
            let Some(other) = state.handles.get(other) else {
                continue;
            };
            let theirs = other.uses();
            if uses != 0 && theirs != 0 && (uses & !other.share != 0 || theirs & !args.share != 0) {
                return refuse(Status::Sharing);
            }
        }
        let handle = self.last_id.fetch_add(1, SeqCst) + 1;
        state.live.entry(ino).or_default().push(handle);
        let (node, handles) = state.nodes.entry(ino).or_insert((handle, 0));
        *handles += 1;
        let node = *node;
        let open = Open {
            ino: Some(ino),
            parent,
            name,
            path,
            rights: args.rights,
            share: args.share,
            delete_on_close: args.flags & DELETE_ON_CLOSE != 0,
            live: true,
            scan: Mutex::default(),
        };
        state.paths += open.path.len();
        state.handles.insert(handle, open);
        Ok((handle, result, node, info))
    }

    /// Never reconstruct a source path from caller text. Recheck the exact
    /// link we opened, including the Btrfs subvolume it belongs to.
    fn link<'a>(&self, state: &'a State, handle: u64) -> Result<(&'a Open, Ino)> {
        let (f, ino) = state.get(handle)?;
        if ino == self.fs.root() || ino.tree != f.parent.tree {
            return refuse(Status::Unsupported);
        }
        if self.fs.lookup(f.parent, &f.name)? != ino {
            return refuse(Status::Invalid);
        }
        Ok((f, ino))
    }

    /// Makes a name on the disk free that nobody can find any more.
    fn vacate(&self, state: &mut State, dir: Ino, name: &[u8]) -> Result<()> {
        if !state.hides(dir, name) {
            return Ok(());
        }
        self.aside(state, &(dir, name.to_vec()), dir)
    }

    /// Gives a file that is gone for everybody but whoever has it open another name in `to`. After
    /// a power cut it is still there.
    fn aside(&self, state: &mut State, link: &Link, to: Ino) -> Result<()> {
        let name = loop {
            let n = self.last_id.fetch_add(1, SeqCst);
            let name = format!(".nixmount-deleted-{n}").into_bytes();
            match self.fs.lookup(to, &name) {
                Ok(_) => {}
                Err(FsError::NotFound) => break name,
                Err(e) => return Err(e.into()),
            }
        };
        self.changed();
        self.fs.rename(link.0, &link.1, to, &name, false)?;
        lock(&self.folded).removed(link.0, &link.1);
        let Some(deletion) = state.pending.remove(link) else {
            return Ok(());
        };
        let same = |f: &&mut Open| f.parent == link.0 && f.name == link.1;
        for f in state.handles.values_mut().filter(same) {
            f.parent = to;
            f.name = name.clone();
        }
        state.pending.insert((to, name), deletion);
        Ok(())
    }

    /// Nothing, delete with the last handle, also if it is read-only, and [`EARLY`].
    fn disposition(&self, state: &mut State, r: &Request<'_>) -> Result<()> {
        let link = state.get(r.handle)?.0.link();
        let hidden = state.hides(link.0, &link.1);
        if r.offset == 0 {
            if hidden {
                return refuse(Status::Missing);
            }
            state.pending.remove(&link);
            return Ok(());
        }
        if hidden {
            return Ok(());
        }
        let (_, ino) = self.link(state, r.handle)?;
        if r.offset & 2 == 0 && self.info(ino)?.read_only {
            return refuse(Status::Denied);
        }
        if self.fs.stat(ino)?.kind == FileKind::Dir {
            let mut empty = true;
            self.fs.read_dir(ino, 0, &mut |_, e| {
                empty = state.hides(ino, &e.name);
                empty
            })?;
            if !empty {
                return refuse(Status::NotEmpty);
            }
        }
        let deletion = state.pending.entry(link).or_insert(Deletion::of(ino));
        if r.offset & EARLY != 0 && !deletion.early.contains(&r.handle) {
            deletion.early.push(r.handle);
        }
        Ok(())
    }

    /// The last live handle opened by a link completes its pending delete, and one that asked for
    /// it early hides the name until then. The handle stops counting for sharing even if that fails.
    fn cleanup(&self, state: &mut State, handle: u64) -> Result<()> {
        let Some(f) = state.handles.get_mut(&handle).filter(|_| handle != ROOT) else {
            return refuse(Status::Invalid);
        };
        if !std::mem::replace(&mut f.live, false) {
            return Ok(());
        }
        let Some(ino) = f.ino else { return Ok(()) };
        let link = f.link();
        if f.delete_on_close {
            state.pending.entry(link.clone()).or_insert(Deletion::of(ino));
        }
        if let Some(live) = state.live.get_mut(&ino) {
            live.retain(|&h| h != handle);
            let handles = &state.handles;
            let same = |h: &u64| handles.get(h).is_some_and(|o| o.link() == link);
            if live.iter().any(same) {
                let deletion = state.pending.get_mut(&link);
                if let Some(d) = deletion.filter(|d| d.early.contains(&handle)) {
                    d.hidden = true;
                    lock(&self.folded).removed(link.0, &link.1);
                }
                return Ok(());
            }
            if live.is_empty() {
                state.live.remove(&ino);
            }
        }
        if state.pending.remove(&link).is_none() {
            return Ok(());
        }
        let (parent, name) = link;
        if self.failed() {
            return Err(io("a prior write or flush failed").into());
        }
        if self.fs.lookup(parent, &name)? != ino {
            return refuse(Status::Invalid);
        }
        let st = self.fs.stat(ino)?;
        self.changed();
        if st.kind == FileKind::Dir {
            // It may have files that seem gone already.
            let left: Vec<Link> = state.pending.keys().filter(|l| l.0 == ino).cloned().collect();
            for link in left {
                self.aside(state, &link, parent)?;
            }
            self.fs.rmdir(parent, &name)?;
            lock(&self.folded).forget(ino);
        } else {
            self.fs.unlink(parent, &name)?;
        }
        lock(&self.folded).removed(parent, &name);
        if st.kind == FileKind::Dir || st.nlink == 1 {
            for other in state.handles.values_mut().filter(|f| f.ino == Some(ino)) {
                other.ino = None;
            }
            state.nodes.remove(&ino);
        }
        Ok(())
    }

    fn rename(&self, state: &mut State, r: &Request<'_>) -> Result<()> {
        let (f, ino) = self.link(state, r.handle)?;
        let (from, old) = f.link();
        if state.pending.contains_key(&(from, old.clone())) {
            return refuse(Status::Pending);
        }
        let (to, mut path) = if r.offset == 0 {
            let end = f.path.iter().rposition(|&c| c == SEPARATOR).unwrap_or(0);
            (from, f.path[..end].to_vec())
        } else {
            let (dir, to) = state.get(r.offset)?;
            (to, dir.path.clone())
        };
        self.directory(state, to)?;
        let wanted = units(r.data);
        let Some(mut new) = names::from_windows(&wanted) else {
            return refuse(Status::BadName);
        };
        let is_dir = self.fs.stat(ino)?.kind == FileKind::Dir;
        let mut below = f.path.clone();
        below.push(SEPARATOR);
        if is_dir
            && state
                .handles
                .values()
                .any(|o| {
                    o.live && o.path.starts_with(&below) && !state.hides(o.parent, &o.name)
                })
        {
            return refuse(Status::Sharing);
        }
        // The destination check and the engine rename share one exclusive
        // section. The target is never unlinked in a separate operation.
        let mut replace = false;
        if let Some((name, target)) = self.resolve(state, to, &wanted)? {
            if to == from && name == old {
                if new == old {
                    return Ok(());
                }
                // Only the case changes.
            } else {
                // Another link to the source would make the rename a no-op.
                if r.op != Op::Replace || target == ino {
                    return refuse(Status::Exists);
                }
                if target.tree != to.tree || target == self.fs.root() {
                    return refuse(Status::CrossDevice);
                }
                if state.pending.contains_key(&(to, name.clone())) {
                    return refuse(Status::Pending);
                }
                // Includes file mappings that outlived their handle.
                if state.handles.values().any(|o| o.ino == Some(target)) {
                    return refuse(Status::Sharing);
                }
                if is_dir || self.fs.stat(target)?.kind != FileKind::File {
                    return refuse(Status::Unsupported);
                }
                if self.info(target)?.read_only {
                    return refuse(Status::Denied);
                }
                // One atomic step needs the stored spelling of the target.
                new = name;
                replace = true;
            }
        }
        self.vacate(state, to, &new)?;
        path.push(SEPARATOR);
        path.extend(names::to_windows(&new));
        let same = |f: &Open| f.ino == Some(ino) && f.parent == from && f.name == old;
        let (count, before) = state
            .handles
            .values()
            .filter(|f| same(f))
            .fold((0, 0), |(n, all), f| (n + 1, all + f.path.len()));
        let paths = state.paths - before + count * path.len();
        if !state.fits(paths.max(state.paths)) {
            return refuse(Status::NoSpace);
        }
        self.changed();
        let renamed = self.fs.rename(from, &old, to, &new, replace);
        if renamed.is_ok() {
            state.paths = paths;
        }
        state.settle();
        renamed?;
        let mut cache = lock(&self.folded);
        cache.removed(from, &old);
        if !replace {
            cache.added(to, &new);
        }
        drop(cache);
        for f in state.handles.values_mut().filter(|f| same(f)) {
            f.parent = to;
            f.name = new.clone();
            f.path = path.clone();
        }
        Ok(())
    }

    pub fn detach(self) -> fscore::Result<()> {
        self.fs.unmount()?;
        let state = self.state.into_inner().unwrap_or_else(|e| e.into_inner());
        if !lock(&self.staged).is_empty() {
            return Err(io("detached during a write"));
        }
        if !state.pending.is_empty() {
            return Err(io("detached with pending deletions"));
        }
        if self.failed.into_inner() {
            return Err(io("a prior write or flush failed"));
        }
        Ok(())
    }
}

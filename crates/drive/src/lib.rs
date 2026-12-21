//! Serial, per-volume service dispatcher. It owns the engine for the lifetime
//! of the session. Only an explicitly writable lab binding accepts write frames.
#![forbid(unsafe_code)]
mod transport;
use fscore::{FileKind, Filesystem, FsError, Ino, NewNode, Owner, Result, SetAttr, Stat, Time};
use nixmount_protocol::request::{Op, Request, ROOT};
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU64,
};

const PENDING: &str = "delete pending";
const SHARING: &str = "other handles open";

const MAX_HANDLES: usize = 4096;
const MAX_OBJECTS: usize = 65536;
const BAD_HANDLE: FsError = FsError::Invalid("invalid file handle");

#[derive(Debug)]
pub enum Reply {
    Done,
    Handle(u64),
    /// Bytes actually read or written. Only reads return payload bytes.
    Count(usize),
    Metadata(Stat),
    Capacity {
        total: u64,
        free: u64,
    },
    Directory {
        entries: Vec<(Vec<u8>, FileKind)>,
        next: Option<u64>,
    },
}

struct OpenFile {
    ino: Ino,
    object: u64,
    parent: Ino,
    name: Vec<u8>,
}

fn from_filetime(bytes: &[u8]) -> Result<Option<Time>> {
    let ticks = i64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| FsError::Invalid("bad timestamp"))?,
    );
    // Control values for automatic updates carry no timestamp to store.
    match ticks {
        -2..=0 => Ok(None),
        1.. => Ok(Some(Time {
            sec: ticks / 10_000_000 - 11_644_473_600,
            nsec: ((ticks % 10_000_000) * 100) as u32,
        })),
        _ => Err(FsError::Invalid("negative timestamp")),
    }
}

// At most one bounded allocation per serialized session. Staged bytes are
// never visible through the filesystem, including on disconnect.
struct StagedWrite {
    handle: u64,
    offset: u64,
    total: usize,
    data: Vec<u8>,
}

pub struct Session {
    staged: Option<StagedWrite>,
    fs: Box<dyn Filesystem>,
    id: NonZeroU64,
    sequence: u64,
    handles: HashMap<u64, OpenFile>,
    pending: HashSet<Ino>,
    // Stable across directory queries and close/reopen, scoped to this mount.
    // Ino includes the subvolume, so equal Btrfs inode numbers cannot collide.
    objects: HashMap<Ino, u64>,
    last_handle: u64,
    writable: bool,
    failed: bool,
}

impl Session {
    /// The transport must issue a fresh ID on each attach. Write permission
    /// comes from service policy and the opened engine, never a request flag.
    pub fn new(fs: Box<dyn Filesystem>, id: NonZeroU64, allow_write: bool) -> Self {
        let writable = allow_write && !fs.info().read_only;
        let handles = HashMap::from([(
            ROOT,
            OpenFile {
                ino: fs.root(),
                object: ROOT,
                parent: fs.root(),
                name: Vec::new(),
            },
        )]);
        let objects = HashMap::from([(fs.root(), ROOT)]);
        Self {
            staged: None,
            fs,
            id,
            sequence: 0,
            handles,
            pending: HashSet::new(),
            objects,
            last_handle: ROOT,
            writable,
            failed: false,
        }
    }

    fn get(&self, handle: u64) -> Result<Ino> {
        self.handles.get(&handle).map(|f| f.ino).ok_or(BAD_HANDLE)
    }

    fn directory(&self, ino: Ino) -> Result<Stat> {
        if self.pending.contains(&ino) {
            return Err(FsError::Invalid(PENDING));
        }
        let st = self.fs.stat(ino)?;
        if st.kind != FileKind::Dir {
            return Err(FsError::NotDir);
        }
        Ok(st)
    }

    // Never reconstruct a source path from caller text. Pin the exact link we
    // opened and recheck it at commit, including the Btrfs subvolume identity.
    fn exclusive_link(&self, handle: u64) -> Result<&OpenFile> {
        let f = self.handles.get(&handle).ok_or(BAD_HANDLE)?;
        if handle == ROOT
            || f.ino == self.fs.root()
            || f.ino.tree != f.parent.tree
            || !nixmount_protocol::request::view_component(&f.name)
        {
            return Err(FsError::Unsupported("protected root or name".into()));
        }
        if self
            .handles
            .iter()
            .any(|(&id, open)| id != handle && open.ino == f.ino)
        {
            return Err(FsError::Invalid(SHARING));
        }
        if self.fs.lookup(f.parent, &f.name)? != f.ino {
            return Err(BAD_HANDLE);
        }
        Ok(f)
    }

    fn delete_on_close(&mut self, handle: u64) -> Result<()> {
        let f = self.exclusive_link(handle)?;
        let st = self.fs.stat(f.ino)?;
        let ino = f.ino;
        match st.kind {
            FileKind::Dir => self.fs.rmdir(f.parent, &f.name)?,
            FileKind::File => self.fs.unlink(f.parent, &f.name)?,
            _ => return Err(BAD_HANDLE),
        }
        if st.kind == FileKind::Dir || st.nlink == 1 {
            self.objects.remove(&ino);
        }
        self.fs.sync()
    }

    /// Returns only on completion. A valid request consumes its sequence even
    /// on engine error so a partial mutation can never be replayed.
    pub fn dispatch(&mut self, frame: &[u8], output: &mut [u8]) -> Result<Reply> {
        let r = Request::decode(frame).ok_or(FsError::Invalid("invalid request"))?;
        self.accept(&r)?;
        self.execute(r, output)
    }

    fn accept(&mut self, r: &Request<'_>) -> Result<()> {
        if self.id.get() != r.session || self.sequence.checked_add(1) != Some(r.sequence) {
            return Err(FsError::Invalid("wrong session or request sequence"));
        }
        self.sequence = r.sequence;
        Ok(())
    }

    fn execute(&mut self, r: Request<'_>, output: &mut [u8]) -> Result<Reply> {
        let deleting = r.op == Op::Close && self.pending.contains(&self.get(r.handle)?);
        let mutation = deleting
            || matches!(
                r.op,
                Op::Create
                    | Op::Mkdir
                    | Op::Write
                    | Op::BeginWrite
                    | Op::WritePart
                    | Op::Truncate
                    | Op::Remove
                    | Op::Rename
                    | Op::SetTimes
                    | Op::Move
                    | Op::Replace
                    | Op::Disposition
            );
        if mutation && !self.writable {
            return Err(FsError::ReadOnly);
        }
        if self.failed && (mutation || r.op == Op::Flush) {
            return Err(FsError::Io(std::io::Error::other(
                "prior write or flush failed",
            )));
        }
        let result = self.perform(r, output);
        // A late flush must never turn an earlier media failure into a
        // successful durability acknowledgement.
        if ((r.op == Op::Flush || deleting) && result.is_err())
            || (mutation && matches!(&result, Err(FsError::Io(_) | FsError::Corrupt(_))))
        {
            self.failed = true;
        }
        result
    }

    fn perform(&mut self, r: Request<'_>, output: &mut [u8]) -> Result<Reply> {
        use Op::*;
        // Any intervening operation or wrong continuation discards the draft.
        let staged = self.staged.take();
        let ino = self.get(r.handle)?;
        match r.op {
            WritePart => {
                let mut w = staged.ok_or(FsError::Invalid("missing write start"))?;
                if r.handle != w.handle
                    || r.offset != w.offset + w.data.len() as u64
                    || r.data.len()
                        != (w.total - w.data.len()).min(nixmount_protocol::reply::MAX_WRITE)
                {
                    return Err(FsError::Invalid("invalid write continuation"));
                }
                w.data.extend_from_slice(r.data);
                if w.data.len() < w.total {
                    self.staged = Some(w);
                    return Ok(Reply::Done);
                }
                self.fs.write_full(ino, w.offset, &w.data)?;
                return Ok(Reply::Count(w.total));
            }
            Open | Create | Mkdir => {
                let dir = self.directory(ino)?;
                if self.handles.len() >= MAX_HANDLES || self.last_handle == u64::MAX {
                    return Err(FsError::Invalid("handle limit reached"));
                }
                self.handles.try_reserve(1).map_err(|_| FsError::NoSpace)?;
                if self.objects.len() < MAX_OBJECTS {
                    self.objects.try_reserve(1).map_err(|_| FsError::NoSpace)?;
                } else if r.op != Open {
                    // Check capacity before creating a persistent directory entry.
                    return Err(FsError::NoSpace);
                }
                let child = if r.op == Open {
                    let child = self.fs.lookup(ino, r.data)?;
                    if self.pending.contains(&child) {
                        return Err(FsError::Invalid(PENDING));
                    }
                    if self.objects.len() >= MAX_OBJECTS && !self.objects.contains_key(&child) {
                        return Err(FsError::NoSpace);
                    }
                    if !matches!(self.fs.stat(child)?.kind, FileKind::File | FileKind::Dir) {
                        return Err(FsError::Invalid("unsupported file type"));
                    }
                    child
                } else {
                    let (node, mode) = if r.op == Mkdir {
                        (NewNode::Dir, 0o700)
                    } else {
                        (NewNode::File, 0o600)
                    };
                    self.fs.create(
                        ino,
                        r.data,
                        node,
                        Owner {
                            uid: dir.uid,
                            gid: dir.gid,
                            mode,
                        },
                    )?
                };
                self.last_handle += 1;
                let object = *self.objects.entry(child).or_insert(self.last_handle);
                self.handles.insert(
                    self.last_handle,
                    OpenFile {
                        ino: child,
                        object,
                        parent: ino,
                        name: r.data.to_vec(),
                    },
                );
                return Ok(Reply::Handle(self.last_handle));
            }
            Read | Write | BeginWrite | Truncate => {
                if self.fs.stat(ino)?.kind != FileKind::File {
                    return Err(FsError::IsDir);
                }
                match r.op {
                    Read => {
                        let out = output
                            .get_mut(..r.length as usize)
                            .ok_or(FsError::Invalid("short read buffer"))?;
                        return self.fs.read(ino, r.offset, out).map(Reply::Count);
                    }
                    Write => {
                        self.fs.write_full(ino, r.offset, r.data)?;
                        return Ok(Reply::Count(r.data.len()));
                    }
                    BeginWrite => {
                        let total = r
                            .write_size()
                            .ok_or(FsError::Invalid("invalid write size"))?;
                        let mut data = Vec::new();
                        data.try_reserve_exact(total)
                            .map_err(|_| FsError::NoSpace)?;
                        self.staged = Some(StagedWrite {
                            handle: r.handle,
                            offset: r.offset,
                            total,
                            data,
                        });
                    }
                    _ => {
                        self.fs.set_attr(
                            ino,
                            &SetAttr {
                                size: Some(r.offset),
                                ..Default::default()
                            },
                        )?;
                    }
                }
            }
            List => {
                self.directory(ino)?;
                let mut entries = Vec::with_capacity(r.length as usize);
                let mut cookie = r.offset;
                let mut invalid = false;
                let mut more = false;
                self.fs.read_dir(ino, r.offset, &mut |next, entry| {
                    if entries.len() == r.length as usize {
                        more = true;
                        return false;
                    }
                    if next <= cookie || !nixmount_protocol::request::component(&entry.name) {
                        invalid = true;
                        return false;
                    }
                    cookie = next;
                    entries.push((entry.name, entry.kind));
                    true
                })?;
                if invalid {
                    return Err(FsError::Invalid(
                        "unrepresentable directory entry or cookie",
                    ));
                }
                return Ok(Reply::Directory {
                    entries,
                    next: more.then_some(cookie),
                });
            }
            Stat | Info => return self.fs.stat(ino).map(Reply::Metadata),
            Volume => {
                let info = self.fs.info();
                return Ok(Reply::Capacity {
                    total: info.total_bytes,
                    free: info.free_bytes,
                });
            }
            SetTimes => {
                let attr = SetAttr {
                    crtime: from_filetime(&r.data[..8])?,
                    atime: from_filetime(&r.data[8..16])?,
                    mtime: from_filetime(&r.data[16..])?,
                    ..Default::default()
                };
                self.fs.set_attr(ino, &attr)?;
            }
            Move | Replace => {
                if self.pending.contains(&ino) {
                    return Err(FsError::Invalid(PENDING));
                }
                let f = self.exclusive_link(r.handle)?;
                let to = if r.offset == 0 {
                    f.parent
                } else {
                    self.get(r.offset)?
                };
                self.directory(to)?;
                if to == f.parent && r.data == f.name {
                    return Ok(Reply::Done);
                }
                // Keep both checks and the engine rename in the same serialized
                // dispatch. The target is never unlinked in a separate operation.
                let mut retired = None;
                let replace = match self.fs.lookup(to, r.data) {
                    Err(FsError::NotFound) => false,
                    Err(e) => return Err(e),
                    Ok(target) => {
                        // A second hard link to the source would be a no-op in
                        // the engine. Never rebind our open handle to that link.
                        if r.op != Replace || target == ino {
                            return Err(FsError::Exists);
                        }
                        if target.tree != to.tree || target == self.fs.root() {
                            return Err(FsError::CrossDevice);
                        }
                        if self.pending.contains(&target) {
                            return Err(FsError::Invalid(PENDING));
                        }
                        if self.handles.values().any(|open| open.ino == target) {
                            return Err(FsError::Invalid(SHARING));
                        }
                        let victim = self.fs.stat(target)?;
                        if victim.kind != FileKind::File
                            || self.fs.stat(ino)?.kind != FileKind::File
                        {
                            return Err(FsError::Unsupported(
                                "only regular files can be replaced".into(),
                            ));
                        }
                        if victim.nlink == 1 {
                            retired = Some(target);
                        }
                        true
                    }
                };
                let new_name = r.data.to_vec();
                self.fs.rename(f.parent, &f.name, to, &new_name, replace)?;
                if let Some(old) = retired {
                    self.objects.remove(&old);
                }
                let f = self.handles.get_mut(&r.handle).ok_or(BAD_HANDLE)?;
                f.parent = to;
                f.name = new_name;
            }
            Disposition => {
                if r.offset == 0 {
                    self.pending.remove(&ino);
                } else {
                    self.exclusive_link(r.handle)?;
                    if self.fs.stat(ino)?.kind == FileKind::Dir {
                        let mut empty = true;
                        self.fs.read_dir(ino, 0, &mut |_, _| {
                            empty = false;
                            false
                        })?;
                        if !empty {
                            return Err(FsError::NotEmpty);
                        }
                    }
                    self.pending.insert(ino);
                }
            }
            Close => {
                if r.handle == ROOT {
                    return Err(BAD_HANDLE);
                }
                let result = if self.pending.remove(&ino) {
                    self.delete_on_close(r.handle)
                } else {
                    Ok(())
                };
                self.handles.remove(&r.handle);
                result?;
            }
            Flush => self.fs.sync()?,
            Remove => {
                self.directory(ino)?;
                let target = self.fs.lookup(ino, r.data)?;
                // No delete sharing until the engine can pin unlinked inodes.
                if self.handles.values().any(|v| v.ino == target) {
                    return Err(FsError::Invalid("entry still open"));
                }
                let st = self.fs.stat(target)?;
                match st.kind {
                    FileKind::Dir => self.fs.rmdir(ino, r.data)?,
                    FileKind::File => self.fs.unlink(ino, r.data)?,
                    _ => return Err(FsError::Invalid("unsupported file type")),
                }
                if st.kind == FileKind::Dir || st.nlink == 1 {
                    self.objects.remove(&target);
                }
            }
            Rename => {
                let (old, new) = r.names().ok_or(FsError::Invalid("invalid rename"))?;
                let to = self.get(r.offset)?;
                self.directory(ino)?;
                self.directory(to)?;
                let source = self.fs.lookup(ino, old)?;
                if self.pending.contains(&source) {
                    return Err(FsError::Invalid(PENDING));
                }
                if matches!(self.fs.lookup(to, new), Ok(other) if other == source) {
                    return Ok(Reply::Done);
                }
                self.fs.rename(ino, old, to, new, false)?;
                for f in self.handles.values_mut() {
                    if f.ino == source && f.parent == ino && f.name == old {
                        f.parent = to;
                        f.name = new.to_vec();
                    }
                }
            }
        }
        Ok(Reply::Done)
    }

    pub fn detach(self) -> Result<()> {
        self.fs.unmount()?;
        if self.staged.is_some() {
            return Err(FsError::Io(std::io::Error::other(
                "detached during a write",
            )));
        }
        if !self.pending.is_empty() {
            return Err(FsError::Io(std::io::Error::other(
                "detached with pending deletions",
            )));
        }
        if self.failed {
            return Err(FsError::Io(std::io::Error::other(
                "prior write or flush failed",
            )));
        }
        Ok(())
    }
}

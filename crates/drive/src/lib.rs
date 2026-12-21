//! Serial, per-volume service dispatcher. It owns the engine for the lifetime
//! of the session. The development transport accepts only read-only operations.
#![forbid(unsafe_code)]
mod transport;
use fscore::{FileKind, Filesystem, FsError, Ino, NewNode, Owner, Result, SetAttr, Stat};
use nixmount_protocol::request::{Op, Request, ROOT};
use std::{collections::HashMap, num::NonZeroU64};

const MAX_HANDLES: usize = 4096;
const BAD_HANDLE: FsError = FsError::Invalid("invalid file handle");

#[derive(Debug)]
pub enum Reply {
    Done,
    Handle(u64),
    /// For reads only the first Count bytes in the caller's output are valid.
    Count(usize),
    Metadata(Stat),
    Directory {
        entries: Vec<(Vec<u8>, FileKind)>,
        next: Option<u64>,
    },
}

pub struct Session {
    fs: Box<dyn Filesystem>,
    id: NonZeroU64,
    sequence: u64,
    handles: HashMap<u64, Ino>,
    last_handle: u64,
    writable: bool,
}

impl Session {
    /// The transport must issue a fresh ID on each attach. Write permission
    /// comes from service policy and the opened engine, never a request flag.
    pub fn new(fs: Box<dyn Filesystem>, id: NonZeroU64, allow_write: bool) -> Self {
        let writable = allow_write && !fs.info().read_only;
        let handles = HashMap::from([(ROOT, fs.root())]);
        Self {
            fs,
            id,
            sequence: 0,
            handles,
            last_handle: ROOT,
            writable,
        }
    }

    fn get(&self, handle: u64) -> Result<Ino> {
        self.handles.get(&handle).copied().ok_or(BAD_HANDLE)
    }

    fn directory(&self, ino: Ino) -> Result<Stat> {
        let st = self.fs.stat(ino)?;
        if st.kind != FileKind::Dir {
            return Err(FsError::NotDir);
        }
        Ok(st)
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
        let ino = self.get(r.handle)?;
        use Op::*;
        if matches!(r.op, Create | Mkdir | Write | Truncate | Remove | Rename) && !self.writable {
            return Err(FsError::ReadOnly);
        }
        match r.op {
            Open | Create | Mkdir => {
                let dir = self.directory(ino)?;
                if self.handles.len() >= MAX_HANDLES || self.last_handle == u64::MAX {
                    return Err(FsError::Invalid("handle limit reached"));
                }
                self.handles.try_reserve(1).map_err(|_| FsError::NoSpace)?;
                let child = if r.op == Open {
                    let child = self.fs.lookup(ino, r.data)?;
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
                self.handles.insert(self.last_handle, child);
                return Ok(Reply::Handle(self.last_handle));
            }
            Read | Write | Truncate => {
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
                    Write => return self.fs.write(ino, r.offset, r.data).map(Reply::Count),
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
            Stat => return self.fs.stat(ino).map(Reply::Metadata),
            Close => {
                if r.handle == ROOT {
                    return Err(BAD_HANDLE);
                }
                self.handles.remove(&r.handle);
            }
            Flush => {
                if let Err(e) = self.fs.sync() {
                    self.writable = false;
                    return Err(e);
                }
            }
            Remove => {
                self.directory(ino)?;
                let target = self.fs.lookup(ino, r.data)?;
                // No delete sharing until the engine can pin unlinked inodes.
                if self.handles.values().any(|&v| v == target) {
                    return Err(FsError::Invalid("entry still open"));
                }
                match self.fs.stat(target)?.kind {
                    FileKind::Dir => self.fs.rmdir(ino, r.data)?,
                    FileKind::File => self.fs.unlink(ino, r.data)?,
                    _ => return Err(FsError::Invalid("unsupported file type")),
                }
            }
            Rename => {
                let (old, new) = r.names().ok_or(FsError::Invalid("invalid rename"))?;
                let to = self.get(r.offset)?;
                self.directory(ino)?;
                self.directory(to)?;
                self.fs.rename(ino, old, to, new, false)?;
            }
        }
        Ok(Reply::Done)
    }

    pub fn detach(self) -> Result<()> {
        self.fs.unmount()
    }
}

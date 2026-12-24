//! The operations of a session as plain calls, for a server that runs in the service itself and
//! needs no driver frames. Unlike the driver's requests, reads and writes have no small limit.
//! Access rights stay with the caller: it knows what each of its handles may do.
use super::*;

/// A new handle. `result` is what happened: OPENED, CREATED or, for an overwritten file,
/// [`OVERWRITTEN`].
#[derive(Debug, Clone, Copy)]
pub struct Opened {
    pub handle: u64,
    pub result: u8,
    /// The same for all opens of one file, and never reused for another one.
    pub node: u64,
    pub info: FileInfo,
}

/// The native IoStatus.Information value.
pub const OVERWRITTEN: u8 = 3;

/// Where a rename took a file, as paths below the volume root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moved {
    pub from: Vec<u16>,
    pub to: Vec<u16>,
    /// The target that was replaced.
    pub replaced: bool,
}

/// Unset fields stay as they are. Times are Windows' 100 ns ticks.
#[derive(Debug, Clone, Copy, Default)]
pub struct Change {
    pub created: i64,
    pub accessed: i64,
    pub written: i64,
    pub attributes: u32,
}

#[derive(Clone, Copy)]
pub struct Direct<'a>(&'a Session);

type Answer<T> = std::result::Result<T, Status>;

impl Session {
    pub fn direct(&self) -> Direct<'_> {
        Direct(self)
    }
}

impl Direct<'_> {
    fn call(&self, op: Op, handle: u64, offset: u64, data: &[u8], out: &mut [u8]) -> Answer<(u64, usize)> {
        let length = if op == Op::Read { out.len() } else { data.len() };
        let length = u32::try_from(length).map_err(|_| Status::Invalid)?;
        let r = Request { op, session: self.0.id.get(), sequence: 1, handle, offset, length, data };
        self.0.execute(&r, out).map_err(|e| e.status())
    }

    /// Runs one change of names with nothing else in between.
    fn alone<T>(&self, mutation: bool, change: impl FnOnce(&mut State) -> Result<T>) -> Answer<T> {
        if mutation && !self.0.writable {
            return Err(Status::ReadOnly);
        }
        if mutation && self.0.failed() {
            return Err(Status::Io);
        }
        let mut state = self.0.state.write().unwrap_or_else(|e| e.into_inner());
        let result = change(&mut state);
        if matches!(&result, Err(Fail::Fs(FsError::Io(_) | FsError::Corrupt(_)))) {
            self.0.failed.store(true, SeqCst);
        }
        result.map_err(|e| e.status())
    }

    fn request<'r>(&self, op: Op, handle: u64, offset: u64, data: &'r [u8]) -> Request<'r> {
        Request { op, session: self.0.id.get(), sequence: 1, handle, offset, length: data.len() as u32, data }
    }

    /// `path` is below the volume root. An overwritten file is empty when this returns.
    pub fn open(&self, path: &[u16], args: OpenArgs) -> Answer<Opened> {
        let args = OpenArgs::unpack(args.pack()).ok_or(Status::Invalid)?;
        let name: Vec<u8> = path.iter().flat_map(|u| u.to_le_bytes()).collect();
        let r = self.request(Op::Open, ROOT, args.pack(), &name);
        self.alone(args.mutating(), |state| {
            let (handle, result, node, info) = self.0.open(state, &r)?;
            let mut opened = Opened { handle, result, node, info };
            if result == OPENED && args.overwrites() {
                if let Err(e) = self.empty(state, handle, args.attributes) {
                    self.forget(state, handle);
                    return Err(e);
                }
                opened.result = OVERWRITTEN;
                opened.info = state.get(handle).and_then(|(_, ino)| self.0.info(ino))?;
            }
            Ok(opened)
        })
    }

    fn empty(&self, state: &State, handle: u64, attributes: u16) -> Result<()> {
        self.0.shared(state, &self.request(Op::Truncate, handle, 0, &[]), &mut [])?;
        if u32::from(attributes) & READ_ONLY_ATTRIBUTE != 0 {
            let mut data = [0; 28];
            data[24..].copy_from_slice(&READ_ONLY_ATTRIBUTE.to_le_bytes());
            self.0.shared(state, &self.request(Op::SetInfo, handle, 0, &data), &mut [])?;
        }
        Ok(())
    }

    /// Ends a handle that nobody has seen, without deleting anything.
    fn forget(&self, state: &mut State, handle: u64) {
        let _ = self.0.exclusive(state, &self.request(Op::Close, handle, 0, &[]), &mut []);
    }

    /// Returns how much was read, which is less than asked for only at the end of the file.
    pub fn read(&self, handle: u64, offset: u64, out: &mut [u8]) -> Answer<usize> {
        if offset.checked_add(out.len() as u64).is_none_or(|end| end > i64::MAX as u64) {
            return Err(Status::Invalid);
        }
        Ok(self.call(Op::Read, handle, offset, &[], out)?.1)
    }

    /// [`APPEND`] writes at the end of the file. All or nothing.
    pub fn write(&self, handle: u64, offset: u64, data: &[u8]) -> Answer<()> {
        self.call(Op::Write, handle, offset, data, &mut []).map(drop)
    }

    pub fn truncate(&self, handle: u64, size: u64) -> Answer<()> {
        if size > i64::MAX as u64 {
            return Err(Status::Invalid);
        }
        self.call(Op::Truncate, handle, size, &[], &mut []).map(drop)
    }

    pub fn change(&self, handle: u64, to: Change) -> Answer<()> {
        let mut data = [0; 28];
        for (dst, t) in data.as_chunks_mut::<8>().0.iter_mut().zip([to.created, to.accessed, to.written]) {
            *dst = t.to_le_bytes();
        }
        data[24..].copy_from_slice(&to.attributes.to_le_bytes());
        self.call(Op::SetInfo, handle, 0, &data, &mut []).map(drop)
    }

    /// Returns once everything written to the volume so far is on the disk.
    pub fn flush(&self) -> Answer<()> {
        self.call(Op::Flush, ROOT, 0, &[], &mut []).map(drop)
    }

    pub fn info(&self, handle: u64) -> Answer<FileInfo> {
        let mut out = [0; FileInfo::SIZE];
        self.call(Op::Info, handle, 0, &[], &mut out)?;
        FileInfo::decode(&out).ok_or(Status::Io)
    }

    /// Below the volume root, with a leading separator except for the root itself.
    pub fn path(&self, handle: u64) -> Answer<Vec<u16>> {
        let state = self.0.state.read().unwrap_or_else(|e| e.into_inner());
        let open = state.handles.get(&handle).ok_or(Status::Invalid)?;
        Ok(open.path.clone())
    }

    /// Total and free bytes.
    pub fn space(&self) -> (u64, u64) {
        let info = self.0.fs.info();
        (info.total_bytes, info.free_bytes)
    }

    /// Fills a native directory buffer. `reset` forgets the pattern of earlier calls.
    pub fn list(&self, handle: u64, args: ListArgs, reset: bool, pattern: &[u8], out: &mut [u8]) -> Answer<usize> {
        let state = self.0.state.read().unwrap_or_else(|e| e.into_inner());
        let (open, ino) = state.get(handle).map_err(|e| e.status())?;
        if reset {
            *lock(&open.scan) = list::Scan::default();
        }
        self.0.list(&state, open, ino, &args, pattern, out).map_err(|e| e.status())
    }

    /// Marks the name this handle was opened by for removal with its last handle, or unmarks it.
    /// `anyway` includes read-only files. With `early` nobody finds the name once this handle is
    /// closed, while other handles can go on using the file.
    pub fn delete(&self, handle: u64, delete: bool, anyway: bool, early: bool) -> Answer<()> {
        let how = 1 | u64::from(anyway) << 1 | if early { EARLY } else { 0 };
        self.call(Op::Disposition, handle, if delete { how } else { 0 }, &[], &mut []).map(drop)
    }

    /// `to` is a full path below the volume root.
    pub fn rename(&self, handle: u64, to: &[u16], replace: bool) -> Answer<Moved> {
        let name = to.rsplit(|&c| c == SEPARATOR).next().unwrap_or_default();
        let name: Vec<u8> = name.iter().flat_map(|u| u.to_le_bytes()).collect();
        let to: Vec<u8> = to.iter().flat_map(|u| u.to_le_bytes()).collect();
        let args = OpenArgs { rights: 0, attributes: 0, share: 7, disposition: OPEN, flags: TARGET_PARENT };
        self.alone(true, |state| {
            let from = state.get(handle)?.0.path.clone();
            let (dir, found, ..) = self.0.open(state, &self.request(Op::Open, ROOT, args.pack(), &to))?;
            let op = if replace { Op::Replace } else { Op::Move };
            let result = self.0.rename(state, &self.request(op, handle, dir, &name));
            self.forget(state, dir);
            result?;
            let to = state.get(handle)?.0.path.clone();
            Ok(Moved { replaced: found == EXISTS && names::fold(&from) != names::fold(&to), from, to })
        })
    }

    /// Ends the handle. If that removed or hid its name, returns the path that is gone.
    pub fn close(&self, handle: u64) -> Answer<Option<Vec<u16>>> {
        if handle == ROOT {
            return Err(Status::Invalid);
        }
        self.alone(false, |state| {
            let open = state.handles.get(&handle).ok_or(Fail::Status(Status::Invalid))?;
            let (link, path) = (open.link(), open.path.clone());
            let known = state.pending.get(&link);
            let marked = open.delete_on_close || known.is_some();
            let before = known.is_some_and(|d| d.hidden);
            let result = self.0.cleanup(state, handle);
            self.forget(state, handle);
            result?;
            let gone = state.pending.get(&link).is_none_or(|d| d.hidden);
            Ok((marked && gone && !before).then_some(path))
        })
    }

    /// How many handles are open.
    pub fn handles(&self) -> usize {
        self.0.state.read().unwrap_or_else(|e| e.into_inner()).handles.len() - 1
    }

    /// Closes everything, for a server whose clients are gone.
    pub fn close_all(&self) {
        let state = self.0.state.read().unwrap_or_else(|e| e.into_inner());
        let mut all: Vec<_> = state.handles.keys().copied().filter(|&h| h != ROOT).collect();
        drop(state);
        all.sort_unstable();
        for handle in all {
            let _ = self.close(handle);
        }
    }
}

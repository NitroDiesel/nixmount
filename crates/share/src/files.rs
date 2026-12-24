//! What a program can do with files on the drive, as requests of the SMB protocol. Which file a
//! name means, sharing and deletion are the volume's business (`nixmount_drive::Session`). This
//! part checks what each handle may do, because the volume leaves that to its caller.
use crate::notify::{self, Watch};
use crate::wire::{self, Create, Malformed, MAX_IO};
use crate::{budget::Part, conn::Waiter, lock, locks::Outcome, status::*, Share, Volume};
use nixmount_drive::direct::{Change, Opened};
use nixmount_protocol::reply::{FileInfo, Status, CREATED, DIRECTORY};
use nixmount_protocol::request::*;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const WRITE_ATTRIBUTES: u32 = 0x100;
/// Reading and running, with what comes with them.
pub const READ_ONLY: u32 = 0x0012_00a9;
pub const FULL: u32 = 0x001f_01ff;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SEPARATOR: u16 = b'\\' as u16;

/// What an open file or folder takes in memory, beside its path. That includes what a folder is
/// searched for.
const EACH: usize = 2048;

const OPTION_DIRECTORY: u32 = 1;
const OPTION_WRITE_THROUGH: u32 = 2;
const OPTION_NOT_DIRECTORY: u32 = 0x40;
const OPTION_DELETE_ON_CLOSE: u32 = 0x1000;
const OPTION_BY_ID: u32 = 0x2000;

type Answer = Result<u32, u32>;

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(b);
}

/// An open file or folder.
pub struct Handle {
    share: Arc<Share>,
    id: u64,
    node: u64,
    dir: bool,
    rights: u32,
    /// Every write has to reach the disk before it is answered.
    through: bool,
    watch: OnceLock<Arc<Watch>>,
    closed: AtomicBool,
    /// Written to since the last news about it, and when that was.
    news: Mutex<(bool, Option<Instant>)>,
    _room: Part,
}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn status(s: Status) -> u32 {
    of(s)
}

fn malformed(_: Malformed) -> u32 {
    INVALID_PARAMETER
}

fn parent(path: &[u16]) -> &[u16] {
    &path[..path.iter().rposition(|&c| c == SEPARATOR).unwrap_or(0)]
}

/// The specific rights behind generic ones.
fn specific(access: u32) -> u32 {
    let mut a = access & 0x001f_ffff;
    for (bit, means) in [(31, 0x0012_0089), (30, 0x0012_0116), (29, 0x0012_00a0), (28, FULL)] {
        if access & (1 << bit) != 0 {
            a |= means;
        }
    }
    a
}

impl Handle {
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Whether it is a file that can be read, written or deleted.
    fn busy(&self) -> bool {
        !self.dir && self.rights & (READ_DATA | WRITE_DATA | APPEND_DATA | EXECUTE | DELETE) != 0
    }

    fn may(&self, any: u32) -> Result<(), u32> {
        if self.rights & any == 0 {
            return Err(ACCESS_DENIED);
        }
        Ok(())
    }

    /// Opens or creates a file and writes the answer.
    pub fn open(share: &Arc<Share>, c: &Create<'_>, out: &mut Vec<u8>) -> Result<Arc<Handle>, u32> {
        let has = |name: &[u8]| c.contexts.iter().any(|(n, _)| *n == name);
        if c.options & 0xff00_0000 != 0 || c.name.first() == Some(&SEPARATOR) {
            return Err(INVALID_PARAMETER);
        }
        if c.options & OPTION_BY_ID != 0 {
            return Err(NOT_SUPPORTED);
        }
        // An earlier version of the file, which this volume doesn't keep.
        if has(b"TWrp") {
            return Err(OBJECT_NAME_NOT_FOUND);
        }
        if has(b"ExtA") {
            return Err(EAS_NOT_SUPPORTED);
        }
        // Access to auditing.
        if c.access & 0x0100_0000 != 0 {
            return Err(PRIVILEGE_NOT_HELD);
        }
        let disposition = match c.disposition {
            0 => OVERWRITE_IF,
            d @ 1..=5 => d as u8,
            _ => return Err(INVALID_PARAMETER),
        };
        let flags = [(OPTION_DIRECTORY, DIRECTORY_FILE), (OPTION_NOT_DIRECTORY, NON_DIRECTORY_FILE), (OPTION_DELETE_ON_CLOSE, DELETE_ON_CLOSE)];
        let flags = flags.iter().filter(|(option, _)| c.options & option != 0).fold(0, |all, (_, flag)| all | flag);
        let mut args = OpenArgs { rights: specific(c.access), attributes: c.attributes as u16, share: c.share as u8 & 7, disposition, flags };
        let any = c.access & MAXIMUM_ALLOWED != 0;
        // The volume counts the path, but would say that the disk is full.
        let mut room = share.budgets.room.paths.part();
        if !room.hold(EACH + (c.name.len() + 1) * 4) {
            return Err(INSUFFICIENT_RESOURCES);
        }
        room.hold(EACH);
        if (args.rights == 0 && !any) || (args.flags & DELETE_ON_CLOSE != 0 && args.rights & DELETE == 0 && !any) {
            return Err(ACCESS_DENIED);
        }
        let (opened, path, writable, serial) = share.with(|v| {
            let s = v.session.direct();
            let writable = v.session.writable();
            let asked = args.rights;
            if any {
                args.rights |= if writable { FULL } else { READ_ONLY };
            }
            // Opening what exists changes nothing, whatever would have happened without it.
            if !writable && disposition == OPEN_IF {
                args.disposition = OPEN;
            }
            let opened = match s.open(&c.name, args) {
                // The most that is allowed on a write-protected file.
                Err(Status::Denied) if any && asked & (WRITE_DATA | APPEND_DATA) == 0 => {
                    args.rights &= !(WRITE_DATA | APPEND_DATA);
                    s.open(&c.name, args)
                }
                Err(Status::Missing) if args.disposition != disposition => Err(Status::ReadOnly),
                r => r,
            };
            let opened = opened.map_err(status)?;
            Ok((opened, s.path(opened.handle).map_err(status)?, writable, v.serial))
        })?;
        let h = Arc::new(Handle {
            share: share.clone(),
            id: opened.handle,
            node: opened.node,
            dir: opened.info.kind == DIRECTORY,
            rights: args.rights,
            through: c.options & OPTION_WRITE_THROUGH != 0,
            watch: OnceLock::new(),
            closed: AtomicBool::new(false),
            news: Mutex::default(),
            _room: room,
        });
        if h.busy() {
            share.busy.fetch_add(1, SeqCst);
        }
        if opened.result == CREATED {
            share.watches.report(notify::ADDED, &path, h.kind());
        } else if opened.result == nixmount_drive::direct::OVERWRITTEN {
            share.watches.report(notify::MODIFIED, &path, notify::SIZE | notify::LAST_WRITE | notify::ATTRIBUTES);
        }
        h.created(c, &opened, writable, serial, out);
        Ok(h)
    }

    /// The answer to a request that opened a file.
    fn created(&self, c: &Create<'_>, opened: &Opened, writable: bool, serial: u32, out: &mut Vec<u8>) {
        let info = &opened.info;
        // No oplock: what the client keeps to itself would be lost if this service went away.
        put(out, &[89, 0, 0, 0]);
        put(out, &u32::from(opened.result).to_le_bytes());
        put(out, &network_open(info, writable));
        self.put_id(out);
        let from = out.len();
        put(out, &[0; 8]);
        let mut contexts = vec![];
        let wanted = |name: &[u8]| c.contexts.iter().any(|(n, _)| *n == name);
        if wanted(b"MxAc") {
            let max = if !writable {
                READ_ONLY
            } else if info.read_only {
                FULL & !(WRITE_DATA | APPEND_DATA)
            } else {
                FULL
            };
            contexts.push((b"MxAc", [[0; 4], max.to_le_bytes()].concat()));
        }
        if wanted(b"QFid") {
            let mut id = vec![0; 32];
            id[..8].copy_from_slice(&info.object.to_le_bytes());
            id[8..12].copy_from_slice(&serial.to_le_bytes());
            contexts.push((b"QFid", id));
        }
        let (start, count) = (out.len(), contexts.len());
        for (i, (name, data)) in contexts.into_iter().enumerate() {
            let next = if i + 1 < count { (24 + data.len()).next_multiple_of(8) } else { 0 };
            put(out, &(next as u32).to_le_bytes());
            put(out, &[16, 0, 4, 0, 0, 0, 24, 0]);
            put(out, &(data.len() as u32).to_le_bytes());
            put(out, name);
            put(out, &[0; 4]);
            put(out, &data);
            out.resize(out.len() + next.saturating_sub(24 + data.len()), 0);
        }
        if count > 0 {
            let len = (out.len() - start) as u32;
            out[from..from + 4].copy_from_slice(&((wire::HEADER + 88) as u32).to_le_bytes());
            out[from + 4..from + 8].copy_from_slice(&len.to_le_bytes());
        } else {
            // The structure always has one more byte than its fixed part.
            out.push(0);
        }
    }

    fn put_id(&self, out: &mut Vec<u8>) {
        put(out, &self.id.to_le_bytes());
        put(out, &self.id.to_le_bytes());
    }

    fn kind(&self) -> u32 {
        if self.dir {
            notify::DIR_NAME
        } else {
            notify::FILE_NAME
        }
    }

    /// Ends the handle, and says whether that took away the name of what it was for. Safe to call more than once:
    /// only the first call does anything.
    pub fn close(&self) -> Result<bool, u32> {
        if self.closed.swap(true, SeqCst) {
            return Ok(false);
        }
        if self.busy() {
            self.share.busy.fetch_sub(1, SeqCst);
        }
        self.share.locks.release(self.node, self.id);
        if let Some(w) = self.watch.get() {
            self.share.watches.remove(w);
        }
        self.tell_written(true);
        // A volume that is gone has closed its handles itself.
        let gone = match self.share.with(|v| Ok(v.session.direct().close(self.id))) {
            Ok(r) => r.map_err(status)?,
            Err(_) => None,
        };
        if let Some(path) = &gone {
            self.share.watches.report(notify::REMOVED, path, self.kind());
        }
        Ok(gone.is_some())
    }

    /// Takes back a request that waits for this file or folder.
    pub fn forget(&self, id: u64) {
        match self.watch.get() {
            Some(w) => w.forget(id),
            None => self.share.locks.forget(self.node, id),
        }
    }

    /// Answers a close request.
    pub fn finish(&self, attributes: bool, out: &mut Vec<u8>) -> Answer {
        let info = match attributes {
            true => self.share.with(|v| Ok((v.session.direct().info(self.id).ok(), v.session.writable()))).unwrap_or_default(),
            false => (None, false),
        };
        // Nothing about what is gone now or soon, or the client might go on believing that it exists.
        let info = if self.close()? || info.0.is_some_and(|i| i.deleting) { (None, false) } else { info };
        put(out, &[60, 0, info.0.is_some() as u8, 0, 0, 0, 0, 0]);
        match info {
            (Some(i), writable) => put(out, &network_open(&i, writable)[..52]),
            _ => put(out, &[0; 52]),
        }
        Ok(SUCCESS)
    }

    /// Reports writes to whoever watches the folder: the first at once, the following ones once a
    /// second and when the file is closed.
    fn tell_written(&self, last: bool) {
        if !self.share.watches.any() {
            return;
        }
        let mut news = lock(&self.news);
        if !news.0 || !(last || news.1.is_none_or(|t| t.elapsed() > Duration::from_secs(1))) {
            return;
        }
        *news = (false, Some(Instant::now()));
        drop(news);
        self.tell(notify::SIZE | notify::LAST_WRITE);
    }

    fn tell(&self, what: u32) {
        if self.share.watches.any() {
            if let Ok(path) = self.share.with(|v| v.session.direct().path(self.id).map_err(status)) {
                self.share.watches.report(notify::MODIFIED, &path, what);
            }
        }
    }

    fn written(&self) {
        lock(&self.news).0 = true;
        self.tell_written(false);
    }

    pub fn flush(&self, out: &mut Vec<u8>) -> Answer {
        self.share.with(|v| if v.session.writable() { v.session.direct().flush().map_err(status) } else { Ok(()) })?;
        put(out, &[4, 0, 0, 0]);
        Ok(SUCCESS)
    }

    pub fn read(&self, offset: u64, length: usize, minimum: usize, out: &mut Vec<u8>) -> Answer {
        self.may(READ_DATA | EXECUTE)?;
        if length > MAX_IO {
            return Err(INVALID_PARAMETER);
        }
        if self.dir {
            return Err(INVALID_DEVICE_REQUEST);
        }
        if self.share.locks.blocks(self.node, self.id, offset, length, false) {
            return Err(FILE_LOCK_CONFLICT);
        }
        put(out, &[17, 0, (wire::HEADER + 16) as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let at = out.len();
        out.resize(at + length, 0);
        let n = self.share.with(|v| v.session.direct().read(self.id, offset, &mut out[at..]).map_err(status))?;
        if length > 0 && (n == 0 || n < minimum) {
            return Err(END_OF_FILE);
        }
        out.truncate(at + n);
        out[at - 12..at - 8].copy_from_slice(&(n as u32).to_le_bytes());
        self.share.counts.read(n);
        Ok(SUCCESS)
    }

    pub fn write(&self, offset: u64, data: &[u8], through: bool, out: &mut Vec<u8>) -> Answer {
        self.may(WRITE_DATA | APPEND_DATA)?;
        if data.len() > MAX_IO {
            return Err(INVALID_PARAMETER);
        }
        if self.dir {
            return Err(INVALID_DEVICE_REQUEST);
        }
        // A handle that may only append can't change what is there.
        let offset = if self.rights & WRITE_DATA == 0 { APPEND } else { offset };
        if self.share.locks.blocks(self.node, self.id, offset, data.len(), true) {
            return Err(FILE_LOCK_CONFLICT);
        }
        self.share.with(|v| {
            let s = v.session.direct();
            if !data.is_empty() {
                s.write(self.id, offset, data).map_err(status)?;
            }
            if self.through || through {
                s.flush().map_err(status)?;
            }
            Ok(())
        })?;
        self.share.counts.wrote(data.len());
        self.written();
        put(out, &[17, 0, 0, 0]);
        put(out, &(data.len() as u32).to_le_bytes());
        put(out, &[0; 8]);
        Ok(SUCCESS)
    }

    pub fn lock(&self, ranges: &[wire::Range], out: &mut Vec<u8>, later: impl FnOnce() -> Result<Waiter, u32>) -> Answer {
        self.may(READ_DATA | WRITE_DATA | EXECUTE)?;
        if self.dir {
            return Err(INVALID_PARAMETER);
        }
        match self.share.locks.request(self.node, self.id, ranges, later) {
            Outcome::Now(SUCCESS) => {
                put(out, &[4, 0, 0, 0]);
                Ok(SUCCESS)
            }
            Outcome::Now(e) => Err(e),
            Outcome::Later => Ok(PENDING),
        }
    }

    pub fn list(&self, class: u8, flags: u8, pattern: &[u8], length: usize, out: &mut Vec<u8>) -> Answer {
        self.may(READ_DATA)?;
        if !self.dir || length == 0 || length > MAX_IO || pattern.len() > MAX_NAME {
            return Err(INVALID_PARAMETER);
        }
        let reset = flags & 0x10 != 0;
        let args = ListArgs { class, restart: flags & 1 != 0 || reset, single: flags & 2 != 0, capacity: length as u32 };
        let at = answer(out, length);
        let n = self.share.with(|v| {
            v.session.direct().list(self.id, args, reset, pattern, &mut out[at..]).map_err(|e| match e {
                Status::Unsupported => INVALID_INFO_CLASS,
                Status::TooSmall => INFO_LENGTH_MISMATCH,
                e => of(e),
            })
        })?;
        answered(out, at, n);
        Ok(SUCCESS)
    }

    /// `how` is whether folders below count as well, the kinds of change, and room for news.
    pub fn watch(&self, how: (bool, u32, usize), out: &mut Vec<u8>, later: impl FnOnce() -> Result<Waiter, u32>, never_mind: impl FnOnce(u64)) -> Answer {
        let (tree, filter, length) = how;
        self.may(READ_DATA)?;
        if !self.dir || length > MAX_IO || filter & 0xfff == 0 {
            return Err(INVALID_PARAMETER);
        }
        let folder = self.share.with(|v| v.session.direct().path(self.id).map_err(status))?;
        let watch = self.watch.get_or_init(|| self.share.watches.add(folder, tree, filter));
        let who = later()?;
        let id = who.id;
        match watch.wait(who, length) {
            None => {
                if self.share.with(|v| v.session.direct().info(self.id).map_err(status)).is_ok_and(|i| i.deleting) {
                    self.unwatched();
                }
                Ok(PENDING)
            }
            Some((status, data)) => {
                never_mind(id);
                if data.is_empty() {
                    put(out, &[9, 0, 0, 0, 0, 0, 0, 0, 0]);
                }
                put(out, &data);
                Ok(status)
            }
        }
    }

    /// Whoever watches a folder that is to be deleted has to let go of it. Explorer would keep it.
    fn unwatched(&self) {
        if self.share.watches.any() {
            if let Ok(path) = self.share.with(|v| v.session.direct().path(self.id).map_err(status)) {
                self.share.watches.deleting(&path);
            }
        }
    }

    pub fn query(&self, kind: u8, class: u8, length: usize, out: &mut Vec<u8>) -> Answer {
        if length > MAX_IO {
            return Err(INVALID_PARAMETER);
        }
        let data = match kind {
            1 => self.share.with(|v| self.file_info(v, class))?,
            2 => self.share.with(|v| volume_info(v, class))?,
            // As on FAT: Windows then makes up a descriptor that allows everything.
            3 => return Err(INVALID_DEVICE_REQUEST),
            _ => return Err(NOT_SUPPORTED),
        };
        let (fixed, data) = data;
        if length < fixed {
            return Err(INFO_LENGTH_MISMATCH);
        }
        let n = data.len().min(length);
        let at = answer(out, n);
        out[at..at + n].copy_from_slice(&data[..n]);
        answered(out, at, n);
        Ok(if n < data.len() { BUFFER_OVERFLOW } else { SUCCESS })
    }

    /// The information, and how much of it has to fit.
    fn file_info(&self, v: &Volume, class: u8) -> Result<(usize, Vec<u8>), u32> {
        let s = v.session.direct();
        let mut b = vec![];
        let info = s.info(self.id).map_err(status)?;
        let writable = v.session.writable();
        let attributes = info.attributes(writable).to_le_bytes();
        let basic = |b: &mut Vec<u8>| {
            put(b, &times(&info));
            put(b, &attributes);
            put(b, &[0; 4]);
        };
        let standard = |b: &mut Vec<u8>| {
            put(b, &info.allocated.to_le_bytes());
            put(b, &info.size.to_le_bytes());
            put(b, &info.links.to_le_bytes());
            put(b, &[info.deleting as u8, self.dir as u8, 0, 0]);
        };
        let name = |b: &mut Vec<u8>| -> Result<(), u32> {
            let mut path = s.path(self.id).map_err(status)?;
            if path.is_empty() {
                path.push(SEPARATOR);
            }
            put(b, &(path.len() as u32 * 2).to_le_bytes());
            path.iter().for_each(|u| put(b, &u.to_le_bytes()));
            Ok(())
        };
        match class {
            4 => basic(&mut b),
            5 => standard(&mut b),
            6 => put(&mut b, &info.object.to_le_bytes()),
            // No extended attributes, the granted rights, the position, which the client keeps,
            // the mode and the alignment.
            7 | 16 | 17 => put(&mut b, &[0; 4]),
            8 => put(&mut b, &self.rights.to_le_bytes()),
            14 => put(&mut b, &[0; 8]),
            9 | 48 => {
                name(&mut b)?;
                return Ok((8, b));
            }
            18 => {
                basic(&mut b);
                standard(&mut b);
                put(&mut b, &info.object.to_le_bytes());
                put(&mut b, &[0; 4]);
                put(&mut b, &self.rights.to_le_bytes());
                put(&mut b, &[0; 16]);
                name(&mut b)?;
                return Ok((100, b));
            }
            34 => put(&mut b, &network_open(&info, writable)),
            35 => {
                put(&mut b, &attributes);
                put(&mut b, &[0; 4]);
            }
            59 => {
                put(&mut b, &u64::from(v.serial).to_le_bytes());
                put(&mut b, &info.object.to_le_bytes());
                put(&mut b, &[0; 8]);
            }
            // What FAT answers. ReplaceFile takes it to mean that the file has no streams or
            // compression to carry over.
            _ => return Err(INVALID_PARAMETER),
        }
        Ok((b.len(), b))
    }

    pub fn set(&self, kind: u8, class: u8, b: &[u8], out: &mut Vec<u8>) -> Answer {
        match kind {
            1 => {}
            // As on FAT: Windows takes this for success where the volume keeps no owners.
            3 => return Err(INVALID_DEVICE_REQUEST),
            _ => return Err(NOT_SUPPORTED),
        }
        let short = |_| INFO_LENGTH_MISMATCH;
        match class {
            4 => {
                self.may(WRITE_ATTRIBUTES)?;
                let time = |at| wire::u64_at(b, at).map(|t| t as i64).map_err(short);
                let to = Change { created: time(0)?, accessed: time(8)?, written: time(16)?, attributes: wire::u32_at(b, 32).map_err(short)? };
                self.share.with(|v| v.session.direct().change(self.id, to).map_err(status))?;
                let what = [(to.attributes != 0, notify::ATTRIBUTES), (to.written > 0, notify::LAST_WRITE), (to.created > 0, notify::CREATION)];
                let what = what.iter().filter(|(set, _)| *set).fold(0, |all, (_, kind)| all | kind);
                self.tell(what);
            }
            10 | 65 => {
                self.may(DELETE)?;
                let (to, flags) = wire::rename(b).map_err(malformed)?;
                // The older class has one byte and garbage behind it.
                let flags = if class == 10 { u32::from(flags as u8 != 0) } else { flags };
                if flags & !0x7f != 0 {
                    return Err(NOT_SUPPORTED);
                }
                let m = self.share.with(|v| v.session.direct().rename(self.id, &to, flags & 1 != 0).map_err(status))?;
                let w = &self.share.watches;
                w.moved(&m.from, &m.to);
                if m.replaced {
                    w.report(notify::REMOVED, &m.to, self.kind());
                }
                let same = parent(&m.from) == parent(&m.to);
                w.report(if same { notify::RENAMED_FROM } else { notify::REMOVED }, &m.from, self.kind());
                w.report(if same { notify::RENAMED_TO } else { notify::ADDED }, &m.to, self.kind());
            }
            13 | 64 => {
                self.may(DELETE)?;
                let flags = if class == 13 { u32::from(*b.first().ok_or(INFO_LENGTH_MISMATCH)? != 0) } else { wire::u32_at(b, 0).map_err(short)? };
                // Delete, POSIX semantics, image check, ignore read-only. With the second one the
                // name goes with this handle, and otherwise with the last one that is open.
                // Programs ask for that by default, but Windows' client uses the older class for
                // everything and leaves it out.
                let early = class == 13 || flags & 2 != 0;
                if flags & !0x17 != 0 {
                    return Err(NOT_SUPPORTED);
                }
                self.share.with(|v| v.session.direct().delete(self.id, flags & 1 != 0, flags & 0x10 != 0, early).map_err(|e| match e {
                    Status::Denied => CANNOT_DELETE,
                    e => of(e),
                }))?;
                if self.dir && flags & 1 != 0 {
                    self.unwatched();
                }
            }
            19 | 20 => {
                self.may(WRITE_DATA)?;
                let size = wire::u64_at(b, 0).map_err(short)?;
                let grows = self.share.with(|v| {
                    let s = v.session.direct();
                    let now = s.info(self.id).map_err(status)?.size;
                    if self.dir {
                        return Err(INVALID_PARAMETER);
                    }
                    // A larger allocation is only a hint. Nothing is reserved.
                    if class == 19 && size >= now {
                        return if size - now > s.space().1 { Err(DISK_FULL) } else { Ok(true) };
                    }
                    s.truncate(self.id, size).map_err(status)?;
                    Ok(false)
                })?;
                if !grows {
                    self.written();
                }
            }
            // The position and mode of a handle are the client's own affair.
            14 | 16 => {}
            15 => return Err(EAS_NOT_SUPPORTED),
            _ => return Err(NOT_SUPPORTED),
        }
        put(out, &[2, 0]);
        Ok(SUCCESS)
    }
}

fn times(i: &FileInfo) -> [u8; 32] {
    let mut b = [0; 32];
    for (dst, t) in b.as_chunks_mut::<8>().0.iter_mut().zip(i.times) {
        *dst = t.to_le_bytes();
    }
    b
}

/// FILE_NETWORK_OPEN_INFORMATION, which several answers contain.
fn network_open(i: &FileInfo, writable: bool) -> [u8; 56] {
    let mut b = [0; 56];
    b[..32].copy_from_slice(&times(i));
    b[32..40].copy_from_slice(&i.allocated.to_le_bytes());
    b[40..48].copy_from_slice(&i.size.to_le_bytes());
    b[48..52].copy_from_slice(&i.attributes(writable).to_le_bytes());
    b
}

fn volume_info(v: &Volume, class: u8) -> Result<(usize, Vec<u8>), u32> {
    let mut b = vec![];
    let text = |b: &mut Vec<u8>, s: &str| s.encode_utf16().for_each(|u| put(b, &u.to_le_bytes()));
    let long = |s: &str| (s.encode_utf16().count() as u32 * 2).to_le_bytes();
    match class {
        1 => {
            put(&mut b, &[0; 8]);
            put(&mut b, &v.serial.to_le_bytes());
            put(&mut b, &long(&v.label));
            put(&mut b, &[0; 2]);
            text(&mut b, &v.label);
            return Ok((18, b));
        }
        3 | 7 => {
            let (total, free) = v.session.direct().space();
            put(&mut b, &(total / 4096).to_le_bytes());
            put(&mut b, &(free / 4096).to_le_bytes());
            if class == 7 {
                put(&mut b, &(free / 4096).to_le_bytes());
            }
            put(&mut b, &8u32.to_le_bytes());
            put(&mut b, &512u32.to_le_bytes());
        }
        4 => {
            // A disk, and whether it is read-only.
            put(&mut b, &7u32.to_le_bytes());
            put(&mut b, &if v.session.writable() { 0u32 } else { 2 }.to_le_bytes());
        }
        5 => {
            // Case-sensitive search, case preserved, Unicode on disk.
            let flags = if v.session.writable() { 7u32 } else { 0x0008_0007 };
            put(&mut b, &flags.to_le_bytes());
            put(&mut b, &255u32.to_le_bytes());
            put(&mut b, &long(&v.kind));
            text(&mut b, &v.kind);
            return Ok((12, b));
        }
        11 => {
            for n in [512u32, 4096, 4096, 512, 3, 0, 0] {
                put(&mut b, &n.to_le_bytes());
            }
        }
        _ => return Err(INVALID_INFO_CLASS),
    }
    Ok((b.len(), b))
}

/// Begins the answer that queries and listings share, with room for `n` bytes, and returns where
/// those begin.
fn answer(out: &mut Vec<u8>, n: usize) -> usize {
    put(out, &[9, 0, (wire::HEADER + 8) as u8, 0, 0, 0, 0, 0]);
    let at = out.len();
    out.resize(at + n, 0);
    at
}

fn answered(out: &mut Vec<u8>, at: usize, n: usize) {
    out.truncate(at + n);
    out[at - 4..at].copy_from_slice(&(n as u32).to_le_bytes());
}

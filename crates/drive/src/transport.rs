//! Service side of the bounded driver exchange.
use super::{Reply, Session};
use fscore::{FileKind, FsError, Result};
use nixmount_protocol::{
    reply::{self, Expected, Status, FRAME, HEADER},
    request::{Op, Request},
};

fn kind(k: FileKind) -> u8 {
    match k {
        FileKind::File => reply::FILE,
        FileKind::Dir => reply::DIRECTORY,
        _ => reply::OTHER,
    }
}

fn filetime(t: fscore::Time) -> u64 {
    let ticks = (i128::from(t.sec) + 11_644_473_600) * 10_000_000 + i128::from(t.nsec / 100);
    ticks.clamp(0, i128::from(i64::MAX)) as u64
}

impl Session {
    /// Only the returned prefix is initialized for this exchange. A protocol
    /// error is fatal to the connection. Engine errors have typed replies and
    /// consume their request number without sending private diagnostic text.
    pub fn serve_read_only<'a>(
        &mut self,
        frame: &[u8],
        out: &'a mut [u8; FRAME],
    ) -> Result<&'a [u8]> {
        if self.writable {
            return Err(FsError::Invalid("transport requires a read-only session"));
        }
        self.serve(frame, out)
    }

    /// Only the dedicated lab worker uses this entry point. An engine that
    /// fell back to read-only cannot accept a writable transport binding.
    pub fn serve_lab_write<'a>(
        &mut self,
        frame: &[u8],
        out: &'a mut [u8; FRAME],
    ) -> Result<&'a [u8]> {
        if !self.writable {
            return Err(FsError::ReadOnly);
        }
        self.serve(frame, out)
    }

    fn serve<'a>(&mut self, frame: &[u8], out: &'a mut [u8; FRAME]) -> Result<&'a [u8]> {
        let r = Request::decode(frame).ok_or(FsError::Invalid("bad driver frame"))?;
        let expected = Expected::for_view(&r, self.writable).ok_or(FsError::ReadOnly)?;
        self.accept(&r)?;
        let payload = &mut out[HEADER..];
        let (status, value, len) = match self.execute(r, payload) {
            Ok(Reply::Done) => (Status::Ok, 0, 0),
            Ok(Reply::Handle(h)) => (Status::Ok, h, 0),
            Ok(Reply::Count(n)) if matches!(r.op, Op::Write | Op::WritePart) => {
                (Status::Ok, n as u64, 0)
            }
            Ok(Reply::Count(n)) => (Status::Ok, 0, n),
            Ok(Reply::Capacity { total, free }) => {
                payload[..8].copy_from_slice(&free.to_le_bytes());
                (Status::Ok, total, 8)
            }
            Ok(Reply::Metadata(st)) if r.op == Op::Info => {
                let info = reply::FileInfo {
                    kind: kind(st.kind),
                    links: st.nlink,
                    object: self.handles.get(&r.handle).ok_or(super::BAD_HANDLE)?.object,
                    allocated: st.alloc,
                    times: [st.crtime, st.atime, st.mtime, st.ctime].map(filetime),
                };
                payload[..reply::FileInfo::SIZE].copy_from_slice(&info.encode());
                (Status::Ok, st.size, reply::FileInfo::SIZE)
            }
            Ok(Reply::Metadata(st)) => {
                payload[0] = kind(st.kind);
                (Status::Ok, st.size, 1)
            }
            Ok(Reply::Directory { entries, next }) => {
                let mut used = 0;
                for (name, k) in entries {
                    let n = name.len();
                    let entry = payload
                        .get_mut(used..used + n + 2)
                        .ok_or(FsError::Invalid("oversized directory reply"))?;
                    entry[0] = kind(k);
                    entry[1] = n.try_into().map_err(|_| FsError::NameTooLong)?;
                    entry[2..].copy_from_slice(&name);
                    used += n + 2;
                }
                (Status::Ok, next.unwrap_or(0), used)
            }
            Err(e) => {
                let status = match e {
                    FsError::NotFound => Status::Missing,
                    FsError::NotEmpty => Status::NotEmpty,
                    FsError::CrossDevice => Status::CrossDevice,
                    FsError::Invalid(super::PENDING) => Status::Pending,
                    FsError::Invalid(super::SHARING) => Status::Sharing,
                    FsError::Invalid(_) => Status::Invalid,
                    FsError::NotDir => Status::NotDir,
                    FsError::IsDir => Status::IsDir,
                    FsError::Exists => Status::Exists,
                    FsError::NoSpace => Status::NoSpace,
                    FsError::ReadOnly => Status::ReadOnly,
                    FsError::Unsupported(_) => Status::Unsupported,
                    _ => Status::Io,
                };
                (status, 0, 0)
            }
        };
        expected
            .header(out, status, value)
            .ok_or(FsError::Invalid("missing reply header"))?;
        let bytes = out
            .get(..HEADER.saturating_add(len))
            .ok_or(FsError::Invalid("oversized reply"))?;
        expected
            .decode(bytes)
            .ok_or(FsError::Invalid("invalid engine reply"))?;
        Ok(bytes)
    }
}

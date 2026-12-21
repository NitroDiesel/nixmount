//! Every response is bound to a particular decoded request.
//! Exact frame boundaries come from the buffered transfer, never a nested pointer.
use crate::{
    request::{component, Op, Request, ROOT},
    VERSION,
};

// Four aligned blocks per round trip. The broker holds one frame in static
// storage. Keep the copy under the kernel queue lock bounded.
pub const MAX_WRITE: usize = 16 * 1024;
pub const FRAME: usize = crate::request::HEADER + MAX_WRITE;
pub const HEADER: usize = 32;
pub const MAX_READ: usize = MAX_WRITE;
const _: () = assert!(HEADER + MAX_READ <= FRAME);
// One byte for kind, one byte for length and up to 255 filename bytes.
pub const MAX_ENTRIES: usize = 15;
const _: () = assert!(MAX_ENTRIES * 257 <= MAX_READ);
pub const FILE: u8 = 1;
pub const DIRECTORY: u8 = 2;
pub const OTHER: u8 = 3;

/// Fixed-layout metadata. The object number is a session-local token shared
/// by all opens of one inode, never an address or an engine handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub kind: u8,
    pub links: u32,
    pub object: u64,
    pub allocated: u64,
    /// Creation, access, modification and change, in Windows 100 ns ticks.
    pub times: [u64; 4],
}

impl FileInfo {
    pub const SIZE: usize = 56;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0] = self.kind;
        b[4..8].copy_from_slice(&self.links.to_le_bytes());
        b[8..16].copy_from_slice(&self.object.to_le_bytes());
        b[16..24].copy_from_slice(&self.allocated.to_le_bytes());
        for (chunk, t) in b[24..].as_chunks_mut::<8>().0.iter_mut().zip(self.times) {
            *chunk = t.to_le_bytes();
        }
        b
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; Self::SIZE] = bytes.try_into().ok()?;
        if !matches!(b[0], FILE | DIRECTORY) || b[1..4] != [0; 3] {
            return None;
        }
        let object = u64::from_le_bytes(b[8..16].try_into().ok()?);
        let allocated = u64::from_le_bytes(b[16..24].try_into().ok()?);
        if object == 0 || allocated > i64::MAX as u64 {
            return None;
        }
        let mut times = [0; 4];
        for i in 0..4 {
            let t = u64::from_le_bytes(b[24 + i * 8..32 + i * 8].try_into().ok()?);
            if t > i64::MAX as u64 {
                return None;
            }
            times[i] = t;
        }
        Some(Self {
            kind: b[0],
            links: u32::from_le_bytes(b[4..8].try_into().ok()?),
            object,
            allocated,
            times,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    Ok = 0,
    Missing = 1,
    Invalid = 2,
    Unsupported = 3,
    Io = 4,
    Exists = 5,
    NoSpace = 6,
    ReadOnly = 7,
    NotDir = 8,
    IsDir = 9,
    NotEmpty = 10,
    Pending = 11,
    Sharing = 12,
    CrossDevice = 13,
}

/// A bounded request and the shape of its one permitted response.
#[derive(Debug, Clone, Copy)]
pub struct Expected {
    session: u64,
    sequence: u64,
    op: Op,
    limit: usize,
    offset: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reply<'a> {
    pub status: Status,
    /// New handle, file size, next cookie (zero for end), or zero for read/close.
    pub value: u64,
    pub payload: &'a [u8],
}

impl Expected {
    pub fn for_request(r: &Request<'_>) -> Option<Self> {
        match r.op {
            Op::Read if r.length as usize <= MAX_READ => (),
            Op::List if r.length as usize <= MAX_ENTRIES => (),
            Op::Open | Op::Stat => (),
            Op::Close if r.handle != ROOT => (),
            _ => return None,
        }
        Some(Self::new(r))
    }

    /// Only a kernel-originated request on an explicitly bound view may
    /// extend the ordinary read-only protocol. Raw path-based Remove and
    /// Rename requests remain unavailable through this adapter.
    pub fn for_view(r: &Request<'_>, writable: bool) -> Option<Self> {
        match r.op {
            Op::Info | Op::Volume => (),
            Op::Create | Op::Mkdir | Op::Flush if writable => (),
            Op::Truncate | Op::SetTimes | Op::Move | Op::Replace | Op::Disposition
                if writable && r.handle != ROOT => {}
            Op::BeginWrite if writable && r.write_size().is_some() => {}
            Op::Write | Op::WritePart
                if writable
                    && r.handle != ROOT
                    && (1..=MAX_WRITE).contains(&(r.length as usize)) => {}
            _ => return Self::for_request(r),
        }
        Some(Self::new(r))
    }

    fn new(r: &Request<'_>) -> Self {
        Self {
            session: r.session,
            sequence: r.sequence,
            op: r.op,
            limit: r.length as usize,
            offset: r.offset,
        }
    }

    pub fn header(&self, out: &mut [u8], status: Status, value: u64) -> Option<()> {
        let h = out.get_mut(..HEADER)?;
        h[..2].copy_from_slice(&VERSION.to_le_bytes());
        h[2..4].copy_from_slice(&(self.op as u16).to_le_bytes());
        h[4..8].copy_from_slice(&(status as u32).to_le_bytes());
        h[8..16].copy_from_slice(&self.session.to_le_bytes());
        h[16..24].copy_from_slice(&self.sequence.to_le_bytes());
        h[24..32].copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    pub fn decode<'a>(&self, bytes: &'a [u8]) -> Option<Reply<'a>> {
        if bytes.len() > FRAME {
            return None;
        }
        let h = bytes.get(..HEADER)?;
        if h[..2] != VERSION.to_le_bytes()
            || h[2..4] != (self.op as u16).to_le_bytes()
            || h[8..16] != self.session.to_le_bytes()
            || h[16..24] != self.sequence.to_le_bytes()
        {
            return None;
        }
        let status = match u32::from_le_bytes(h[4..8].try_into().ok()?) {
            0 => Status::Ok,
            1 => Status::Missing,
            2 => Status::Invalid,
            3 => Status::Unsupported,
            4 => Status::Io,
            5 => Status::Exists,
            6 => Status::NoSpace,
            7 => Status::ReadOnly,
            8 => Status::NotDir,
            9 => Status::IsDir,
            10 => Status::NotEmpty,
            11 => Status::Pending,
            12 => Status::Sharing,
            13 => Status::CrossDevice,
            _ => return None,
        };
        let value = u64::from_le_bytes(h[24..32].try_into().ok()?);
        let payload = &bytes[HEADER..];
        let valid = if status != Status::Ok {
            value == 0 && payload.is_empty()
        } else {
            match self.op {
                Op::Open | Op::Create | Op::Mkdir => value > ROOT && payload.is_empty(),
                Op::Close
                | Op::Truncate
                | Op::SetTimes
                | Op::Flush
                | Op::Move
                | Op::Replace
                | Op::BeginWrite
                | Op::Disposition => value == 0 && payload.is_empty(),
                Op::Write => value == self.limit as u64 && payload.is_empty(),
                Op::WritePart => {
                    (value == 0
                        || (value > MAX_WRITE as u64
                            && value <= crate::request::MAX_WRITE_REQUEST as u64))
                        && payload.is_empty()
                }
                Op::Info => value <= i64::MAX as u64 && FileInfo::decode(payload).is_some(),
                Op::Volume => {
                    let free = u64::from_le_bytes(payload.try_into().ok()?);
                    value > 0 && free <= value
                }
                Op::Read => value == 0 && payload.len() <= self.limit,
                Op::Stat => value <= i64::MAX as u64 && matches!(payload, [FILE] | [DIRECTORY]),
                Op::List => {
                    let mut rest = payload;
                    let mut n = 0;
                    while !rest.is_empty() {
                        let [FILE | DIRECTORY | OTHER, len, tail @ ..] = rest else {
                            return None;
                        };
                        let (name, more) = tail.split_at_checked(usize::from(*len))?;
                        if !component(name) || n >= self.limit {
                            return None;
                        }
                        n += 1;
                        rest = more;
                    }
                    value == 0 || (n == self.limit && value > self.offset)
                }
                _ => false,
            }
        };
        valid.then_some(Reply {
            status,
            value,
            payload,
        })
    }
}

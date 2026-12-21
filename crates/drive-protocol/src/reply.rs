//! Read-only transport. Every response is bound to a particular decoded request.
//! Exact frame boundaries come from the buffered transfer, never a nested pointer.
use crate::{
    request::{component, Op, Request, ROOT},
    VERSION,
};

pub const FRAME: usize = 4096;
pub const HEADER: usize = 32;
pub const MAX_READ: usize = FRAME - HEADER;
// One byte for kind, one byte for length and up to 255 filename bytes.
pub const MAX_ENTRIES: usize = MAX_READ / 257;
pub const FILE: u8 = 1;
pub const DIRECTORY: u8 = 2;
pub const OTHER: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    Ok = 0,
    Missing = 1,
    Invalid = 2,
    Unsupported = 3,
    Io = 4,
}

/// Created only from a decoded read-only request within the transport limits.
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
        Some(Self {
            session: r.session,
            sequence: r.sequence,
            op: r.op,
            limit: r.length as usize,
            offset: r.offset,
        })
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
            _ => return None,
        };
        let value = u64::from_le_bytes(h[24..32].try_into().ok()?);
        let payload = &bytes[HEADER..];
        let valid = if status != Status::Ok {
            value == 0 && payload.is_empty()
        } else {
            match self.op {
                Op::Open => value > ROOT && payload.is_empty(),
                Op::Close => value == 0 && payload.is_empty(),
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

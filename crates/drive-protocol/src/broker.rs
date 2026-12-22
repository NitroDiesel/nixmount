//! One bounded exchange at a time. The driver
//! serializes access. No kernel pointers are ever serialized into these frames.
use crate::{
    reply::{Expected, FRAME},
    request::Request,
    DEVICE_TYPE, VERSION,
};

// Vendor functions, METHOD_BUFFERED, require both read and write on the
// control handle. Neither access bit grants any filesystem write operation.
const fn ioctl(function: u32) -> u32 {
    (DEVICE_TYPE << 16) | (3 << 14) | (function << 2)
}
pub const CONNECT: u32 = ioctl(0x801);
pub const FETCH: u32 = ioctl(0x802);
pub const ANSWER: u32 = ioctl(0x803);
pub const CANCEL: u32 = ioctl(0x804);
// Only the isolated lab device exposes the producer and consumer as IOCTLs.
pub const LAB_POST: u32 = ioctl(0x805);
pub const LAB_TAKE: u32 = ioctl(0x806);
/// Connect the isolated lab view to a read-only service. The driver supplies
/// requests in this mode, so LAB_POST and LAB_TAKE are unavailable.
pub const LAB_BIND: u32 = ioctl(0x807);
/// Distinct opt-in on the isolated device. Never inferred from handle access.
pub const LAB_BIND_WRITE: u32 = ioctl(0x808);
/// Wait for and fetch a bound view request, with a short idle timeout.
pub const LAB_WAIT: u32 = ioctl(0x809);
/// Refuse a busy view or seal it against new opens. Owner and session scoped.
/// The binding stays reserved until the worker has detached and sent CANCEL.
pub const LAB_QUIESCE: u32 = ioctl(0x80a);
/// Privileged lab worker grants one desktop logon access for this bind only.
pub const LAB_BIND_CONSOLE_WRITE: u32 = ioctl(0x80b);

/// The login identifier is a Windows authentication LUID, never a reusable
/// terminal session number. Exclude reserved local service/system identities.
pub fn console_writer(input: &[u8]) -> Option<u64> {
    let bytes = input.strip_prefix(&VERSION.to_le_bytes())?;
    let id = u64::from_le_bytes(bytes.try_into().ok()?);
    (id > 0x3ff).then_some(id)
}

#[test]
fn console_grant_requires_exact_version_and_logon() {
    let mut bytes = [0; 10];
    bytes[..2].copy_from_slice(&VERSION.to_le_bytes());
    for id in [0u64, 0x3e5, 0x3e6, 0x3e7] {
        bytes[2..].copy_from_slice(&id.to_le_bytes());
        assert_eq!(console_writer(&bytes), None);
    }
    let id = 0x1234_5678_90ab_cdefu64;
    bytes[2..].copy_from_slice(&id.to_le_bytes());
    assert_eq!(console_writer(&bytes), Some(id));
    for n in 0..10 {
        assert_eq!(console_writer(&bytes[..n]), None);
    }
    let mut long = [0; 11];
    long[..10].copy_from_slice(&bytes);
    assert_eq!(console_writer(&long), None);
    bytes[0] ^= 1;
    assert_eq!(console_writer(&bytes), None);
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Busy,
    Short,
    Stale,
    Unsupported,
}
type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy)]
enum Phase {
    Idle,
    Queued(Expected),
    Delivered(Expected),
    Answered,
}

pub struct Broker {
    owner: usize,
    session: u64,
    sequence: u64,
    phase: Phase,
    buffer: [u8; FRAME],
    len: usize,
}

impl Default for Broker {
    fn default() -> Self {
        Self::new()
    }
}

impl Broker {
    pub const fn new() -> Self {
        Self {
            owner: 0,
            session: 0,
            sequence: 0,
            phase: Phase::Idle,
            buffer: [0; FRAME],
            len: 0,
        }
    }

    /// Losing the control file invalidates every outstanding operation. A
    /// reconnect always gets a different session, even if Windows reuses the file.
    pub fn cleanup(&mut self, owner: usize) {
        if owner != 0 && self.owner == owner {
            self.owner = 0;
            self.sequence = 0;
            self.phase = Phase::Idle;
            self.buffer.fill(0);
            self.len = 0;
        }
    }

    /// Kernel-side producer. A short buffer or invalid response never consumes
    /// the request. A cancelled, already-delivered request ends the whole session
    /// since the service may have changed its handle table.
    pub fn post(&mut self, frame: &[u8]) -> Result<()> {
        if self.owner == 0 {
            return Err(Error::Denied);
        }
        if !matches!(self.phase, Phase::Idle) {
            return Err(Error::Busy);
        }
        let req = Request::decode(frame).ok_or(Error::Invalid)?;
        if self.session != req.session || self.sequence.checked_add(1) != Some(req.sequence) {
            return Err(Error::Stale);
        }
        let expected = Expected::for_request(&req).ok_or(Error::Unsupported)?;
        self.buffer
            .get_mut(..frame.len())
            .ok_or(Error::Invalid)?
            .copy_from_slice(frame);
        self.len = frame.len();
        self.sequence = req.sequence;
        self.phase = Phase::Queued(expected);
        Ok(())
    }

    /// Kernel producer only. Encode directly into nonpaged storage instead
    /// of placing a full write frame on the kernel stack. LAB_POST remains
    /// read-only, even on a broker that also serves writable views.
    pub fn post_view(&mut self, req: &Request<'_>, writable: bool) -> Result<Expected> {
        if self.owner == 0 {
            return Err(Error::Denied);
        }
        if !matches!(self.phase, Phase::Idle) {
            return Err(Error::Busy);
        }
        if self.session != req.session || self.sequence.checked_add(1) != Some(req.sequence) {
            return Err(Error::Stale);
        }
        let expected = Expected::for_view(req, writable).ok_or(Error::Unsupported)?;
        self.len = req.encode(&mut self.buffer).ok_or(Error::Invalid)?;
        self.sequence = req.sequence;
        self.phase = Phase::Queued(expected);
        Ok(expected)
    }

    pub fn take(&mut self, session: u64, sequence: u64, capacity: usize) -> Result<&[u8]> {
        if self.owner == 0 || session != self.session || sequence != self.sequence {
            return Err(Error::Stale);
        }
        if !matches!(self.phase, Phase::Answered) {
            return Err(Error::Busy);
        }
        if capacity < self.len {
            return Err(Error::Short);
        }
        self.phase = Phase::Idle;
        self.buffer.get(..self.len).ok_or(Error::Invalid)
    }

    /// Returned bytes must be copied into the buffered IRP before unlocking.
    /// The driver gates lab-only functions and translates LAB_BIND to CONNECT.
    pub fn control(
        &mut self,
        owner: usize,
        code: u32,
        input: &[u8],
        capacity: usize,
    ) -> Result<&[u8]> {
        if owner == 0 {
            return Err(Error::Denied);
        }
        if code == CONNECT {
            if input != VERSION.to_le_bytes() {
                return Err(Error::Invalid);
            }
            if self.owner != 0 {
                return Err(Error::Busy);
            }
            if capacity < 8 {
                return Err(Error::Short);
            }
            self.session = self.session.checked_add(1).ok_or(Error::Stale)?;
            self.owner = owner;
            self.buffer[..8].copy_from_slice(&self.session.to_le_bytes());
            return Ok(&self.buffer[..8]);
        }
        if self.owner != owner {
            return Err(Error::Denied);
        }
        match code {
            FETCH => {
                if input != self.session.to_le_bytes() {
                    return Err(Error::Stale);
                }
                let Phase::Queued(expected) = self.phase else {
                    return Err(Error::Busy);
                };
                if capacity < self.len {
                    return Err(Error::Short);
                }
                self.phase = Phase::Delivered(expected);
                return self.buffer.get(..self.len).ok_or(Error::Invalid);
            }
            ANSWER => {
                let Phase::Delivered(expected) = self.phase else {
                    return Err(Error::Busy);
                };
                expected.decode(input).ok_or(Error::Invalid)?;
                self.buffer
                    .get_mut(..input.len())
                    .ok_or(Error::Invalid)?
                    .copy_from_slice(input);
                self.len = input.len();
                self.phase = Phase::Answered;
            }
            CANCEL => {
                if input != self.session.to_le_bytes() {
                    return Err(Error::Stale);
                }
                self.cleanup(owner);
            }
            LAB_POST => self.post(input)?,
            LAB_TAKE => {
                if input.len() != 16 {
                    return Err(Error::Invalid);
                }
                let id = u64::from_le_bytes(input[..8].try_into().map_err(|_| Error::Invalid)?);
                let seq = u64::from_le_bytes(input[8..].try_into().map_err(|_| Error::Invalid)?);
                return self.take(id, seq, capacity);
            }
            _ => return Err(Error::Unsupported),
        }
        Ok(&[])
    }
}

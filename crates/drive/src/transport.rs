//! Service side of the bounded driver exchange.
use super::Session;
use fscore::{FsError, Result};
use nixmount_protocol::{
    reply::{Expected, Status, FRAME, HEADER},
    request::Request,
};

impl Session {
    /// Only the returned prefix is initialized for this exchange. A protocol
    /// error is fatal to the connection. Engine errors have typed replies and
    /// consume their request number without sending private diagnostic text.
    /// The broker delivers every request once, so a sequence is not rechecked.
    pub fn serve<'a>(&self, frame: &[u8], out: &'a mut [u8; FRAME]) -> Result<&'a [u8]> {
        let r = Request::decode(frame).ok_or(FsError::Invalid("bad driver frame"))?;
        if r.session != self.id.get() {
            return Err(FsError::Invalid("wrong session"));
        }
        let expected = Expected::for_view(&r, self.writable).ok_or(FsError::ReadOnly)?;
        let (status, value, len) = match self.execute(&r, &mut out[HEADER..]) {
            Ok((value, len)) => (Status::Ok, value, len),
            Err(e) => (e.status(), 0, 0),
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

//! Nonpaged, fixed-size storage. Synchronize only bounded copies and protocol
//! transitions. Never wait for a service or complete an IRP under the lock.
use core::{cell::UnsafeCell, ptr};
use nixmount_protocol::{
    broker::{self, Broker, Error},
    reply::FRAME,
};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_DEVICE_BUSY,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

unsafe extern "system" {
    fn KeAcquireSpinLockRaiseToDpc(lock: *mut usize) -> u8;
    fn KeReleaseSpinLock(lock: *mut usize, old_irql: u8);
}

/// Resident data behind a kernel spin lock. Zero is an initialized lock.
pub(crate) struct Locked<T> {
    lock: UnsafeCell<usize>,
    value: UnsafeCell<T>,
}

// SAFETY: the value is only borrowed while the lock is held.
unsafe impl<T> Sync for Locked<T> {}

impl<T> Locked<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            lock: UnsafeCell::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// The closure runs at DISPATCH_LEVEL. It must touch resident memory only,
    /// never wait and never take the same lock again.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: callers run at or below DISPATCH_LEVEL. No unwinding in
        // kernel builds.
        unsafe {
            let old = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.value.get());
            KeReleaseSpinLock(self.lock.get(), old);
            result
        }
    }
}

struct State {
    broker: Broker,
    #[cfg(feature = "lab")]
    view: View,
    /// Slots owned by waiting view requests, by bit. Survives a disconnect.
    #[cfg(feature = "lab")]
    taken: u32,
}

#[cfg(feature = "lab")]
struct View {
    owner: usize,
    session: u64,
    writable: bool,
    console_writer: u64,
    sealed: bool,
    /// Creates in progress and files not yet closed.
    opens: usize,
}

#[cfg(feature = "lab")]
impl View {
    const NONE: Self = Self {
        owner: 0,
        session: 0,
        writable: false,
        console_writer: 0,
        sealed: false,
        opens: 0,
    };
}

static QUEUE: Locked<State> = Locked::new(State {
    broker: Broker::new(),
    #[cfg(feature = "lab")]
    view: View::NONE,
    #[cfg(feature = "lab")]
    taken: 0,
});

pub unsafe fn init() {
    // SAFETY: called exactly once before any device has been created.
    #[cfg(feature = "lab")]
    unsafe {
        exchange::init()
    }
}

#[cfg(feature = "lab")]
use exchange::*;
#[cfg(feature = "lab")]
pub(crate) use exchange::{begin_open, console_writer, end_open, live_session, rpc, Permit};

#[cfg(feature = "lab")]
mod exchange {
    use super::*;
    use core::mem::MaybeUninit;
    use nixmount_protocol::{
        broker::SLOTS,
        reply::Status,
        request::{Op, Request},
    };
    use windows_sys::{
        Wdk::{
            Foundation::KEVENT,
            System::SystemServices::{
                KeClearEvent, KeInitializeEvent, KeInitializeSemaphore, KeReleaseSemaphore,
                KeSetEvent, KeWaitForSingleObject, KSEMAPHORE,
            },
        },
        Win32::Foundation::*,
    };

    /// A service that has not answered for this long is gone. The timeout ends
    /// the session, since the service may still apply the request.
    const PATIENCE: i64 = -300_000_000;
    /// Lets a worker notice its own shutdown while no requests arrive.
    const IDLE: i64 = -2_500_000;
    /// Large writes the service holds in memory at once, at most 16 MiB each.
    const LARGE_WRITES: i32 = 8;

    // Resident for the lifetime of the driver and only passed to the kernel's
    // own synchronization routines.
    static mut ANSWERED: MaybeUninit<[KEVENT; SLOTS]> = MaybeUninit::uninit();
    static mut FREE: MaybeUninit<KSEMAPHORE> = MaybeUninit::uninit();
    static mut POSTED: MaybeUninit<KSEMAPHORE> = MaybeUninit::uninit();
    static mut LARGE: MaybeUninit<KSEMAPHORE> = MaybeUninit::uninit();
    static mut CLOSING: MaybeUninit<KSEMAPHORE> = MaybeUninit::uninit();

    fn answered(slot: usize) -> *mut KEVENT {
        (&raw mut ANSWERED)
            .cast::<KEVENT>()
            .wrapping_add(slot % SLOTS)
    }

    pub(super) unsafe fn init() {
        // SAFETY: static storage, initialized once before any use.
        unsafe {
            for slot in 0..SLOTS {
                KeInitializeEvent(answered(slot), 1, false);
            }
            KeInitializeSemaphore((&raw mut FREE).cast(), SLOTS as i32, SLOTS as i32);
            KeInitializeSemaphore((&raw mut POSTED).cast(), 0, i32::MAX);
            KeInitializeSemaphore((&raw mut LARGE).cast(), LARGE_WRITES, LARGE_WRITES);
            KeInitializeSemaphore((&raw mut CLOSING).cast(), 1, 1);
        }
    }

    /// One unit of a counting semaphore. Every holder finishes within bounded
    /// waits, so taking one needs no timeout of its own.
    pub(crate) struct Permit(*mut KSEMAPHORE);

    impl Permit {
        fn take(semaphore: *mut KSEMAPHORE) -> Self {
            // SAFETY: non-alertable kernel wait on initialized resident
            // storage, at or below APC_LEVEL and without a spin lock.
            unsafe { KeWaitForSingleObject(semaphore.cast(), 0, 0, false, ptr::null()) };
            Self(semaphore)
        }

        pub(crate) fn large_write() -> Self {
            Self::take((&raw mut LARGE).cast())
        }

        /// To close idle files, one thread at a time.
        pub(crate) fn closing() -> Self {
            Self::take((&raw mut CLOSING).cast())
        }
    }

    impl Drop for Permit {
        fn drop(&mut self) {
            // SAFETY: returns exactly the unit taken above.
            unsafe { KeReleaseSemaphore(self.0, 0, 1, false) };
        }
    }

    pub(super) fn announce() {
        // SAFETY: allowed under the queue lock. Never reaches the limit.
        unsafe { KeReleaseSemaphore((&raw mut POSTED).cast(), 0, 1, false) };
    }

    pub(super) fn wake(slot: usize) {
        // SAFETY: allowed under the queue lock.
        unsafe { KeSetEvent(answered(slot), 0, false) };
    }

    /// Only a hint. Another caller may have used up the wake-up of a request
    /// that is still waiting, so look for one after a timeout as well.
    pub(super) fn wait_for_request() {
        // SAFETY: bounded non-alertable wait at PASSIVE_LEVEL without a lock.
        // The fetch that follows checks the owner and session.
        unsafe { KeWaitForSingleObject((&raw mut POSTED).cast(), 0, 0, false, &IDLE) };
    }

    impl State {
        pub(super) fn disconnect(&mut self) {
            self.broker.cleanup(self.view.owner);
            self.view = View::NONE;
            for slot in 0..SLOTS {
                wake(slot);
            }
        }

        fn owned(&self, owner: usize, id: &[u8]) -> Result<u64, NTSTATUS> {
            if owner == 0 || self.view.owner != owner {
                Err(STATUS_ACCESS_DENIED)
            } else if id != self.view.session.to_le_bytes() {
                Err(STATUS_INVALID_PARAMETER)
            } else {
                Ok(self.view.session)
            }
        }
    }

    /// Succeeds only without a single open file. The service must keep
    /// answering meanwhile: closing idle mappings can write their last pages.
    pub(super) fn quiesce(owner: usize, id: &[u8]) -> NTSTATUS {
        match QUEUE.with(|q| q.owned(owner, id)) {
            Ok(session) => crate::view::close_idle(|s| s == session),
            Err(e) => return e,
        }
        QUEUE.with(|q| match q.owned(owner, id) {
            Err(e) => e,
            Ok(_) if q.view.opens != 0 => STATUS_DEVICE_BUSY,
            Ok(_) => {
                q.view.sealed = true;
                STATUS_SUCCESS
            }
        })
    }

    /// Session and whether it is writable. Pair with [`end_open`].
    pub(crate) fn begin_open() -> Option<(u64, bool)> {
        QUEUE.with(|q| {
            if q.view.session == 0 || q.view.sealed {
                return None;
            }
            q.view.opens += 1;
            Some((q.view.session, q.view.writable))
        })
    }

    /// Zero without one.
    pub(crate) fn live_session() -> u64 {
        QUEUE.with(|q| q.view.session)
    }

    pub(crate) fn end_open(session: u64) {
        QUEUE.with(|q| {
            if q.view.session == session {
                q.view.opens = q.view.opens.saturating_sub(1);
            }
        });
    }

    pub(crate) fn console_writer(session: u64, id: u64) -> bool {
        QUEUE.with(|q| {
            session != 0
                && q.view.session == session
                && q.view.writable
                && !q.view.sealed
                && id != 0
                && q.view.console_writer == id
        })
    }

    /// One request and its answer. Callers run at or below APC_LEVEL with
    /// normal kernel APCs disabled, so a suspended thread never keeps a slot.
    /// Both buffers must be resident, since they are copied under the lock.
    /// No kernel pointer or IRP is handed to user mode.
    pub(crate) fn rpc(
        session: u64,
        op: Op,
        handle: u64,
        offset: u64,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), NTSTATUS> {
        let _free = Permit::take((&raw mut FREE).cast());
        let (slot, sequence, expected) = QUEUE.with(|q| {
            if session == 0 || q.view.session != session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            let length = match op {
                Op::Read => out.len(),
                _ => data.len(),
            };
            let req = Request {
                op,
                handle,
                offset,
                data,
                session,
                sequence: q.broker.next_sequence(),
                length: length as u32,
            };
            // The permit guarantees a free bit below SLOTS.
            let slot = q.taken.trailing_ones() as usize;
            let expected =
                q.broker
                    .post_view(slot, &req, q.view.writable)
                    .map_err(|e| match e {
                        Error::Unsupported => STATUS_MEDIA_WRITE_PROTECTED,
                        _ => STATUS_INVALID_PARAMETER,
                    })?;
            q.taken |= 1 << slot;
            // SAFETY: drops a wake-up meant for an earlier owner of the slot.
            unsafe { KeClearEvent(answered(slot)) };
            announce();
            Ok((slot, req.sequence, expected))
        })?;
        // SAFETY: bounded non-alertable wait on resident storage, outside the
        // lock. The answer itself is checked below, whatever ended the wait.
        unsafe { KeWaitForSingleObject(answered(slot).cast(), 0, 0, false, &PATIENCE) };
        QUEUE.with(|q| {
            q.taken &= !(1 << slot);
            if q.view.session != session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            let Ok(bytes) = q.broker.take(session, sequence, FRAME) else {
                q.disconnect();
                return Err(STATUS_IO_TIMEOUT);
            };
            let reply = expected.decode(bytes).ok_or(STATUS_DATA_ERROR)?;
            if reply.status != Status::Ok {
                return Err(ntstatus(reply.status));
            }
            let n = reply.payload.len();
            out.get_mut(..n)
                .ok_or(STATUS_BUFFER_TOO_SMALL)?
                .copy_from_slice(reply.payload);
            Ok((reply.value, n))
        })
    }

    fn ntstatus(status: Status) -> NTSTATUS {
        match status {
            Status::Ok => STATUS_SUCCESS,
            Status::Missing => STATUS_OBJECT_NAME_NOT_FOUND,
            Status::Invalid => STATUS_INVALID_PARAMETER,
            Status::Unsupported => STATUS_NOT_SUPPORTED,
            Status::Io => STATUS_IO_DEVICE_ERROR,
            Status::Exists => STATUS_OBJECT_NAME_COLLISION,
            Status::NoSpace => STATUS_DISK_FULL,
            Status::ReadOnly => STATUS_MEDIA_WRITE_PROTECTED,
            Status::NotDir => STATUS_NOT_A_DIRECTORY,
            Status::IsDir => STATUS_FILE_IS_A_DIRECTORY,
            Status::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
            Status::Pending => STATUS_DELETE_PENDING,
            Status::Sharing => STATUS_SHARING_VIOLATION,
            Status::CrossDevice => STATUS_NOT_SAME_DEVICE,
            Status::NoPath => STATUS_OBJECT_PATH_NOT_FOUND,
            Status::BadName => STATUS_OBJECT_NAME_INVALID,
            Status::Denied => STATUS_ACCESS_DENIED,
            Status::NoMatch => STATUS_NO_SUCH_FILE,
            Status::End => STATUS_NO_MORE_FILES,
            Status::TooSmall => STATUS_BUFFER_TOO_SMALL,
        }
    }
}

/// A control handle was closed. Without its service nothing else would let go
/// of files that Windows still remembers, and they keep the driver loaded.
/// Closing any later control handle does it for programs that outlived theirs.
pub fn cleanup(file: usize) {
    QUEUE.with(|q| {
        #[cfg(feature = "lab")]
        if file != 0 && q.view.owner == file {
            q.disconnect();
        }
        q.broker.cleanup(file);
    });
    #[cfg(feature = "lab")]
    {
        let live = live_session();
        crate::view::close_idle(|session| session != live);
    }
}

pub fn supported(code: u32) -> bool {
    matches!(
        code,
        broker::CONNECT | broker::FETCH | broker::ANSWER | broker::CANCEL
    ) || (cfg!(feature = "lab")
        && matches!(
            code,
            broker::LAB_POST
                | broker::LAB_TAKE
                | broker::LAB_BIND
                | broker::LAB_BIND_WRITE
                | broker::LAB_BIND_CONSOLE_WRITE
                | broker::LAB_WAIT
                | broker::LAB_QUIESCE
        ))
}

pub unsafe fn control(
    file: usize,
    code: u32,
    buf: *mut u8,
    input: usize,
    output: usize,
) -> (NTSTATUS, usize) {
    if buf.is_null() || input == 0 || input > FRAME || output > FRAME {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    #[cfg(feature = "lab")]
    if code == broker::LAB_QUIESCE {
        if input != 8 || output != 0 {
            return (STATUS_INVALID_PARAMETER, 0);
        }
        // SAFETY: exact METHOD_BUFFERED code, validated input prefix.
        return (
            quiesce(file, unsafe { core::slice::from_raw_parts(buf, input) }),
            0,
        );
    }
    #[cfg(feature = "lab")]
    if code == broker::LAB_WAIT {
        wait_for_request();
    }
    QUEUE.with(|q| {
        // SAFETY: these exact METHOD_BUFFERED codes provide one resident buffer
        // of max(input, output) bytes. Only its input prefix is initialized.
        // The returned data borrows the broker, never the IRP. The immutable
        // input borrow ends before the overlapping output region is written.
        let bytes = unsafe { core::slice::from_raw_parts(buf, input) };
        #[cfg(feature = "lab")]
        if q.view.owner != 0 && matches!(code, broker::LAB_POST | broker::LAB_TAKE) {
            return (STATUS_ACCESS_DENIED, 0);
        }
        // Save the logon before the buffered reply overwrites the input.
        #[cfg(feature = "lab")]
        let (bytes, writer) = if code == broker::LAB_BIND_CONSOLE_WRITE {
            let Some(id) = broker::console_writer(bytes) else {
                return (STATUS_INVALID_PARAMETER, 0);
            };
            (&bytes[..2], id)
        } else {
            (bytes, 0)
        };
        let operation = match code {
            #[cfg(feature = "lab")]
            broker::LAB_BIND | broker::LAB_BIND_WRITE | broker::LAB_BIND_CONSOLE_WRITE => {
                broker::CONNECT
            }
            #[cfg(feature = "lab")]
            broker::LAB_WAIT => broker::FETCH,
            _ => code,
        };
        match q.broker.control(file, operation, bytes, output) {
            Ok(data) if data.len() <= output => {
                #[cfg(feature = "lab")]
                if code == broker::ANSWER && q.view.owner == file {
                    let mut sequence = [0; 8];
                    sequence.copy_from_slice(&bytes[16..24]);
                    if let Some(slot) = q.broker.slot_of(u64::from_le_bytes(sequence)) {
                        wake(slot);
                    }
                    return (STATUS_SUCCESS, 0);
                }
                // SAFETY: distinct static queue storage and I/O manager buffer.
                unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
                let n = data.len();
                #[cfg(feature = "lab")]
                match code {
                    broker::LAB_BIND | broker::LAB_BIND_WRITE | broker::LAB_BIND_CONSOLE_WRITE => {
                        q.view = View {
                            owner: file,
                            // SAFETY: CONNECT returns exactly the session ID.
                            session: unsafe { ptr::read_unaligned(buf.cast::<u64>()) },
                            writable: code != broker::LAB_BIND,
                            console_writer: writer,
                            ..View::NONE
                        };
                    }
                    broker::CANCEL if q.view.owner == file => q.disconnect(),
                    _ => {}
                }
                (STATUS_SUCCESS, n)
            }
            Ok(_) | Err(Error::Short) => {
                #[cfg(feature = "lab")]
                if code == broker::LAB_WAIT {
                    announce();
                }
                (STATUS_BUFFER_TOO_SMALL, 0)
            }
            Err(Error::Denied) => (STATUS_ACCESS_DENIED, 0),
            Err(Error::Busy) => (STATUS_DEVICE_BUSY, 0),
            Err(Error::Unsupported) => (STATUS_INVALID_DEVICE_REQUEST, 0),
            Err(Error::Invalid | Error::Stale) => (STATUS_INVALID_PARAMETER, 0),
        }
    })
}

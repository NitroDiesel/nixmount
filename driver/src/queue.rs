//! Nonpaged, fixed-size storage. Synchronize only bounded copies and protocol
//! transitions. Never wait for a service or complete an IRP under the lock.
use core::{cell::UnsafeCell, ptr};
use nixmount_protocol::{
    broker::{self, Broker, Error},
    reply::FRAME,
};
use windows_sys::{
    Wdk::System::SystemServices::KeInitializeSpinLock,
    Win32::Foundation::{
        NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_DEVICE_BUSY,
        STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    },
};

unsafe extern "system" {
    fn KeAcquireSpinLockRaiseToDpc(lock: *mut usize) -> u8;
    fn KeReleaseSpinLock(lock: *mut usize, old_irql: u8);
}

struct Queue {
    lock: UnsafeCell<usize>,
    state: UnsafeCell<State>,
}

struct State {
    broker: Broker,
    #[cfg(feature = "lab")]
    view: View,
    #[cfg(feature = "lab")]
    files: [crate::view::File; 64],
}

#[cfg(feature = "lab")]
#[derive(Default)]
struct View {
    owner: usize,
    session: u64,
    sequence: u64,
}

// SAFETY: static nonpaged storage. DriverEntry initializes the lock before
// publication. The broker is only borrowed while the lock is held.
unsafe impl Sync for Queue {}

static QUEUE: Queue = Queue {
    lock: UnsafeCell::new(0),
    state: UnsafeCell::new(State {
        broker: Broker::new(),
        #[cfg(feature = "lab")]
        view: View {
            owner: 0,
            session: 0,
            sequence: 0,
        },
        #[cfg(feature = "lab")]
        files: [crate::view::File::EMPTY; 64],
    }),
};

pub unsafe fn init() {
    // SAFETY: called exactly once before any device has been created.
    unsafe { KeInitializeSpinLock(QUEUE.lock.get()) }
    #[cfg(feature = "lab")]
    unsafe {
        KeInitializeEvent(event(), 0, false);
        KeInitializeEvent(gate(), 1, true);
    }
}

#[cfg(feature = "lab")]
use exchange::*;
#[cfg(feature = "lab")]
pub(crate) use exchange::{files, rpc, serialized};

#[cfg(feature = "lab")]
mod exchange {
    use super::*;
    use core::mem::MaybeUninit;
    use nixmount_protocol::{
        reply::{Expected, Status},
        request::{Op, Request},
    };
    pub(super) use windows_sys::Wdk::System::SystemServices::KeInitializeEvent;
    use windows_sys::{
        Wdk::{
            Foundation::KEVENT,
            System::SystemServices::{KeClearEvent, KeSetEvent, KeWaitForSingleObject},
        },
        Win32::Foundation::*,
    };

    // An auto-reset event serializes view dispatches, including directory
    // cursor updates and remote close. The control device bypasses this gate
    // so a service can always answer, cancel or disconnect a waiting request.
    static mut GATE: MaybeUninit<KEVENT> = MaybeUninit::uninit();
    pub(super) fn gate() -> *mut KEVENT {
        (&raw mut GATE).cast()
    }
    pub(crate) fn serialized(
        session: u64,
        cleanup: bool,
        operation: impl FnOnce() -> Result<usize, NTSTATUS>,
    ) -> Result<usize, NTSTATUS> {
        let timeout = -20_000_000i64;
        // SAFETY: caller is at PASSIVE_LEVEL with no spin lock held. Both
        // events remain resident for the entire lifetime of the driver.
        let status = unsafe { KeWaitForSingleObject(gate().cast(), 0, 0, false, &timeout) };
        if status != STATUS_SUCCESS {
            if cleanup {
                // Never leave a file-object key behind for reuse by Windows.
                locked(|q| {
                    if session != 0 && q.view.session == session {
                        q.disconnect();
                    }
                });
                return Ok(0);
            }
            return Err(STATUS_DEVICE_BUSY);
        }
        let result = operation();
        unsafe {
            KeSetEvent(gate(), 0, false);
        }
        result
    }

    // One nonpaged notification event for the single outstanding exchange.
    static mut READY: MaybeUninit<KEVENT> = MaybeUninit::uninit();
    pub(super) fn event() -> *mut KEVENT {
        (&raw mut READY).cast()
    }
    pub(super) fn signal() {
        // SAFETY: event is initialized before publication. No wait under the lock.
        unsafe {
            KeSetEvent(event(), 0, false);
        }
    }
    impl State {
        pub(super) fn disconnect(&mut self) {
            self.broker.cleanup(self.view.owner);
            self.view = View::default();
            // Slice::fill pulls a user-mode exception handler into the MSVC CFG table.
            #[allow(clippy::manual_slice_fill)]
            for entry in &mut self.files {
                *entry = crate::view::File::EMPTY;
            }
            signal();
        }
    }

    pub(crate) fn files<T>(f: impl FnOnce(u64, &mut [crate::view::File]) -> T) -> T {
        locked(|q| f(q.view.session, &mut q.files))
    }

    /// Called at PASSIVE_LEVEL. No spin lock, kernel pointer or IRP is handed
    /// to user mode. A timeout invalidates the entire service handle table.
    pub(crate) fn rpc(
        session: u64,
        op: Op,
        handle: u64,
        offset: u64,
        name: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), NTSTATUS> {
        let (sequence, expected) = locked(|q| {
            if session == 0 || q.view.session != session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            let sequence = q
                .view
                .sequence
                .checked_add(1)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            let length = match op {
                Op::Read => out.len(),
                Op::List => 1,
                _ => name.len(),
            } as u32;
            let req = Request {
                op,
                handle,
                offset,
                data: name,
                session,
                sequence,
                length,
            };
            let expected = Expected::for_request(&req).ok_or(STATUS_INVALID_PARAMETER)?;
            let mut frame = [0u8; nixmount_protocol::request::HEADER + 255];
            let n = req.encode(&mut frame).ok_or(STATUS_INVALID_PARAMETER)?;
            q.broker
                .post(frame.get(..n).ok_or(STATUS_INVALID_PARAMETER)?)
                .map_err(|_| STATUS_DEVICE_BUSY)?;
            q.view.sequence = sequence;
            // SAFETY: a successful post is the only transition that resets
            // the event. Other callers get Busy until take() or disconnect.
            unsafe { KeClearEvent(event()) };
            Ok((sequence, expected))
        })?;
        let timeout = -10_000_000i64;
        // SAFETY: bounded, non-alertable kernel wait on resident storage,
        // after releasing the queue spin lock. Driver dispatch owns the IRP.
        let wait = unsafe { KeWaitForSingleObject(event().cast(), 0, 0, false, &timeout) };
        locked(|q| {
            if q.view.session != session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            if wait != STATUS_SUCCESS {
                q.disconnect();
                return Err(STATUS_IO_TIMEOUT);
            }
            let bytes = q
                .broker
                .take(session, sequence, FRAME)
                .map_err(|_| STATUS_DEVICE_NOT_CONNECTED)?;
            let reply = expected.decode(bytes).ok_or(STATUS_DATA_ERROR)?;
            match reply.status {
                Status::Ok => (),
                Status::Missing => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
                Status::Invalid => return Err(STATUS_INVALID_PARAMETER),
                Status::Unsupported => return Err(STATUS_NOT_SUPPORTED),
                Status::Io => return Err(STATUS_IO_DEVICE_ERROR),
            }
            let n = reply.payload.len();
            out.get_mut(..n)
                .ok_or(STATUS_BUFFER_TOO_SMALL)?
                .copy_from_slice(reply.payload);
            Ok((reply.value, n))
        })
    }
}

fn locked<R>(f: impl FnOnce(&mut State) -> R) -> R {
    // SAFETY: callers run at or below DISPATCH_LEVEL. All code and data
    // touched in this scope are resident. No unwinding in kernel builds.
    unsafe {
        let old = KeAcquireSpinLockRaiseToDpc(QUEUE.lock.get());
        let result = f(&mut *QUEUE.state.get());
        KeReleaseSpinLock(QUEUE.lock.get(), old);
        result
    }
}

pub fn cleanup(file: usize) {
    locked(|q| {
        q.broker.cleanup(file);
        #[cfg(feature = "lab")]
        if q.view.owner == file {
            q.disconnect();
        }
    });
}

pub fn supported(code: u32) -> bool {
    matches!(
        code,
        broker::CONNECT | broker::FETCH | broker::ANSWER | broker::CANCEL
    ) || (cfg!(feature = "lab")
        && matches!(code, broker::LAB_POST | broker::LAB_TAKE | broker::LAB_BIND))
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
    locked(|q| {
        // SAFETY: these exact METHOD_BUFFERED codes provide one resident buffer
        // of max(input, output) bytes. Only its input prefix is initialized.
        // The returned data borrows the broker, never the IRP. The immutable
        // input borrow ends before the overlapping output region is written.
        let bytes = unsafe { core::slice::from_raw_parts(buf, input) };
        #[cfg(feature = "lab")]
        if q.view.owner != 0 && matches!(code, broker::LAB_POST | broker::LAB_TAKE) {
            return (STATUS_ACCESS_DENIED, 0);
        }
        let operation = if cfg!(feature = "lab") && code == broker::LAB_BIND {
            broker::CONNECT
        } else {
            code
        };
        match q.broker.control(file, operation, bytes, output) {
            Ok(data) if data.len() <= output => {
                // SAFETY: distinct static queue storage and I/O manager buffer.
                unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
                let n = data.len();
                #[cfg(feature = "lab")]
                match code {
                    broker::LAB_BIND => {
                        q.view.owner = file;
                        q.view.session = unsafe { ptr::read_unaligned(buf.cast::<u64>()) };
                    }
                    broker::ANSWER if q.view.owner == file => signal(),
                    broker::CANCEL if q.view.owner == file => q.disconnect(),
                    _ => {}
                }
                (STATUS_SUCCESS, n)
            }
            Ok(_) | Err(Error::Short) => (STATUS_BUFFER_TOO_SMALL, 0),
            Err(Error::Denied) => (STATUS_ACCESS_DENIED, 0),
            Err(Error::Busy) => (STATUS_DEVICE_BUSY, 0),
            Err(Error::Unsupported) => (STATUS_INVALID_DEVICE_REQUEST, 0),
            Err(Error::Invalid | Error::Stale) => (STATUS_INVALID_PARAMETER, 0),
        }
    })
}

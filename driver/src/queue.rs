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
    writable: bool,
    console_writer: u64,
    sealed: bool,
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
            writable: false,
            console_writer: 0,
            sealed: false,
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
        KeInitializeEvent(posted(), 0, false);
        KeInitializeEvent(gate(), 1, true);
    }
}

#[cfg(feature = "lab")]
use exchange::*;
#[cfg(feature = "lab")]
pub(crate) use exchange::{console_writer, files, rpc, serialized, writable};

#[cfg(feature = "lab")]
mod exchange {
    use super::*;
    use core::mem::MaybeUninit;
    use nixmount_protocol::{
        reply::Status,
        request::{Op, Request},
    };
    pub(super) use windows_sys::Wdk::System::SystemServices::KeInitializeEvent;
    use windows_sys::{
        Wdk::{
            Foundation::KEVENT,
            System::SystemServices::{
                KeClearEvent, KeGetCurrentIrql, KeSetEvent, KeWaitForSingleObject,
            },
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
        operation: impl FnOnce() -> Result<usize, NTSTATUS>,
    ) -> Result<usize, NTSTATUS> {
        with_gate(-20_000_000, operation)
    }

    fn with_gate(
        timeout: i64,
        operation: impl FnOnce() -> Result<usize, NTSTATUS>,
    ) -> Result<usize, NTSTATUS> {
        // SAFETY: caller is at PASSIVE_LEVEL with no spin lock held. Both
        // events remain resident for the entire lifetime of the driver.
        let status = unsafe { KeWaitForSingleObject(gate().cast(), 0, 0, false, &timeout) };
        if status != STATUS_SUCCESS {
            return Err(STATUS_DEVICE_BUSY);
        }
        let result = operation();
        unsafe {
            KeSetEvent(gate(), 0, false);
        }
        result
    }

    pub(super) fn quiesce(owner: usize, id: &[u8]) -> NTSTATUS {
        // Never wait behind an IRP that needs a response from this worker.
        // Holding the gate covers opens between lookup and slot publication.
        if unsafe { KeGetCurrentIrql() } != 0 {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        match with_gate(0, || {
            locked(|q| {
                if owner == 0 || q.view.owner != owner {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if id != q.view.session.to_le_bytes() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                for f in &q.files {
                    // Includes deferred cleanup. Never abandon a close or delete.
                    if f.occupied() {
                        return Err(STATUS_DEVICE_BUSY);
                    }
                }
                q.view.sealed = true;
                Ok(0)
            })
        }) {
            Ok(_) => STATUS_SUCCESS,
            Err(status) => status,
        }
    }

    // Separate notification events for request availability and completion.
    // Reset POSTED only on a successful fetch so a short output buffer can retry.
    static mut POSTED: MaybeUninit<KEVENT> = MaybeUninit::uninit();
    pub(super) fn posted() -> *mut KEVENT {
        (&raw mut POSTED).cast()
    }
    pub(super) fn clear_posted() {
        // SAFETY: called under the queue lock on initialized resident storage.
        unsafe { KeClearEvent(posted()) };
    }
    fn wake_worker() {
        // SAFETY: the service may be blocked but does not own the queue lock.
        unsafe {
            KeSetEvent(posted(), 0, false);
        }
    }
    pub(super) fn wait_for_request(file: usize, id: &[u8]) -> NTSTATUS {
        let status = locked(|q| {
            if q.view.owner != file || file == 0 {
                STATUS_ACCESS_DENIED
            } else if id != q.view.session.to_le_bytes() {
                STATUS_INVALID_PARAMETER
            } else {
                STATUS_SUCCESS
            }
        });
        if status != STATUS_SUCCESS {
            return status;
        }
        // SAFETY: non-alertable wait at PASSIVE_LEVEL, outside the spin lock.
        // The subsequent FETCH rechecks both owner and session. A bounded wait
        // permits worker shutdown even when no requests are arriving.
        unsafe {
            if KeGetCurrentIrql() != 0 {
                return STATUS_INVALID_DEVICE_REQUEST;
            }
            let timeout = -500_000i64;
            if KeWaitForSingleObject(posted().cast(), 0, 0, false, &timeout) == STATUS_SUCCESS {
                STATUS_SUCCESS
            } else {
                STATUS_DEVICE_BUSY
            }
        }
    }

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
            wake_worker();
        }
    }

    pub(crate) fn files<T>(f: impl FnOnce(u64, &mut [crate::view::File]) -> T) -> T {
        locked(|q| f(if q.view.sealed { 0 } else { q.view.session }, &mut q.files))
    }

    pub(crate) fn writable(session: u64) -> bool {
        locked(|q| q.view.session == session && q.view.writable)
    }

    pub(crate) fn console_writer(session: u64, id: u64) -> bool {
        locked(|q| {
            session != 0
                && q.view.session == session
                && q.view.writable
                && !q.view.sealed
                && id != 0
                && q.view.console_writer == id
        })
    }

    /// Called at PASSIVE_LEVEL. No spin lock, kernel pointer or IRP is handed
    /// to user mode. A timeout invalidates the entire service handle table.
    pub(crate) fn rpc(
        session: u64,
        op: Op,
        handle: u64,
        offset: u64,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), NTSTATUS> {
        let (sequence, expected) = locked(|q| {
            if session == 0 || q.view.session != session || q.view.sealed {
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
                _ => data.len(),
            } as u32;
            let req = Request {
                op,
                handle,
                offset,
                data,
                session,
                sequence,
                length,
            };
            let expected = q
                .broker
                .post_view(&req, q.view.writable)
                .map_err(|e| match e {
                    Error::Busy => STATUS_DEVICE_BUSY,
                    Error::Unsupported => STATUS_MEDIA_WRITE_PROTECTED,
                    _ => STATUS_INVALID_PARAMETER,
                })?;
            q.view.sequence = sequence;
            // SAFETY: a successful post is the only transition that resets
            // the event. Other callers get Busy until take() or disconnect.
            unsafe { KeClearEvent(event()) };
            wake_worker();
            Ok((sequence, expected))
        })?;
        // The last write frame can submit up to 16 MiB to the engine.
        let timeout = if matches!(op, Op::Flush | Op::Close | Op::WritePart) {
            -100_000_000i64
        } else {
            -10_000_000i64
        };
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
                Status::Exists => return Err(STATUS_OBJECT_NAME_COLLISION),
                Status::NoSpace => return Err(STATUS_DISK_FULL),
                Status::ReadOnly => return Err(STATUS_MEDIA_WRITE_PROTECTED),
                Status::NotDir => return Err(STATUS_NOT_A_DIRECTORY),
                Status::IsDir => return Err(STATUS_FILE_IS_A_DIRECTORY),
                Status::NotEmpty => return Err(STATUS_DIRECTORY_NOT_EMPTY),
                Status::Pending => return Err(STATUS_DELETE_PENDING),
                Status::Sharing => return Err(STATUS_SHARING_VIOLATION),
                Status::CrossDevice => return Err(STATUS_NOT_SAME_DEVICE),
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
        // SAFETY: exact METHOD_BUFFERED code. Never retain an IRP buffer in the queue.
        let status = wait_for_request(file, unsafe { core::slice::from_raw_parts(buf, input) });
        if status != STATUS_SUCCESS {
            return (status, 0);
        }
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
                // SAFETY: distinct static queue storage and I/O manager buffer.
                unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
                let n = data.len();
                #[cfg(feature = "lab")]
                match code {
                    broker::LAB_BIND | broker::LAB_BIND_WRITE | broker::LAB_BIND_CONSOLE_WRITE => {
                        clear_posted();
                        q.view.owner = file;
                        q.view.writable = code != broker::LAB_BIND;
                        q.view.console_writer = writer;
                        q.view.session = unsafe { ptr::read_unaligned(buf.cast::<u64>()) };
                    }
                    broker::LAB_WAIT | broker::FETCH if q.view.owner == file => clear_posted(),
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

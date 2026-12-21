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
    state: UnsafeCell<Broker>,
}

// SAFETY: static nonpaged storage. DriverEntry initializes the lock before
// publication. The broker is only borrowed while the lock is held.
unsafe impl Sync for Queue {}

static QUEUE: Queue = Queue {
    lock: UnsafeCell::new(0),
    state: UnsafeCell::new(Broker::new()),
};

pub unsafe fn init() {
    // SAFETY: called exactly once before any device has been created.
    unsafe { KeInitializeSpinLock(QUEUE.lock.get()) }
}

fn locked<R>(f: impl FnOnce(&mut Broker) -> R) -> R {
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
    locked(|q| q.cleanup(file));
}

pub fn supported(code: u32) -> bool {
    matches!(
        code,
        broker::CONNECT | broker::FETCH | broker::ANSWER | broker::CANCEL
    ) || (cfg!(feature = "lab") && matches!(code, broker::LAB_POST | broker::LAB_TAKE))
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
        match q.control(file, code, bytes, output) {
            Ok(data) if data.len() <= output => {
                // SAFETY: distinct static queue storage and I/O manager buffer.
                unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
                (STATUS_SUCCESS, data.len())
            }
            Ok(_) | Err(Error::Short) => (STATUS_BUFFER_TOO_SMALL, 0),
            Err(Error::Denied) => (STATUS_ACCESS_DENIED, 0),
            Err(Error::Busy) => (STATUS_DEVICE_BUSY, 0),
            Err(Error::Unsupported) => (STATUS_INVALID_DEVICE_REQUEST, 0),
            Err(Error::Invalid | Error::Stale) => (STATUS_INVALID_PARAMETER, 0),
        }
    })
}

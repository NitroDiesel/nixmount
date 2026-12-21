# NixMount driver for Windows x64

The goal is a drive letter that Windows applications can open, edit and flush through
ordinary file APIs. The NixMount service will own the Linux filesystem and any volume
keys. Neither WinFsp nor WinBtrfs participates in this design.

**Development only.** The kernel binary creates a restricted control device. It has
one bounded read-only request queue. There is no volume device, mount point
or physical disk access. It reports zero mount and write capabilities. The desktop installer and release artifacts exclude the driver.

## Build and inspect

On Windows with stable Rust for x64 MSVC and Visual Studio C++ build tools, run
`./driver/build.ps1` from the repository root in PowerShell. The script verifies a
pinned Microsoft WDK package, extracts the four required libraries, builds the
separate Rust static library and links `target/driver/NixMount.sys`. Inspect
`target/driver/headers.txt` for the Native subsystem and imports. This is an
**unsigned** binary. Building it changes no service, boot option or trust store.

`nixmount driver status` opens the control device for a synchronous read-only query.
Its default ACL permits SYSTEM and Administrators. A missing, incompatible or
inaccessible driver never enables a mount. The command does not load the driver.

## Boundaries and tests

- [Kernel entry and dispatch](src/lib.rs) use WDM types and x64 layout checks.
  The control file owns one [queue](src/queue.rs) with a 4 KiB buffer in static
  kernel memory. Requests complete synchronously. The driver releases the spin
  lock before completing the IRP. An empty or occupied queue returns immediately.
- [Protocol](../crates/drive-protocol/src/request.rs) uses explicit little-endian
  fields, session and request numbers and opaque handles. The development queue
  accepts open, read, stat, list and close. Each read returns at most 4,064 bytes
  and each page has at most 15 names. Mutating operations fail before dispatch.
- [User-mode sessions](../crates/drive/src/lib.rs) serialize operations per volume,
  limit open handles, reject stale requests and require both engine and service
  permission for writes. The separate [read-only adapter](../crates/drive/src/transport.rs)
  rejects writable sessions. Rename refuses replacement. Open files cannot be deleted.
  Names are individual Linux components. Windows name conversion, authorization and
  sharing rules must be enforced before this interface becomes reachable.
- `cargo test --locked -p nixmount-protocol -p nixmount-drive` checks framing
  and file operations against in-memory ext4 and Btrfs fixtures. These tests do
  not exercise Windows kernel dispatch.

## Exercising the queue

Run `cargo run --locked -p nixmount-drive --example driver_lab` on the development
machine. It uses the same [broker](../crates/drive-protocol/src/broker.rs) as
the driver directly in the process. The lab program accepts no disk or image
paths. Its only block devices are embedded ext4 and Btrfs fixtures decompressed
into RAM, and any attempted block write fails the test.

The service connects on a control file and receives a fresh session number.
The kernel posts a request, then the service fetches it and sends a typed reply.
The kernel checks its session, sequence, operation, status, lengths and payload
before accepting the reply. Only the original request can collect it. Cancellation
or cleanup discards the session and clears the buffer. A malformed reply or short
output buffer leaves pending work intact. There are no pending Windows IRPs.

The normal build has no Windows filesystem request producer yet. A separate
`./driver/build.ps1 -Lab` build produces `NixMountLab.sys` and `lab-headers.txt`.
Its distinct device name and security class isolate it from the normal driver.
It adds two test-only control codes to post requests and collect replies on the
same control file. Only in a disposable VM with that lab driver already running,
append `-- --device` to the example command to route the fixture exchanges
through DeviceIoControl. No build or test command loads a driver. The lab
binary is excluded from installation and release.

## Before enabling a drive letter

1. Validate the control device and cleanup races in an isolated Windows VM.
   Connect a service worker and a per-volume kernel request producer. Add bounded
   waits, cancellation of individual Windows IRPs and timeouts on service loss.
2. Implement volume creation, Windows access and sharing checks, directory enumeration,
   file information, close/cleanup and read-only I/O. Test in an isolated Windows VM
   with Driver Verifier and disposable images.
3. Add write, paging and cache coherence, flush, rename/replace, byte-range locking
   and safe dismount semantics. Test service death, interrupted commits and surprise
   removal. Remount images with Linux and check both content and metadata.
4. Package and submit the tested driver through the applicable
   [Microsoft driver signing process](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs).
   Validate installation and rollback with Secure Boot enabled before distribution.
   Keep encrypted drives disabled until their caching and key lifetime are verified.

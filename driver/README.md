# NixMount driver for Windows x64

The goal is a drive letter that Windows applications can open, edit and flush through
ordinary file APIs. The NixMount service will own the Linux filesystem and any volume
keys. Neither WinFsp nor WinBtrfs participates in this design.

**Development only.** The normal driver creates a restricted control device and
reports zero mount and write capabilities. The separate lab build also exposes
a read-only file namespace for testing Windows requests against a service.
Neither driver opens physical disks. Both are excluded from installation and release.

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
  sharing rules remain incomplete for general use.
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

## Windows 11 kernel lab

`./driver/build.ps1 -Lab` builds the unsigned `NixMountLab.sys` and a separate
`lab-headers.txt`. The build checks that only this variant contains the view.
Use a disposable offline VM with no disk passthrough. The commands below require
the test-signed lab driver already running there. They never install or load it.
Run as administrator with no other lab clients.

```powershell
.\driver_lab.exe --device-checks
.\driver_lab.exe --view-checks
```

The first command probes the kernel control interface, session ownership, stale
requests, cleanup and connection races before running the fixtures. The second
starts a [fixture worker](../crates/drive/examples/driver_lab/view.rs) and maps
a free DOS letter to `\Device\NixMountLabView`. The [view](src/view.rs) handles
file opens, selected metadata queries, directory enumeration, buffered reads and
cleanup. The control device accepts only the bound service's replies and blocks
manual queue injection while the view is active. Closing the service or missing
a one-second reply deadline invalidates its session and open files.

**Verified in a Windows 11 VM on 2026-12-21.** Both embedded filesystems passed
300-entry enumeration, nested reads, seeks and EOF, byte comparisons of 17-byte
and 200,000-byte copies, eight concurrent readers and write-open refusal. The
harness also checked the 64-open limit, worker loss, timeout, stale handles after
reconnect and removal of the temporary letter. Copies use delete-on-close files
on the guest's temporary volume. The driver unloaded after the run.

This proves a Windows file API path through a temporary device alias. The
lab supports exact-case ASCII components, up to 16 levels, one directory entry
per query and at most 64 KiB per read. A single worker polls the queue and view
requests are serialized. Explorer, performance on large transfers, real volumes,
paging, persistent drive letters and Driver Verifier remain untested.

## Before enabling everyday drive letters

1. Add managed volume creation and dismount, per-user authorization, Windows
   name and sharing rules, complete metadata, cancellable I/O and a worker that
   waits for requests without polling.
2. Test Explorer and normal application copies, service failure and teardown
   under Driver Verifier on disposable images. Compare data with Linux.
3. Add write, paging and cache coherence, flush, rename/replace, byte-range locking
   and safe dismount semantics. Test service death, interrupted commits and surprise
   removal. Remount images with Linux and check both content and metadata.
4. Package and submit the tested driver through the applicable
   [Microsoft driver signing process](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs).
   Validate installation and rollback with Secure Boot enabled before distribution.
   Keep encrypted drives disabled until their caching and key lifetime are verified.

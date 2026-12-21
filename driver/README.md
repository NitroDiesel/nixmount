# NixMount driver for Windows x64

The goal is a drive letter that Windows applications can open, edit and flush through
ordinary file APIs. The NixMount service will own the Linux filesystem and any volume
keys. Neither WinFsp nor WinBtrfs participates in this design.

**Development only.** The normal driver creates a restricted control device and
reports zero mount and write capabilities. The separate lab build also exposes
a file namespace for testing Windows requests against a service. It is read-only
unless the service binds with a distinct write opt-in. Neither driver opens
physical disks. Both are excluded from installation and release.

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
  The control file owns one [queue](src/queue.rs) with a 4,136-byte buffer in static
  kernel memory. Requests complete synchronously. The driver releases the spin
  lock before completing the IRP. An empty or occupied queue returns immediately.
- [Protocol](../crates/drive-protocol/src/request.rs) uses explicit little-endian
  fields, session and request numbers and opaque handles. Each frame carries at
  most 4 KiB of file data or 15 names. The manual queue accepts only open, read,
  stat, list and close. Mutating operations reach the service only through a
  write-bound lab view.
- [User-mode sessions](../crates/drive/src/lib.rs) serialize operations per volume,
  limit open handles, reject stale requests and require both engine and service
  permission for writes. The separate [read-only adapter](../crates/drive/src/transport.rs)
  rejects writable sessions. Rename and delete require exclusive access to the
  source inode, even if other handles allow delete sharing.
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
.\driver_lab.exe --write-checks   # also --copy-checks, --semantics-checks, --pressure-checks, --disk-checks
.\driver_lab.exe --namespace-checks
```

The first command probes the kernel control interface, session ownership, stale
requests, cleanup and connection races before running the fixtures. The second
starts a [fixture worker](../crates/drive/examples/driver_lab/view.rs) and maps
a free DOS letter to `\Device\NixMountLabView`. The [view](src/view.rs) handles
file opens, selected metadata queries, directory enumeration, buffered reads and
cleanup. The control device accepts only the bound service's replies and blocks
manual queue injection while the view is active. Service loss or a missed reply
deadline invalidates the session. Flush and close allow ten seconds for a commit.
Other requests allow one second per reply.

The [write checks](../crates/drive/examples/driver_lab/write.rs) refuse to run
without the guest marker `C:\NixMount-Lab\lab-sign.id`. Each binds a writable
copy of a fixture with `LAB_BIND_WRITE`, changes it through the temporary letter,
detaches, then remounts the result and compares every file with the original
tree plus the expected additions. `--disk-checks` keeps the copy in a new
exclusive delete-on-close file on the guest's virtual disk instead of in memory.
If `C:\NixMount-Lab\capture` exists, write, disk and namespace checks save
images there for Linux. Each run needs unused filenames.

The [namespace checks](../crates/drive/examples/driver_lab/namespace.rs) use
fresh disk-backed images and a new directory per run. The service records the
parent, original name and inode when opening a link. It rechecks the link
before a move or deletion. A [rename request](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)
updates the handle's link and refuses to replace an existing destination.
A [delete request](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex)
marks the entry pending,
blocks new opens and can be canceled. Cleanup removes the entry and syncs the
filesystem. If that commit fails, the worker rejects further writes and reports
failure on detach. Never infer durability from a successful mark alone.

The lab refuses nonempty directory removal, filesystem and subvolume root
changes, cross-subvolume moves, security changes and alternate streams.
It does not implement the separate create-time `FILE_DELETE_ON_CLOSE` option.

**Verified in a Windows 11 VM on 2026-12-21.** Both embedded filesystems passed
300-entry enumeration, nested reads, seeks and EOF, byte comparisons of 17-byte
and 200,000-byte copies, eight concurrent readers and write-open refusal. The
harness also checked the 64-open limit, worker loss, timeout, stale handles after
reconnect and removal of the temporary letter. Writable runs on both filesystems
passed overwrite, truncate, sparse extension past 4 GiB, append, nested folders,
a 4,195,541-byte transfer, `CopyFileW` in both directions, sharing conflicts,
four concurrent appenders and a write-through flush delayed during another close.
The ext4 image returned disk full with every stored byte intact. Linux
`e2fsck -fn` and `btrfs check --check-data-csum` found no errors in the written
images, and read-only kernel mounts matched the [expected hashes](lab-files.sha256).

The Windows namespace run verified case-only renames, moves between directories,
renaming a directory with children, collision and sharing refusals, canceling a
deletion and reusing freed names. The remount comparison preserved all 307
original ext4 entries and 306 original Btrfs entries. On Linux, check
`ext4-namespace.img` and `btrfs-namespace.img` before mounting them read-only
with replay disabled. From the single `nixmount-lab-ns-*` directory on each
image, run `sha256sum -c` with the [namespace manifest](lab-namespace.sha256).
Expect eight files and five directories including the test root. The original
`olddir`, `from/moved.bin`, `doomed.txt` and `cancel.txt` must be absent.

This proves a Windows file API path through a temporary device alias. The lab
supports exact-case ASCII components, up to 16 levels, one directory entry per
query, 1 MiB per read and 16 MiB per write. Requests are serialized through one
worker in 4 KiB frames. One 32 MiB Btrfs transfer to the disk-backed image ran at
about 36 MiB/s. This includes guest caching and flushes. Explorer, real volumes,
paging, persistent drive letters and Driver Verifier remain untested.

## Before enabling everyday drive letters

1. Add managed volume creation and dismount, per-user authorization, complete
   Windows name rules and metadata, cancellable I/O, larger frames and
   concurrent workers.
2. Add atomic replacement, delete sharing across multiple handles, paging and
   cache coherence, byte-range locking and safe dismount semantics.
3. Test Explorer and normal applications, service death, interrupted commits,
   surprise removal and teardown under Driver Verifier on disposable images.
   Remount images with Linux and check both content and metadata.
4. Package and submit the tested driver through the applicable
   [Microsoft driver signing process](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs).
   Validate installation and rollback with Secure Boot enabled before distribution.
   Keep encrypted drives disabled until their caching and key lifetime are verified.

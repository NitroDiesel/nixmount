# NixMount driver for Windows x64

The goal is a drive letter that Windows applications can open, edit and flush through
ordinary file APIs. The NixMount service will own the Linux filesystem and any volume
keys. Neither WinFsp nor WinBtrfs participates in this design.

**Development only.** The normal driver creates a restricted control device and
reports zero mount and write capabilities. The separate lab build also exposes
a file namespace for testing Windows requests against a service. It is read-only
unless the service binds with a distinct write opt-in. Interactive users can
read the lab view. Writes require SYSTEM, an elevated administrator or the one
desktop logon named by an explicit console grant. Control always requires
SYSTEM or an administrator. Neither driver opens physical disks. Both are excluded from installation and release.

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
  The control file owns one [queue](src/queue.rs) with a 16,424-byte buffer in static
  kernel memory. Requests complete synchronously. The driver releases the spin
  lock before completing the IRP. An empty or occupied queue returns immediately.
- [Protocol](../crates/drive-protocol/src/request.rs) uses explicit little-endian
  fields, session and request numbers and opaque handles. Each frame carries at
  most 16 KiB of file data or 15 names. The manual queue accepts only open, read,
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
.\driver_lab.exe --shell-checks
```

The first command probes the kernel control interface, session ownership, stale
requests, cleanup and connection races before running the fixtures. The second
starts a [fixture worker](../crates/drive/examples/driver_lab/view.rs) and maps
a free DOS letter to `\Device\NixMountLabView`. The [view](src/view.rs) handles
file opens, selected metadata queries, directory enumeration, buffered reads and
cleanup. The control device accepts only the bound service's replies and blocks
manual queue injection while the view is active. Service loss or a missed reply
deadline invalidates the session. Flush, close and multi-frame write parts allow
ten seconds for a reply, since the last part submits the whole write.
Other requests allow one second per reply.

The [write checks](../crates/drive/examples/driver_lab/write.rs) refuse to run
without the guest marker `C:\NixMount-Lab\lab-sign.id`. Each binds a writable
copy of a fixture with `LAB_BIND_WRITE`, changes it through the temporary letter,
detaches, then remounts the result and compares every file with the original
tree plus the expected additions. `--disk-checks` keeps the copy in a new
exclusive delete-on-close file on the guest's virtual disk instead of in memory.
If `C:\NixMount-Lab\capture` exists, write, disk, namespace and Shell checks save
images there for Linux. Each run needs unused filenames.

The [Shell checks](../crates/drive/examples/driver_lab/shell.rs) use
`SHFileOperationW` without dialogs or the Recycle Bin. They copy nested trees
both ways, keep both names on collision, move files and directories within and
across volumes, and check permanent deletion and sharing refusals. All paths
are below new temporary directories in the guest and its disk-backed image.
The driver accepts an exact ASCII name or `*` for directory searches. The
lab view uses the Windows disk filesystem device type so .NET FileStream can
open its files.

Protocol version 4 stages writes larger than 16 KiB in one user-mode allocation
bounded by the 16 MiB request limit. Each part must match the original handle,
offset and remaining length. An interrupted transfer discards the staged data.
Only a complete request reaches the filesystem. On ext4 the full-write path
reserves all runs before overwriting existing data. Ordinary engine callers
can still request short writes. Btrfs uses its existing copy-on-write transaction.
An acknowledged write still needs a successful flush for durability.

The [namespace checks](../crates/drive/examples/driver_lab/namespace.rs) use
fresh disk-backed images and a new directory per run. The service records the
parent, original name and inode when opening a link. It rechecks the link
before a move or deletion. A [rename request](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)
can replace a closed regular file when the caller explicitly requests replacement.
The worker checks the source and destination, performs one engine rename and
retains the source file ID. A second link to the same inode, an open destination
or a directory cannot be replaced. Both names survive a refused operation.

A [delete request](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex)
marks the entry pending, blocks new opens and can be canceled.
Cleanup removes the entry and syncs the
filesystem. If that commit fails, the worker rejects further writes and reports
failure on detach. Never infer durability from a successful mark alone.

The lab refuses nonempty directory removal, filesystem and subvolume root
changes, cross-subvolume moves, security changes and alternate streams.
It does not implement the separate create-time `FILE_DELETE_ON_CLOSE` option.

**Verified in a Windows 11 VM on 2026-12-22.** Both embedded filesystems passed
300-entry enumeration, nested reads, seeks and EOF, byte comparisons of 17-byte
and 200,000-byte copies, eight concurrent readers and write-open refusal. The
harness also checked the 64-open limit, worker loss, timeout, stale handles after
reconnect and removal of the temporary letter. Writable runs on both filesystems
passed overwrite, truncate, sparse extension past 4 GiB, append, nested folders,
a 4,195,541-byte transfer, `CopyFileW` in both directions, sharing conflicts,
four concurrent appenders and a write-through flush delayed during another close.
The ext4 disk-backed transfer stopped at 4 MiB with disk full. Every stored
byte matched the acknowledged prefix. The Btrfs transfer wrote 32 MiB in
4 MiB calls, flushing each one. The median of three timed runs was 380 ms
(84 MiB/s). This measures the guest, filesystem and virtual disk together.
Linux `e2fsck -fn` and `btrfs check --readonly --check-data-csum` found no errors in the written
images, and read-only kernel mounts matched the [expected hashes](lab-files.sha256).

The Windows namespace run verified case-only renames, moves between directories,
renaming a directory with children, same-directory and cross-directory
replacement, collision and sharing refusals, canceling a deletion and
reusing freed names. The remount comparison preserved all 307
original ext4 entries and 306 original Btrfs entries. On Linux, check
`ext4-namespace.img` and `btrfs-namespace.img` before mounting them read-only
with replay disabled. For each image mounted at `/mnt` in an isolated Linux
guest, run the [validation script](check-namespace.sh) from the repository root
with the [namespace manifest](lab-namespace.sha256). For the Shell tests
use the [Shell manifest](lab-shell.sha256) on the corresponding Shell image.

```sh
sh driver/check-namespace.sh /mnt "$PWD/driver/lab-namespace.sha256"
# With the corresponding *-shell.img mounted instead
sh driver/check-namespace.sh /mnt "$PWD/driver/lab-shell.sha256" shell
```

The Shell images should contain four new files and four new directories. The
collision copy has a localized name and must match the renamed file byte for
byte. For namespace images expect nine files and five directories including
the test root. The original
`olddir`, `from/moved.bin`, `doomed.txt`, `cancel.txt`, `save.tmp` and
`from/save.tmp` must be absent. The final `saved.txt` holds the second revision.

The [interrupted save test](../crates/drive/tests/lab.rs) records writes and
barriers between two acknowledged flushes. At each boundary it drops a sampled
subset of unflushed writes and reopens the resulting image. Recovery must show
either the original destination with the complete draft, or the complete
replacement with no draft. The simulation covers lost writes. Torn sectors
and physical device failure require separate testing.

## Dismount, startup and Explorer

The [guest controller](session-lab.ps1) runs a [Rust worker](../crates/drive/examples/driver_lab/session.rs)
as SYSTEM in the disposable VM. Its [DOS letter](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-definedosdevicew)
is visible across logon sessions. There is one active view.
It refuses an occupied letter and checks the
alias before use and removal. The worker accepts only fixture names, a fixed
letter from M through Z, a 32-digit hexadecimal ID and a generation number.

In the isolated guest, provision `C:\NixMount-Lab` with the test marker, signed
lab driver, demand-start service, lab client and both PowerShell scripts. Only
SYSTEM and administrators may own or modify the folder and binaries. Keep the
marker and Explorer check readable by the test account. Use an elevated guest
PowerShell for the controller.

```powershell
Set-Location C:\NixMount-Lab
$id = [guid]::NewGuid().ToString('N')
$profileArgs = @{Kind='btrfs'; Letter='Z'; Id=$id}
.\session-lab.ps1 @profileArgs -Generation 0 -Action Start
# Wait for the reported .ready marker. Close applications before dismount.
.\session-lab.ps1 @profileArgs -Generation 0 -Action Dismount
.\session-lab.ps1 @profileArgs -Generation 1 -Action NextBoot
# After the guest restarts, restore $profileArgs with the same ID, kind and letter.
# Wait for generation 1 to become ready and complete the checks.
.\session-lab.ps1 @profileArgs -Generation 1 -Action Dismount
```

Generation zero uses an embedded fixture. Each subsequent run checks the prior
image against its clean SHA-256 record and copies it into a new, exclusively
created file. This costs one full image per run. The digest detects incomplete
or changed copies and relies on the protected lab folder for authenticity.
A missing clean record blocks automatic reuse. Preserve the image for diagnosis.

By default the desktop user can only read. `-AllowConsoleWrite` with `Start`
lets the console user's current logon write without elevation. The worker reads
the logon's authentication ID itself and binds it with the session, so signing
out, another user or a new mount ends the grant. It is never used for a mount
restored at boot. The grant covers files only. A nameless open of the device
cannot request security rights, because Windows would apply such a change to
the device ACL without asking the driver.

[`desktop-check.ps1`](desktop-check.ps1) tests both policies,
[`explorer-transfer.ps1`](explorer-transfer.md) drives File Explorer and
[`sevenzip-check.ps1`](sevenzip-check.ps1) the 7-Zip File Manager copy dialog,
each in both directions and as the unelevated user. After one run of both, check
the image in Linux with [`check-desktop.sh`](check-desktop.sh).

`LAB_QUIESCE` checks the session owner and attempts to acquire the dispatch
gate without waiting. An active request, an open handle or deferred cleanup
keeps the mount busy. While waiting for handles the worker continues servicing
requests. A read-only root open lets the driver process deferred closes even
if all applications have stopped sending requests. The worker then retries
the kernel check. Once sealed, new opens fail. The worker removes its exact mapping,
unmounts the engine and releases the session. The controller verifies the final
image digest and unregisters its task. It leaves driver unloading to the guest
operator. A service crash or forced cancellation is outside this graceful path.
An abrupt exit can leave a stale DOS alias until the guest restarts. A new
session will refuse that letter. Never use this test controller for personal data.

In the Windows 11 lab, the [interactive Explorer check](explorer-check.md)
opened a real folder window and selected a 200,000-byte file. A filtered
desktop token could read the fixture. Write access and directory creation were
denied. An elevated .NET process wrote and flushed a file, requested dismount
with the handle open, read the same bytes and closed the handle. All nine
automated modes above passed with standard Driver Verifier checks enabled
for `NixMountLab.sys` for [one guest boot](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/verifier-command-line).
The final repeat with Verifier off also checked that dismount drains a deferred
close after a slow flush while keeping an active writer usable.
On separate subsequent boots with Verifier off, both ext4 and Btrfs restored
the same letter and returned the previously written bytes before sign-in.
Linux checked both final images and read back the saved files with journal
and log replay disabled. The worker refused both a missing clean record
and a mismatched digest before creating a new image.

The lab supports exact-case ASCII components, up to 16 levels, one directory entry per
query, 1 MiB per read and 16 MiB per write. Requests are serialized through one
worker using reusable buffers and 16 KiB payloads. Physical volumes, paging,
interactive drag and drop and long-running Verifier stress remain untested.

## Before enabling everyday drive letters

1. Add independent per-volume lifetimes, per-user write authorization, complete
   Windows name rules and metadata, cancellable I/O and
   concurrent workers.
2. Add replacement and delete sharing across multiple handles, paging and
   cache coherence, byte-range locking and safe dismount semantics.
3. Stress Explorer and normal applications, service death, interrupted commits,
   surprise removal and teardown under Driver Verifier on disposable images.
   Remount images with Linux and check both content and metadata.
4. Package and submit the tested driver through the applicable
   [Microsoft driver signing process](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs).
   Validate installation and rollback with Secure Boot enabled before distribution.
   Keep encrypted drives disabled until their caching and key lifetime are verified.

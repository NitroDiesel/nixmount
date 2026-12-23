# NixMount driver for Windows x64

The goal is a drive letter that Windows applications can use like any other. A
service in user mode owns the Linux filesystem and any volume keys. The driver only
translates Windows requests for it. Neither WinFsp nor WinBtrfs is involved.

**Development only.** The normal driver creates a restricted control device and
reports zero mount and write capabilities. The separate lab build adds a drive
letter, for test images in an isolated VM. The [desktop app](../docs/guide.md#two-kinds-of-drive-letters)
uses it for image files and partitions when it finds it running. The driver itself never opens a
disk or a file. Both are excluded from installation and release, and the app never installs or starts them.

## Build and inspect

On Windows with stable Rust for x64 MSVC and Visual Studio C++ build tools, run
`./driver/build.ps1` from the repository root in PowerShell. The script verifies a
pinned Microsoft WDK package, extracts the four required libraries, builds the
separate Rust static library and links `target/driver/NixMount.sys`. Inspect
`target/driver/headers.txt` for the Native subsystem and imports. This is an
**unsigned** binary. Building it changes no service, boot option or trust store.
With `-Lab` it builds `NixMountLab.sys` instead, and checks that only this variant
contains the drive letter.

`nixmount driver status` opens the control device for a synchronous read-only query.
A missing, incompatible or inaccessible driver never enables a mount. The command
does not load the driver.

## How it works

- **[Queue](src/queue.rs).** The service holds a control handle and fetches requests
  with eight threads. Up to 16 requests are in flight, each with one frame of
  16,424 bytes in static kernel memory. An application waits inside its own request.
  If the service goes away, every waiting request fails at once. If it stays silent
  for 30 seconds, the driver ends the session, since a late answer could no longer be
  told apart from a lost one.
- **[Protocol](../crates/drive-protocol/src/request.rs).** Little-endian fields,
  session and request numbers and opaque handles. No pointer or disk path crosses it.
  Writes above 16 KiB are staged in the service and applied as a whole, up to 16 MiB
  per operation.
- **[Service](../crates/drive/src/lib.rs).** It decides everything about names, share
  modes, renames and pending deletions, and serves requests in parallel. It numbers
  open files itself, because a filesystem may give a new file the inode number of a
  deleted one.
- **[Names](../crates/drive/src/names.rs).** Every Linux name has exactly one Windows
  spelling. Characters that Windows forbids become private Unicode characters, as do
  trailing dots and reserved names such as `CON`. Lookups ignore case unless that is
  ambiguous.
- **[Files](src/view/data.rs).** The driver caches nothing. A mapped file has pages in
  Windows, which are written out before a read and updated by a write, so both ways
  of access see the same data. A write of up to 16 MiB prepares them first, so it either
  fails without a change or reaches both. Byte-range locks use the Windows lock package.
- **[Volume](src/volume.rs).** The letter is registered with the Windows mount manager,
  so programs can run from it and final paths resolve. A letter left by a crashed
  service is replaced by the next session.

## Who may do what

The control device accepts only SYSTEM and administrators. Signed-in users can read
the drive. SYSTEM and elevated administrators can write, and so can one desktop logon
that the service names when it starts a session. The grant ends with that session or
logon and never applies to a mount restored at boot. Programs below medium integrity
can only read, even in a granted logon. Programs in an app container, such as many
Store apps, cannot open anything on the drive themselves: its access list has no entry
for them, as on an ordinary data drive.

[The driver](src/view/open.rs) decides on every right when a handle is opened, because
Windows does not ask again afterwards. A request for "everything allowed" gets only
what the user could have asked for by name, and leaves out writing to a read-only file
or a running program. Nobody can change the security of the drive device itself,
administrators included. An open without a file name is refused if it asks for such
rights.

**File permissions are not supported.** Linux modes are not enforced, and every file
reports the same access. A tool that tightens permissions on the drive gets no error
and no effect. Do not rely on them to protect a file.

## Tests

`cargo test --locked -p nixmount-protocol -p nixmount-drive` checks framing, names and
file operations against ext4 and Btrfs images in memory. One of these tests
[drops unflushed writes](../crates/drive/tests/lab.rs) at every point of a save and
expects either the old or the new document. `cargo run --locked -p nixmount-drive
--example driver_lab` passes requests through the driver's queue in one process. None
of these loads a driver.

The rest needs an offline Windows 11 VM without disk passthrough, in which the
test-signed lab driver is already running. Run as administrator with no other clients.
Everything except the first two commands refuses to run without the marker
`C:\NixMount-Lab\lab-sign.id`.

| `driver_lab.exe` | Checks |
|---|---|
| `--device-checks` | Control interface, sessions, stale requests, connection races |
| `--view-checks` | Reading, 500 open handles, lost and silent services, dismount |
| `--write-checks`, `--copy-checks`, `--semantics-checks` | Writes, appends, sparse files, copies, sharing |
| `--pressure-checks`, `--disk-checks` | Full disks and 32 MiB transfers, in memory and on a disk |
| `--namespace-checks`, `--shell-checks` | Rename, replace, delete, Windows Shell file operations |
| `--windows-checks` | Linux names, long paths, locks, mapped files, programs, atomic saves, parallel transfers |
| `--loss-checks` | Killing the service, detaching the disk or failing the image during saves and copies, unloading afterwards |

Each writable check changes a fresh image through the letter, detaches it, mounts it
again and compares every file. If `C:\NixMount-Lab\capture` exists, images are kept
there for Linux. [`check-namespace.sh`](check-namespace.sh) compares the namespace and
Shell images with their manifests.

### Desktop session

[`session-lab.ps1`](session-lab.ps1) serves a test image as SYSTEM from a scheduled
task, like a real service would. Only SYSTEM and administrators may own or modify
`C:\NixMount-Lab` and the binaries in it.

```powershell
Set-Location C:\NixMount-Lab
$id = [guid]::NewGuid().ToString('N')
$mount = @{Kind='btrfs'; Letter='Z'; Id=$id}
.\session-lab.ps1 @mount -Generation 0 -Action Start -AllowConsoleWrite
# Wait for the reported .ready marker. Close applications before dismount.
.\session-lab.ps1 @mount -Generation 0 -Action Dismount
# Restore the same letter after a restart, before anyone signs in.
.\session-lab.ps1 @mount -Generation 1 -Action NextBoot
```

Each generation is a new copy of the previous image and requires its clean dismount.
A dismount is refused while files are open. Never use this controller for personal data.

As the unelevated desktop user, run [`access-check.ps1`](access-check.ps1) for the
rights each handle really gets (and once elevated, with `-Elevated`, for the drive
device), [`desktop-check.ps1`](desktop-check.ps1),
[`apps-check.ps1`](apps-check.ps1) for Command Prompt, PowerShell, Robocopy, tar and
scripts, [`explorer-transfer.ps1`](explorer-transfer.md) for File Explorer and
[`sevenzip-check.ps1`](sevenzip-check.ps1) for 7-Zip. The
[Explorer check](explorer-check.md) only opens a folder window. On Linux,
[`check-apps.sh`](check-apps.sh) and [`check-desktop.sh`](check-desktop.sh) verify what
they left.

### Desktop app

Start the lab driver, install the app in the VM and use it as the unelevated desktop user.
[`access-check.ps1`](access-check.ps1) and [`explorer-transfer.ps1`](explorer-transfer.md)
work on its drives too. Unmount before stopping the driver.

### Results of 2026-12-22

- All modes in the table passed on ext4 and Btrfs in a Windows 11 VM. So did the
  desktop checks, both with the grant and as a read-only user.
- The desktop, loss and Windows checks also passed with standard Driver Verifier checks
  enabled.
- After a restart, both filesystems were back on their letter with the saved file before
  anyone had signed in.
- Twelve images whose service was killed, whose disk was detached or which failed
  themselves were replayed by the Linux kernel. Every file that had been flushed was intact, and `e2fsck` and
  `btrfs check` found no errors. Interrupted requests failed within 0.3 seconds.
- The desktop app's window, worked through UI Automation by the unelevated user, mounted
  ext4 and Btrfs images for writing. What Explorer and Command Prompt wrote was the same after
  mounting again, and Linux found no errors. A second user, a network logon and a
  low-integrity program could not write, and the service refused images they may not open.
  Unplugging the image's disk, stopping and killing the service each removed the letter within
  three seconds with a message. The write and loss tests also passed with Driver Verifier.
- After a security review the same tests passed again, and so did new ones. An ordinary user
  couldn't take the service's pipe name in 570,000 attempts, and 14 crafted images didn't stop the
  service. An image held open with an oplock didn't hold up the driver, a service stop or a
  shutdown. A drive whose commit crashed was gone after 2.3 seconds, and ten drives lost while
  they started left the next one alone.
- On 2026-12-23 the desktop app's write and loss checks passed again, after changes to how ext4
  writes and how a drive ends. Eight more images had no errors on Linux. An administrator's forced
  unmount took 3.3 seconds while the owner kept writing, and a service stop 5.4 seconds. ext4
  images made to exhaust memory left the service at 101 MB at most.
- On the same day the desktop app wrote to ext4 and Btrfs partitions of virtual disks that the guest
  saw as physical ones, with GPT and MBR. The filesystems were made by Linux, which found no errors
  afterwards and every file intact. Nothing outside the partitions had changed.
- Disks in a state that forbids writing stayed the same to the last byte. The swap space with the
  mark of a hibernated Linux was made by hand, and so was the mark of a RAID.
- A disk was removed from the running guest four times while files were written. The letter was gone within
  a second, and every file that had been flushed was intact, both after mounting again and on Linux.
- The guest hibernated with a drive mounted and went on writing afterwards. When Linux had written to the
  disk meanwhile, the drive went away and Linux found its own files and filesystem unharmed. The same
  happened after a shutdown with Fast Startup.
- The same day it wrote to a real 16 GB USB stick with ext4 and Btrfs partitions made by Linux. Windows
  gives a VM no removable disks, so a program on the host passed every read, write and flush
  of the guest on to the stick, which the guest saw as an iSCSI disk. The driver itself ran only in the VM,
  and Windows' own USB storage driver served the host's side. Explorer, Command Prompt and a forced unmount
  worked as on virtual disks, and nothing outside the two partitions changed.
- The stick was pulled out by hand twice while files were written. The letter was gone within 1.3
  seconds, and all 446 files that had been flushed were intact once it was back. Linux found
  no errors.
- That stick showed that a cut-off ext4 volume stayed read-only here after Linux had recovered it, because
  a mount cleared a mark that Linux leaves alone. It was fixed, and the same sequence then ended
  writable on the stick.
- Writing 32 MiB to Btrfs in 4 MiB calls, flushing each one, took a median of 351 ms
  (91 MiB/s) over six runs. This measures the guest, filesystem and virtual disk
  together.

## Limits

- One session and one drive at a time.
- Symbolic links and special files are hidden. A directory that contains one counts as
  not empty.
- There are no alternate streams, extended attributes, reparse points, change
  notifications, hard link creation or opens by file ID.
- A rename cannot replace a directory or a file that is still open. Moves between
  Btrfs subvolumes are refused, so applications have to copy instead.
- A single write of more than 16 MiB is applied in parts of that size. If it fails, the
  parts before that stay.
- An acknowledged write still needs a successful flush to survive a crash.
- If the service is lost, changes made through a mapping and not yet flushed are lost.
- **Unloading.** A program that still maps a file, runs from the drive or holds a handle
  to it keeps the driver loaded, even after its session has ended. Once it exits,
  Windows may remember the file. Opening and closing the control device lets go of it.
  `driver_lab.exe` does that by itself.

## Before enabling everyday drive letters

1. Serve several volumes at once, each with its own lifetime.
2. Support change notifications and test long sessions with more applications.
3. Test on a physical disk that Windows' own storage drivers serve to the PC running the driver, also with
   sleep. So far a real USB stick was only reached from a VM.
4. Package and submit the tested driver through the applicable
   [Microsoft driver signing process](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs).
   Validate installation and rollback with Secure Boot enabled before distribution.
   Keep encrypted drives disabled until their caching and key lifetime are verified.

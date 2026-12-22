# Design

## Why user mode

The filesystem engines run in user mode. They use safe Rust and share the same traits
on Windows and Linux. The desktop executable uses two hosts for drive letters.

* The provider dynamically loads ProjectedFSLib from System32. Windows asks it
  for sorted directory entries, placeholder metadata and aligned byte ranges. Each
  mount has a fresh local cache and a drive letter mapped with DefineDosDevice.
  Windows caches reads and has no general write-through contract here. NixMount
  refuses writable and encrypted projections before opening the volume. It removes
  the exact drive mapping and stops callbacks before removing the cache.
* The [independent driver](../driver/README.md) builds separately. Its control
  device owns a bounded queue. Only the lab build exposes a file namespace.
  Its drive letter routes Windows requests to a user-mode worker. While it runs,
  the service is that worker for image files and partitions. A writable session needs a
  request for it, an image its owner may change or an administrator who asks for a disk, and
  an engine that accepted a writable mount.

An image or partition goes to the driver if it runs, and everything else to ProjFS. ProjFS
keeps its place because it needs no driver and serves several volumes at once.
Falling back from one to the other is never silent for writing: such a request fails
without the driver. Mounts at startup stay with ProjFS, as a write grant names one
desktop logon.

## Setup

The desktop executable installs itself. The service owns mounts. Setup uses Windows
APIs for known folders, shortcuts and service management. It waits for shutdown and
checks the final status before replacing the program. Setup does not install a kernel driver.

## Layout

```
crates/fscore   Block device trait, partition and signature detection, the Filesystem trait
crates/ext4     ext2/3/4 engine            #![forbid(unsafe_code)]
crates/btrfs    Btrfs engine               #![forbid(unsafe_code)]
crates/luks     LUKS1/LUKS2 unlocking and sector encryption   #![forbid(unsafe_code)]
crates/image    Portable read-only tool and shared export logic
crates/drive-protocol  Shared no_std request format
crates/drive    User-mode drive session and file handles
                  host.rs     Client of the driver's control device
driver          Separate x64 kernel control device
app             The Windows executable:
                  projected.rs  Native read-only provider
                  import.rs   Offline creation of new files
                  driver.rs   Driver status probe
                  service.rs  Owns the mounts, as a Windows service
                  mounts.rs   The mounts and whose they are   drive.rs  Those through the driver
                  ipc.rs      Named-pipe protocol between the interface and the service
                  caller.rs   Who sent a request, and opening an image as them
                  disk.rs     Raw partition access and enumeration
                    safe.rs   What speaks against writing to a partition
                    watch.rs  Notices when something else wrote to it
                  gui.rs      The interface     canvas.rs  Its software renderer
                  access.rs   The interface for screen readers
                  cli.rs      The command line
```

The Windows app, the kernel driver and the driver's client in `host.rs` use `unsafe` for
OS calls. The rest of the drive dispatcher and its shared protocol contain none.

Engines know nothing about Windows. They see a `BlockDev` (read, write, flush) and expose a
`Filesystem` keyed by inode. Everything else is built on those two traits, including the crash
simulator and the corruption tests.

## Verification and commit coordination

Each writable mount has an independent commit timer. A clean sync takes a shared lock.
Verification commits pending work and downgrades the exclusive lock without a gap.
It yields at checkpoints if a writer needs the engine. Btrfs finishes flushing any
repairs before returning. Tree reads check the parent generation, level and first key
before accepting a mirror, including cached blocks. A failed commit remains visible
through sync and detach. Remount to determine the durable state after an I/O error.

## ext4: transactions through the real journal

All metadata changes accumulate in a transaction in memory. A commit then does this:

1. Flush file data, so nothing committed can point at unwritten blocks (ordered mode).
2. Write descriptor blocks and metadata to the jbd2 log, then flush.
3. Write the commit block, then flush. The transaction is now durable.
4. Write the metadata to its real location, then flush.
5. Mark the log empty.

Checkpointing each commit at once leaves the log empty between transactions, which removes
revoke records and log wrapping from the write path. Replay at mount still handles everything
Linux can leave behind, including revokes, wrapping and all checksum versions.

Blocks freed in a transaction stay allocated until it commits, so a crash can never find a block
reused while the old metadata still points at it.

Each operation has a metadata savepoint. A partial-block shrink stages the cleared tail
with the new inode size and commits before releasing the lock. Ordinary overwrites go
directly to data blocks. Metadata recovery cannot guarantee atomic file contents.
Volumes without a journal do not have journal crash protection.

Read-only mounts of a dirty volume replay the log into an in-memory overlay. The device handle
has no write access, so this is enforced by Windows as well as by the code.

## Btrfs: copy-on-write

Nothing reachable from the last committed superblock is ever overwritten. Tree blocks are copied
on first change and edited in place only while they belong to the running transaction. A commit:

1. Applies queued reference changes to the extent tree. Doing that needs new blocks, which queue
   more changes, so this repeats along with free-space and root-item updates until it settles.
2. Writes all new blocks to every copy, then flushes.
3. Writes superblock copies, then the primary, flushing between them.

A crash before step 3 finishes leaves the previous transaction intact, with no recovery needed.

Reference counting follows the kernel's scheme, including full backrefs for blocks shared with
snapshots: when a shared block is copied, its children gain a reference for the new parent. A
snapshot is taken between two commits, so nothing in the source can change in place while it is
being shared.

Operations validate before they change anything. Anything worse than an invalid request aborts
the whole transaction, which costs nothing on a copy-on-write filesystem: the volume stays at
the last commit and goes read-only. Space is reserved up front for the same reason, so that
running out of room can't strike halfway through an operation.

Free space comes from the committed extent tree, not the on-disk caches: it is the source of
truth, and it can't be stale. The free space tree is updated incrementally, and a v1 cache is
invalidated, which Linux rebuilds.

## LUKS: one more block device

An unlocked LUKS volume is a `BlockDev` that decrypts on read and encrypts on write, sector by
sector as dm-crypt does, so the engines run on it unchanged. Unlocking derives a key from the
passphrase with the keyslot's own Argon2 or PBKDF2 settings, decrypts the keyslot, merges its
anti-forensic stripes, and checks the result against the header's digest. AES comes from the
RustCrypto crates, using AES-NI where the CPU has it.

The interface or command line unlocks the volume. Encrypted drive letters are disabled.

## Interface

The window is plain Win32. Shapes are rasterized into a DIB by `canvas.rs` and text is drawn by
GDI, with no GPU context or toolkit. It repaints only when state changes: nothing animates, and
with nothing mounted there are no timers at all. Slow work runs on threads that post results back.

Screen readers can't see painted text, so `access.rs` describes what was painted last through
`IAccessible`, which Windows passes on to UI Automation. A test checks that everything painted
can be read, and everything clickable pressed, by name. The VM tests work the window this way.

## Verification

Testing a filesystem against its own idea of correct proves little, so the tests are built around
independent judges. Each runs in CI on every push.

| Judge | What it proves |
|---|---|
| `e2fsck -fn` and `btrfs check --check-data-csum` | After thousands of random operations, on 8 ext and 11 Btrfs layouts, the tools that define correctness find nothing wrong |
| The Linux kernel | `diff -r` between a kernel mount of each written image and the expected tree |
| Images written by the kernel | Compressed extents in all three codecs, journals left dirty, snapshots with shared trees, and RAID5 with any one device missing |
| A volume shaped like a real install | A block group tree, a filesystem id changed after the fact and files the kernel compressed with zstd, all then edited here and judged by `btrfs check` and the kernel |
| The kernel's subvolume cleaner | Dropping a deleted snapshot walks every reference, auditing snapshot accounting |
| Power-cut simulator | Replays the write log to sampled points, losing a random part of what wasn't flushed. The ext4 crash test compares directory names at commit boundaries. On ext4, read-only recovery must also match a real replay without writing a byte |
| Reference model | Every random operation is mirrored in memory and compared with what the engine returns |
| Corrupted images | Random damage must give errors, never a panic or hang. On Btrfs the damage is re-signed with valid checksums, as an attacker would |
| Planted damage | Scrub must find a damaged sector or tree block and name it, and rewrite it when a good copy exists, after which `btrfs check` finds every checksum in order |
| Full volumes | Filling a volume must fail cleanly, and still pass `e2fsck` or `btrfs check` afterwards |
| Native Windows | Read-only projections of two fixture images, source hashes, cleanup and offline import round-trip |
| Windows imports | Linux checks both images with filesystem tools, mounts them read-only and verifies the imported file hash |
| Driver | Compile and inspect the unsigned x64 binary. Round-trip service requests against both engines in memory |
| cryptsetup | LUKS volumes in five configurations made by `cryptsetup` and filled by the kernel are unlocked, read and edited here, then decrypted by Linux and checked as above. cryptsetup's own test images must decrypt to the checksums its test suite expects |

Run the portable subset with `cargo test`. Tests needing the Linux tools skip themselves when
they aren't installed. `ci/kernel-check.sh`, `ci/luks-check.sh` and `ci/windows-native.ps1` are the
end-to-end stages, and `ci/make-fixtures.sh` regenerates the images in `tests/fixtures`.

### Rehearsing on a real volume

None of that is your own volume. Before trusting one to `--rw`, the `rehearse` test in
`app/src/rehearse.rs` tries writing on it without changing it: the disk is opened read-only,
so Windows refuses any write, and what the engine writes is kept in memory and dropped at
the end. It walks the whole volume, adds files, edits and deletes existing ones, takes a
snapshot, then opens the result afresh and checks that what it wrote reads back and that
nothing else changed. It reports counts and errors, never names. Build the test binary with
`cargo test --release -p nixmount --no-run` and run it as administrator:

```
set NIXMOUNT_REHEARSE=1:3
nixmount-<hash>.exe --ignored --nocapture rehearse
```

It judges the engine against itself, so it complements the judges above and doesn't replace
them.

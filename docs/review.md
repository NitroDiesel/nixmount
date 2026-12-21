# Review of the changes since 0.2.4

The review covered the Rust filesystem engines, desktop app, service, installer and
release jobs. The highest priority was protecting existing data when an operation
fails. The next priority was removing the dependency on WinFsp.

## Findings and fixes

| Observed behavior in 0.2.4 | Change | Regression coverage |
|---|---|---|
| A stale Btrfs mirror with a valid checksum could hide newer files. | Check generation and level, and the first key for child nodes. Reject a stale copy even on a cache hit. Flush repairs before reporting success. | [Lost writes on DUP and RAID1](../crates/btrfs/tests/stale.rs) |
| A replacement rename at the hard-link limit could remove both names. Interrupted chunk creation could persist incomplete allocation records. | Check reference capacity first. Abort operations that fail after partial mutation. Retry pending frees once on a full filesystem. | [Btrfs recovery tests](../crates/btrfs/tests/recovery.rs) |
| A failed sync could be followed by a successful detach. A failed Btrfs publication could leave new names visible in memory. | Keep the failure until remount. Restore the last committed Btrfs roots. Propagate failed shutdown to setup. | [Cross-engine failure tests](../crates/image/tests/engines.rs) |
| Shrinking a file could clear bytes before the ext4 inode size committed. | Stage the partial block with the size change. Check failed truncation and regrowth after reopen. | [Partial truncate test](../crates/image/tests/engines.rs) |
| Verification could see unfinished tree changes and delay other drives. | Commit before a pass, avoid exclusive locks on clean sync, yield to waiting writers, and run independent commit timers. | [Concurrency tests](../crates/image/tests/engines.rs) |
| Automatic write settings could follow a different volume. A client sent keys without verifying the service. | Bind rules to source type and UUID, recheck opened handles and require separate write consent. Check pipe ownership and service process identity. | [UI tests](../app/src/gui.rs), [pipe tests](../app/src/ipc.rs) |
| Exports could overwrite existing files. Different Linux names could look identical. | Browse by inode. Stage each output file and publish only to a new name. Reject ambiguous native directory listings. | [Image CLI tests](../crates/image/tests/cli.rs), [projection tests](../app/src/projected.rs) |
| A writable ext4 mount could replay a journal before discovering a reason to refuse writes. Free-space totals could be stale. | Validate the recovered layout, identity, group descriptors and write permissions in memory before updating disk. Recount totals from group descriptors. | [ext4 recovery tests](../crates/ext4/src/recovery_tests.rs) |
| A damaged ext4 allocation bitmap could mark live blocks as free. An unrelated commit could give it a valid checksum. | Verify checksums before allocation or release. Only stamp bitmaps changed by the transaction. | [ext4 recovery tests](../crates/ext4/src/recovery_tests.rs) |
| Valid Linux directories were rejected when leftover bytes resembled a checksum marker. An interrupted truncate left blocks mapped past the end of the file. | Parse the directory index before the marker. Finish the truncate during recovery. | [Directory test](../crates/ext4/src/dir.rs), [ext4 recovery tests](../crates/ext4/src/recovery_tests.rs) |
| Btrfs could be written during an unfinished balance or device replace, or with errors recorded. | Mount read-only and say why. | [Mount policy test](../crates/btrfs/src/mount.rs) |

## Large files on a USB SSD

Both engines wrote a 50 GiB file inside a disposable image on an external SSD, in three
stages of 4, 10 and 50 GiB with a remount and SHA-256 readback after each. The digests
matched, the scrub found no errors, and a Btrfs snapshot taken at 4 GiB kept its original
bytes. An unsynced tail was discarded after a simulated interruption.

| Stage | Btrfs | ext4 |
|---|---|---|
| Write 40 GiB (10 to 50) | 640 s, 67 MB/s | 592 s, 73 MB/s |
| Read and hash 50 GiB | 620 s, 87 MB/s | 285 s, 188 MB/s |

Both runs shared the SSD and the timings include generating and hashing the data.
The ext4 50 GiB run predates the bitmap and recount changes above, and the Btrfs run
predates the unfinished-job check. Both passed a 200 MiB repeat after those changes.
The later ext4 fixes for replay ordering and bitmap checksums were checked separately
with in-memory faults and a Linux-generated journal. Linux verified all 300 original
files and the new import after recovery. A refused import left the image hash unchanged.

Linux 6.12 then judged small volumes in a VM: `e2fsck` and `btrfs check` were clean on the
200 MiB images, and on an ext4 volume recovered from a kernel journal and edited here. The
kernel also changed that volume afterwards without errors. Volumes crashed by the kernel
during a balance and a device replace were refused without a byte changing.

The [Windows storage tests](../ci/windows-large.ps1) use fresh files on NTFS.
The optional [virtual disk test](../app/src/disk/vhd.rs) additionally exercised Windows
partition locks, flushes and readback on two temporary Linux partitions. Neither
test loaded the NixMount driver or reformatted physical media.

Test the [driver](../driver/README.md) in an isolated Windows VM first. Once a writable
drive letter works there, repeat the tests on the dedicated USB SSD with separate
Btrfs and ext4 partitions. Check dismount, reconnect, interrupted writes and Linux
readback before considering drives containing valuable data.

## Remaining risks and verification

* **Native Explorer support is experimental.** In an isolated Windows 11 VM the
  [integration suite](../ci/windows-native.ps1) mounted both fixtures, read projected
  files, rejected writes to an existing file and removed the letters and caches.
  Reinstallation restored a saved read-only mount. Broader application testing is still needed.
  A machine crash can leave unencrypted cached data on the system disk.
* **There is no independent writable Explorer provider yet.** Offline import creates a
  new file. It does not implement in-place application saves, concurrent handles or
  Windows file locking. The [driver](../driver/README.md) and [session tests](../crates/drive/tests/session.rs)
  are development work. The queue handles read-only fixture requests. Windows
  file operations still require a volume device and a service worker.
* **A successful local suite is insufficient for real-volume write confidence.**
  The [Linux jobs](../.github/workflows/ci.yml) exercise kernel-generated journals,
  compressed snapshots, parity layouts and independent filesystem checks. Run those
  and Windows install, upgrade and unmount tests on the exact release commit.
* **An interrupted Btrfs commit can leave mirrors at different generations.**
  Test partial superblock publication followed by another interrupted transaction,
  including reuse of a generation number. A corrupt or uncertain volume should be
  checked after remount. Ordinary ext4 data overwrites lack atomic content guarantees.
* **Performance measurements are still needed.** Measure cold and warm folder opens,
  peak memory and foreground read latency during verification on the same images
  before and after driver integration. Cache bounds and concurrency tests establish behavior. Throughput remains unmeasured.

## Local Windows checks

The x64 release image CLI was timed with process startup, one warm-up and 11
measured runs per command. Both fixtures contained a 2,588,672-byte imported
executable. On this development machine the median root listing took 17.0 ms
on the 16 MiB ext4 image and 17.4 ms on the 128 MiB Btrfs image. Median
verification took 17.8 ms and 19.0 ms respectively. These measurements include
the OS file cache. The engines verify different metadata and data, so these times
are useful for repeat checks on the same fixture. They do not predict mounted
drive performance.

The release CLI rejected a mismatched UUID without changing either image hash.
A successful import, export and SHA-256 comparison matched on both filesystems.
The independent driver build was inspected statically. The in-process broker and
session tests passed in Windows 11, but the kernel driver has not been loaded.

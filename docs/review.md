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

Before considering drives containing valuable data, repeat the tests through a drive letter on a
dedicated USB SSD with separate Btrfs and ext4 partitions, including interrupted writes and Linux
readback. So far that was done on [virtual disks](#drives-through-windows-own-network-client) only.

## Drives through Windows' own network client

Checked on 2026-12-23 and 24 in an isolated Windows 11 VM, with ext4 and Btrfs on image
files and on virtual disks with GPT and MBR partitions. The person at the desktop had no
administrator rights unless a disk was mounted.

| What | Result |
|---|---|
| Command Prompt, PowerShell, Explorer copy and move, replacing files as editors do, mapped files, running a program | Read back the same after mounting again. `e2fsck`, `btrfs check` and the Linux kernel found the same contents and no errors |
| Volumes that mustn't be written: not closed by Linux, hibernated Linux, RAID, damaged, several disks, write-protected | Read-only drive that says why, also inside LUKS. Offline disks, partitions in use and wrong partition tables were refused |
| LUKS volumes from cryptsetup with ext4 and Btrfs, as an image and as partitions, unlocked in the window and on the command line | Read and written as above, also after the disk was pulled out, and checked by Linux. A wrong passphrase was refused. A test text written there was readable neither on that disk nor on the system disk, and the key was gone from the service after unmounting |
| Another person, the same person's other sign-in, SYSTEM | Couldn't reach the drive. A person without administrator rights couldn't take the ports, also after the service was killed |
| Programs of the same person with fewer rights | App containers can't reach a drive. Low integrity doesn't stop a program from writing to one, [as with any network drive](security.md#limits-to-be-aware-of) |
| Disk pulled out while writing | The letter went at once. All 1,050 or so files that had been flushed were intact, on Windows and after recovery by Linux |
| Windows hibernating with a drive mounted | Writing went on afterwards. If Linux had written to the disk meanwhile, the letter went away and nothing more was written. The same with LUKS |
| Shutting down with Fast Startup | The drive was unmounted with the sign-out. What Linux then wrote stayed as it was |
| Signing out with open files | Unmounted within seconds, and what was flushed was there |
| Service stopped or killed with open files | Programs got an error after 5 to 7 seconds. Flushed files were there |

A 1,500 MB file copied in at 110 to 124 MB/s and out at 74 to 110 MB/s, where a copy within the VM's own
disk ran at 127 MB/s. A folder with 1,000 files listed in 7 ms. Opening many small files is slower than
on a local disk, about 3 to 5 ms each.

## Remaining risks and verification

* **Read-only views are experimental.** In an isolated Windows 11 VM the
  [integration suite](../ci/windows-native.ps1) mounted both fixtures, read projected
  files, rejected writes to an existing file and removed the letters and caches.
  Reinstallation restored a saved read-only mount. Broader application testing is still needed.
  A machine crash can leave unencrypted cached data on the system disk.
* **Drives that can be written to are not released yet.** They have run in one VM on virtual disks. Office
  programs, long use, real USB disks, PCs in a domain and PCs where NTLM is turned off by policy
  are untested. Windows treats them as network drives, so programs that refuse those won't
  work there.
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
  through a drive letter. Cache bounds and concurrency tests establish behavior. Throughput was measured only [in a VM](#drives-through-windows-own-network-client).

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
The kernel driver has only been loaded in an isolated VM. Its
[results](../driver/README.md#results-of-2026-12-22) are listed separately.

# User guide

## Install

Run the desktop program to browse and export files without installing. Raw partitions need
administrator rights. To mount drives, select **Install** or run `nixmount install` from
an elevated prompt. Setup adds a Start menu shortcut and a service under `Program Files`.
Service mounts persist after the window closes and are visible to other users on this PC.

**Native** uses the optional [Windows Projected File System feature](https://learn.microsoft.com/en-us/windows/win32/projfs/enabling-windows-projected-file-system)
for read-only drive letters. Enable it in Windows Features and restart if Windows asks.
No third-party driver is installed. Files opened through Explorer occupy local space under
`Program Files\NixMount\view-*`. Unmount removes that cache. After a crash or failed
cleanup, cached data may remain. Use Browse for sensitive data. Windows may show the free
space and type of the underlying NTFS drive. Local changes never sync back to Linux.

**Upgrading from 0.2.4** replaces the service. This version cannot provide writable
drive letters. Saved write rules stay inactive. Setup leaves third-party drivers alone.

## Mount a volume

Linux volumes appear in the list automatically. Pick one, choose a drive letter if you want a
particular one, and select **Mount**. A green dot marks mounted volumes. **Open** shows the
volume in Explorer.

Choose **Unmount** before unplugging a disk. The service detaches the letter and
removes its projection cache. The source filesystem stays read-only.

To mount a disk image, select **Add image**. Images with a partition table work too.

**Mount automatically** remembers the volume by its UUID, and mounts it at startup and whenever
it is plugged in. If you unmount it yourself, it stays unmounted until you unplug it or restart
Windows.

## Encrypted volumes

Volumes encrypted with LUKS, which Linux installers use for full-disk encryption, show a lock in
the list. Select one, type the passphrase you use when Linux starts, and select **Unlock**. It
then opens in the browser. Encrypted drive letters are disabled to avoid a plaintext
projection cache. **Lock** or close the window to forget the key.

Unlocking takes a few seconds: LUKS makes each passphrase guess deliberately slow. Select
**Cancel** or press Escape to stop waiting and do something else. The
passphrase is only used to unlock and is never saved, which is also why encrypted volumes can't
mount automatically. Type the same characters you type at Linux's prompt. If Linux uses a
different keyboard layout, a key may produce another character on Windows.

From the command line, commands that open an encrypted volume ask for its passphrase in a small
window of their own, or read the first line of piped input.

## Write to a volume

The desktop program can import one **new file** into an unmounted filesystem. Get the
filesystem UUID with `nixmount info backup.img`. Supply that UUID and an existing parent
directory, for example

```powershell
nixmount import backup.img .\report.pdf /home/me/report.pdf --rw --uuid <UUID>
```

NixMount checks the identity on the opened device before writable initialization.
It creates a private file (mode 0600, parent owner), flushes its contents, then renames it
without replacing an existing name. If power is lost a temporary `.nixmount-*.part`
file may remain. Close other users of the source and destination before importing.

Use disposable images for testing. Import modifies the source filesystem and may
replay its journal. Back up important files before using it. See [Compatibility](compatibility.md).

## Browse and export

**Browse files** opens the volume read-only inside the window. Select a file or folder and use
**Export** to copy it to a Windows folder. Pick a new destination. Existing files and folders
are never merged or overwritten. Completed files remain if a later file fails. Links and
special files are skipped and reported.

## Verify a volume

**Verify checksums** starts a pass over a committed view. Btrfs checks tree blocks and
checksummed data, excluding parity, superblock copies and unchecked file contents.
A writable mirror can supply a replacement. Repairs count after readback and flush.
Ext verifies inode, directory and extent metadata. It cannot verify file contents.
A pending write or unmount can interrupt a pass. Retry when idle. The error count includes
all reported problems, with at most 64 examples. The CLI exits unsuccessfully for errors
or an interrupted job.

## Permissions

Service drive letters may expose files to other signed-in users. Linux owner and mode
bits do not control access on Windows. The projection skips symlinks and special files.
Names that map ambiguously to Windows names can prevent directory enumeration.

## Command line

Run `nixmount help` for all commands. These examples read a local image and query
the development driver's status. Checking status never starts or installs a driver.

```powershell
nixmount driver status
nixmount info backup.img
nixmount ls backup.img /home
nixmount export backup.img /home/me/report.pdf report.pdf
nixmount mount backup.img L:
nixmount scrub L:
nixmount unmount L:
```

Use a disk and partition number such as `1:3` for a physical partition, or
`backup.img#2` for a partition in an image. A drive letter requires the optional
Windows feature and the service, unless using `--foreground` for a temporary view.

## Troubleshooting

**No volumes are listed.** Reading disks needs administrator rights. In Disk Management, check
that Windows sees the disk.

**Windows offers to format the disk.** Decline. Windows doesn't recognize Linux partitions and
formatting erases them.

**"The partition is in use by another program."** Writing needs exclusive access. Close anything
using the disk, such as a disk tool, a virtual machine or WSL. An image file gives the same
message if something else has it open for writing, including NixMount itself under another
drive letter.

**Can I edit files on a mounted drive?** This build rejects writable mounts. Offline
import can add a new file. A separate NixMount driver is under development.

**An encrypted volume won't unlock with the right passphrase.** If Linux unlocks it with a TPM
or security key alone, it may have no passphrase at all. Add one in Linux with
`cryptsetup luksAddKey`. See [Compatibility](compatibility.md#luks-encryption) for what else
can stand in the way.

**The service won't start.** Run setup again to repair it, or run
`nixmount service debug` from an elevated prompt to watch it run.

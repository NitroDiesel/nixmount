# User guide

## Install

Run the desktop program to browse and export files without installing. It starts without
administrator rights and shows image files. **Show disks as administrator** opens it again
with the partitions of your disks. To mount drives, select **Install** or run
`nixmount install`. Setup adds a Start menu shortcut and a service under `Program Files`.
Service mounts persist after the window closes and are visible to other users on this PC.

**Native** uses the optional [Windows Projected File System feature](https://learn.microsoft.com/en-us/windows/win32/projfs/enabling-windows-projected-file-system)
for read-only drive letters. Enable it in Windows Features and restart if Windows asks.
No third-party driver is installed. Files opened through Explorer occupy local space under
`Program Files\NixMount\view-*`. Unmount removes that cache. After a crash or failed
cleanup, cached data may remain. Use Browse for sensitive data. Windows may show the free
space and type of the underlying NTFS drive. Local changes never sync back to Linux.

**The NixMount driver** gives partitions and image files a real drive, which can be writable. It is a
[development driver](../driver/README.md) for a test VM. Setup never installs or starts it.

**Upgrading from 0.2.4** replaces the service. Without the driver this version cannot
provide writable drive letters. Saved write rules stay inactive. Setup leaves third-party drivers alone.

## Two kinds of drive letters

| | Real drive | Read-only view |
|---|---|---|
| Needs | The NixMount driver | Windows Projected File System |
| For | A partition or an image file | Image files, partitions and volumes on several disks |
| Who can mount | Administrators. Image files: anyone signed in who may open them | Administrators |
| Writing | If you allow it | Never |
| Copies files to your disk | No | Yes, those you open |
| At once | One | Several |
| Mount automatically | No | Yes |

NixMount picks for you: a partition or image gets a real drive while the driver runs, and
anything else gets a view. A partition that you only want to read also gets a view if the
driver is busy with another volume. A view cannot write, and a real drive is needed to do so safely.
Automatic mounts are always views, since the right to write belongs to one sign-in and
nobody is signed in when Windows starts.

If you don't choose a letter, NixMount takes a free one. It leaves out your network drives and the
letters of disks that aren't connected now, see [why](security.md#the-service).

## Mount a volume

Linux volumes appear in the list automatically. Pick one, choose a drive letter if you want a
particular one, and select **Mount**. A green dot marks mounted volumes. **Open** shows the
volume in Explorer.

Choose **Unmount** before unplugging a disk. A view's cache is removed with it. A real
drive is saved first, and stays if files on it are still open. An administrator can unmount it
anyway, in a window opened as administrator or with `nixmount unmount L: --force`. Programs then
lose what they haven't saved.

To mount a disk image, select **Add image**. Images with a partition table work too.
The image must be a file on a disk of this PC, and not a link or on a network share.

**Mount automatically** remembers the volume by its UUID, and mounts it at startup and whenever
it is plugged in. If you unmount it yourself, it stays unmounted until you unplug it or restart
Windows.

An image can only mount automatically if [only administrators can change
it](security.md#the-service). **One you set up with an older version may no longer come back by
itself.** Change the permissions of the image file, then turn **Mount automatically** on again.
Moving the file to another folder on the same disk isn't enough, because it keeps its permissions.

Opening an image stops after 10 seconds if another program is holding on to it. Until then it is
in the list as being opened, with a **Cancel** button. An administrator sees everybody's and can
cancel them. On the command line, use `nixmount list` and `nixmount unmount`.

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

## Write to a drive

With the driver running, turn on **Allow writing** before you select **Mount**. NixMount
asks once more, and asks again for every later mount. For a disk you need administrator
rights, and for an image permission to change the file. On the command line add `--rw` to
`nixmount mount`.

While a volume is mounted for writing, no other program can open it. The same goes for an
image that is mounted for reading. Everybody signed in to this PC can read the drive. Only
programs you started from this sign-in, and administrators, can write to it. If you sign out
and in again, unmount it and mount it again to write.

Changes are saved every few seconds, whenever a program flushes a file, and when you
unmount. If the disk is unplugged or the service stops, the letter goes away and the window
says why. Changes since the last save can then be missing, and the volume can be mounted
again.

### Before you write to a disk

**Shut Linux down fully first.** A Linux that is hibernated or asleep still has the volume in
use, and carries on with what it remembers. Writing to the volume meanwhile can destroy it.
NixMount looks for that, and mounts the volume read-only and says why if

- Linux didn't close it: Linux is still using it, or it crashed. Start Linux and shut it down.
  If it was NixMount on this PC that was cut off, for example by unplugging the disk, you can
  mount the volume here again and go on.
- a swap partition or swap file on any disk of the PC holds a hibernated Linux. Then every
  Linux volume is read-only.
- the disk is write-protected or belongs to a Linux RAID, the volume spans several disks or
  is damaged, or it uses a [feature that NixMount can't write](compatibility.md).

**NixMount can't see everything.** A Linux that hibernated into encrypted or LVM swap space stays
hidden. An ext4 volume still shows that it is in use then, but Btrfs doesn't record that. So nothing
shows that a Btrfs disk was pulled out of a running or sleeping Linux either.

**You can hibernate Windows, or shut it down with Fast Startup, while a disk is mounted.** Changes are
saved first. If Linux or another PC writes to the disk before Windows is back, the letter goes
away and NixMount writes nothing more to it. Unmount first to avoid that.

### Without the driver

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

Drive letters expose files to other signed-in users. Linux owner and mode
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

Use a disk and partition number such as `1:3` for a physical partition, as in
`nixmount mount 1:3 L: --rw`, `1:3+2:1` for a volume on several disks, or
`backup.img#2` for a partition in an image. While you have an image mounted, `info` still works.
`ls` and `export` tell you its drive letter to use instead. Only one partition of an image can be
mounted at a time, also automatically.

A drive letter requires the service, and the driver or the optional Windows feature.
`--foreground` gives a temporary view without the service.

## Troubleshooting

**No volumes are listed.** Reading disks needs administrator rights: select **Show disks as
administrator**. In Disk Management, check that Windows sees the disk.

**"The NixMount driver isn't running."** On an ordinary PC this is expected, see
[above](#two-kinds-of-drive-letters). You can browse the image, or mount a read-only view
as administrator.

**"The driver serves one drive at a time."** Another volume is mounted, perhaps by somebody
else who uses this PC. It has to be unmounted first.

**"Windows keeps Z: for a disk that isn't connected now."** Choose another letter, or leave the
choice to NixMount.

**"Other people can change this image."** An image that mounts automatically needs file permissions
that let only administrators change it. See [Mount a volume](#mount-a-volume).

**"Files are still open."** Close the programs and folders that use the drive, then unmount
again. If they are somebody else's, an administrator can [unmount it anyway](#mount-a-volume).

**The service stopped.** Select **Start service**. Windows also starts it again by itself
after a crash.

**Windows offers to format the disk.** Decline. Windows doesn't recognize Linux partitions and
formatting erases them.

**"Linux didn't close this volume" or "Linux is hibernated on this PC."** Start Linux and shut it
down, not with its hibernate or suspend. If an ext4 volume still says so, for example after an earlier
version of NixMount was cut off, run `e2fsck -f` on it in Linux while it isn't mounted. See
[Before you write to a disk](#before-you-write-to-a-disk).

**"Something else wrote to the disk while it was mounted here."** NixMount let go of the disk to
protect it. Mount it again to see what is on it now. Files you copied just before may be missing.

**"The disk is offline in Windows."** A virtual machine or WSL may have it. If not, put it online in
Disk Management.

**"The partition is in use by another program."** Writing needs exclusive access. Close anything
using the disk, such as a disk tool, a virtual machine or WSL. An image file gives the same
message if something else has it open for writing, including NixMount itself under another
drive letter.

**Can I edit files on a mounted drive?** Only with the driver running, see
[Write to a drive](#write-to-a-drive). Offline import can add a new file without it.

**An encrypted volume won't unlock with the right passphrase.** If Linux unlocks it with a TPM
or security key alone, it may have no passphrase at all. Add one in Linux with
`cryptsetup luksAddKey`. See [Compatibility](compatibility.md#luks-encryption) for what else
can stand in the way.

**The service won't start.** Run setup again to repair it, or run
`nixmount service debug` from an elevated prompt to watch it run.

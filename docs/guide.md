# User guide

## Install

Run the desktop program to browse and export files without installing. It starts without
administrator rights and shows image files. **Show disks as administrator** opens it again
with the partitions of your disks. To mount drives, select **Install** or run
`nixmount install`. Setup adds a Start menu shortcut and a service under `Program Files`.

**Drive letters need Windows 11 24H2 or later.** Setup adds no driver and turns on no Windows
feature. On older Windows you can browse, export and import files, and an administrator can
mount read-only views. For a drive that you can write to there, use
[NixMount 0.2.4](https://github.com/NitroDiesel/nixmount/releases/tag/v0.2.4).

**Upgrading from 0.2.4** replaces the service. Saved write rules stay inactive. Setup leaves
third-party drivers alone.

## Two kinds of drive letters

| | Drive | Read-only view |
|---|---|---|
| Needs | Windows 11 24H2 or later | The optional feature Windows Projected File System |
| For | Partitions, image files and volumes on several disks | The same |
| Who can mount | Administrators. Image files: anyone signed in who may open them | Administrators |
| Who has the letter | Whoever mounted it, until they sign out | Everybody on this PC |
| Writing | If you allow it | Never |
| Copies files to your disk | No | Yes, those that are opened |
| Mount automatically | No | Yes |

NixMount picks for you. What you mount yourself becomes a drive if Windows can do it. An
automatic mount is always a view, because a drive belongs to somebody who is signed in, and
nobody is when Windows starts.

**Explorer lists a drive under network locations,** for example as `Photos (\\127.0.0.1) (Z:)`.
Windows' own support for network drives carries it, so programs treat it as a network drive.
The files still never leave this PC: `127.0.0.1` is Windows' name for the PC itself. That
support needs a network adapter that is turned on, connected or not.

A few things are different from a disk in this PC:

- There is no Recycle Bin. What you delete is gone. If a program still has a file open that another one
  deletes, it can go on using it. Until it closes the file, Windows may refuse to make a new one with the
  same name. Should the disk be unplugged before that, the deleted file is still there afterwards,
  perhaps with a name like `.nixmount-deleted-5`.
- Programs with administrator rights have the letter if an administrator mounted the drive with
  those rights. If you mount an image without them, only your ordinary programs have it.
- Another sign-in doesn't have it, such as somebody else's, a scheduled task that runs without
  you or a service.
- `\\127.0.0.1\Photos` leads to the drive too, but only as long as it is mounted. Windows can't reach
  folders that this PC itself shares under that address meanwhile. Use `\\localhost` for those.

**A view** needs the
[Windows Projected File System](https://learn.microsoft.com/en-us/windows/win32/projfs/enabling-windows-projected-file-system).
Enable it in Windows Features and restart if Windows asks. Opened files are kept under
`Program Files\NixMount\view-*` until you unmount. After a crash or failed cleanup they may
remain, so use Browse for sensitive data. Windows may show the free space and type of the
underlying NTFS drive. What an administrator changes in a view never reaches Linux.

If you don't choose a letter, NixMount takes a free one. It leaves out your network drives and the
letters of disks that aren't connected now, see [why](security.md#the-service).

## Mount a volume

Linux volumes appear in the list automatically. Pick one, choose a drive letter if you want a
particular one, and select **Mount**. A green dot marks mounted volumes. **Open** shows the
volume in Explorer.

Choose **Unmount** before unplugging a disk. Changes are saved first, and the drive stays if files
on it are still open. An administrator can unmount it
anyway, in a window opened as administrator or with `nixmount unmount L: --force`. Programs then
lose what they haven't saved. **Disconnect** in Explorer unmounts a drive too, but doesn't wait
for the disk or tell you if saving fails.

**Signing out unmounts your drives,** and so does shutting Windows down. They don't come back by
themselves.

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
the list. Select one, type the passphrase you use when Linux starts, and select **Unlock**. You can
then browse it, or mount it like any other volume. **Lock** or close the window to forget the key. A
volume that has a drive letter keeps it, and stays open until you unmount it.

**The disk stays encrypted, but a mounted volume is open.** Every program you run can read its files,
and change them if you allowed writing. NixMount keeps no copy on this PC, but programs can, such as
the previews that Explorer makes. What is in memory can also end up in Windows' page file or
hibernation file. So unmount the volume when you are done, and
encrypt the Windows disk too if that matters to you. See
[what is protected and what isn't](security.md#encrypted-volumes).

A drive letter takes Windows 11 24H2 or later. On older Windows you can browse encrypted volumes and
export files.

Unlocking takes a few seconds: LUKS makes each passphrase guess deliberately slow. Select
**Cancel** or press Escape to stop waiting and do something else. The
passphrase is only used to unlock and is never saved, which is also why encrypted volumes can't
mount automatically. Type the same characters you type at Linux's prompt. If Linux uses a
different keyboard layout, a key may produce another character on Windows.

From the command line, commands that open an encrypted volume ask for its passphrase in a small
window of their own, or read the first line of piped input.

## Write to a drive

Turn on **Allow writing** before you select **Mount**. NixMount
asks once more, and asks again for every later mount. For a disk you need administrator
rights, and for an image permission to change the file. On the command line add `--rw` to
`nixmount mount`.

While a volume is mounted for writing, no other program can open it. The same goes for an
image that is mounted for reading.

Changes are saved every few seconds, whenever a program flushes a file, and when you
unmount. If the disk is unplugged or the service stops, the letter goes away and the window
says why. Changes since the last save can then be missing, and the volume can be mounted
again. If the service crashes, a program that uses the drive can wait about six seconds for an
error. The letter goes away once Windows has started the service again.

### Before you write to a disk

**Shut Linux down fully first.** A Linux that is hibernated or asleep still has the volume in
use, and carries on with what it remembers. Writing to the volume meanwhile can destroy it.
NixMount looks for that, and mounts the volume read-only and says why if

- Linux didn't close it: Linux is still using it, or it crashed. Start Linux and shut it down.
  If it was NixMount on this PC that was cut off, for example by unplugging the disk, you can
  mount the volume here again and go on.
- a swap partition or swap file on any disk of the PC holds a hibernated Linux. Then every
  Linux volume is read-only. A swap file on an encrypted volume is only found when you mount that one,
  and makes only that one read-only.
- the disk is write-protected or belongs to a Linux RAID, the volume spans several disks or
  is damaged, or it uses a [feature that NixMount can't write](compatibility.md).

**NixMount can't see everything.** A Linux that hibernated into an encrypted swap partition or one on LVM stays
hidden. An ext4 volume still shows that it is in use then, but Btrfs doesn't record that. So nothing
shows that a Btrfs disk was pulled out of a running or sleeping Linux either.

**You can hibernate Windows, or shut it down with Fast Startup, while a disk is mounted.** Changes are
saved first. If Linux or another PC writes to the disk before Windows is back, the letter goes
away and NixMount writes nothing more to it. Unmount first to avoid that.

### Without a drive letter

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

Only you can use a drive that you mounted. A view is open to everybody who is signed in. Linux
owner and mode bits do not control access on Windows. Symlinks and special files are left out.
Names that map ambiguously to Windows names can prevent directory enumeration in a view.

## Command line

Run `nixmount help` for all commands. These examples read a local image.

```powershell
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

A drive letter requires the service.
`--foreground` gives a temporary view without the service.

## Troubleshooting

**No volumes are listed.** Reading disks needs administrator rights: select **Show disks as
administrator**. In Disk Management, check that Windows sees the disk.

**"Drive letters that can be written to need Windows 11 version 24H2 or later."** Use
[NixMount 0.2.4](https://github.com/NitroDiesel/nixmount/releases/tag/v0.2.4) on this PC.

**"Windows can't connect drives while this PC has no network adapter that is turned on."** Turn
on Wi-Fi or another adapter in Windows' network settings. It needn't be connected to anything.

**"Windows' own support for network drives doesn't answer."** Start the service named
Workstation, and check that **Client for Microsoft Networks** is on for an adapter.

**"Windows is connected to a shared folder at \\127.0.0.1 already."** Windows only uses one port for
each address at a time. Disconnect that folder, or connect it as `\\localhost` instead.

**A program doesn't see the letter.** It may run as administrator while the drive was mounted
without those rights, or as somebody else. See
[Two kinds of drive letters](#two-kinds-of-drive-letters).

**"You mounted this in another sign-in."** The letter belongs to a sign-in that is still open.
Unmount the drive and mount it again to have it here.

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

**Can I edit files on a mounted drive?** Yes, on Windows 11 24H2 or later if you allow writing
when you mount it, see [Write to a drive](#write-to-a-drive).

**An encrypted volume won't unlock with the right passphrase.** If Linux unlocks it with a TPM
or security key alone, it may have no passphrase at all. Add one in Linux with
`cryptsetup luksAddKey`. See [Compatibility](compatibility.md#luks-encryption) for what else
can stand in the way.

**The service won't start.** Run setup again to repair it, or run
`nixmount service debug` from an elevated prompt to watch it run.

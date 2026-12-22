# Security

## Threat model

The main threat is a **hostile disk**: a USB drive or image crafted to attack whoever plugs it in.
Filesystem parsers are a classic target, because the data is complex, attacker-controlled, and
traditionally parsed in the kernel.

The second threat is **an unprivileged local user** trying to use NixMount's privileged service
to gain access they shouldn't have, or a sandboxed program trying to use its user's access. The
service takes requests from everyone signed in, so it must never do for them what they couldn't
do themselves.

NixMount doesn't defend against an administrator, or against someone with physical access to an
unencrypted disk. Linux permissions aren't enforced on Windows.

## Hostile disks

- **User-mode parsing.** The filesystem engines run in user mode, also for a drive served
  through the [driver](../driver/README.md). That handles Windows I/O and validates protocol
  messages. The desktop app never installs or loads it. Its kernel code is experimental and
  should only run in a disposable VM.
- **Parsing as SYSTEM.** Anyone signed in can have the service open an image of theirs while
  the driver runs. A flaw in an engine would then be a flaw in a SYSTEM process. The next
  three points are what stands against that.
- **Lab writes.** The lab client accepts no caller-supplied device or image paths.
  Its writable sources are copies of the two embedded fixtures, kept in memory
  or in new files under `C:\NixMount-Lab`. The control device accepts only SYSTEM
  and administrators. Signed-in users can read the lab drive. Writing takes elevation or
  a [grant for one desktop logon](../driver/README.md#who-may-do-what), and never works
  below medium integrity. Programs in an app container cannot even read it. File
  permissions have no effect.
  The guest marker guards against running a test by mistake. It does not prove
  isolation or protect against another administrator. Use an offline VM with
  no disk passthrough and no other clients.
- **Memory safety.** The engines are `#![forbid(unsafe_code)]`. Out-of-bounds reads return zero
  or an error, and offsets and sizes from the disk are range-checked before use.
- **Bounded work.** Tree walks, directory walks, journal scans, partition chains and decompression
  all have limits, so a crafted loop or decompression bomb ends in an error. Memory has them too:
  an ext4 image with an absurd number of block groups or an endless journal is refused, a
  block that a tree leads to twice is an error, and changes are written once there are 64 MiB of
  them. Within the limits a crafted image can still take a while. The slowest one tested took 18
  seconds to mount for writing. Such a mount can be cancelled. A single request to a mounted volume
  can't be, but it goes through at most 128 MiB of an ext4 folder. In a folder made to be slow,
  opening a file took up to 0.8 seconds and a search 6 seconds.
- **Contained failure.** A panic is caught at the Windows provider callback boundary and fails that one request.
- **Checksums first.** Btrfs tree blocks are verified and structurally validated before any field
  is used.
- **Symlinks stay inside.** Link targets are resolved against the volume root, as in a chroot.
  A link can't point at `C:\` or climb out of the volume with `..`.
- **Names can't become paths.** `:`, `\`, `/` and other path syntax in names are remapped, so a
  file can't address an NTFS stream or another directory. Export also skips `.` and `..`, renames
  Windows device names such as `NUL`, limits folder depth and doesn't follow symlinks, so a volume
  can't write outside the folder you chose.

## The service

The service runs as SYSTEM, so its boundaries matter:

- **Who can ask.** Its named pipe admits SYSTEM, administrators and people signed in to this PC.
  It turns away remote clients, network and batch logons, app containers and programs below medium
  integrity. Clients verify privileged ownership before they send anything, let the service act as
  them only to list, open or set up images, and check the service manager's process ID before
  sending a key.
- **Nobody can take its name.** The pipe is `\\.\pipe\ProtectedPrefix\Administrators\NixMount`.
  Windows lets only administrators and SYSTEM create a pipe under that prefix, also while the
  service is stopped. The service always keeps an instance open, so that the name never comes
  free between two clients.
- **It comes back.** If the service crashes or ends with an error, Windows starts it again: twice
  after a second, and from the third time in a day after 30 seconds. The letter of a drive it was
  serving stays until then, but the drive no longer works. An upgrade that is under way at that
  moment stops it again.
- **What they can ask.** The service looks at the sender of every request. Without administrator
  rights they can mount an unencrypted image file, and see, verify and unmount their own drives.
  They can also ask what is in the image of such a drive, in any partition of it. Everything else,
  such as disks, automatic mounts and snapshots, is refused. A letter or an image that belongs to
  somebody else's drive gets the same answer as one that isn't mounted.
- **Images are opened as the person who asked.** So the service reaches no file they couldn't,
  and writing needs their permission to change it. A path must be a plain `C:\folder\file`. Shares,
  devices, raw volumes, streams and `\\?\` forms are refused before anything is opened. What was
  opened is checked again: it must be a real file, not a link, on a fixed or removable volume of
  this PC. The service uses that handle from then on and never opens the name a second time, so
  swapping the file changes nothing. The handle is exclusive, for reading too: another program
  could otherwise lock a part of the file and make the drive fail.
- **Automatic images are opened as SYSTEM,** because nobody is signed in to ask. So the file must
  be one that only SYSTEM, administrators and the administrator who set it up can change. It is
  opened without following a link anywhere in its path, and its permissions are checked each time,
  not only when the rule is made. An image that ordinary users can change is refused. A rule from
  an older version doesn't say who made it, so there only SYSTEM and administrators count.
  Automatic images are read-only views.
- **On a removable disk those permissions prove little.** Another PC may have written them, and the
  Administrators group has the same SID on every PC. So whoever can take the disk away or swap it
  can put another image in place of the one that was set up, and the service opens it without
  asking anybody. The new one still has to have the UUID of the rule, which can be copied, and it
  only gets a read-only view. For an image that mounts automatically, use a disk that stays in
  the PC.
- **Who can write.** The write grant names the one logon that asked, and no mount writes unless
  the request says so. Everybody else can only read, see
  [the driver's rules](../driver/README.md#who-may-do-what). A drive outlives a sign-out, but
  the grant does not.
- **Nobody can tie it up.** One sign-in has at most 16 connections, a request has at most 64 KiB,
  and a client that stalls for 10 seconds is dropped. Messages are decoded with a schema, not
  parsed by hand. Whoever owns an image can make opening it take forever. So opening gives up
  after 10 seconds, happens before the driver is claimed, and holds up no other request. A mount
  that isn't finished is listed, and its owner or an administrator can cancel it. Stopping the
  service or Windows doesn't wait for it. Each mounted volume can be verified on its own, so one
  person's pass doesn't block another's. The driver serves one drive, so a person who keeps one
  mounted does keep others from mounting. An administrator can unmount it, even while files on it
  are open. Its owner has to close them first.
- **A drive only gets a letter that is free for its owner.** A letter counts as taken if the person
  who asks has a network drive or a `subst` there, which the service itself can't see.
- **Letters of absent disks are kept.** Windows remembers the letter of a disk that isn't connected
  under `HKLM\SYSTEM\MountedDevices`. Giving that letter to a drive replaces the entry, and
  unmounting removes it, so the disk comes back under another letter. Worse, a backup or another
  privileged task that expects the disk there would find files that somebody else chose. NixMount
  therefore never picks such a letter by itself, and refuses it to people without administrator
  rights. An administrator can still ask for one by name, and Windows then forgets the disk's
  letter. A letter that Windows doesn't remember is open to everyone, just as `subst` and network
  drives are for a person's own programs. But a real drive is there for the whole PC. A privileged
  task shouldn't trust files only because of their letter.
- It runs from `Program Files`, not from wherever it was downloaded, and its path is quoted. A
  service binary in a user-writable folder would be a privilege-escalation hole.
- The settings decide what the service mounts, so they live in `settings` beside the installed
  program, open to SYSTEM and Administrators only. Only administrators can create anything in
  `Program Files`, so nobody else can make that folder first, hold a file open in it to stop
  setup, or swap it for a link. It is created with its permissions already in place, so there
  is no moment when someone else can write into it.
- Versions up to 0.2.1 kept settings in `%ProgramData%\NixMount`, where any user can create
  folders. Setup brings settings over from there only if the folder's permissions show an
  earlier install locked it. A folder anyone else made is neither believed nor touched.
- The native provider loads ProjectedFSLib from System32. Local projection caches are
  readable by signed-in users. Encrypted volumes cannot be projected.
- The driver's control device accepts only SYSTEM and administrators. For everyone else the
  service is the only way to it. The desktop installer never installs or starts the driver.
- The window remembers added images in a list in the user's own profile. A window opened as
  administrator reads the same list, and treats what is on it as an untrusted image. It doesn't
  save the list, since writing with administrator rights into a folder that the user controls
  could be turned against another file.
- If a commit crashes, the drive is taken down like one whose disk was unplugged, and its owner is
  told. A drive never stays up with changes that can no longer be saved.

## Encrypted volumes

- The passphrase stays in the window or command that unlocks. It never reaches the service, is
  never saved, and NixMount wipes its copies once the key is derived.
- Encrypted volumes stay outside the projected filesystem. Exporting a file creates
  a plaintext copy at the selected destination.
- A key is checked against the volume's own digest before use, so a wrong one can't turn writes
  into garbage.
- Header values from a hostile disk are bounded: every offset is checked against the device, and
  key derivation asking for more than 4 GiB of memory, or for far more work than a real volume
  does, is refused instead of attempted.
- A passphrase typed for the command line goes into a window of NixMount's own, never the
  console it was started from, where the shell would read it too.

## Setup

Setup runs elevated from wherever it was downloaded to, usually a folder others can write to, which
makes installers a classic target:

- The executable is linked so that its imported DLLs load from `System32` only, never from next to
  the file. Tools it runs are found through the Windows system directory, not the search path.
- The build checks the WDK package hash before extracting driver libraries.

## Data safety

- A drive that loses its image or its service disappears at once, and its owner is told. Programs
  get an error and are not left waiting.
- Volumes mount read-only by default, and read-only mounts open the device without write access.
- **A partition is locked before anything is written,** also by the offline import. That fails while another
  program has it open or Windows uses it itself, and a disk that Windows has offline is refused, since a
  virtual machine may have it. An administrator's tool can still wipe the whole disk; the drive then goes away.
- **It has to be where the disk says.** The disk's own partition table is read again, and the partition must be
  in it with the same start and length and overlap no other. No read or write goes past its end.
- **It must not be somebody else's.** The [states that make a volume read-only](guide.md#before-you-write-to-a-disk)
  are looked for on all disks, and once more on the volume after it is locked. Only an ext4 volume whose
  last mount was one of this PC, going by the number and time of the mount in its superblock, is
  recovered here after it was cut off.
- **Others are noticed.** Every writer changes the superblock. It is compared with what NixMount wrote last
  before it is changed, before other writes if the last look was a second ago, and before anything else after
  the PC has slept. If it differs, nothing more is read or written. This is what protects a volume that Linux
  used while Windows was hibernated. A program that writes to the disk without changing the superblock isn't noticed.
- Before Windows sleeps, the service saves all volumes and holds writes back, so that none is left
  to reach a disk after waking up.
- Unknown features are never ignored: an unknown incompatible feature refuses the mount, and an
  unknown read-only feature refuses writing.
- An I/O error during a commit switches the volume to read-only instead of guessing.

## Compared with the originals

| Problem in the original | NixMount |
|---|---|
| `Ext2Srv` asked for a pipe DACL granting full control to Guests and Anonymous | Pipe limited to people signed in, and every request checked against its sender |
| Parsing untrusted disks in kernel mode | Safe user-mode code |
| A setting forced writing past safety checks (Ext3ForceWriting) | No override exists |
| Read-only mounts could replay a journal to disk | Recovery happens in memory |
| Secure Boot workarounds suggested in the documentation | Nothing to work around |

## Older versions

Version 0.2.4, version 0.3.0 and the `main` branch have the same loop that serves the pipe, with
the same flaw: the pipe's name comes free for a moment between two clients, and if another program
takes it then, the service stops. In those versions only SYSTEM and administrators can open the
pipe. So an ordinary user can't cause that moment at will. They could still take the name by
luck, or before the service starts, and NixMount would then not work until the service is started
again. Windows doesn't restart the service by itself there.

## Limits to be aware of

- Volume-level permissions: every signed-in user can read a mounted volume, including an image
  only its owner could read as a file. The window says so before mounting. See the
  [guide](guide.md#permissions).
- `NixMount-Setup.exe` isn't code-signed, so Windows can't vouch for it. Check it against the
  published SHA-256 hash, or build it from source.
- A hibernated Linux is found by what it leaves in a swap partition or swap file. One whose swap space is
  encrypted or on LVM isn't found. An ext4 volume that it had mounted is still refused, but Btrfs doesn't record
  that it is in use.
- An automatic image that somebody holds open when the service starts isn't mounted. The
  service tries again when a disk is connected or when it starts again.
- Automount rechecks the UUID on the opened device before writable initialization.
  It distinguishes image and physical sources and refuses ambiguous disk matches.
  A UUID is an identifier, which a crafted disk can copy. A disk with a remembered UUID
  could still receive its saved options, but saved write rules are dormant. It is parsed with the
  protections above.

## Reporting

Please report vulnerabilities through a private GitHub security advisory on this repository.

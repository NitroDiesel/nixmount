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

- **User-mode parsing.** The filesystem engines and the server that drives are read through run in
  user mode. NixMount adds no kernel code. The [driver in this repository](../driver/README.md) is a
  lab project that setup doesn't include and the app doesn't use.
- **Parsing as SYSTEM.** Anyone signed in can have the service open an image of theirs. A flaw in
  an engine would then be a flaw in a SYSTEM process. The next three points are what stands
  against that.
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
- **Contained failure.** A panic in a view fails that one request. In a drive it ends the drive,
  because what the engine remembers can't be relied on any more. Other drives go on.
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
  serving stays until then, but the drive no longer works, and [nobody can take the service's
  place](#drives). An upgrade that is under way at that
  moment stops it again.
- **What they can ask.** The service looks at the sender of every request. Without administrator
  rights they can mount an image file, and see, verify and unmount their own drives. For an encrypted
  one they need its passphrase too.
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
- **Who gets a drive.** Only the person who mounted it, see [below](#drives). No mount writes
  unless the request says so. A view can be read by everybody who is signed in.
- **Nobody can tie it up.** One sign-in has at most 16 connections, a request has at most 64 KiB,
  and a client that stalls for 10 seconds is dropped. Messages are decoded with a schema, not
  parsed by hand. Whoever owns an image can make opening it take forever. So opening gives up
  after 10 seconds and holds up no other request. A mount
  that isn't finished is listed, and its owner or an administrator can cancel it. Stopping the
  service or Windows doesn't wait for it. Each mounted volume can be verified on its own, so one
  person's pass doesn't block another's. Without administrator rights a person can have eight
  drives, and eight people can have drives at a time. An administrator can unmount all of them, even
  while files are open there. The owner has to close them first.
- **A drive only gets a letter that is free for its owner.** A letter counts as taken if the person
  who asks has a network drive or a `subst` there, which the service itself can't see.
- **Letters of absent disks are kept.** Windows remembers the letter of a disk that isn't connected
  under `HKLM\SYSTEM\MountedDevices`. A backup or another task that expects the disk there would
  find files that somebody else chose, and the disk would come back to a letter that is taken.
  NixMount therefore never picks such a letter by itself, and refuses it to people without
  administrator rights. An administrator can still ask for one by name.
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
- The window remembers added images in a list in the user's own profile. A window opened as
  administrator reads the same list, and treats what is on it as an untrusted image. It doesn't
  save the list, since writing with administrator rights into a folder that the user controls
  could be turned against another file.
- If a commit crashes, the drive is taken down like one whose disk was unplugged, and its owner is
  told. A drive never stays up with changes that can no longer be saved.

## Drives

A drive is a network share that the service serves to Windows' own SMB client on the same PC. That
needs a port, which every program on the PC can reach, so these are the rules for it.

- **It never leaves this PC.** The service listens on `127.0.0.1` only, with one port for each
  person who has drives. No firewall rule is involved. A person's port stays open when nothing is
  shared there any more, until the service stops or a ninth person needs one.
- **Only Windows itself is let in.** The client connects from the kernel, and from `127.0.0.1`. A
  connection from any other address, or whose other end belongs to a program, is closed before a byte
  of it is read.
- **Nobody can stand in for the service.** Windows signs in to whatever answers at the port, so
  an impostor could collect logins and hand out false files. With the first drive, NixMount has Windows
  keep eight ports for administrators. Nobody else can listen there, also while the service is
  stopped or has crashed. Windows has another kind of reserved range that doesn't stop anybody, and
  a program can make one of those look kept by holding its ports. So the service first takes its port
  at `127.0.0.1` for itself alone, and then tries it at `127.0.0.2` without the reservation. Only if
  Windows refuses that is the port really kept, and otherwise the service looks for others. Before it
  connects a letter it also checks that the process listening there is its own.
- **Leftover letters go first.** When a service that crashed starts again, it removes the letters it left
  behind from every sign-in that still has a program running, whether that is at a desktop or not. One that
  can't be removed stays on its list for the next start. Removing NixMount does the same and
  then gives the ports back. If it ever had to change to other ports, it gives back the earlier ones as
  soon as it can. Ports that a letter still leads to stay kept in both cases, since anybody could
  answer there otherwise. If such a letter is still there when NixMount is removed, Windows keeps
  those ports for good, because the list goes with NixMount.
- **It only knows the letters it made.** Somebody can connect another one to the service's port by hand, with
  `net use`. The service doesn't have it on its list, so nothing removes that letter after a crash
  or keeps the ports because of it. Whoever does that should disconnect it themselves.
- **Only its own letters are removed.** A person can disconnect a letter in Windows and use it for something
  else. So the service looks where the letter leads in each sign-in before it takes it away. The port has
  to be its own too, so a shared folder of the same name isn't mistaken for a drive. For letters that a
  crash leaves behind, the settings have the account, the letter and the port, but not the volume's name.
- **Windows decides who is calling.** Its own login package runs the exchange, and the service sees
  neither password nor hash. It gets the caller's token, with the account and the sign-in they are
  in. A share is only for the account and the sign-ins it was made for. SYSTEM, other administrators
  and other people get the answer that they couldn't log in. That also holds for a login that somebody passes on
  from elsewhere, because Windows makes a new sign-in for it.
- **Requests and their results are signed,** with a key that only this login has. The service refuses
  requests that aren't. What it sends without a signature gives nothing away: its part of the
  negotiation and of an unfinished or refused login, and the note that a request has to wait, whose result
  is signed again.
- **The client insists on it too.** NixMount changes no setting of Windows' SMB client. By default
  that client [requires signatures](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
  in the Pro, Enterprise and Education editions of Windows 11, but not in Home, where it also still
  [accepts a login as a guest](https://techcommunity.microsoft.com/blog/filecab/accessing-a-third-party-nas-with-smb-in-windows-11-24h2-may-fail/4154300).
  So NixMount asks Windows for a connection with signatures each time it connects a letter. This hasn't been
  tested on Home. There, more than elsewhere, it is the kept ports that keep impostors away.
- **Little is read before the login.** Only a negotiation and a login are accepted, of at most 64 KiB, and
  once per connection the SMB 1 greeting with which Windows begins. It is answered with
  the request to go on in SMB 3. At most 16 connections may be waiting to log in. The oldest makes room
  for a new one, and each has 30 seconds. A connection can have 8 unfinished logins at a time, with the same
  rules, so nobody can keep others out by never finishing.
- **What one person can make the service remember is limited.** It holds everybody's drives. These limits
  are for each person, over all their drives and connections:
  - 32 connections, and 65,536 locks.
  - 64 MiB for open files and folders with their paths.
  - 64 MiB for the names in folders, which it keeps to find them in any case, and 32 MiB of that for one
    drive. Folders that don't fit are searched each time.
  - 8 MiB for news from watched folders. A program whose news doesn't fit is told to look at the folder again.
  - 32 MiB for requests, and 32 MiB for answers until Windows has taken them. One drive gets 10 MiB of
    each and 8 threads in each connection. The first request in a group decides which drive it counts
    against. If the group won't fit in that drive's request limit, the service refuses the whole group
    so other drives on the connection can still work. Each connection can send one such reply
    of up to 16 fixed-size errors outside the answer limit.
  - 48 requests or answers beyond that, of about 1 MiB at most. They let a connection that has nothing under way
    go on without waiting for others. Those of a connection that has ended count for as long as a disk keeps
    them, so connecting again and again doesn't get anybody more. Requests that are sent together get
    their answers in pieces of about 1 MiB.

  A connection can have 32 logins with 64 open shares each, 16,384 open files in each share, and 1,024 requests
  that wait for something to happen. A read or write is 1 MiB at most. These limits don't cover what the
  filesystems themselves need: up to 32 MiB of cached metadata for each volume, changes that aren't
  committed yet, and lists whose size depends on the volume, such as that of its free space. The number of
  [drives](#the-service) limits that for people without administrator rights.
- **What the client needn't use is refused.** The code is safe Rust except for calls
  into Windows, and is tested with cut-off, oversized and random messages.
- **Windows keeps no copy.** The share forbids Offline Files, so nothing lands on the
  system disk. The client is never given the right to cache file contents, so each read asks the
  service, and a write reaches it before the program goes on. A flush only returns once the disk
  has the data. Windows does remember names, sizes and times for some seconds. A program that maps a
  file into memory has pages of it in memory while it is open.

**Administrator rights are checked when a disk is mounted, not when it is used.** The request
comes through the service's pipe, and Windows says whether its sender has those rights switched on. A
person who agrees to use them has two sign-ins: one for programs with these rights and one for the
desktop, where Explorer runs. The drive is given to both. So a program without the rights can read, and
change if writing was allowed, the files of a disk that its user chose to mount. That is what the
letter is for, and Windows treats its own disks the same way. It gets the files and never the disk
itself: it can't mount, unmount by force, take snapshots or reach another partition. If somebody else
typed an administrator's password on this desktop, only that administrator has the letter.

A person who mounts an image without those rights gets it on the desktop only. Their programs with
administrator rights don't see it, which also keeps files from an image that anybody could have
made away from those programs.

## Encrypted volumes

- **The passphrase stays in the window or command that unlocks.** It never reaches the service, is
  never saved, and NixMount wipes its copies once the key is derived.
- **The service has the key while the volume is mounted.** It only gets it once the window or command has
  made sure that the service is at the other end, and wipes it when the volume is unmounted. That includes
  what unlocking and encrypting leave behind in memory. A verification that is still running then is stopped first, and none
  can begin any more. If the disk doesn't answer, the key stays until it does. The window
  keeps a copy until you lock the volume or close it. NixMount never saves the key, so an
  encrypted volume can't mount automatically.
- **What is on the disk stays encrypted.** Everything is encrypted before it is written, as Linux does it. Whoever
  gets hold of the disk, also one that was pulled out while mounted, needs the passphrase.
- **A mounted volume is open.** Like any other drive, its files can be read by every program of the person who
  mounted it, and changed if writing was allowed. That includes programs with
  [low integrity](#limits-to-be-aware-of). Locking the screen doesn't unmount it.
- **Copies can still end up on this PC.** Neither NixMount nor Windows' network client writes files to the
  system disk. But programs keep copies, previews, temporary files and lists of what was opened. And Windows can
  write any memory to its page file, and all of it when it hibernates, with parts of files and the
  key. NixMount doesn't prevent that. If it matters, encrypt the Windows disk too, and
  unmount before hibernating. Exporting a file creates a plaintext copy where you put it.
- **On its way between Windows and the service, data is signed but not encrypted.** It never leaves this PC.
  Watching it there takes administrator rights, or a capture tool that an administrator has opened to everybody.
- **There are no read-only views of encrypted volumes,** because Windows would keep every opened file
  decrypted in a cache that everybody who is signed in can read.
- For a partition that was mounted for writing, the settings have the UUID of the filesystem inside and when that
  was, as they do for others.
- A key is checked against the volume's own digest before use, so a wrong one can't turn writes
  into garbage.
- Header values from a hostile disk are bounded: every offset is checked against the device, and
  key derivation asking for more than 4 GiB of memory, or for far more work than a real volume
  does, is refused instead of attempted. Checking a key, which the service does, has a lower limit.
- A passphrase typed for the command line goes into a window of NixMount's own, never the
  console it was started from, where the shell would read it too.

## Setup

Setup runs elevated from wherever it was downloaded to, usually a folder others can write to, which
makes installers a classic target:

- The executable is linked so that its imported DLLs load from `System32` only, never from next to
  the file. Tools it runs are found through the Windows system directory, not the search path.

## Data safety

- A drive that loses its image or disk disappears at once, and its owner is told. Programs
  get an error and are not left waiting. If the service itself crashes, the letter stays
  [until it is back](#the-service), and programs get an error after some seconds.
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

- Volume-level permissions: every signed-in user can read a view, whatever Linux says about its files.
  A drive is for one person, who can reach every file on it. See the [guide](guide.md#permissions).
- **A program with low integrity can write to a drive that allows writing.** On a local disk
  Windows would only let it read. This holds for every network drive: Windows sends the requests of
  a sign-in through one login, and doesn't tell the server which program they come from. Such a program
  still can't mount anything. Programs in an app container can't reach a drive at all.
- `NixMount-Setup.exe` isn't code-signed, so Windows can't vouch for it. Check it against the
  published SHA-256 hash, or build it from source.
- A hibernated Linux is found by what it leaves in a swap partition or swap file. One whose swap space is
  an encrypted partition or on LVM isn't found, and one in a swap file on an encrypted volume only when that
  volume is mounted. An ext4 volume that it had mounted is still refused, but Btrfs doesn't record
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

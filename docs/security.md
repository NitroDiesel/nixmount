# Security

## Threat model

The main threat is a **hostile disk**: a USB drive or image crafted to attack whoever plugs it in.
Filesystem parsers are a classic target, because the data is complex, attacker-controlled, and
traditionally parsed in the kernel.

The second threat is **an unprivileged local user** trying to use NixMount's privileged service
to gain access they shouldn't have.

NixMount doesn't defend against an administrator, or against someone with physical access to an
unencrypted disk. Linux permissions aren't enforced on Windows.

## Hostile disks

- **User-mode parsing.** The desktop app loads no NixMount kernel driver. Even in
  the [isolated driver lab](../driver/README.md), the filesystem engines run in
  user mode. The lab driver handles Windows I/O and validates protocol messages.
  Its kernel code is experimental and should only run in a disposable VM.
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
  all have limits, so a crafted loop or decompression bomb ends in an error.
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

- Its named pipe admits only SYSTEM and Administrators, and rejects remote clients. Claiming the
  first instance detects an existing pipe. Clients verify privileged ownership, refuse
  impersonation and check the service manager's process ID before sending a key.
- Messages are size-limited and decoded with a schema, not parsed by hand.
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
- The separate development driver restricts its control device to SYSTEM and Administrators.
  The desktop installer never installs or starts the driver.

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

- Volumes mount read-only by default, and read-only mounts open the device without write access.
- Offline import locks the partition so nothing else can write to it at the same time.
- Unknown features are never ignored: an unknown incompatible feature refuses the mount, and an
  unknown read-only feature refuses writing.
- An I/O error during a commit switches the volume to read-only instead of guessing.

## Compared with the originals

| Problem in the original | NixMount |
|---|---|
| `Ext2Srv` asked for a pipe DACL granting full control to Guests and Anonymous | Pipe limited to SYSTEM and Administrators |
| Parsing untrusted disks in kernel mode | Safe user-mode code |
| A setting forced writing past safety checks (Ext3ForceWriting) | No override exists |
| Read-only mounts could replay a journal to disk | Recovery happens in memory |
| Secure Boot workarounds suggested in the documentation | Nothing to work around |

## Limits to be aware of

- Volume-level permissions: every signed-in user can read a mounted volume. See the
  [guide](guide.md#permissions).
- `NixMount-Setup.exe` isn't code-signed, so Windows can't vouch for it. Check it against the
  published SHA-256 hash, or build it from source.
- Automount rechecks the UUID on the opened device before writable initialization.
  It distinguishes image and physical sources and refuses ambiguous disk matches.
  A UUID is an identifier, which a crafted disk can copy. A disk with a remembered UUID
  could still receive its saved options, but saved write rules are dormant. It is parsed with the
  protections above.

## Reporting

Please report vulnerabilities through a private GitHub security advisory on this repository.

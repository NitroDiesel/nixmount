# NixMount

Read Linux files on Windows, browse LUKS volumes and copy files in or out. NixMount
implements ext2/3/4, Btrfs and LUKS in Rust. [Ext4Fsd] and [WinBtrfs] are references.
Neither driver is required.

## Current status

**Writable Windows drive letters work in the lab and are not released.** While the
[independent Rust driver](driver/README.md) runs, the desktop app mounts an ext4 or
Btrfs volume as a real drive: a partition of a disk as administrator, or an image file
without those rights. Writing is off until you allow it for that mount. This was tested
in an isolated Windows 11 VM with virtual disks and one real USB stick, using File Explorer,
Command Prompt and other programs, and Linux verified the disks and images afterwards.
The driver hasn't run outside a VM yet.

**NixMount never installs or starts that driver.** It is only test-signed, so an
ordinary PC cannot load it, and the app says so and offers what works without it.
Encrypted volumes and volumes on several disks have no writable drive letters.

| Build | Explorer | Files without mounting |
|---|---|---|
| Native (default) | Experimental read-only drive letters using Windows ProjFS. With the lab driver, writable ones for partitions and image files | Browse, export, verify images and import a new file offline |
| `nixmount-image` | None | Portable read-only image inspection, verification and export |

**The native build contains no WinFsp driver or installer.** Its optional Explorer integration
uses [Windows Projected File System](https://learn.microsoft.com/en-us/windows/win32/projfs/enabling-windows-projected-file-system).
Windows caches files on the system drive. Encrypted volumes stay in the browser to avoid
caching decrypted files. See the [guide](docs/guide.md) for restrictions.

## Getting started

**Installer releases are paused** until the independent driver supports reliable
read/write drive letters and file transfers. The 0.3.0 installer was withdrawn.
The source tag remains available. Older releases through 0.2.4 use WinFsp.

### Development build for Windows x64
Use a recent stable Rust toolchain and the Windows SDK to build the desktop program.

```powershell
.\ci\windows-build.ps1
.\target\x86_64-pc-windows-msvc\release\nixmount-image.exe info backup.img
.\target\x86_64-pc-windows-msvc\release\nixmount-image.exe export backup.img /home/me/report.pdf report.pdf
```

Run `target/x86_64-pc-windows-msvc/release/nixmount.exe` to browse without installing. For read-only drive letters
enable Windows Projected File System and select **Install**. Installing over 0.2.4 replaces its service and removes access
to writable mounts. Keep the older installation if you depend on those mounts.

## How far to trust it

This is a young project, and a filesystem is the last place to take that lightly. Its engines
are tested hard (see [Verification](docs/design.md#verification)), but they have not yet had
years of daily use. Keep backups of anything you write to, and try it on an image or a spare
disk first.

## Documentation

- [Review since 0.2.4](docs/review.md) covers fixes, regression tests and remaining risks.
- [User guide](docs/guide.md): mounting, offline import, the command line, troubleshooting
- [Compatibility](docs/compatibility.md): which filesystem features work, and what changed from the originals
- [Design](docs/design.md): how it works and how it is verified
- [Security](docs/security.md): the threat model and what the design does about it

## Contributors

Built by NitroDiesel with Claude and Codex. See [CONTRIBUTORS](CONTRIBUTORS.md).

## License

GPL-2.0-only. See [NOTICE](NOTICE) for how this relates to the original projects.

[Ext4Fsd]: https://github.com/bobranten/Ext4Fsd
[WinBtrfs]: https://github.com/maharmstone/btrfs

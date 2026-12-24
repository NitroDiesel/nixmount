# NixMount

Read Linux files on Windows, browse LUKS volumes and copy files in or out. NixMount
implements ext2/3/4, Btrfs and LUKS in Rust. [Ext4Fsd] and [WinBtrfs] are references.
Neither driver is required.

## Getting started

**[NixMount 0.2.5] is the version to use.** Download `NixMount-Setup.exe` from its release page
and run it. Linux volumes get drive letters that work in Explorer and any other file manager,
and turn writable with **Allow writing**. The drive letters come from [WinFsp] 2.2, which the
installer includes. See the
[0.2.5 user guide](https://github.com/NitroDiesel/nixmount/blob/v0.2.5/docs/guide.md).

## Next version

NixMount already reads and writes Btrfs with its own Rust code. The
[drive-letter branch](https://github.com/NitroDiesel/nixmount/tree/smb/drive-letters)
uses the Windows SMB client to mount volumes locally on Windows 11 24H2 or later.
It tests writable mounts without WinFsp or WinBtrfs. This work is experimental.

The [Rust driver](driver/README.md) is a separate experiment with a read-only request
queue and a test harness using embedded images. The 0.3.0 installer was withdrawn.
Its source tag remains available.

| Build | Explorer | Files without mounting |
|---|---|---|
| Native (default) | Experimental read-only drive letters using Windows ProjFS | Browse, export, verify images and import a new file offline |
| `nixmount-image` | None | Portable read-only image inspection, verification and export |

**The native build contains no WinFsp driver or installer.** Its optional Explorer integration
uses [Windows Projected File System](https://learn.microsoft.com/en-us/windows/win32/projfs/enabling-windows-projected-file-system).
Windows caches files on the system drive. Encrypted volumes stay in the browser to avoid
caching decrypted files. See the [guide](docs/guide.md) for restrictions.

### Development build for Windows x64
Use a recent stable Rust toolchain and the Windows SDK to build the desktop program.

```powershell
.\ci\windows-build.ps1
.\target\x86_64-pc-windows-msvc\release\nixmount-image.exe info backup.img
.\target\x86_64-pc-windows-msvc\release\nixmount-image.exe export backup.img /home/me/report.pdf report.pdf
```

Run `target/x86_64-pc-windows-msvc/release/nixmount.exe` to browse without installing. For drive letters enable
Windows Projected File System and select **Install**. Installing over 0.2.5 replaces its service and removes access
to writable mounts. Keep the older installation if you depend on those mounts.

## How far to trust it

This is a young project, and a filesystem is the last place to take that lightly. Its engines
are tested hard (see [Verification](docs/design.md#verification)), but they have not yet had
years of daily use. Keep backups of anything you write to, and try it on an image or a spare
disk first.

## Documentation

These describe the next version.

- [Review since 0.2.4](docs/review.md) covers fixes, regression tests and remaining risks.
- [User guide](docs/guide.md): mounting, offline import, the command line, troubleshooting
- [Compatibility](docs/compatibility.md): which filesystem features work, and what changed from the originals
- [Design](docs/design.md): how it works and how it is verified
- [Security](docs/security.md): the threat model and what the design does about it

## Contributors

Built by NitroDiesel with Claude, Codex and Devin. See [CONTRIBUTORS](CONTRIBUTORS.md).

## License

GPL-2.0-only. See [NOTICE](NOTICE) for how this relates to the original projects.

[Ext4Fsd]: https://github.com/bobranten/Ext4Fsd
[WinBtrfs]: https://github.com/maharmstone/btrfs
[NixMount 0.2.5]: https://github.com/NitroDiesel/nixmount/releases/tag/v0.2.5
[WinFsp]: https://github.com/winfsp/winfsp

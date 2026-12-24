# NixMount

Read Linux files on Windows, unlock LUKS volumes and copy files in or out. NixMount
implements ext2/3/4, Btrfs and LUKS in Rust. [Ext4Fsd] and [WinBtrfs] are references.
Neither driver is required.

## Getting started

**[NixMount 0.2.4] is the version to use.** Download `NixMount-Setup.exe` from its release page
and run it. Linux volumes get drive letters that work in Explorer and any other file manager,
and turn writable with **Allow writing**. The drive letters come from [WinFsp], which the
installer includes. See the
[0.2.4 user guide](https://github.com/NitroDiesel/nixmount/blob/v0.2.4/docs/guide.md).

## Next version

**The next version needs neither WinFsp nor a driver of its own.** The NixMount service serves
a Linux volume to the network drive support that Windows already has, on this PC only, and the
volume gets a drive letter that every program can use. Windows can do that from Windows 11
24H2 on. On older versions, 0.2.4 stays the one to use.

This works in a lab VM and is not released. Installer releases are paused until then. The 0.3.0
installer was withdrawn; its source tag remains available.

| Build | Explorer | Files without mounting |
|---|---|---|
| Native (default) | On Windows 11 24H2 or later, drive letters for partitions and image files, writable if you allow it. Automatic mounts and older Windows get a read-only view | Browse, export, verify images and import a new file offline |
| `nixmount-image` | None | Portable read-only image inspection, verification and export |

**The native build contains no WinFsp driver or installer.** Only the read-only views need
something else, the optional
[Windows Projected File System](https://learn.microsoft.com/en-us/windows/win32/projfs/enabling-windows-projected-file-system),
which caches opened files on the system drive. That is why encrypted volumes only get a drive letter
on Windows 11 24H2 or later, and never a view. See the [guide](docs/guide.md) for the restrictions.

### Development build for Windows x64
Use a recent stable Rust toolchain and the Windows SDK to build the desktop program.

```powershell
.\ci\windows-build.ps1
.\target\x86_64-pc-windows-msvc\release\nixmount-image.exe info backup.img
.\target\x86_64-pc-windows-msvc\release\nixmount-image.exe export backup.img /home/me/report.pdf report.pdf
```

Run `target/x86_64-pc-windows-msvc/release/nixmount.exe` to browse without installing. For drive
letters select **Install**. Installing over 0.2.4 replaces its service. Before Windows 11 24H2 that
also removes writable drive letters, so keep the older installation there.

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

Built by NitroDiesel with Claude and Codex. See [CONTRIBUTORS](CONTRIBUTORS.md).

## License

GPL-2.0-only. See [NOTICE](NOTICE) for how this relates to the original projects.

[Ext4Fsd]: https://github.com/bobranten/Ext4Fsd
[WinBtrfs]: https://github.com/maharmstone/btrfs
[NixMount 0.2.4]: https://github.com/NitroDiesel/nixmount/releases/tag/v0.2.4
[WinFsp]: https://github.com/winfsp/winfsp

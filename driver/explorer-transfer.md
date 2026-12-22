# Explorer transfer check

[`explorer-transfer.ps1`](explorer-transfer.ps1) is a guest-only test of file
transfers performed by File Explorer itself on the lab letter. It opens a
dedicated Explorer window and calls `CopyHere` or `MoveHere` on that window's
own `Folder` object, so `explorer.exe` runs each operation. The script checks
the result through the file API and through the window's view.

## Preconditions

The script checks each of these and refuses to write anything otherwise:

- The disposable Windows 11 Hyper-V guest with `C:\NixMount-Lab\lab-sign.id`.
- An unelevated process of the signed-in console user, outside session 0 and in
  Explorer's own logon session. Both the elevation type and `TokenIsElevated`
  are checked.
- `QueryDosDeviceW("<letter>:")` returns exactly `\Device\NixMountLabView`. This
  is checked before any write, before each transfer and at the end.
- A writable view. The worker must bind with write access, and the driver and
  service must authorize the interactive user's writes.

## Sequence

1. Create `<letter>:\[<Parent>\]NixMountXfer-<UTC time>-<8 hex>\SubDir` and
   `%TEMP%\NixMountXfer-...\src` and `out` with `CreateDirectoryW`, which fails
   on an existing name.
2. Write four source files with `CreateNew`: `Alpha-Case.txt` (5,000 bytes of
   ASCII lines), `bravo-MIXED.bin` (1,052,673 bytes of a nonzero pattern),
   `Empty.DAT` (0 bytes) and `Charlie.Move.txt` (777 bytes).
3. In a window on the lab folder: copy the first three files in, move
   `Charlie.Move.txt` in, then move it into `SubDir` on the view.
4. Close that window. In a window on the local `out` folder: copy
   `bravo-MIXED.bin` out and move `Charlie.Move.txt` out of `SubDir`.
5. Close that window and compare every surviving file with its SHA-256.

A transfer is complete when the destination hash matches and, for a move, the
source file is gone. The script polls the destination's attributes and opens
it for hashing only after a move's source is gone or a copy's length and write
time have been unchanged for one second. Its reads share read, write and
delete access and close immediately. After each transfer every test directory must list exactly
the expected exact-case names, and the open window must show the change.

Nothing is overwritten. Each destination name is checked absent first.
Transfers use `FOF_RENAMEONCOLLISION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI` and
never `FOF_NOCONFIRMATION`, so a collision creates a renamed copy, which then
fails the listing check. Both test folders stay in place for inspection. Each
run uses new names.

## Running

The command runs from a scheduled task for the console user with **Run only
when user is logged on** and without highest privileges. The log must go to a
folder the user can write. `C:\NixMount-Lab` normally is not writable.

```powershell
$log = "$env:LOCALAPPDATA\NixMount-Lab\explorer-transfer.log"
New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null
$command = 'powershell.exe -NoProfile -NonInteractive -STA -ExecutionPolicy RemoteSigned -File C:\NixMount-Lab\explorer-transfer.ps1 -Letter Z'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/d /c $command > `"$log`" 2>&1"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName 'NixMount explorer transfer' -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'NixMount explorer transfer'
# Later: (Get-ScheduledTaskInfo 'NixMount explorer transfer').LastTaskResult is the exit code.
```

`-Letter` takes one uppercase letter from D to Z. `-Parent` names an existing
relative folder on the view, the root by default. Optional
`-WindowTimeoutSeconds` (default 30), `-ListTimeoutSeconds` (20),
`-TransferTimeoutSeconds` (60, per transfer) and `-CloseTimeoutSeconds` (10)
set deadlines. A watchdog ends the process if their combined budget passes.
The last line is `RESULT PASS` or `RESULT FAIL code=N: reason`.

| Exit | Meaning |
| ---- | ------- |
| 0 | All seven transfers verified and both test windows closed |
| 1 | A transfer, listing or window check failed, or the mapping changed |
| 2 | Invalid arguments |
| 3 | Refused: guest, session, elevation, mapping or test folder creation |
| 4 | Unexpected script error |
| 5 | Watchdog fired. Explorer or the view may be hung; windows are left open |

## Notes

- The script closes only a dedicated window it opened, at the path it opened.
  If Explorer opens the folder as a tab in an existing window, the run exits 1
  before transferring through it. Close other Explorer windows first.
- `FOF_NOERRORUI` suppresses Explorer's error dialogs, so a refused write shows
  up as a transfer timeout. On timeout the script logs new Explorer windows,
  such as a stuck progress or confirmation dialog, and leaves them open.
- A failed copy may leave a partial destination file. A failed move may leave
  the file in either place. Explorer may continue an operation after the
  script exits.
- Explorer may read more than 1 MiB at a time and query metadata the view does
  not support. A failure can point at the view rather than at Explorer.
- Keep the view attached until the script exits. Explorer can hold handles in
  the test folders for some time after its windows close.

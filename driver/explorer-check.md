# Explorer window check

[`explorer-check.ps1`](explorer-check.ps1) is a guest-only smoke test for the
lab view in File Explorer. It launches `explorer.exe` on `<letter>:\docs\nested`,
finds the new window through `Shell.Application` and requires that window's
view to list and select `large.txt` at 200,000 bytes. Then it closes that window.
It reads no input, writes no files and changes no settings.

## Preconditions

The script checks each of these and refuses to run otherwise:

- The disposable Windows 11 Hyper-V guest with `C:\NixMount-Lab\lab-sign.id`.
- The signed-in console user, outside session 0, in Explorer's own logon
  session. With UAC on, this means an **unelevated** process. An elevated
  process has a separate logon session, so it sees different drive letters and
  cannot reach the user's Explorer windows.
- `QueryDosDeviceW("<letter>:")` returns exactly `\Device\NixMountLabView`,
  before the launch and again after the window closes.
- No Explorer window already shows the target folder.

## Running

```powershell
powershell.exe -NoProfile -NonInteractive -STA -ExecutionPolicy RemoteSigned -File C:\NixMount-Lab\explorer-check.ps1 -Letter Z
```

`-Letter` takes one uppercase letter from D to Z. Optional
`-WindowTimeoutSeconds` (default 30), `-ListTimeoutSeconds` (20) and
`-CloseTimeoutSeconds` (10) set phase deadlines. A watchdog ends the process
30 seconds after their sum if a call into Explorer never returns. `-KeepOpen`
leaves the test window open for inspection.

A scheduled task must run as the console user with **Run only when user is
logged on** and without highest privileges. Each line goes to stdout, or to
stderr for failures. The last line is `RESULT PASS` or
`RESULT FAIL code=N: reason`.

| Exit | Meaning |
| ---- | ------- |
| 0 | Window found, listing verified and test window closed |
| 1 | Explorer check failed, or the mapping changed during the run |
| 2 | Invalid arguments |
| 3 | Refused: guest, session, mapping, fixture or an existing window |
| 4 | Unexpected script error |
| 5 | Watchdog fired. Explorer may be hung and its window is left open |

## For the lab worker

- The worker must create the letter so Explorer's logon session can see it. A
  definition made by an elevated worker is invisible there. Run the worker as
  LocalSystem using the [guest controller](session-lab.ps1), or define the letter from a
  process with the user's unelevated token. The script detects a mismatch and
  exits 3.
- Keep the view attached until the script exits. Explorer can keep handles on
  the folder for some time after its window closes, so detach must tolerate
  open handles or wait for their cleanup. After exit codes 1, 4 and 5 a window
  or error dialog may still be open. The script logs it and never closes a
  window it did not identify as its own.
- If File Explorer opens folders as tabs in an existing window, the run exits
  1 and leaves that tab open. Close other Explorer windows first.

Explorer also queries volume information, change notification and metadata
such as `desktop.ini`. Partial view support for these requests can cause a
failure here even after the file API baseline passes. Explorer should not
write to the folder, but this is unverified, so run the check against the
read-only view first.

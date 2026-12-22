<#
.SYNOPSIS
Guest-only transfer test. Has real File Explorer windows copy and move files
to, within and from the NixMount lab letter, then checks every byte.

.DESCRIPTION
Run inside the disposable Windows 11 Hyper-V lab guest, unelevated, as the
interactive console user, while a writable lab worker serves -Letter. The
script creates a new uniquely named test folder on the letter and a new local
temporary folder, writes deterministic source files locally, opens a dedicated
File Explorer window and calls CopyHere and MoveHere on that window's own
Folder object, so explorer.exe performs each transfer. It never overwrites a
file: every destination name is checked absent first, collisions rename
instead of replace and confirmations are never suppressed. It closes only
windows it identified as its own and leaves both test folders in place. See
explorer-transfer.md for the sequence, exit codes and integration.
#>
[CmdletBinding()]
param(
    [string]$Letter = '',
    [string]$Parent = '',
    [int]$WindowTimeoutSeconds = 30,
    [int]$ListTimeoutSeconds = 20,
    [int]$TransferTimeoutSeconds = 60,
    [int]$CloseTimeoutSeconds = 10
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Marker = 'C:\NixMount-Lab\lab-sign.id'
$ViewDevice = '\Device\NixMountLabView'
# FOF_RENAMEONCOLLISION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI. Never
# FOF_NOCONFIRMATION, which would answer yes to a replace prompt.
$TransferFlags = 0x0608
$TransferCount = 7
$ExitFail = 1
$ExitUsage = 2
$ExitEnvironment = 3
$ExitInternal = 4
$ExitWatchdog = 5

# Source files, created locally with these exact-case ASCII names.
$Files = @(
    @{ Name = 'Alpha-Case.txt'; Length = 5000; Text = $true },
    @{ Name = 'bravo-MIXED.bin'; Length = 1052673; Text = $false },
    @{ Name = 'Empty.DAT'; Length = 0; Text = $false },
    @{ Name = 'Charlie.Move.txt'; Length = 777; Text = $true }
)
$SubName = 'SubDir'

$NativeSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NixMountExplorerTransfer
{
    public static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint QueryDosDeviceW(string deviceName, [Out] char[] targetPath, uint max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern uint GetDriveTypeW(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateDirectoryW(string path, IntPtr security);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetLongPathNameW(string shortPath, StringBuilder longPath, uint max);
        [DllImport("kernel32.dll")]
        static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        static extern bool TerminateProcess(IntPtr process, uint code);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetTokenInformation(IntPtr token, int infoClass, byte[] info, int length, out int returned);
        [DllImport("user32.dll")]
        static extern IntPtr GetShellWindow();
        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
        [DllImport("user32.dll")]
        static extern bool IsWindow(IntPtr window);
        [DllImport("user32.dll")]
        static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetClassNameW(IntPtr window, StringBuilder name, int max);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetWindowTextW(IntPtr window, StringBuilder text, int max);
        delegate bool EnumWindowsProc(IntPtr window, IntPtr param);
        [DllImport("user32.dll")]
        static extern bool EnumWindows(EnumWindowsProc callback, IntPtr param);

        // Every target of a DOS device name in this logon session, most recent
        // first. Empty when the name is unused.
        public static string[] DosTargets(string name)
        {
            char[] buffer = new char[32768];
            uint n = QueryDosDeviceW(name, buffer, (uint)buffer.Length);
            if (n == 0)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == 2 || error == 3) return new string[0];
                throw new Win32Exception(error);
            }
            List<string> targets = new List<string>();
            foreach (string s in new string(buffer, 0, (int)n).Split('\0'))
            {
                if (s.Length > 0) targets.Add(s);
            }
            return targets.ToArray();
        }

        public static uint DriveType(string root) { return GetDriveTypeW(root); }

        // Creates a directory that must not exist yet. Returns 0 or the Win32
        // error, 183 when the name is taken.
        public static int NewDirectory(string path)
        {
            return CreateDirectoryW(path, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        }

        // The path with 8.3 components expanded, as Explorer reports it.
        public static string LongPath(string path)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint n = GetLongPathNameW(path, buffer, (uint)buffer.Capacity);
            if (n == 0 || n >= buffer.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
            return buffer.ToString();
        }

        // ASCII lines naming the file, cut to length.
        public static byte[] TextBytes(string name, int length)
        {
            StringBuilder s = new StringBuilder(length + 64);
            for (int n = 0; s.Length < length; n++) s.AppendFormat("NixMount {0} line {1:d5}\r\n", name, n);
            return Encoding.ASCII.GetBytes(s.ToString(0, length));
        }

        // A byte pattern seeded by the name, without zero runs, so a
        // preallocated but unwritten region never matches.
        public static byte[] PatternBytes(string name, int length)
        {
            int seed = 0;
            foreach (char c in name) seed = (seed * 31 + c) & 0xFFFF;
            byte[] data = new byte[length];
            for (int i = 0; i < length; i++) data[i] = (byte)(((i * 131) + (i >> 9) + seed) % 255 + 1);
            return data;
        }

        // Writes a file that must not exist yet.
        public static void WriteNew(string path, byte[] data)
        {
            using (FileStream f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) f.Write(data, 0, data.Length);
        }

        static string Hex(byte[] digest) { return BitConverter.ToString(digest).Replace("-", "").ToLowerInvariant(); }

        public static string Sha256(byte[] data)
        {
            using (SHA256 h = SHA256.Create()) return Hex(h.ComputeHash(data));
        }

        // SHA-256 of the file, or null while it is absent or cannot be read.
        // The handle shares read, write and delete so it never blocks
        // Explorer, and is closed before returning.
        public static string Sha256File(string path)
        {
            try
            {
                using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256 h = SHA256.Create()) return Hex(h.ComputeHash(f));
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        // "length:last write ticks" from attributes only, without opening the
        // file for data, or null when no file has that name.
        public static string Stamp(string path)
        {
            FileInfo info = new FileInfo(path);
            if (!info.Exists) return null;
            return info.Length.ToString() + ":" + info.LastWriteTimeUtc.Ticks.ToString();
        }

        public static uint ConsoleSession() { return WTSGetActiveConsoleSessionId(); }

        // The process owning the desktop shell window, or 0 without a shell.
        public static uint ShellProcess()
        {
            uint pid = 0;
            IntPtr window = GetShellWindow();
            if (window != IntPtr.Zero) GetWindowThreadProcessId(window, out pid);
            return pid;
        }

        public static uint WindowProcess(long window)
        {
            uint pid = 0;
            GetWindowThreadProcessId(new IntPtr(window), out pid);
            return pid;
        }

        public static bool WindowExists(long window) { return IsWindow(new IntPtr(window)); }

        public static string WindowClass(long window)
        {
            StringBuilder name = new StringBuilder(256);
            GetClassNameW(new IntPtr(window), name, name.Capacity);
            return name.ToString();
        }

        // Reads the stored caption without sending messages to the owner.
        public static string WindowTitle(long window)
        {
            StringBuilder text = new StringBuilder(512);
            GetWindowTextW(new IntPtr(window), text, text.Capacity);
            return text.ToString();
        }

        public static long[] VisibleTopWindows()
        {
            List<long> windows = new List<long>();
            EnumWindows(delegate (IntPtr window, IntPtr param)
            {
                if (IsWindowVisible(window)) windows.Add(window.ToInt64());
                return true;
            }, IntPtr.Zero);
            return windows.ToArray();
        }

        static byte[] TokenInfo(uint pid, int infoClass, int size)
        {
            IntPtr process = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                IntPtr token;
                if (!OpenProcessToken(process, 0x0008, out token)) throw new Win32Exception(Marshal.GetLastWin32Error()); // TOKEN_QUERY
                try
                {
                    byte[] info = new byte[size];
                    int returned;
                    if (!GetTokenInformation(token, infoClass, info, size, out returned)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    return info;
                }
                finally { CloseHandle(token); }
            }
            finally { CloseHandle(process); }
        }

        // TOKEN_STATISTICS.AuthenticationId: the logon session whose DOS
        // device namespace and COM servers the process uses.
        public static string LogonSession(uint pid)
        {
            byte[] stats = TokenInfo(pid, 10, 64);
            return BitConverter.ToInt32(stats, 12).ToString("x8") + ":" + BitConverter.ToUInt32(stats, 8).ToString("x8");
        }

        // TOKEN_ELEVATION_TYPE: 1 default, 2 full, 3 limited.
        public static int ElevationType(uint pid) { return BitConverter.ToInt32(TokenInfo(pid, 18, 4), 0); }

        // TOKEN_ELEVATION.TokenIsElevated, also true for the built-in
        // administrator without UAC.
        public static bool IsElevated(uint pid) { return BitConverter.ToInt32(TokenInfo(pid, 20, 4), 0) != 0; }

        static Timer watchdog;

        // Ends the process with code if a call into Explorer or the view
        // never returns. No cleanup runs.
        public static void ArmWatchdog(int seconds, uint code, string message)
        {
            watchdog = new Timer(delegate (object state)
            {
                try
                {
                    Console.Error.WriteLine(DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " explorer-transfer FAIL " + message);
                    Console.Error.Flush();
                }
                catch { }
                TerminateProcess(GetCurrentProcess(), code);
            }, null, seconds * 1000, Timeout.Infinite);
        }

        public static void DisarmWatchdog()
        {
            Timer timer = watchdog;
            watchdog = null;
            if (timer != null) timer.Dispose();
        }
    }
}
'@

function Write-CheckLog {
    param([string]$Level, [string]$Message)
    $line = '{0} explorer-transfer {1} {2}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $Level, $Message
    if ($Level -eq 'FAIL') {
        [Console]::Error.WriteLine($line)
        [Console]::Error.Flush()
    } else {
        [Console]::Out.WriteLine($line)
        [Console]::Out.Flush()
    }
}

$script:FailCode = 0
$script:ExitCode = 0
$script:Reason = ''

# Throws a failure that the main block records with its exit code.
function Stop-Check {
    param([int]$Code, [string]$Message)
    $script:FailCode = $Code
    throw $Message
}

function Register-Failure {
    param([int]$Code, [string]$Message)
    Write-CheckLog 'FAIL' $Message
    if ($script:ExitCode -eq 0) {
        $script:ExitCode = $Code
        $script:Reason = $Message
    }
}

function Register-Caught {
    param($Record)
    $code = $script:FailCode
    $message = $Record.Exception.Message
    if ($code -eq 0) {
        $code = $ExitInternal
        $message = 'unexpected error at line {0}: {1}' -f $Record.InvocationInfo.ScriptLineNumber, $message
    }
    $script:FailCode = 0
    Register-Failure $code $message
}

function Format-Window {
    param([long]$Hwnd)
    '0x{0:x}' -f $Hwnd
}

# The exact DOS mapping required before any write, before each transfer and
# at the end.
function Assert-Mapping {
    param([string]$Stage, [int]$Code)
    $targets = @([NixMountExplorerTransfer.Native]::DosTargets($script:Drive))
    if ($targets.Count -ne 1 -or $targets[0] -cne $ViewDevice) {
        Stop-Check $Code ('{0}: {1} maps to [{2}], not only {3}' -f $Stage, $script:Drive, ($targets -join ', '), $ViewDevice)
    }
}

function New-TestDirectory {
    param([string]$Path, [int]$Code)
    $result = [NixMountExplorerTransfer.Native]::NewDirectory($Path)
    if ($result -eq 183) { Stop-Check $Code "$Path already exists; refusing to reuse it" }
    if ($result -ne 0) { Stop-Check $Code "creating $Path failed with Win32 error $result" }
}

# Requires every tracked directory to hold exactly its expected names, in
# exact case, through the file API.
function Assert-Entries {
    foreach ($dir in @($script:Expect.Keys)) {
        [string[]]$actual = @([IO.Directory]::GetFileSystemEntries($dir) | ForEach-Object { [IO.Path]::GetFileName($_) })
        [string[]]$want = @($script:Expect[$dir])
        [Array]::Sort($actual, [StringComparer]::Ordinal)
        [Array]::Sort($want, [StringComparer]::Ordinal)
        if (($actual -join '|') -cne ($want -join '|')) {
            Stop-Check $ExitFail ('{0} holds [{1}], expected exactly [{2}]' -f $dir, ($actual -join ', '), ($want -join ', '))
        }
    }
}

# File Explorer views from Shell.Application, one per window or tab.
function Get-ShellView {
    $views = @()
    foreach ($window in $script:Shell.Windows()) {
        if ($null -eq $window) { continue }
        try {
            if ([IO.Path]::GetFileName([string]$window.FullName) -ne 'explorer.exe') { continue }
            $hwnd = [long]$window.HWND
        } catch { continue }
        $path = $null
        try { $path = [string]$window.Document.Folder.Self.Path } catch { }
        $views += [pscustomobject]@{ Window = $window; Hwnd = $hwnd; Path = $path }
    }
    $views
}

# Logs visible top-level windows that Explorer created during the run, such
# as a progress or error dialog. They are left untouched.
function Write-NewExplorerWindows {
    foreach ($hwnd in [NixMountExplorerTransfer.Native]::VisibleTopWindows()) {
        if ($script:TopBefore.ContainsKey($hwnd) -or $hwnd -eq $script:TestHwnd) { continue }
        $windowPid = [NixMountExplorerTransfer.Native]::WindowProcess($hwnd)
        $process = Get-Process -Id $windowPid -ErrorAction SilentlyContinue
        if ($null -eq $process -or $process.ProcessName -ne 'explorer') { continue }
        Write-CheckLog 'INFO' ('new Explorer window {0} class {1} title "{2}" (left open)' -f (Format-Window $hwnd), [NixMountExplorerTransfer.Native]::WindowClass($hwnd), [NixMountExplorerTransfer.Native]::WindowTitle($hwnd))
    }
}

# Opens a dedicated File Explorer window on Path and records it as the one
# window this script may close. A tab in an existing window is refused.
function Open-TestWindow {
    param([string]$Path)
    $hwndsBefore = @{}
    foreach ($view in @(Get-ShellView)) {
        if ($view.Path -eq $Path) {
            Stop-Check $ExitEnvironment ('Explorer window {0} already shows {1}' -f (Format-Window $view.Hwnd), $Path)
        }
        $hwndsBefore[$view.Hwnd] = $true
    }
    $explorer = Join-Path $env:SystemRoot 'explorer.exe'
    $launcher = Start-Process -FilePath $explorer -ArgumentList ('"{0}"' -f $Path) -PassThru
    Write-CheckLog 'INFO' "started $explorer $Path as pid $($launcher.Id)"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $match = $null
    while ($null -eq $match) {
        $there = @(Get-ShellView | Where-Object { $_.Path -eq $Path })
        if ($there.Count -gt 1) {
            Stop-Check $ExitFail ('{0} Explorer views show {1}; cannot tell which is ours, none will be closed' -f $there.Count, $Path)
        }
        if ($there.Count -eq 1) {
            $match = $there[0]
        } elseif ($clock.Elapsed.TotalSeconds -ge $WindowTimeoutSeconds) {
            Write-NewExplorerWindows
            Stop-Check $ExitFail "no Explorer window reached $Path within $WindowTimeoutSeconds s"
        } else {
            Start-Sleep -Milliseconds 250
        }
    }
    $hwnd = $match.Hwnd
    $windowPid = [NixMountExplorerTransfer.Native]::WindowProcess($hwnd)
    $windowClass = [NixMountExplorerTransfer.Native]::WindowClass($hwnd)
    $windowProcess = Get-Process -Id $windowPid
    if ($windowProcess.ProcessName -ne 'explorer' -or $windowClass -notin @('CabinetWClass', 'ExploreWClass')) {
        Stop-Check $ExitFail ('window {0} is class {1} of {2}, not File Explorer' -f (Format-Window $hwnd), $windowClass, $windowProcess.ProcessName)
    }
    if ([NixMountExplorerTransfer.Native]::LogonSession($windowPid) -ne $script:SelfLogon) {
        Stop-Check $ExitFail ('window {0} belongs to another logon session' -f (Format-Window $hwnd))
    }
    $tabs = @(Get-ShellView | Where-Object { $_.Hwnd -eq $hwnd }).Count
    if ($hwndsBefore.ContainsKey($hwnd) -or $tabs -ne 1) {
        Stop-Check $ExitFail ('{0} opened as a tab of window {1}, not a dedicated window; left open, nothing transferred through it' -f $Path, (Format-Window $hwnd))
    }
    $script:TestHwnd = $hwnd
    $script:TestPath = $Path
    Write-CheckLog 'PASS' ('Explorer window {0} pid {1} class {2} title "{3}" at "{4}" after {5} ms' -f (Format-Window $hwnd), $windowPid, $windowClass, [NixMountExplorerTransfer.Native]::WindowTitle($hwnd), $match.Path, [int]$clock.Elapsed.TotalMilliseconds)
    if ($match.Path -cne $Path) { Write-CheckLog 'WARN' "Explorer reports the folder as $($match.Path), which differs in case" }
    $match
}

# Waits until the test window's own view lists every name in Present and
# none in Absent, in exact case.
function Wait-View {
    param($View, [string[]]$Present, [string[]]$Absent, [string]$What)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $document = $View.Window.Document
        $here = [string]$document.Folder.Self.Path
        if ($here -ne $script:TestPath) { Stop-Check $ExitFail "window navigated away to $here" }
        $names = @(foreach ($item in $document.Folder.Items()) { [IO.Path]::GetFileName([string]$item.Path) })
        $missing = @($Present | Where-Object { $names -cnotcontains $_ })
        $stale = @($Absent | Where-Object { $names -ccontains $_ })
        if ($missing.Count -eq 0 -and $stale.Count -eq 0) {
            Write-CheckLog 'PASS' ('window shows {0} after {1} ms: [{2}]' -f $What, [int]$clock.Elapsed.TotalMilliseconds, ($names -join ', '))
            return
        }
        if ($clock.Elapsed.TotalSeconds -ge $ListTimeoutSeconds) {
            Stop-Check $ExitFail ('window did not show {0} within {1} s: lists [{2}], missing [{3}], still lists [{4}]' -f $What, $ListTimeoutSeconds, ($names -join ', '), ($missing -join ', '), ($stale -join ', '))
        }
        Start-Sleep -Milliseconds 250
    }
}

# Has Explorer copy or move Source into the Shell folder for DestDir, waits
# until the destination holds the expected bytes (and, for a move, the
# source is gone), then checks every tracked directory and the window.
function Invoke-Transfer {
    param([string]$Verb, $Folder, [string]$Source, [string]$DestDir, $View)
    Assert-Mapping "before $Verb" $ExitFail
    $name = [IO.Path]::GetFileName($Source)
    $sourceDir = [IO.Path]::GetDirectoryName($Source)
    $dest = "$DestDir\$name"
    $hash = $script:Hash[$name]
    if ([IO.File]::Exists($dest) -or [IO.Directory]::Exists($dest)) {
        Stop-Check $ExitFail "refusing to $Verb onto $dest, which already exists and is never overwritten"
    }
    if ([NixMountExplorerTransfer.Native]::Sha256File($Source) -cne $hash) {
        Stop-Check $ExitFail "$Source does not hold its expected bytes before the $Verb"
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    if ($Verb -ceq 'copy') { $Folder.CopyHere($Source, $TransferFlags) } else { $Folder.MoveHere($Source, $TransferFlags) }
    $returned = [int]$clock.Elapsed.TotalMilliseconds
    # Poll attributes only. Open the destination to hash it once a move's
    # source is gone, or once a copy's length and time are quiet for 1 s,
    # so the read rarely overlaps an Explorer open that denies sharing.
    $lastStamp = $null
    $quiet = [Diagnostics.Stopwatch]::StartNew()
    $seen = 'absent'
    while ($true) {
        $stamp = [NixMountExplorerTransfer.Native]::Stamp($dest)
        $sourceLeft = [IO.File]::Exists($Source)
        if ($stamp -cne $lastStamp) {
            $lastStamp = $stamp
            $quiet.Restart()
        }
        if ($null -ne $stamp) {
            $seen = "length:ticks $stamp"
            $sized = $stamp.StartsWith("$($script:Length[$name]):")
            $settled = if ($Verb -ceq 'copy') { $quiet.Elapsed.TotalSeconds -ge 1 } else { -not $sourceLeft }
            if ($sized -and $settled) {
                $got = [NixMountExplorerTransfer.Native]::Sha256File($dest)
                if ($got -ceq $hash) { break }
                $seen = if ($null -eq $got) { "unreadable at $stamp" } else { "sha256 $($got.Substring(0, 16)) at $stamp" }
                $quiet.Restart()
            }
        }
        if ($clock.Elapsed.TotalSeconds -ge $TransferTimeoutSeconds) {
            Write-NewExplorerWindows
            Stop-Check $ExitFail ('{0} {1} -> {2} did not finish within {3} s: destination {4}, source present {5}' -f $Verb, $Source, $DestDir, $TransferTimeoutSeconds, $seen, $sourceLeft)
        }
        Start-Sleep -Milliseconds 250
    }
    $done = [int]$clock.Elapsed.TotalMilliseconds
    if ($Verb -ceq 'copy') {
        if ([NixMountExplorerTransfer.Native]::Sha256File($Source) -cne $hash) { Stop-Check $ExitFail "$Source changed during the copy" }
    } else {
        $script:Expect[$sourceDir] = @($script:Expect[$sourceDir] | Where-Object { $_ -cne $name })
    }
    $script:Expect[$DestDir] = @($script:Expect[$DestDir]) + $name
    Write-CheckLog 'PASS' ('{0} {1} -> {2}: {3} bytes, sha256 {4}, call returned after {5} ms, bytes verified after {6} ms' -f $Verb, $Source, $DestDir, $script:Length[$name], $hash.Substring(0, 16), $returned, $done)
    Assert-Entries
    if ($script:TestPath -eq $DestDir) { Wait-View $View @($name) @() "$name after the $Verb" }
    if ($Verb -cne 'copy' -and $script:TestPath -eq $sourceDir) { Wait-View $View @() @($name) "no $name after the $Verb" }
}

function Close-TestWindow {
    $hwnd = $script:TestHwnd
    $same = @(Get-ShellView | Where-Object { $_.Hwnd -eq $hwnd })
    if ($same.Count -ne 1 -or $same[0].Path -ne $script:TestPath) {
        $script:TestHwnd = 0L
        Stop-Check $ExitFail ('not closing window {0}: it now has {1} views or left {2}' -f (Format-Window $hwnd), $same.Count, $script:TestPath)
    }
    $same[0].Window.Quit()
    $script:TestHwnd = 0L
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ([NixMountExplorerTransfer.Native]::WindowExists($hwnd)) {
        if ($clock.Elapsed.TotalSeconds -ge $CloseTimeoutSeconds) {
            Stop-Check $ExitFail ('window {0} still exists {1} s after Quit; left as is' -f (Format-Window $hwnd), $CloseTimeoutSeconds)
        }
        Start-Sleep -Milliseconds 250
    }
    Write-CheckLog 'PASS' ('closed test window {0} after {1} ms' -f (Format-Window $hwnd), [int]$clock.Elapsed.TotalMilliseconds)
}

function Exit-Usage {
    param([string]$Message)
    Write-CheckLog 'FAIL' "usage: $Message"
    Write-CheckLog 'FAIL' "RESULT FAIL code=${ExitUsage}: usage"
    exit $ExitUsage
}

if ($Letter.Length -ne 1 -or $Letter -cnotmatch '^[D-Z]$') {
    Exit-Usage ("-Letter must be one uppercase ASCII letter from D to Z, got '{0}'" -f $Letter)
}
if ($Parent -ne '' -and ($Parent -cnotmatch '^[A-Za-z0-9._-]+(\\[A-Za-z0-9._-]+)*$' -or @($Parent -split '\\' | Where-Object { $_ -match '^\.+$' }).Count -gt 0)) {
    Exit-Usage '-Parent must be an existing relative folder of ASCII letters, digits, dot, dash and underscore components'
}
foreach ($limit in @($WindowTimeoutSeconds, $ListTimeoutSeconds, $TransferTimeoutSeconds, $CloseTimeoutSeconds)) {
    if ($limit -lt 1 -or $limit -gt 600) { Exit-Usage 'each timeout must be from 1 to 600 seconds' }
}

$script:Drive = "${Letter}:"
$script:Shell = $null
$script:TopBefore = @{}
$script:TestHwnd = 0L
$script:TestPath = ''
$script:SelfLogon = ''
$script:Expect = [ordered]@{}
$script:Hash = @{}
$script:Length = @{}
$LabDir = ''
$LocalDir = ''
$labCreated = $false
$watchdogArmed = $false
$mappingVerified = $false

try {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Stop-Check $ExitEnvironment "PowerShell language mode is $($ExecutionContext.SessionState.LanguageMode); FullLanguage is required"
    }
    if (-not ('NixMountExplorerTransfer.Native' -as [type])) {
        Add-Type -TypeDefinition $NativeSource -Language CSharp
    }
    $budget = 60 + 2 * ($WindowTimeoutSeconds + $ListTimeoutSeconds + $CloseTimeoutSeconds) + $TransferCount * ($TransferTimeoutSeconds + 2 * $ListTimeoutSeconds)
    [NixMountExplorerTransfer.Native]::ArmWatchdog($budget, $ExitWatchdog, "RESULT FAIL code=${ExitWatchdog}: overall deadline of $budget s passed; a call into Explorer or the lab view did not return. Test windows and transfers were left as they were and Explorer may still hold handles on $($script:Drive)")
    $watchdogArmed = $true
    Write-CheckLog 'INFO' ('deadlines window {0} s, listing {1} s, transfer {2} s, close {3} s, overall {4} s' -f $WindowTimeoutSeconds, $ListTimeoutSeconds, $TransferTimeoutSeconds, $CloseTimeoutSeconds, $budget)

    # Guest, session, elevation and logon-session preconditions.
    if (-not (Test-Path -LiteralPath $Marker -PathType Leaf)) {
        Stop-Check $ExitEnvironment "guest marker $Marker is missing; run only in the disposable lab guest"
    }
    $build = [Environment]::OSVersion.Version.Build
    if ($build -lt 22000) { Stop-Check $ExitEnvironment "Windows build $build is not Windows 11" }
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($computer.Manufacturer -ne 'Microsoft Corporation' -or $computer.Model -ne 'Virtual Machine') {
        Stop-Check $ExitEnvironment ("not a Hyper-V guest: {0} / {1}" -f $computer.Manufacturer, $computer.Model)
    }
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne [Threading.ApartmentState]::STA) {
        Stop-Check $ExitEnvironment 'Shell automation needs a single-threaded apartment; run powershell.exe -STA'
    }
    $self = [Diagnostics.Process]::GetCurrentProcess()
    $console = [NixMountExplorerTransfer.Native]::ConsoleSession()
    if ($self.SessionId -eq 0 -or -not [Environment]::UserInteractive) {
        Stop-Check $ExitEnvironment "session $($self.SessionId) is not an interactive user session"
    }
    if ([uint32]$self.SessionId -ne $console) {
        Stop-Check $ExitEnvironment "session $($self.SessionId) is not the active console session $console"
    }
    $elevation = [NixMountExplorerTransfer.Native]::ElevationType([uint32]$self.Id)
    if ($elevation -eq 2 -or [NixMountExplorerTransfer.Native]::IsElevated([uint32]$self.Id)) {
        Stop-Check $ExitEnvironment "this process is elevated (type $elevation); run unelevated as the console user"
    }
    $shellPid = [NixMountExplorerTransfer.Native]::ShellProcess()
    if ($shellPid -eq 0) { Stop-Check $ExitEnvironment 'no desktop shell window; sign in at the console and let Explorer start' }
    $shellProcess = Get-Process -Id $shellPid
    if ($shellProcess.ProcessName -ne 'explorer') { Stop-Check $ExitEnvironment "the shell is $($shellProcess.ProcessName), not explorer" }
    $script:SelfLogon = [NixMountExplorerTransfer.Native]::LogonSession([uint32]$self.Id)
    $shellLogon = [NixMountExplorerTransfer.Native]::LogonSession($shellPid)
    Write-CheckLog 'INFO' ('user {0}, session {1}, logon {2} elevation {3}; shell pid {4} logon {5}' -f [Environment]::UserName, $self.SessionId, $script:SelfLogon, $elevation, $shellPid, $shellLogon)
    if ($script:SelfLogon -ne $shellLogon) {
        Stop-Check $ExitEnvironment "this process uses logon session $($script:SelfLogon) but the shell uses $shellLogon. Drive letters and Shell windows are per logon session; run unelevated as the console user"
    }

    # The letter names the lab view and nothing else before anything is written.
    Assert-Mapping 'before writing' $ExitEnvironment
    $mappingVerified = $true
    Write-CheckLog 'PASS' ("{0} maps only to {1} in logon session {2}; GetDriveTypeW reports {3}" -f $script:Drive, $ViewDevice, $script:SelfLogon, [NixMountExplorerTransfer.Native]::DriveType("$($script:Drive)\"))
    $labBase = "$($script:Drive)\$Parent"
    if (-not [IO.Directory]::Exists($labBase)) { Stop-Check $ExitEnvironment "$labBase is not a directory on the view" }

    # A new uniquely named folder on the view and a fresh local one.
    $runId = 'NixMountXfer-{0}-{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmss'), [guid]::NewGuid().ToString('N').Substring(0, 8)
    $LabDir = $labBase.TrimEnd('\') + '\' + $runId
    $labSub = "$LabDir\$SubName"
    $tempRoot = [NixMountExplorerTransfer.Native]::LongPath([IO.Path]::GetTempPath()).TrimEnd('\')
    $LocalDir = "$tempRoot\$runId"
    $srcDir = "$LocalDir\src"
    $outDir = "$LocalDir\out"
    New-TestDirectory $LocalDir $ExitEnvironment
    New-TestDirectory $srcDir $ExitEnvironment
    New-TestDirectory $outDir $ExitEnvironment
    New-TestDirectory $LabDir $ExitEnvironment
    $labCreated = $true
    New-TestDirectory $labSub $ExitFail
    foreach ($file in $Files) {
        if ($file.Text) {
            $bytes = [NixMountExplorerTransfer.Native]::TextBytes($file.Name, $file.Length)
        } else {
            $bytes = [NixMountExplorerTransfer.Native]::PatternBytes($file.Name, $file.Length)
        }
        [NixMountExplorerTransfer.Native]::WriteNew("$srcDir\$($file.Name)", $bytes)
        $script:Hash[$file.Name] = [NixMountExplorerTransfer.Native]::Sha256($bytes)
        $script:Length[$file.Name] = $bytes.Length
    }
    $script:Expect[$srcDir] = @($Files | ForEach-Object { $_.Name })
    $script:Expect[$outDir] = @()
    $script:Expect[$LabDir] = @($SubName)
    $script:Expect[$labSub] = @()
    Assert-Entries
    Write-CheckLog 'PASS' "created $LabDir with $SubName and wrote $($Files.Count) source files to $srcDir"

    $script:Shell = New-Object -ComObject Shell.Application
    foreach ($hwnd in [NixMountExplorerTransfer.Native]::VisibleTopWindows()) { $script:TopBefore[$hwnd] = $true }

    # Into and within the view, through a window on the new lab folder.
    $view = Open-TestWindow $LabDir
    Wait-View $view @($SubName) @() 'the new lab folder'
    $labFolder = $view.Window.Document.Folder
    foreach ($name in @('Alpha-Case.txt', 'bravo-MIXED.bin', 'Empty.DAT')) {
        Invoke-Transfer 'copy' $labFolder "$srcDir\$name" $LabDir $view
    }
    Invoke-Transfer 'move' $labFolder "$srcDir\Charlie.Move.txt" $LabDir $view
    $subFolder = $labFolder.ParseName($SubName).GetFolder
    Invoke-Transfer 'move' $subFolder "$LabDir\Charlie.Move.txt" $labSub $view
    Close-TestWindow

    # Out of the view, through a window on the local folder.
    $view = Open-TestWindow $outDir
    Wait-View $view @() @() 'the empty local folder'
    $outFolder = $view.Window.Document.Folder
    Invoke-Transfer 'copy' $outFolder "$LabDir\bravo-MIXED.bin" $outDir $view
    Invoke-Transfer 'move' $outFolder "$labSub\Charlie.Move.txt" $outDir $view
    Close-TestWindow

    # Every surviving file still holds its bytes.
    Assert-Entries
    $checked = 0
    foreach ($dir in @($script:Expect.Keys)) {
        foreach ($name in @($script:Expect[$dir])) {
            if ($name -ceq $SubName) { continue }
            if ([NixMountExplorerTransfer.Native]::Sha256File("$dir\$name") -cne $script:Hash[$name]) {
                Stop-Check $ExitFail "$dir\$name no longer holds its expected bytes"
            }
            $checked++
        }
    }
    Write-CheckLog 'PASS' "final listings exact and $checked files match their SHA-256"
} catch {
    Register-Caught $_
}

# Close a test window still open after a failure, only if it is still ours,
# then confirm the mapping was stable throughout.
try {
    if ($script:TestHwnd -ne 0) { Close-TestWindow }
} catch {
    Register-Caught $_
}
try {
    if ($mappingVerified) { Assert-Mapping 'after transfers' $ExitFail }
} catch {
    Register-Caught $_
}

if ($null -ne $script:Shell) {
    try { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($script:Shell) } catch { }
}
if ($labCreated) { Write-CheckLog 'INFO' "left in place: $LabDir and $LocalDir" }
if ($watchdogArmed) { [NixMountExplorerTransfer.Native]::DisarmWatchdog() }
if ($script:ExitCode -eq 0) {
    Write-CheckLog 'PASS' 'RESULT PASS'
} else {
    Write-CheckLog 'FAIL' ("RESULT FAIL code={0}: {1}" -f $script:ExitCode, $script:Reason)
}
exit $script:ExitCode

<#
.SYNOPSIS
Guest-only smoke test. Opens a real File Explorer window on the NixMount lab
view and checks what it lists.

.DESCRIPTION
Run inside the disposable Windows 11 Hyper-V lab guest, unelevated, as the
interactive console user, while a lab worker serves a fixture through -Letter.
The script launches explorer.exe on <Letter>:\docs\nested, finds the new
File Explorer window through Shell.Application, and requires the window's own
view to list and select large.txt with a size of 200000 bytes. It closes only
the window it identified as its own. It reads no input, writes nothing and
changes no setting. See explorer-check.md for exit codes and integration.
#>
[CmdletBinding()]
param(
    [string]$Letter = '',
    [int]$WindowTimeoutSeconds = 30,
    [int]$ListTimeoutSeconds = 20,
    [int]$CloseTimeoutSeconds = 10,
    [switch]$KeepOpen
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Marker = 'C:\NixMount-Lab\lab-sign.id'
$ViewDevice = '\Device\NixMountLabView'
$ExpectedSize = 200000
$ExitFail = 1
$ExitUsage = 2
$ExitEnvironment = 3
$ExitInternal = 4
$ExitWatchdog = 5

$NativeSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace NixMountExplorerCheck
{
    public static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint QueryDosDeviceW(string deviceName, [Out] char[] targetPath, uint max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern uint GetDriveTypeW(string root);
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

        static Timer watchdog;

        // Ends the process with code if a call into Explorer or the view
        // never returns. No cleanup runs.
        public static void ArmWatchdog(int seconds, uint code, string message)
        {
            watchdog = new Timer(delegate (object state)
            {
                try
                {
                    Console.Error.WriteLine(DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " explorer-check FAIL " + message);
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
    $line = '{0} explorer-check {1} {2}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $Level, $Message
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

# The exact DOS mapping required before, during and after the check.
function Assert-Mapping {
    param([string]$Stage, [int]$Code)
    $targets = @([NixMountExplorerCheck.Native]::DosTargets($script:Drive))
    if ($targets.Count -ne 1 -or $targets[0] -cne $ViewDevice) {
        Stop-Check $Code ('{0}: {1} maps to [{2}], not only {3}' -f $Stage, $script:Drive, ($targets -join ', '), $ViewDevice)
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

# Logs visible top-level windows that Explorer created during the check, such
# as an error dialog. They are left untouched.
function Write-NewExplorerWindows {
    foreach ($hwnd in [NixMountExplorerCheck.Native]::VisibleTopWindows()) {
        if ($script:TopBefore.ContainsKey($hwnd)) { continue }
        $windowPid = [NixMountExplorerCheck.Native]::WindowProcess($hwnd)
        $process = Get-Process -Id $windowPid -ErrorAction SilentlyContinue
        if ($null -eq $process -or $process.ProcessName -ne 'explorer') { continue }
        Write-CheckLog 'INFO' ('new Explorer window {0} class {1} title "{2}" (left open)' -f (Format-Window $hwnd), [NixMountExplorerCheck.Native]::WindowClass($hwnd), [NixMountExplorerCheck.Native]::WindowTitle($hwnd))
    }
}

function Close-TestWindow {
    param([long]$Hwnd)
    $same = @(Get-ShellView | Where-Object { $_.Hwnd -eq $Hwnd })
    if ($same.Count -ne 1 -or $same[0].Path -ne $script:Target) {
        Stop-Check $ExitFail ('not closing window {0}: it now has {1} views or left {2}' -f (Format-Window $Hwnd), $same.Count, $script:Target)
    }
    $same[0].Window.Quit()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ([NixMountExplorerCheck.Native]::WindowExists($Hwnd)) {
        if ($clock.Elapsed.TotalSeconds -ge $CloseTimeoutSeconds) {
            Stop-Check $ExitFail ('window {0} still exists {1} s after Quit; left as is' -f (Format-Window $Hwnd), $CloseTimeoutSeconds)
        }
        Start-Sleep -Milliseconds 250
    }
    Write-CheckLog 'PASS' ('closed test window {0} after {1} ms' -f (Format-Window $Hwnd), [int]$clock.Elapsed.TotalMilliseconds)
}

if ($Letter.Length -ne 1 -or $Letter -cnotmatch '^[D-Z]$') {
    Write-CheckLog 'FAIL' ("usage: -Letter must be one uppercase ASCII letter from D to Z, got '{0}'" -f $Letter)
    Write-CheckLog 'FAIL' "RESULT FAIL code=${ExitUsage}: usage"
    exit $ExitUsage
}
foreach ($limit in @($WindowTimeoutSeconds, $ListTimeoutSeconds, $CloseTimeoutSeconds)) {
    if ($limit -lt 1 -or $limit -gt 300) {
        Write-CheckLog 'FAIL' 'usage: each timeout must be from 1 to 300 seconds'
        Write-CheckLog 'FAIL' "RESULT FAIL code=${ExitUsage}: usage"
        exit $ExitUsage
    }
}

$script:Drive = "${Letter}:"
$script:Target = "$($script:Drive)\docs\nested"
$File = "$($script:Target)\large.txt"
$script:Shell = $null
$script:TopBefore = @{}
$testHwnd = 0L
$dedicated = $false
$watchdogArmed = $false
$mappingVerified = $false

try {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Stop-Check $ExitEnvironment "PowerShell language mode is $($ExecutionContext.SessionState.LanguageMode); FullLanguage is required"
    }
    if (-not ('NixMountExplorerCheck.Native' -as [type])) {
        Add-Type -TypeDefinition $NativeSource -Language CSharp
    }
    $budget = 30 + $WindowTimeoutSeconds + $ListTimeoutSeconds + $CloseTimeoutSeconds
    [NixMountExplorerCheck.Native]::ArmWatchdog($budget, $ExitWatchdog, "RESULT FAIL code=${ExitWatchdog}: overall deadline of $budget s passed; a call into Explorer or the lab view did not return. Any test window was left open and Explorer may still hold handles on $($script:Drive)")
    $watchdogArmed = $true
    Write-CheckLog 'INFO' ("checking {0} with deadlines window {1} s, listing {2} s, close {3} s, overall {4} s" -f $script:Target, $WindowTimeoutSeconds, $ListTimeoutSeconds, $CloseTimeoutSeconds, $budget)

    # Guest, session and logon-session preconditions.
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
    $console = [NixMountExplorerCheck.Native]::ConsoleSession()
    if ($self.SessionId -eq 0 -or -not [Environment]::UserInteractive) {
        Stop-Check $ExitEnvironment "session $($self.SessionId) is not an interactive user session"
    }
    if ([uint32]$self.SessionId -ne $console) {
        Stop-Check $ExitEnvironment "session $($self.SessionId) is not the active console session $console"
    }
    $shellPid = [NixMountExplorerCheck.Native]::ShellProcess()
    if ($shellPid -eq 0) { Stop-Check $ExitEnvironment 'no desktop shell window; sign in at the console and let Explorer start' }
    $shellProcess = Get-Process -Id $shellPid
    if ($shellProcess.ProcessName -ne 'explorer') { Stop-Check $ExitEnvironment "the shell is $($shellProcess.ProcessName), not explorer" }
    $selfLogon = [NixMountExplorerCheck.Native]::LogonSession([uint32]$self.Id)
    $shellLogon = [NixMountExplorerCheck.Native]::LogonSession($shellPid)
    Write-CheckLog 'INFO' ('user {0}, session {1}, logon {2} elevation {3}; shell pid {4} logon {5} elevation {6}' -f [Environment]::UserName, $self.SessionId, $selfLogon, [NixMountExplorerCheck.Native]::ElevationType([uint32]$self.Id), $shellPid, $shellLogon, [NixMountExplorerCheck.Native]::ElevationType($shellPid))
    if ($selfLogon -ne $shellLogon) {
        Stop-Check $ExitEnvironment "this process uses logon session $selfLogon but the shell uses $shellLogon. Drive letters and Shell windows are per logon session; run unelevated as the console user"
    }

    # The letter names the lab view and nothing else, as Explorer will see it.
    Assert-Mapping 'before launch' $ExitEnvironment
    $mappingVerified = $true
    Write-CheckLog 'PASS' ("{0} maps only to {1} in logon session {2}; GetDriveTypeW reports {3}" -f $script:Drive, $ViewDevice, $selfLogon, [NixMountExplorerCheck.Native]::DriveType("$($script:Drive)\"))
    if (-not [IO.Directory]::Exists($script:Target)) { Stop-Check $ExitEnvironment "baseline: $($script:Target) is not a directory on the view" }
    $baseline = New-Object IO.FileInfo $File
    if (-not $baseline.Exists -or $baseline.Length -ne $ExpectedSize) {
        Stop-Check $ExitEnvironment "baseline: $File is missing or not $ExpectedSize bytes through the file API"
    }
    Write-CheckLog 'PASS' "baseline: file API reports $File as $ExpectedSize bytes"

    # Record existing windows so only a new one is treated as ours.
    $script:Shell = New-Object -ComObject Shell.Application
    $before = @(Get-ShellView)
    $hwndsBefore = @{}
    foreach ($view in $before) {
        if ($view.Path -eq $script:Target) {
            Stop-Check $ExitEnvironment ('Explorer window {0} already shows {1}; close it so a new window can be told apart' -f (Format-Window $view.Hwnd), $script:Target)
        }
        $hwndsBefore[$view.Hwnd] = $true
    }
    foreach ($hwnd in [NixMountExplorerCheck.Native]::VisibleTopWindows()) { $script:TopBefore[$hwnd] = $true }
    if ($before.Count -gt 0) {
        Write-CheckLog 'WARN' "$($before.Count) Explorer views in $($hwndsBefore.Count) windows already exist; they are left alone"
    }

    $explorer = Join-Path $env:SystemRoot 'explorer.exe'
    $launcher = Start-Process -FilePath $explorer -ArgumentList $script:Target -PassThru
    Write-CheckLog 'INFO' "started $explorer $($script:Target) as pid $($launcher.Id)"

    # A real File Explorer window navigated to the folder.
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $match = $null
    $merged = $false
    while ($null -eq $match) {
        $views = @(Get-ShellView)
        $there = @($views | Where-Object { $_.Path -eq $script:Target })
        if ($there.Count -gt 1) {
            Stop-Check $ExitFail ('{0} Explorer views show {1}; cannot tell which is ours, none will be closed' -f $there.Count, $script:Target)
        }
        if ($there.Count -eq 1) {
            $match = $there[0]
            $merged = $hwndsBefore.ContainsKey($match.Hwnd)
            break
        }
        if ($clock.Elapsed.TotalSeconds -ge $WindowTimeoutSeconds) {
            foreach ($view in $views) {
                if (-not $hwndsBefore.ContainsKey($view.Hwnd)) {
                    Write-CheckLog 'INFO' ('new Explorer view {0} is at "{1}"' -f (Format-Window $view.Hwnd), $view.Path)
                }
            }
            Write-NewExplorerWindows
            Stop-Check $ExitFail "no Explorer window reached $($script:Target) within $WindowTimeoutSeconds s"
        }
        Start-Sleep -Milliseconds 250
    }
    $hwnd = $match.Hwnd
    $windowPid = [NixMountExplorerCheck.Native]::WindowProcess($hwnd)
    $windowClass = [NixMountExplorerCheck.Native]::WindowClass($hwnd)
    $windowProcess = Get-Process -Id $windowPid
    if ($windowProcess.ProcessName -ne 'explorer' -or $windowClass -notin @('CabinetWClass', 'ExploreWClass')) {
        Stop-Check $ExitFail ('window {0} is class {1} of {2}, not File Explorer' -f (Format-Window $hwnd), $windowClass, $windowProcess.ProcessName)
    }
    if ([NixMountExplorerCheck.Native]::LogonSession($windowPid) -ne $selfLogon) {
        Stop-Check $ExitFail ('window {0} belongs to another logon session' -f (Format-Window $hwnd))
    }
    $tabs = @(Get-ShellView | Where-Object { $_.Hwnd -eq $hwnd }).Count
    $dedicated = -not $merged -and $tabs -eq 1
    if ($dedicated) { $testHwnd = $hwnd }
    Write-CheckLog 'PASS' ('Explorer window {0} pid {1} class {2} title "{3}" at "{4}" after {5} ms' -f (Format-Window $hwnd), $windowPid, $windowClass, [NixMountExplorerCheck.Native]::WindowTitle($hwnd), $match.Path, [int]$clock.Elapsed.TotalMilliseconds)
    if ($match.Path -cne $script:Target) { Write-CheckLog 'WARN' "Explorer reports the folder as $($match.Path), which differs in case" }

    # The window's own view lists large.txt with the expected size and can
    # select it, so the entry is present in the view rather than only parsable.
    $clock.Restart()
    $observed = 'nothing yet'
    $listed = $null
    while ($null -eq $listed) {
        if ($clock.Elapsed.TotalSeconds -ge $ListTimeoutSeconds) {
            Stop-Check $ExitFail "window did not list $File with $ExpectedSize bytes within $ListTimeoutSeconds s; last saw $observed"
        }
        $document = $match.Window.Document
        $here = [string]$document.Folder.Self.Path
        if ($here -ne $script:Target) { Stop-Check $ExitFail "window navigated away to $here" }
        $names = @()
        $found = $null
        foreach ($item in $document.Folder.Items()) {
            $path = [string]$item.Path
            $names += [IO.Path]::GetFileName($path)
            if ($path -ceq $File) { $found = $item }
        }
        if ($null -eq $found) {
            $observed = "$($names.Count) entries without large.txt"
        } else {
            $size = [long]$found.Size
            $propertySize = $found.ExtendedProperty('System.Size')
            $observed = "large.txt folder=$($found.IsFolder) Size=$size System.Size=$propertySize"
            if (-not $found.IsFolder -and $size -eq $ExpectedSize -and $null -ne $propertySize -and [long]$propertySize -eq $ExpectedSize) {
                # SVSI_SELECT | SVSI_DESELECTOTHERS | SVSI_ENSUREVISIBLE | SVSI_FOCUSED
                $document.SelectItem($found, 0x1D)
                $selected = $document.SelectedItems()
                if ($selected.Count -eq 1 -and [string]$selected.Item(0).Path -ceq $File -and [long]$selected.Item(0).Size -eq $ExpectedSize) {
                    $listed = $selected.Item(0)
                } else {
                    $observed += " but selection holds $($selected.Count) items"
                }
            }
        }
        if ($null -eq $listed) { Start-Sleep -Milliseconds 250 }
    }
    $shown = ($names | Select-Object -First 20) -join ', '
    Write-CheckLog 'PASS' "window lists $($names.Count) entries ($shown) and selected large.txt at $ExpectedSize bytes after $([int]$clock.Elapsed.TotalMilliseconds) ms"
    if (-not $dedicated) {
        Stop-Check $ExitFail ('the folder opened as a tab of preexisting window {0}, not a dedicated window; left open' -f (Format-Window $hwnd))
    }
} catch {
    Register-Caught $_
}

# Close only the dedicated window identified above, then confirm the mapping
# was stable throughout.
try {
    if ($testHwnd -ne 0) {
        if ($KeepOpen) {
            Write-CheckLog 'INFO' ('left test window {0} open as requested; close it before the worker detaches' -f (Format-Window $testHwnd))
        } else {
            Close-TestWindow $testHwnd
        }
    }
} catch {
    Register-Caught $_
}
try {
    if ($mappingVerified) {
        Assert-Mapping 'after check' $ExitFail
    }
} catch {
    Register-Caught $_
}

if ($null -ne $script:Shell) {
    try { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($script:Shell) } catch { }
}
if ($watchdogArmed) { [NixMountExplorerCheck.Native]::DisarmWatchdog() }
if ($script:ExitCode -eq 0) {
    Write-CheckLog 'PASS' 'RESULT PASS'
} else {
    Write-CheckLog 'FAIL' ("RESULT FAIL code={0}: {1}" -f $script:ExitCode, $script:Reason)
}
exit $script:ExitCode

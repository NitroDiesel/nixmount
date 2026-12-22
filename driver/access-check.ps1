# Disposable lab only. Run as the unelevated console user, with -Granted when
# the mount was started with -AllowConsoleWrite. Checks what each handle really
# grants, since Windows never asks the driver again once a handle exists.
# With -Elevated only the drive's device is checked, as an administrator.
[CmdletBinding()]
param([ValidatePattern('^[M-Z]$')][string]$Letter = 'Z', [switch]$Granted, [switch]$Elevated)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin -ne $Elevated.IsPresent -or
    (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    !(Test-Path -LiteralPath 'C:\NixMount-Lab\lab-sign.id' -PathType Leaf)) {
    throw 'Requires the disposable Windows lab, elevated only with -Elevated'
}
$drive = "${Letter}:"
if ((New-Object IO.DriveInfo $drive).DriveFormat -ne 'NixMount') { throw 'Wrong lab mapping' }
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

public static class Access {
    [StructLayout(LayoutKind.Sequential)] struct UnicodeString { public ushort Length, Max; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct ObjectAttributes { public int Length; public IntPtr Root, Name; public uint Attributes; public IntPtr Sd, Qos; }
    [DllImport("ntdll.dll")] static extern int NtCreateFile(out IntPtr h, uint access, ref ObjectAttributes oa, IntPtr[] iosb, IntPtr size, uint attributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLen);
    [DllImport("ntdll.dll")] static extern int NtQueryObject(IntPtr h, int c, uint[] b, int l, out int r);
    [DllImport("ntdll.dll")] static extern int NtCreateSection(out IntPtr s, uint access, IntPtr oa, ref long size, uint protect, uint attributes, IntPtr file);
    [DllImport("ntdll.dll")] static extern int NtCreateLowBoxToken(out IntPtr t, IntPtr existing, uint access, IntPtr oa, byte[] sid, int caps, IntPtr capabilities, int handles, IntPtr list);
    [DllImport("ntdll.dll")] public static extern int NtReadFile(IntPtr h, IntPtr e, IntPtr a, IntPtr c, IntPtr[] iosb, byte[] b, int len, ref long at, IntPtr key);
    [DllImport("ntdll.dll")] public static extern int NtClose(IntPtr h);
    [DllImport("ntdll.dll")] public static extern int RtlAdjustPrivilege(int privilege, bool enable, bool thread, out bool before);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr MapViewOfFile(IntPtr s, uint a, uint hi, uint lo, IntPtr n);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool FlushViewOfFile(IntPtr p, IntPtr n);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool UnmapViewOfFile(IntPtr p);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenThreadToken(IntPtr p, uint a, bool self, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool DuplicateTokenEx(IntPtr t, uint a, IntPtr s, int level, int type, out IntPtr n);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool SetTokenInformation(IntPtr t, int c, IntPtr b, int l);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr t, int c, out int b, int l, out int r);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool SetThreadToken(IntPtr thread, IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetKernelObjectSecurity(IntPtr h, int info, byte[] sd, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool SetKernelObjectSecurity(IntPtr h, int info, byte[] sd);
    static void Must(bool ok, string what) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), what); }

    // Token that the next open impersonates: none, "low" or "container".
    static IntPtr Token(string kind) {
        IntPtr own, made;
        Must(OpenProcessToken(GetCurrentProcess(), 0xf01ff, out own), "own token");
        if (kind == "container") {
            var sid = new System.Security.Principal.SecurityIdentifier("S-1-15-2-1-2-3-4-5-6-7");
            var raw = new byte[sid.BinaryLength]; sid.GetBinaryForm(raw, 0);
            int s = NtCreateLowBoxToken(out made, own, 0xf01ff, IntPtr.Zero, raw, 0, IntPtr.Zero, 0, IntPtr.Zero);
            if (s != 0) throw new Exception("container token 0x" + s.ToString("x"));
            NtClose(own); own = made;
        }
        Must(DuplicateTokenEx(own, 0xf01ff, IntPtr.Zero, 2, 2, out made), "duplicate token");
        NtClose(own);
        if (kind == "low") {
            var sid = new System.Security.Principal.SecurityIdentifier("S-1-16-4096");
            var raw = new byte[sid.BinaryLength]; sid.GetBinaryForm(raw, 0);
            IntPtr b = Marshal.AllocHGlobal(64);
            Marshal.WriteIntPtr(b, new IntPtr(b.ToInt64() + 16)); Marshal.WriteInt64(b, 8, 0x20);
            Marshal.Copy(raw, 0, new IntPtr(b.ToInt64() + 16), raw.Length);
            Must(SetTokenInformation(made, 25, b, 16 + raw.Length), "low integrity");
            Marshal.FreeHGlobal(b);
        }
        return made;
    }

    public static int Open(string path, IntPtr root, uint access, uint disposition, string token, out IntPtr h) {
        var text = Marshal.StringToHGlobalUni(path);
        var name = new UnicodeString { Length = (ushort)(path.Length * 2), Max = (ushort)(path.Length * 2 + 2), Buffer = text };
        var at = Marshal.AllocHGlobal(Marshal.SizeOf(name)); Marshal.StructureToPtr(name, at, false);
        var oa = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)), Root = root, Name = at, Attributes = 0x40 };
        IntPtr t = string.IsNullOrEmpty(token) ? IntPtr.Zero : Token(token);
        try {
            if (t != IntPtr.Zero) {
                Must(SetThreadToken(IntPtr.Zero, t), "impersonate");
                // Without the right to impersonate Windows quietly lowers the level.
                IntPtr mine; int level, r;
                bool ok = OpenThreadToken(GetCurrentThread(), 8, true, out mine) && GetTokenInformation(mine, 9, out level, 4, out r) && level == 2;
                if (!ok) { SetThreadToken(IntPtr.Zero, IntPtr.Zero); throw new Exception("impersonation level"); }
            }
            // Synchronous, for backup intent so that directories open as well.
            return NtCreateFile(out h, access | 0x100000, ref oa, new IntPtr[2], IntPtr.Zero, 0x80, 7, disposition, 0x4020, IntPtr.Zero, 0);
        } finally {
            if (t != IntPtr.Zero) { SetThreadToken(IntPtr.Zero, IntPtr.Zero); NtClose(t); }
            Marshal.FreeHGlobal(at); Marshal.FreeHGlobal(text);
        }
    }

    public static uint Rights(IntPtr h) {
        var b = new uint[14]; int r;
        int s = NtQueryObject(h, 0, b, 56, out r);
        if (s != 0) throw new Exception("query object 0x" + s.ToString("x"));
        return b[1];
    }

    public static string Security(IntPtr h) {
        int needed; GetKernelObjectSecurity(h, 4, null, 0, out needed);
        var sd = new byte[needed]; Must(GetKernelObjectSecurity(h, 4, sd, needed, out needed), "read security");
        return new RawSecurityDescriptor(sd, 0).GetSddlForm(AccessControlSections.Access);
    }

    public static bool SetSecurity(IntPtr h, string sddl) {
        var raw = new RawSecurityDescriptor(sddl); var sd = new byte[raw.BinaryLength]; raw.GetBinaryForm(sd, 0);
        return SetKernelObjectSecurity(h, 4, sd);
    }

    // Writes one byte through a mapping of the file. Returns the first status
    // that stopped it, or zero.
    public static int MapWrite(IntPtr file, long size, byte value) {
        IntPtr s; int status = NtCreateSection(out s, 0xf0007, IntPtr.Zero, ref size, 4, 0x8000000, file);
        if (status != 0) return status;
        IntPtr p = MapViewOfFile(s, 2, 0, 0, IntPtr.Zero); NtClose(s);
        Must(p != IntPtr.Zero, "map view");
        Marshal.WriteByte(p, value); FlushViewOfFile(p, IntPtr.Zero); UnmapViewOfFile(p);
        return 0;
    }
}
'@

$HARMLESS = 0x1200a9; $MAX = 0x2000000
$failures = 0
function Result([bool]$ok, [string]$what) {
    if (!$ok) { $script:failures++ }
    "$(if ($ok) { 'PASS' } else { 'FAIL' }) $what"
}
function Hex($value) { '0x{0:x}' -f $value }
# Status and handle of one open. The caller closes the handle.
function Open([string]$path, [long]$access, [string]$as = '', [IntPtr]$root = [IntPtr]::Zero, [int]$disposition = 1) {
    $h = [IntPtr]::Zero
    $s = [Access]::Open($path, $root, [uint32]$access, $disposition, $as, [ref]$h)
    [pscustomobject]@{ Status = $s; Handle = $h; Ok = $s -ge 0; Rights = $(if ($s -ge 0) { [Access]::Rights($h) } else { 0 }) }
}
function Close($open) { if ($open.Ok) { [void][Access]::NtClose($open.Handle) } }
function Refused([string]$what, $open) {
    Result (!$open.Ok) "$what refused: $(if ($open.Ok) { "granted $(Hex $open.Rights)" } else { Hex $open.Status })"
    Close $open
}

if ($Elevated) {
    # Security, take ownership, backup, restore. With them, Windows itself has
    # no reason left to refuse any of the opens below.
    foreach ($privilege in 8, 9, 17, 18) {
        $was = $false
        $s = [Access]::RtlAdjustPrivilege($privilege, $true, $false, [ref]$was)
        if ($s) { throw "privilege $privilege $(Hex $s)" }
    }
}
$device = "\??\$drive"; $file = "\??\$drive\hello.txt"
$plain = Open $device 0x20080
if (!$plain.Ok) { throw "device open $(Hex $plain.Status)" }
$before = [Access]::Security($plain.Handle)
# The same list with one more entry, so that nobody is ever shut out.
$marked = $before + '(A;;RC;;;BG)'

# 1. The device itself: no right to change its security, however it is asked.
foreach ($access in $MAX, 0x40000, 0x80000, 0x1000000, 0x40002, 0x80002, 0x40001, ($MAX -bor 1)) {
    $o = Open $device $access
    if ($o.Ok) { "     SetKernelObjectSecurity on that handle: $([Access]::SetSecurity($o.Handle, $marked))" }
    if ($Elevated) { Result ($o.Status -eq -1073741790) "device open $(Hex $access) is denied by the driver" }
    Refused "device open $(Hex $access)" $o
}
$data = Open $device 0x20001
if ($data.Ok) {
    foreach ($access in 0x40000, 0x80000, $MAX) {
        $o = Open '' $access '' $data.Handle
        if ($o.Ok) { [void][Access]::SetSecurity($o.Handle, $marked) }
        Result (!$o.Ok -or !($o.Rights -band 0x10c0000)) "reopened device $(Hex $access): $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
        Close $o
    }
}
Close $data
Result ([Access]::Security($plain.Handle) -eq $before) 'device security unchanged'
Close $plain
if ($Elevated) {
    if ($failures) { throw "$failures access checks failed" }
    'all elevated access checks passed'
    return
}

# 2. Everything I may do on a file: exactly what this user could ask for.
$root = Open "\??\$drive\" 0x100021
if (!$root.Ok) { throw "root open $(Hex $root.Status)" }
$victim = "wide\file-7"
foreach ($way in @{ n = 'named'; p = "\??\$drive\$victim"; r = [IntPtr]::Zero }, @{ n = 'relative'; p = $victim; r = $root.Handle }) {
    $o = Open $way.p $MAX '' $way.r
    if (!$o.Ok) { Result $false "$($way.n) maximum open $(Hex $o.Status)"; continue }
    $buffer = New-Object byte[] 16; $at = [int64]0
    $read = [Access]::NtReadFile($o.Handle, 0, 0, 0, (New-Object IntPtr[] 2), $buffer, 16, [ref]$at, 0)
    # An empty file answers with its end.
    Result ($read -in 0, -1073741807) "$($way.n) maximum open can read: $(Hex $read)"
    if ($Granted) {
        Result ($o.Rights -eq 0x1301ff) "$($way.n) maximum rights $(Hex $o.Rights)"
    } else {
        Result (!($o.Rights -band -bnot $HARMLESS)) "$($way.n) maximum rights $(Hex $o.Rights)"
        $size = (Get-Item "$drive\$victim").Length
        $s = [Access]::MapWrite($o.Handle, 8192, 0x58)
        Result ($s -ne 0) "$($way.n) mapped write by a reader: $(Hex $s)"
        Result ((Get-Item "$drive\$victim").Length -eq $size) "$($way.n) file size unchanged"
    }
    Close $o
}
# An explicit right on top is all or nothing.
foreach ($as in '', 'low', 'container') {
    $o = Open $file ($MAX -bor 2) $as
    $may = $Granted -and !$as
    Result ($o.Ok -eq $may -and (!$o.Ok -or $o.Rights -band 2)) "maximum plus write $as`: $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
    Close $o
}

# 3. Who may change the volume, by name and relative to an open directory.
$new = { "access-$([guid]::NewGuid().ToString('N'))" }
foreach ($as in '', 'low', 'container') {
    $may = $Granted -and !$as
    foreach ($way in @{ n = 'named'; p = "\??\$drive\"; r = [IntPtr]::Zero }, @{ n = 'relative'; p = ''; r = $root.Handle }) {
        $who = "$(if ($as) { $as } else { 'user' }) $($way.n)"
        foreach ($access in 0x2, 0x4, 0x100, 0x10000, 0x40000) {
            $o = Open "$($way.p)hello.txt" $access $as $way.r
            Result ($o.Ok -eq $may) "$who open $(Hex $access): $(if ($o.Ok) { "granted $(Hex $o.Rights)" } else { Hex $o.Status })"
            Close $o
        }
        Refused "$who take ownership" (Open "$($way.p)hello.txt" 0x80000 $as $way.r)
        $o = Open "$($way.p)$(& $new)" 0x1 $as $way.r 2
        Result ($o.Ok -eq $may) "$who create: $(if ($o.Ok) { 'created' } else { Hex $o.Status })"
        Close $o
        if ($as) {
            $o = Open "$($way.p)hello.txt" $MAX $as $way.r
            Result (!($o.Rights -band -bnot $HARMLESS)) "$who maximum: $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
            Close $o
        }
    }
}
$o = Open $file 0x120089 'low'
Result $o.Ok 'low integrity can still read'
Close $o
Refused 'an app container that only reads' (Open $file 0x120089 'container')

# The same from a real low-integrity process. Its current directory is an open
# handle on the drive, and Windows opens plain names relative to it.
$low = Join-Path $env:TEMP "$(& $new).exe"; $name = & $new
Copy-Item -LiteralPath "$env:windir\System32\cmd.exe" $low
try {
    icacls.exe $low /setintegritylevel Low | Out-Null
    if ($LASTEXITCODE) { throw "icacls $LASTEXITCODE" }
    $length = (Get-Item "$drive\hello.txt").Length
    $start = [Diagnostics.ProcessStartInfo]::new($low, "/d /c whoami /groups & type hello.txt & (echo x>$name) & (echo x>>hello.txt) & del hello.txt")
    $start.WorkingDirectory = "$drive\"; $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($start)
    $text = $process.StandardOutput.ReadToEnd(); $process.WaitForExit()
    Result ($text.Contains('S-1-16-4096')) 'the process has low integrity'
    Result ($text.Contains([IO.File]::ReadAllText("$drive\hello.txt").Trim())) 'low process reads a relative name'
    Result (!(Test-Path -LiteralPath "$drive\$name")) 'low process cannot create a relative name'
    Result ((Get-Item "$drive\hello.txt").Length -eq $length) 'low process cannot append to or delete a relative name'
} finally { Remove-Item -LiteralPath $low }
if ($Granted) {
    $name = & $new
    $o = Open "\??\$drive\$name" 0x12019f '' ([IntPtr]::Zero) 2
    Result ($o.Ok -and [Access]::MapWrite($o.Handle, 8192, 0x58) -eq 0) 'the granted user can write through a mapping'
    Close $o
    Result ([IO.File]::ReadAllBytes("$drive\$name")[0] -eq 0x58) 'and the byte arrives'
    (Get-Item "$drive\$name").IsReadOnly = $true
    $o = Open "\??\$drive\$name" $MAX
    Result ($o.Rights -eq 0x1301f9) "maximum rights on a read-only file: $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
    Close $o
    # Nobody can write to a running program, but everything else still opens.
    $name = "$(& $new).exe"
    Copy-Item -LiteralPath "$env:windir\System32\PING.EXE" "$drive\$name"
    $process = Start-Process "$drive\$name" '-n 60 127.0.0.1' -WindowStyle Hidden -PassThru
    try {
        $o = Open "\??\$drive\$name" $MAX
        Result ($o.Rights -eq 0x1301f9) "maximum rights on a running program: $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
        Close $o
        $o = Open "\??\$drive\$name" ($MAX -bor 2)
        Result ($o.Status -eq -1073741757) "maximum plus write on a running program: $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
        Close $o
        Result (!$process.HasExited) 'the program is still running'
    } finally { $process.Kill(); $process.WaitForExit() }
    $o = Open "\??\$drive\$name" $MAX
    Result ($o.Rights -eq 0x1301ff) "maximum rights after it has ended: $(if ($o.Ok) { Hex $o.Rights } else { Hex $o.Status })"
    Close $o
}
Close $root
if ($failures) { throw "$failures access checks failed" }
'all access checks passed'

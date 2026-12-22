# Disposable lab only. Run as the unelevated interactive console user.
[CmdletBinding()]
param([ValidatePattern('^[M-Z]$')][string]$Letter = 'Z', [switch]$ExpectWritable)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    !(Test-Path -LiteralPath 'C:\NixMount-Lab\lab-sign.id' -PathType Leaf)) {
    throw 'Requires a non-elevated account in the disposable Windows lab'
}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class DesktopTest {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint QueryDosDevice(string name, StringBuilder target, int size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, int share,
        IntPtr security, int disposition, int flags, IntPtr template);
    [DllImport("kernel32.dll")]
    public static extern uint WTSGetActiveConsoleSessionId();

    public static void Guard(string drive) {
        var target = new StringBuilder(1024);
        if (QueryDosDevice(drive, target, target.Capacity) == 0 ||
            target.ToString() != @"\Device\NixMountLabView")
            throw new Exception("Wrong lab mapping");
    }
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool GetKernelObjectSecurity(SafeFileHandle h, int info, byte[] sd, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool SetKernelObjectSecurity(SafeFileHandle h, int info, byte[] sd);
    static SafeFileHandle Open(string path, uint access) {
        var f = CreateFile(path, access, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (f.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), path);
        return f;
    }
    // Owner, group and access list. Reading them takes READ_CONTROL.
    public static string Security(string path) {
        using (var f = Open(path, 0x20000)) {
            int needed;
            GetKernelObjectSecurity(f, 7, null, 0, out needed);
            var sd = new byte[needed];
            if (!GetKernelObjectSecurity(f, 7, sd, needed, out needed)) throw new Win32Exception();
            return new RawSecurityDescriptor(sd, 0).GetSddlForm(AccessControlSections.All);
        }
    }
    // Replaces the access list with one that shuts everybody out.
    public static void ChangeSecurity(string path) {
        var raw = new RawSecurityDescriptor("D:P");
        var sd = new byte[raw.BinaryLength];
        raw.GetBinaryForm(sd, 0);
        using (var f = Open(path, 0x40002))
            if (!SetKernelObjectSecurity(f, 4, sd)) throw new Win32Exception();
    }
    public static void Denied(string path, uint access, int disposition, int flags, int expected = 5) {
        using (var f = CreateFile(path, access, 7, IntPtr.Zero, disposition, flags, IntPtr.Zero)) {
            int error = Marshal.GetLastWin32Error();
            if (!f.IsInvalid) throw new Exception("Unexpected access to " + path);
            if (error != expected) throw new Win32Exception(error, "Expected error " + expected + ", got " + error + ": " + path);
        }
    }
}
'@
if ([Diagnostics.Process]::GetCurrentProcess().SessionId -ne [DesktopTest]::WTSGetActiveConsoleSessionId()) {
    throw 'Not the console user'
}
$drive = "$Letter" + ':'
[DesktopTest]::Guard($drive)
[DesktopTest]::Denied('\\?\GLOBALROOT\Device\NixMountLab', 0xc0000000L, 3, 0)
'Control access denied'
$hello = "$drive\hello.txt"
if (![IO.File]::ReadAllBytes($hello).Length) { throw 'Fixture read failed' }
if (!$ExpectWritable) {
    # Existing data, delete access, attributes, and a read-only CREATE_NEW.
    foreach ($access in 0x40000000, 0x10000, 0x100) {
        [DesktopTest]::Denied($hello, $access, 3, 0)
    }
    [DesktopTest]::Guard($drive)
    [DesktopTest]::Denied("$drive\blocked-$([guid]::NewGuid().ToString('N'))", 0x80000000L, 1, 0)
    try {
        [DesktopTest]::Guard($drive)
        [IO.Directory]::CreateDirectory("$drive\blocked-$([guid]::NewGuid().ToString('N'))") | Out-Null
        throw 'Directory creation unexpectedly succeeded'
    } catch [UnauthorizedAccessException] {}
    'PASS read permitted, modification and creation denied'
    return
}
[DesktopTest]::Guard($drive)
# WRITE_DAC and WRITE_OWNER, alone and with write access. On the device itself
# they would let this user replace the ACL that protects every other handle.
foreach ($access in 0x40002, 0x40000, 0x80000, 0x80002) {
    [DesktopTest]::Denied("\\.\$drive", $access, 3, 0x02000000)
}
foreach ($access in 0x80000, 0x80002) { [DesktopTest]::Denied($hello, $access, 3, 0) }
# ACCESS_SYSTEM_SECURITY also needs a privilege this user does not hold.
foreach ($path in "\\.\$drive", $hello) {
    [DesktopTest]::Denied($path, 0x1000002, 3, 0x02000000)
}
# Applications may ask to change the ACL of a file. Nothing may come of it.
$before = [DesktopTest]::Security("\\.\$drive"), [DesktopTest]::Security($hello)
[DesktopTest]::ChangeSecurity($hello)
$after = [DesktopTest]::Security("\\.\$drive"), [DesktopTest]::Security($hello)
if (!$before[0] -or "$before" -ne "$after") { throw "Security changed from $before to $after" }
'PASS security rights refused on the device, without effect on files'
[DesktopTest]::Guard($drive)
$stream = [IO.File]::Open($hello, 'Open', 'Write', 'ReadWrite')
$stream.Dispose()
'PASS writable file open with control device still protected'

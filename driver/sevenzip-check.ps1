# Guest console only. Exercise the real English 7-Zip File Manager Copy dialog.
[CmdletBinding()]
param([ValidatePattern('^[M-Z]$')][string]$Letter = 'Z')
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\desktop-check.ps1" -Letter $Letter -ExpectWritable
$manager = 'C:\NixMount-Lab\Seven\Files\7-Zip\7zFM.exe'
if (!(Test-Path -LiteralPath $manager -PathType Leaf)) { throw 'Missing guest copy of 7-Zip' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SevenZipTest {
    [DllImport("user32.dll", SetLastError=true)]
    public static extern bool PostMessage(IntPtr hwnd, uint message, int key, int data);
}
'@
function Wait-ForElement($parent, $property, $value, $scope = 'Descendants') {
    $condition = [Windows.Automation.PropertyCondition]::new($property, $value)
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $item = $parent.FindFirst([Windows.Automation.TreeScope]$scope, $condition)
        if ($item) { return $item }
        Start-Sleep -Milliseconds 150
    } while ((Get-Date) -lt $deadline)
    throw "Missing 7-Zip control $value"
}
function Invoke-FileManagerCopy([string]$source, [string]$destination) {
    [DesktopTest]::Guard($drive)
    if ([IO.Directory]::GetFileSystemEntries($destination).Length) { throw 'Destination is not empty' }
    $target = Join-Path $destination $fileName
    # Visible only inside the interactive test guest. No global keystrokes.
    $process = Start-Process -FilePath $manager -ArgumentList ('"' + $source + '"') -PassThru
    try {
        $null = $process.WaitForInputIdle(10000)
        $root = [Windows.Automation.AutomationElement]::RootElement
        $window = Wait-ForElement $root ([Windows.Automation.AutomationElement]::ProcessIdProperty) $process.Id 'Children'
        $file = Wait-ForElement $window ([Windows.Automation.AutomationElement]::NameProperty) $fileName
        $file.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
        $file.SetFocus()
        $list = [Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($file)
        $hwnd = [IntPtr]$list.Current.NativeWindowHandle
        if (!$hwnd.ToInt64() -or $list.Current.ProcessId -ne $process.Id -or
            ![SevenZipTest]::PostMessage($hwnd, 0x100, 0x74, 1)) { throw 'Cannot send F5 to file list' }
        $dialog = Wait-ForElement $window ([Windows.Automation.AutomationElement]::ClassNameProperty) '#32770'
        $edit = Wait-ForElement $dialog ([Windows.Automation.AutomationElement]::ControlTypeProperty) ([Windows.Automation.ControlType]::Edit)
        $value = $edit.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
        $value.SetValue($destination + '\')
        $ok = Wait-ForElement $dialog ([Windows.Automation.AutomationElement]::NameProperty) 'OK'
        [DesktopTest]::Guard($drive)
        if ($dialog.Current.ProcessId -ne $process.Id -or $value.Current.Value -cne ($destination + '\') -or
            [IO.Directory]::GetFileSystemEntries($destination).Length) { throw 'Unexpected Copy dialog or destination' }
        $ok.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
        $until = (Get-Date).AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 250
            if ([IO.File]::Exists($target)) {
                try { $hash = (Get-FileHash -LiteralPath $target).Hash } catch [IO.IOException] { continue }
                if ($hash -eq $expected) { "PASS 7zFM $target $hash"; return }
            }
        } while ((Get-Date) -lt $until)
        throw "7-Zip copy verification failed for $target"
    } finally {
        if (!$process.HasExited) {
            $null = $process.CloseMainWindow()
            if (!$process.WaitForExit(5000)) { Write-Warning "Close guest 7zFM PID $($process.Id) before dismount" }
        }
        $process.Dispose()
    }
}
$name = 'Seven-' + [guid]::NewGuid().ToString('N')
$local = Join-Path ([IO.Path]::GetTempPath()) $name
$remote = "$drive\$name"
$back = "$local\returned"
$fileName = 'Copy-Test.bin'
foreach ($dir in $local,$remote,$back) {
    [DesktopTest]::Guard($drive)
    if (Test-Path -LiteralPath $dir) { throw "Existing path $dir" }
    $null = New-Item -ItemType Directory -Path $dir
}
$bytes = [byte[]]::new(2097159)
[Random]::new(12345).NextBytes($bytes)
$file = [IO.File]::Open("$local\$fileName", 'CreateNew', 'Write')
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
$expected = (Get-FileHash -LiteralPath "$local\$fileName").Hash
Invoke-FileManagerCopy $local $remote
Invoke-FileManagerCopy $remote $back

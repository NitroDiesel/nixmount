# Disposable lab only. Run as the unelevated console user on a writable lab
# letter: command-line tools and the ways applications save a document.
[CmdletBinding()]
param([ValidatePattern('^[M-Z]$')][string]$Letter = 'Z')
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    !(Test-Path -LiteralPath 'C:\NixMount-Lab\lab-sign.id' -PathType Leaf)) { throw 'Requires the disposable Windows lab' }
$drive = "${Letter}:"
if ((New-Object IO.DriveInfo $drive).DriveFormat -ne 'NixMount') { throw 'Wrong lab mapping' }
$id = [guid]::NewGuid().ToString('N')
$there = "$drive\nixmount-apps-$id"
$here = "$env:LOCALAPPDATA\Temp\nixmount-apps-$id"
function Check($what, [bool]$ok) { if (!$ok) { throw "FAIL $what" }; "PASS $what" }
function Tool([string]$exe, [string[]]$arguments, [int[]]$expected = @(0)) {
    $out = & $exe @arguments 2>&1
    if ($LASTEXITCODE -notin $expected) { throw "FAIL $exe $arguments exit ${LASTEXITCODE}: $($out -join ' ')" }
}
# Relative names, sizes and SHA-256 of every file below a directory.
function Manifest([string]$root) {
    Get-ChildItem -LiteralPath $root -Recurse -Force | Sort-Object FullName | ForEach-Object {
        $rel = $_.FullName.Substring($root.Length)
        if ($_.PSIsContainer) { "$rel\" } else { "$rel $($_.Length) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
    }
}
function Same([string]$a, [string]$b) {
    $differences = Compare-Object @(Manifest $a) @(Manifest $b)
    $differences | ForEach-Object { Write-Host "$($_.SideIndicator) $($_.InputObject)" }
    !$differences
}
New-Item -ItemType Directory $here, "$here\src\deep\er", "$here\src\empty", $there | Out-Null
try {
    $random = New-Object Random 7
    foreach ($file in @{ n = 'a.txt'; s = 11 }, @{ n = 'deep\big.bin'; s = 700001 }, @{ n = 'deep\er\zero'; s = 0 },
        @{ n = "deep\Gr$([char]0xfc)n $([char]0x65e5)$([char]0x672c).txt"; s = 70000 }) {
        $bytes = New-Object byte[] $file.s; $random.NextBytes($bytes)
        [IO.File]::WriteAllBytes("$here\src\$($file.n)", $bytes)
    }

    # Command Prompt.
    $script = @"
@echo off
md "$there\cmd\sub" || exit 11
>"$there\cmd\note.txt" (echo first) || exit 12
>>"$there\cmd\note.txt" (echo second) || exit 13
copy /b /y "$here\src\deep\big.bin" "$there\cmd\big.bin" >nul || exit 14
fc /b "$here\src\deep\big.bin" "$there\cmd\big.bin" >nul || exit 15
xcopy /e /i /q "$here\src" "$there\cmd\tree" >nul || exit 16
ren "$there\cmd\note.txt" NOTE.txt || exit 17
move /y "$there\cmd\NOTE.txt" "$there\cmd\sub\moved.txt" >nul || exit 18
if exist "$there\cmd\note.txt" exit 19
findstr /c:second "$there\cmd\sub\moved.txt" >nul || exit 20
attrib +r "$there\cmd\big.bin" || exit 21
del "$there\cmd\big.bin" 2>nul
if not exist "$there\cmd\big.bin" exit 22
attrib -r "$there\cmd\big.bin" || exit 23
del "$there\cmd\big.bin" || exit 24
if exist "$there\cmd\big.bin" exit 25
pushd "$there\cmd\sub" || exit 26
type moved.txt >nul || exit 27
popd
"@
    [IO.File]::WriteAllText("$here\steps.cmd", ($script -replace "`r?`n", "`r`n"), [Text.Encoding]::Default)
    Tool cmd.exe @('/d', '/c', "$here\steps.cmd")
    Check 'Command Prompt tree' (Same "$here\src" "$there\cmd\tree")
    Check 'Command Prompt text' ([IO.File]::ReadAllText("$there\cmd\sub\moved.txt") -eq "first`r`nsecond`r`n")

    # PowerShell.
    Copy-Item -Recurse "$here\src" "$there\ps"
    Rename-Item "$there\ps\a.txt" 'A.TXT'
    Check 'PowerShell copy and case-only rename' ((Get-ChildItem "$there\ps" -Filter a.txt).Name -ceq 'A.TXT' -and
        @(Get-ChildItem "$there\ps").Count -eq 3)
    Rename-Item "$there\ps\A.TXT" 'a.txt'
    Check 'PowerShell tree' (Same "$here\src" "$there\ps")
    'one', 'two' | Set-Content "$there\ps-text.txt"; 'three' | Add-Content "$there\ps-text.txt"
    Move-Item "$there\ps-text.txt" "$there\ps-moved.txt"
    Check 'PowerShell text' ((Get-Content "$there\ps-moved.txt") -join ',' -eq 'one,two,three')
    Remove-Item -Recurse "$there\ps"
    Check 'PowerShell recursive delete' (!(Test-Path "$there\ps"))

    # Robocopy: eight threads, then a mirror that must remove and update.
    Tool robocopy.exe @("$here\src", "$there\robo", '/E', '/MT:8', '/R:0', '/W:0', '/NP') (1)
    Check 'Robocopy tree' (Same "$here\src" "$there\robo")
    Tool robocopy.exe @("$here\src", "$there\robo", '/MIR', '/R:0', '/W:0', '/NP') (0)
    Check 'Robocopy finds nothing left to copy' $true
    Remove-Item "$here\src\a.txt"; [IO.File]::AppendAllText("$here\src\deep\big.bin", 'more')
    Tool robocopy.exe @("$here\src", "$there\robo", '/MIR', '/Z', '/R:0', '/W:0', '/NP') (3)
    Check 'Robocopy mirror' (Same "$here\src" "$there\robo")
    Tool robocopy.exe @("$there\robo", "$here\back", '/E', '/MOVE', '/R:0', '/W:0', '/NP') (1, 3)
    Check 'Robocopy move back' ((Same "$here\src" "$here\back") -and !(Test-Path "$there\robo"))

    # Independent clients: libarchive and Windows Script Host. Windows' tar
    # crashes on the Unicode name on every volume, so it gets a plain tree.
    New-Item -ItemType Directory "$here\plain\one\two" | Out-Null
    Copy-Item "$here\src\deep\big.bin" "$here\plain\one"; Copy-Item "$here\src\deep\er\zero" "$here\plain\one\two"
    Tool tar.exe @('-c', '-f', "$there\tree.tar", '-C', "$here\plain", '.')
    New-Item -ItemType Directory "$there\untar" | Out-Null
    Tool tar.exe @('-x', '-f', "$there\tree.tar", '-C', "$there\untar")
    Check 'tar pack and unpack on the letter' (Same "$here\plain" "$there\untar")
    [IO.File]::WriteAllText("$here\fso.js", @'
var f = new ActiveXObject("Scripting.FileSystemObject"), d = WScript.Arguments(0) + "\\fso";
f.CreateFolder(d);
var t = f.CreateTextFile(d + "\\draft.txt", false); t.WriteLine("saved"); t.Close();
f.GetFile(d + "\\draft.txt").Name = "Final.txt";
f.CopyFile(d + "\\Final.txt", d + "\\copy.txt", false);
f.DeleteFile(d + "\\copy.txt");
var r = f.OpenTextFile(d + "\\final.txt"), s = r.ReadLine(); r.Close();
WScript.Quit(s == "saved" && f.GetFolder(d).Files.Count == 1 ? 0 : 1);
'@)
    Tool cscript.exe @('//nologo', '//e:jscript', "$here\fso.js", $there)
    Check 'Windows Script Host' $true

    # Saving a document: rewrite in place, temporary file plus replace, and
    # a memory-mapped edit.
    $doc = "$there\document.txt"
    [IO.File]::WriteAllText($doc, 'version 1')
    [IO.File]::WriteAllText("$there\~doc.tmp", 'version 2')
    [IO.File]::Replace("$there\~doc.tmp", $doc, "$there\document.bak")
    Check 'File.Replace with a backup' ([IO.File]::ReadAllText($doc) -eq 'version 2' -and
        [IO.File]::ReadAllText("$there\document.bak") -eq 'version 1' -and !(Test-Path "$there\~doc.tmp"))
    [IO.File]::WriteAllText("$there\~doc.tmp", 'version 3')
    [IO.File]::Replace("$there\~doc.tmp", $doc, [NullString]::Value)
    Check 'File.Replace' ([IO.File]::ReadAllText($doc) -eq 'version 3')
    $f = [IO.File]::Open($doc, 'Open', 'ReadWrite', 'Read'); $f.SetLength(0)
    $b = [Text.Encoding]::ASCII.GetBytes('version 4 in place'); $f.Write($b, 0, $b.Length); $f.Flush($true); $f.Dispose()
    Check 'rewrite in place' ([IO.File]::ReadAllText($doc) -eq 'version 4 in place')
    $m = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($doc, 'Open'); $v = $m.CreateViewAccessor()
    $v.Write(8, [byte][char]'5'); $v.Dispose(); $m.Dispose()
    Check 'memory-mapped edit' ([IO.File]::ReadAllText($doc) -eq 'version 5 in place')
    # A program started from the letter, by the shell and with its own folder.
    Copy-Item "$env:SystemRoot\System32\whoami.exe" "$there\tool.exe"
    Check 'program started from the letter' ((& "$there\tool.exe") -eq (whoami.exe))
    Remove-Item "$there\tool.exe"
    Manifest $there
    "tree $there"
} finally { Remove-Item -Recurse -Force -LiteralPath $here -ErrorAction SilentlyContinue }

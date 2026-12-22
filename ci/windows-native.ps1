# Run only on a fresh, elevated CI runner with Client-ProjFS enabled.
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path target/x86_64-pc-windows-msvc/release/nixmount.exe).Path
$tool = (Resolve-Path target/x86_64-pc-windows-msvc/release/nixmount-image.exe).Path
$out = (New-Item -ItemType Directory -Path "target/native-$([Guid]::NewGuid())").FullName
$letter = 'R:'
if (Test-Path 'R:\') { throw 'Drive R is occupied' }
if (Get-Service NixMount -ErrorAction SilentlyContinue) { throw 'NixMount is already installed' }
$driver = "${env:ProgramFiles(x86)}\WinFsp\bin\winfsp-x64.dll"
if (Test-Path $driver) { throw 'Expected a runner without WinFsp' }

function Invoke-NativeMount {
    & $exe @args | Out-Host
    if ($LASTEXITCODE) { throw "Failed to run $args" }
}

function Assert-Refused {
    # Windows PowerShell 5 turns redirected stderr into a terminating error under Stop.
    $ErrorActionPreference = 'Continue'
    & $exe @args 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 1) { throw "Expected a refusal from $args, got $LASTEXITCODE" }
}

if (Test-Path "$env:ProgramFiles\NixMount") { throw 'Existing program directory' }
if (Test-Path "$env:ProgramData\NixMount") { throw 'Existing settings' }
Invoke-NativeMount driver status
try {
    # The Rust cache can bring back this folder from an earlier run. Start empty so
    # the uploaded images are only this run's.
    Remove-Item -LiteralPath 'target/verified-images' -Recurse -Force -ErrorAction SilentlyContinue
    $verified = (New-Item -ItemType Directory -Path 'target/verified-images').FullName
    (Get-FileHash $exe).Hash.ToLowerInvariant() | Set-Content -Encoding ascii -NoNewline "$verified/import.sha256"
    Invoke-NativeMount install
    if (Test-Path $driver) { throw 'Unexpected driver installation' }
    if ((Get-Service NixMount).ServicesDependedOn.Name -contains 'WinFsp.Launcher') { throw 'Unexpected dependency' }
    foreach ($kind in 'ext4-default', 'btrfs-default') {
        $path = "$out\$kind.img"
        $stream = [IO.File]::OpenRead("tests/fixtures/$kind.img.gz")
        $gz = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
        $file = [IO.File]::Create($path)
        try { $gz.CopyTo($file) } finally { $file.Dispose(); $gz.Dispose(); $stream.Dispose() }
        $hash = (Get-FileHash $path).Hash
        Assert-Refused mount $path $letter --rw
        Invoke-NativeMount mount $path $letter
        try {
            if ((Get-ChildItem 'R:\' -Filter '*.txt').Name -notcontains 'hello.txt') { throw 'Enumeration failed' }
            if ((Get-Content 'R:\hello.txt') -ne 'hello from linux') { throw 'Read failed' }
            if (!(Test-Path 'R:\docs' -PathType Container)) { throw 'Missing nested folder' }
            $denied = $false
            try { [IO.File]::WriteAllText('R:\hello.txt', 'denied') } catch { $denied = $true }
            if (!$denied) { throw 'Existing files must be protected' }
            Invoke-NativeMount scrub $letter
        } finally { Invoke-NativeMount unmount $letter }
        if (Test-Path 'R:\') { throw 'Drive letter leaked' }
        if ((Get-FileHash $path).Hash -ne $hash) { throw 'Projection altered source image' }
        $info = & $tool info $path | Out-String
        if ($info -notmatch '[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}') { throw 'Image identity missing' }
        $uuid = $Matches[0]
        Assert-Refused import $path $exe /copy.exe --rw --uuid ffffffff-ffff-ffff-ffff-ffffffffffff
        if ((Get-FileHash $path).Hash -ne $hash) { throw 'Wrong UUID must leave the image unchanged' }
        Invoke-NativeMount import $path $exe /copy.exe --rw --uuid $uuid
        & $tool export $path /copy.exe "$out\$kind.exe"
        if ($LASTEXITCODE -or (Get-FileHash "$out\$kind.exe").Hash -ne (Get-FileHash $exe).Hash) { throw 'Import did not round-trip' }
        & $tool verify $path
        if ($LASTEXITCODE) { throw 'Verification failed' }
        Copy-Item -LiteralPath $path -Destination $verified
    }
    if (Get-ChildItem "$env:ProgramFiles\NixMount" -Filter 'view-*') { throw 'Projection cache left behind' }
} finally { Invoke-NativeMount uninstall }

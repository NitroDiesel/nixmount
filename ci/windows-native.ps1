# Run only on a fresh, elevated CI runner. Before Windows 11 24H2 and Server 2025 it needs
# Client-ProjFS enabled, and tests the read-only views. From there on it tests drives.
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path target/x86_64-pc-windows-msvc/release/nixmount.exe).Path
$tool = (Resolve-Path target/x86_64-pc-windows-msvc/release/nixmount-image.exe).Path
$out = (New-Item -ItemType Directory -Path "target/native-$([Guid]::NewGuid())").FullName
$letter = 'R:'
$drives = [Environment]::OSVersion.Version.Build -ge 26100
if (Test-Path 'R:\') { throw 'Drive R is occupied' }
if (Get-Service NixMount -ErrorAction SilentlyContinue) { throw 'NixMount is already installed' }
function Assert-Independent {
    if (Test-Path "${env:ProgramFiles(x86)}\WinFsp\bin\winfsp-x64.dll") {
        throw 'Native tests require a machine without WinFsp'
    }
    foreach ($name in 'WinFsp', 'WinFsp.Launcher', 'btrfs') {
        if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name") {
            throw "Native tests require a machine without the $name service"
        }
    }
}
Assert-Independent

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
try {
    # The Rust cache can bring back this folder from an earlier run. Start empty so
    # the uploaded images are only this run's.
    Remove-Item -LiteralPath 'target/verified-images' -Recurse -Force -ErrorAction SilentlyContinue
    $verified = (New-Item -ItemType Directory -Path 'target/verified-images').FullName
    (Get-FileHash $exe).Hash.ToLowerInvariant() | Set-Content -Encoding ascii -NoNewline "$verified/import.sha256"
    Invoke-NativeMount install
    Assert-Independent
    if ((Get-Service NixMount).ServicesDependedOn.Name -contains 'WinFsp.Launcher') { throw 'Unexpected dependency' }
    foreach ($kind in 'ext4-default', 'btrfs-default') {
        $path = "$out\$kind.img"
        $stream = [IO.File]::OpenRead("tests/fixtures/$kind.img.gz")
        $gz = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
        $file = [IO.File]::Create($path)
        try { $gz.CopyTo($file) } finally { $file.Dispose(); $gz.Dispose(); $stream.Dispose() }
        $hash = (Get-FileHash $path).Hash
        if (!$drives) { Assert-Refused mount $path $letter --rw }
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
        if ((Get-FileHash $path).Hash -ne $hash) { throw 'A read-only mount altered the image' }
        if ($drives) {
            Invoke-NativeMount mount $path $letter --rw
            try {
                New-Item -ItemType Directory 'R:\new folder' | Out-Null
                Copy-Item -LiteralPath $exe -Destination 'R:\new folder\program.tmp'
                Rename-Item 'R:\new folder\program.tmp' 'program.exe'
                [IO.File]::WriteAllText('R:\new folder\note.txt', 'first')
                [IO.File]::AppendAllText('R:\new folder\note.txt', ' and second')
                [IO.File]::WriteAllText('R:\gone.txt', 'gone')
                Remove-Item 'R:\gone.txt'
                # Windows must sign in to the service and nothing else, and only from this PC.
                $service = (Get-CimInstance Win32_Service -Filter "Name='NixMount'").ProcessId
                $listening = @((Get-NetTCPConnection -State Listen -OwningProcess $service).LocalAddress)
                if ($listening.Count -ne 1 -or $listening[0] -ne '127.0.0.1') { throw "Listening on $listening" }
            } finally { Invoke-NativeMount unmount $letter }
            if (Test-Path 'R:\') { throw 'Drive letter leaked' }
            Invoke-NativeMount mount $path $letter
            try {
                if ((Get-Content 'R:\new folder\note.txt') -ne 'first and second') { throw 'The note is wrong' }
                if ((Get-FileHash 'R:\new folder\program.exe').Hash -ne (Get-FileHash $exe).Hash) { throw 'The copy is wrong' }
                if (Test-Path 'R:\gone.txt') { throw 'A deleted file is back' }
            } finally { Invoke-NativeMount unmount $letter }
            $hash = (Get-FileHash $path).Hash
        }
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
    # Encrypted, made by cryptsetup. The passphrase is piped in, as a script would.
    $path = "$out\luks2-btrfs.img"
    $stream = [IO.File]::OpenRead('tests/fixtures/luks2-btrfs.img.gz')
    $gz = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
    $file = [IO.File]::Create($path)
    try { $gz.CopyTo($file) } finally { $file.Dispose(); $gz.Dispose(); $stream.Dispose() }
    function Invoke-Unlocked([string]$passphrase, [int]$expected) {
        $ErrorActionPreference = 'Continue'
        $passphrase | & $exe @args 2>&1 | Out-Host
        if ($LASTEXITCODE -ne $expected) { throw "Expected $expected from $args, got $LASTEXITCODE" }
    }
    Assert-Refused automount on $path
    if ($drives) {
        Invoke-Unlocked 'not the passphrase' 1 mount $path $letter --rw
        if (Test-Path 'R:\') { throw 'Mounted with a wrong passphrase' }
        Invoke-Unlocked 'nixmount' 0 mount $path $letter --rw
        try {
            if ((Get-Content 'R:\hello.txt') -ne 'hello from linux') { throw 'Reading through encryption failed' }
            [IO.File]::WriteAllText('R:\secret.txt', 'written through LUKS')
            Copy-Item -LiteralPath $exe -Destination 'R:\copy.exe'
        } finally { Invoke-NativeMount unmount $letter }
        $raw = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($path))
        if ($raw.Contains('written through LUKS') -or $raw.Contains('hello from linux')) { throw 'Something reached the image unencrypted' }
        Remove-Variable raw
        Invoke-Unlocked 'nixmount' 0 mount $path $letter
        try {
            if ((Get-Content 'R:\secret.txt') -ne 'written through LUKS') { throw 'The note is wrong' }
            if ((Get-FileHash 'R:\copy.exe').Hash -ne (Get-FileHash $exe).Hash) { throw 'The copy is wrong' }
        } finally { Invoke-NativeMount unmount $letter }
    } else {
        # A view would leave decrypted files on the system disk.
        Invoke-Unlocked 'nixmount' 1 mount $path $letter
    }
    if (Get-ChildItem "$env:ProgramFiles\NixMount" -Filter 'view-*') { throw 'Projection cache left behind' }
    Assert-Independent
} finally { Invoke-NativeMount uninstall }

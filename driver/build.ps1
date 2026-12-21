# Build only. Never registers, loads, signs or installs a driver.
param([switch]$Lab)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'target\driver'
$null = New-Item -ItemType Directory -Force -Path $out
$wdk = '10.0.26100.6584'
$hash = 'C393D03DFB640B5C92F546B32F6770EF68CD3AAF691956E7D66D8E2C28A1B55E'
$package = Join-Path $out 'wdk.nupkg'
if (!(Test-Path -LiteralPath $package)) {
    $uri = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/$wdk/microsoft.windows.wdk.x64.$wdk.nupkg"
    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile "$package.partial"
    if ((Get-FileHash "$package.partial").Hash -ne $hash) { throw 'Unexpected WDK package' }
    Move-Item -LiteralPath "$package.partial" -Destination $package
}
if ((Get-FileHash $package).Hash -ne $hash) { throw 'WDK package failed verification' }
$libs = @('ntoskrnl.lib', 'hal.lib', 'wdmsec.lib', 'bufferoverflowfastfailk.lib')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($package)
try {
    foreach ($lib in $libs) {
        $entry = $archive.GetEntry("c/Lib/10.0.26100.0/km/x64/$lib")
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $out $lib), $true)
    }
} finally { $archive.Dispose() }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$ld = & $vswhere -latest -products '*' -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\link.exe' | Select-Object -First 1
if (!$ld) { throw 'Install the x64 MSVC build tools' }
$triple = 'x86_64-pc-windows-msvc'
$manifest = Join-Path $PSScriptRoot Cargo.toml
$features = @()
$binary = 'NixMount.sys'
$headers = 'headers.txt'
if ($Lab) {
    $features = @('--features', 'lab')
    $binary = 'NixMountLab.sys'
    $headers = 'lab-headers.txt'
}
$old = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
try {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C control-flow-guard=yes -C no-redzone=yes'
    cargo build --manifest-path $manifest --release --locked --target $triple --target-dir $out @features
    if ($LASTEXITCODE) { throw 'Kernel build failed' }
} finally { $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $old }

$sys = Join-Path $out $binary
$imports = $libs | ForEach-Object { Join-Path $out $_ }
& $ld /nologo /driver /subsystem:native,10.00 /entry:GsDriverEntry /machine:x64 /nodefaultlib /integritycheck /guard:cf /dynamicbase /nxcompat /opt:ref /opt:icf /release /incremental:no "/out:$sys" "$out\$triple\release\nixmount_driver.lib" @imports
if ($LASTEXITCODE) { throw 'Driver link failed' }
$dumpbin = Join-Path (Split-Path -Parent $ld) dumpbin.exe
$report = & $dumpbin /headers /imports $sys
if ($LASTEXITCODE) { throw 'Driver inspection failed' }
$report | Set-Content -Encoding ASCII (Join-Path $out $headers)
if (!($report -match 'subsystem \(Native\)') -or !($report -match 'ntoskrnl.exe') -or ($report -match '^\s+.*\.dll\s*$')) {
    throw 'Unexpected driver subsystem or imported libraries'
}
# Ensure the lab build cannot accidentally replace the normal control device.
$contents = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($sys))
$normal = $contents.Contains('\Device\NixMountControl')
$test = $contents.Contains("\Device\NixMountLab`0")
$view = $contents.Contains("\Device\NixMountLabView`0")
if ($normal -eq $test -or $test -ne $Lab.IsPresent -or $view -ne $Lab.IsPresent) {
    throw 'Wrong driver variant'
}
Write-Output "Built unsigned development driver $sys"

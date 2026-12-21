# Opt-in Windows storage exercise. Only newly created files, no raw device I/O.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Guid]$VolumeGuid,
    [Parameter(Mandatory)][string]$DiskUniqueId,
    [ValidateSet('smoke','full')][string]$Scale = 'smoke',
    [ValidateSet('btrfs','ext4','both')][string]$Filesystem = 'both',
    [string]$Mke2fs,
    [string]$SampleDirectory,
    [switch]$TestVirtualPartitions
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$volumePath = '\\?\Volume{' + $VolumeGuid.ToString() + '}\'
$required = if ($Scale -eq 'full') { 64GB } else { 2GB }

function Assert-ScratchTarget {
    $volumes = @(Get-Volume | Where-Object { $_.Path -eq $volumePath })
    if ($volumes.Count -ne 1) { throw 'Expected exactly one matching volume' }
    $v = $volumes[0]
    $parts = @(Get-Partition -Volume $v)
    if ($parts.Count -ne 1) { throw 'Expected a single partition' }
    $d = Get-Disk -Number $parts[0].DiskNumber
    if ($d.BusType -ne 'USB' -or $d.IsBoot -or $d.IsSystem -or $d.IsOffline -or
        $d.IsReadOnly -or $d.UniqueId -ne $DiskUniqueId -or $d.HealthStatus -ne 'Healthy' -or
        $v.HealthStatus -ne 'Healthy' -or $v.FileSystem -ne 'NTFS' -or $v.SizeRemaining -lt $required) {
        throw 'Unexpected disk, volume, health state or free space'
    }
    Write-Host "Target $($d.FriendlyName) $($v.FileSystemLabel) $volumePath"
}

$oldDir = $env:NIXMOUNT_SCRATCH_DIR
$oldScale = $env:NIXMOUNT_SCALE
$oldTemplate = $env:NIXMOUNT_EXT4_TEMPLATE
$oldSample = $env:NIXMOUNT_SAMPLE_DIR
$oldConfig = $env:MKE2FS_CONFIG
Push-Location -LiteralPath $root
try {
    $env:NIXMOUNT_SCRATCH_DIR = $volumePath
    $env:NIXMOUNT_SCALE = $Scale
    $env:NIXMOUNT_SAMPLE_DIR = $null
    if ($SampleDirectory) {
        if ($Scale -ne 'smoke') { throw 'Samples are only supported with smoke tests' }
        $samples = Get-Item -LiteralPath $SampleDirectory
        if (!$samples.PSIsContainer) { throw 'Expected a sample directory' }
        $env:NIXMOUNT_SAMPLE_DIR = $samples.FullName
    }
    if ($TestVirtualPartitions) {
        Assert-ScratchTarget
        cargo test --locked -p nixmount -- --ignored --exact disk::vhd::partitions --nocapture
        if ($LASTEXITCODE) { throw 'Virtual partition test failed' }
    }
    if ($Filesystem -ne 'btrfs') {
        if (!$Mke2fs) { throw 'Supply the full path to Android SDK platform-tools mke2fs.exe' }
        $mk = Get-Item -LiteralPath $Mke2fs
        $env:MKE2FS_CONFIG = (Get-Item -LiteralPath (Join-Path $mk.DirectoryName 'mke2fs.conf')).FullName
        $work = New-Item -ItemType Directory -Path "target/large-$([Guid]::NewGuid())"
        $env:NIXMOUNT_EXT4_TEMPLATE = Join-Path $work.FullName 'ext4.sparse'
        $blocks = if ($Scale -eq 'full') { 15204352 } else { 262144 }
        & $mk.FullName -q -t ext4 -b 4096 -I 256 -O 'metadata_csum,64bit,extent,flex_bg' -E 'android_sparse,lazy_itable_init=1,lazy_journal_init=1' $env:NIXMOUNT_EXT4_TEMPLATE $blocks
        if ($LASTEXITCODE) { throw 'Failed to create the sparse ext4 template' }
    }
    if ($Filesystem -ne 'ext4') {
        Assert-ScratchTarget
        cargo test --locked --release -p btrfs --lib -- --ignored --exact large_io::large_file --nocapture
        if ($LASTEXITCODE) { throw 'Btrfs large-file test failed' }
    }
    if ($Filesystem -ne 'btrfs') {
        Assert-ScratchTarget
        cargo test --locked --release -p ext4 --test large_io -- --ignored --exact large_file --nocapture
        if ($LASTEXITCODE) { throw 'ext4 large-file test failed' }
    }
} finally {
    Pop-Location
    $env:NIXMOUNT_SCRATCH_DIR = $oldDir
    $env:NIXMOUNT_SCALE = $oldScale
    $env:NIXMOUNT_EXT4_TEMPLATE = $oldTemplate
    $env:NIXMOUNT_SAMPLE_DIR = $oldSample
    $env:MKE2FS_CONFIG = $oldConfig
}

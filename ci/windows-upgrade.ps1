# Read-only service upgrade or reinstall on a fresh CI VM with ProjFS enabled.
param([string]$Old, [string]$New, [string]$Out)
if (Get-Service NixMount -ErrorAction SilentlyContinue) { throw 'NixMount already installed' }
if (Test-Path 'J:\') { throw 'Drive J is occupied' }
if (Test-Path "$env:ProgramFiles\NixMount") { throw 'Existing program directory' }
if (Test-Path "$env:ProgramData\NixMount") { throw 'Existing settings' }
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NixMount'
# Up to 0.2.1 settings lived in ProgramData; since then, beside the program.
$oldSettings = "$env:ProgramData\NixMount\config.json"
$settings = "$env:ProgramFiles\NixMount\settings\config.json"

# The program is a GUI executable: PowerShell only waits for it when its output is piped.
function Run($exe) {
    $ErrorActionPreference = 'Continue'
    & $exe @args 2>&1 | Out-Host
    if ($LASTEXITCODE) { throw "$exe $args failed with $LASTEXITCODE" }
}

function Wait-For($condition) {
    for ($i = 0; $i -lt 30; $i++) {
        if (& $condition) { return $true }
        Start-Sleep -Seconds 1
    }
    $false
}

$failed = 0
function Check($what, $ok) {
    if ($ok) { "ok: $what" } else { $script:failed++; "FAILED: $what" }
}

$src = [IO.File]::OpenRead('tests/fixtures/ext4-1k-nocsum.img.gz')
$gz = New-Object IO.Compression.GZipStream($src, [IO.Compression.CompressionMode]::Decompress)
$image = "$Out\upgrade.img"
$dst = [IO.File]::Create($image)
$gz.CopyTo($dst)
$dst.Close(); $gz.Close(); $src.Close()
# An image only mounts automatically if nobody but administrators can change it, and what a new
# file allows depends on the runner's disk.
icacls $image /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Host
icacls $image /setowner '*S-1-5-32-544' | Out-Host
if ($LASTEXITCODE) { throw 'The permissions of the image could not be set' }

try {
    Run $Old install
    "upgrading from " + (Get-ItemProperty $arp).DisplayVersion + " to $version"
    $sourceHash = (Get-FileHash $image).Hash
    Run $Old mount $image 'J:'
    Run $Old automount on $image 'J:'
    Check 'the initial install serves the image' (Wait-For { Test-Path 'J:\hello.txt' })
    $hello = Get-Content 'J:\hello.txt' -Raw
    $before = Get-Content (@($settings, $oldSettings) | Where-Object { Test-Path $_ } | Select-Object -First 1) -Raw

    Run $New install
    Check "the installed version is now $version" ((Get-ItemProperty $arp).DisplayVersion -eq $version)
    Check "the program file says it is $version" ((Get-Item $New).VersionInfo.ProductVersion -eq $version)
    Check 'settings came through unchanged' ($before -eq (Get-Content $settings -Raw))
    Check 'nothing is left where older versions kept settings' (-not (Test-Path (Split-Path $oldSettings)))
    Check 'the service is running' ((Get-Service NixMount).Status -eq 'Running')
    Check 'the installed program is the new one' ((Get-FileHash "$env:ProgramFiles\NixMount\nixmount.exe").Hash -eq (Get-FileHash $New).Hash)
    Check 'the remembered volume came back by itself' (Wait-For { Test-Path 'J:\hello.txt' })
    Check 'file reads match after upgrade' ((Get-Content 'J:\hello.txt' -Raw) -eq $hello)
    Run $New unmount 'J:'
    Run $New automount off $image
    Check 'reinstallation left the image unchanged' ((Get-FileHash $image).Hash -eq $sourceHash)
} finally {
    $ErrorActionPreference = 'Continue'
    & $New uninstall 2>&1 | Out-Host
}
Check 'uninstall removed the program' (-not (Test-Path "$env:ProgramFiles\NixMount"))
if ($failed) { throw "$failed checks failed" }

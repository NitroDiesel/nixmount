# Disposable Hyper-V guest only. This controller neither installs nor signs a
# driver. Each task serves one new image generation, at most once per generation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Start','NextBoot','Serve','Dismount')][string]$Action,
    [Parameter(Mandatory)][ValidateSet('ext4','btrfs')][string]$Kind,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$Id,
    [Parameter(Mandatory)][uint32]$Generation,
    [ValidatePattern('^[M-Z]$')][string]$Letter = 'Z',
    [string]$ClientHash, [string]$DriverHash,
    [switch]$AllowConsoleWrite
)
$ErrorActionPreference = 'Stop'
if ($AllowConsoleWrite -and $Action -notin 'Start','Serve') {
    throw 'Console writes require an explicit live Start and cannot be scheduled for boot'
}
$root = 'C:\NixMount-Lab'
$scriptPath = "$root\session-lab.ps1"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($PSCommandPath -ne $scriptPath -or
    !([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    @(Get-Disk).Count -ne 1 -or (Get-Disk).FriendlyName -ne 'Msft Virtual Disk' -or
    (Confirm-SecureBootUEFI) -or !(Test-Path -LiteralPath "$root\lab-sign.id" -PathType Leaf)) {
    throw 'Requires an elevated offline kernel-lab guest'
}
$service = Get-ItemProperty -LiteralPath HKLM:\SYSTEM\CurrentControlSet\Services\NixMountLab
if ($service.ImagePath -ne "\??\$root\NixMountLab.sys" -or $service.Start -ne 3 -or $service.Type -ne 1) {
    throw 'Unexpected test driver path or startup configuration'
}
Set-Location -LiteralPath $root
# Only administrators and SYSTEM may own or modify privileged task inputs.
foreach ($path in $root, $scriptPath, "$root\driver_lab.exe", "$root\NixMountLab.sys", "$root\lab-sign.id") {
    $acl = Get-Acl -LiteralPath $path
    $trusted = @('S-1-5-18','S-1-5-32-544')
    if (((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
        $acl.Sddl -notmatch 'D:' -or $acl.Sddl -match 'NO_ACCESS_CONTROL') { throw "Unsafe owner or path $path" }
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        # Generic all/write, change owner/ACL, delete, add files, append, change EA or attributes.
        if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and
            ([int64]$ace.FileSystemRights -band 0x500d0156)) { throw "Unsafe write permissions on $path" }
    }
}
$Kind = $Kind.ToLowerInvariant()
$Letter = $Letter.ToUpperInvariant()
if ($Id -cnotmatch '\A[a-f0-9]{32}\z' -or $Letter -cnotmatch '\A[M-Z]\z') { throw 'Invalid mount profile' }
$name = "mount-$Id-$Kind-$Letter-$Generation"
$client = "$root\driver_lab.exe"
$sys = "$root\NixMountLab.sys"
$exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $scriptPath -Action Serve -Kind $Kind -Letter $Letter -Id $Id -Generation $Generation"
if ($Action -eq 'Dismount') {
    $task = Get-ScheduledTask -TaskName $name -TaskPath '\'
    if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $exe -or
        !$task.Actions[0].Arguments.StartsWith("$arguments -ClientHash ") -or !(Test-Path "$name.ready")) {
        throw 'No matching lab task ready'
    }
    if (!(Test-Path "$name.eject")) { [IO.File]::Open("$root\$name.eject",[IO.FileMode]::CreateNew).Dispose() }
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-ScheduledTask -TaskName $name -TaskPath '\').State -eq 'Running') {
        if ((Get-Date) -gt $deadline) { throw 'Still mounted or draining. Close all handles and retry Dismount.' }
        Start-Sleep -Milliseconds 250
    }
    if ((Get-ScheduledTaskInfo -TaskName $name -TaskPath '\').LastTaskResult -ne 0 -or !(Test-Path "$name.clean")) {
        throw "No clean dismount. Inspect $name.log"
    }
    $digest = [BitConverter]::ToString([IO.File]::ReadAllBytes("$root\$name.clean")).Replace('-','')
    if ($digest -ne (Get-FileHash "$name.img").Hash) { throw 'Final image digest mismatch' }
    Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
    "Dismounted $name and verified $digest"
    return
}
if (Test-Path "$name.img") { throw 'Generation already exists' }
if ($Action -eq 'Serve') {
    if (!$identity.IsSystem -or (Get-FileHash $client).Hash -ne $ClientHash -or
        (Get-FileHash $sys).Hash -ne $DriverHash) { throw 'Run identity or lab binaries changed' }
    if ((Get-Service NixMountLab).Status -eq 'Stopped') { Start-Service NixMountLab }
    $options = @()
    if ($AllowConsoleWrite) { $options += '--console-write' }
    & $client --lab-session $Kind $Letter $Id $Generation @options *> "$root\$name.log"
    exit $LASTEXITCODE
}
if ($Generation -gt 0 -and !(Test-Path "mount-$Id-$Kind-$Letter-$($Generation-1).clean")) {
    throw 'A clean predecessor is required'
}
$arguments += " -ClientHash $((Get-FileHash $client).Hash) -DriverHash $((Get-FileHash $sys).Hash)"
if ($AllowConsoleWrite) { $arguments += ' -AllowConsoleWrite' }
$parameters = @{
    TaskName = $name
    TaskPath = '\'
    Action = New-ScheduledTaskAction -Execute $exe -Argument $arguments
    Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
}
if ($Action -eq 'NextBoot') { $parameters.Trigger = New-ScheduledTaskTrigger -AtStartup }
Register-ScheduledTask @parameters | Out-Null
if ($Action -eq 'Start') { Start-ScheduledTask -TaskName $name -TaskPath '\' }
"Registered $name for $Action. Wait for $root\$name.ready before access."

<#
.SYNOPSIS
    Installs or reconfigures SignDrop Guard on a LAB machine. Not for production.

.DESCRIPTION
    Uses the test-signed build from the "SignDrop Guard" workflow's
    sdguard-lab-x64 artifact (sdguard.sys and sdguard-lab.cer beside this
    script). Test signing must already be on, which needs Secure Boot off:

        bcdedit /set testsigning on      (then restart)

    Test signing lets any test-signed driver load, which weakens the machine.
    Use a VM or a lab box, and turn it off when you're done:

        bcdedit /set testsigning off

    Run it again with another -Mode to change the mode; it reloads the filter.

.PARAMETER Mode
    audit (default): log what would be blocked, block nothing.
    ink:  block the ink-folder rule (the public SignDrop chain), audit the rest.
    all:  block both rules.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('audit', 'ink', 'all')]
    [string]$Mode = 'audit'
)

$ErrorActionPreference = 'Stop'
$name = 'sdguard'
$instance = 'sdguard Instance'
$altitude = '385300'
$modeValue = @{ audit = 0; ink = 1; all = 2 }[$Mode]

$sys = Join-Path $PSScriptRoot 'sdguard.sys'
$cer = Join-Path $PSScriptRoot 'sdguard-lab.cer'
foreach ($file in $sys, $cer) {
    if (-not (Test-Path -LiteralPath $file)) {
        throw "Missing $file. Download the sdguard-lab-x64 artifact from the 'SignDrop Guard' workflow and run this from its folder."
    }
}

$boot = (bcdedit /enum '{current}') -join "`n"
if ($boot -notmatch '(?im)^testsigning\s+yes') {
    throw "Test signing is off. Turn Secure Boot off, run 'bcdedit /set testsigning on', restart, and run this again."
}

# Trust the lab certificate on this machine only.
Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null

# Unload a running copy before replacing the file.
& fltmc.exe unload $name 2>$null | Out-Null

$drivers = Join-Path ([Environment]::GetFolderPath('System')) 'drivers'
Copy-Item -LiteralPath $sys -Destination (Join-Path $drivers "$name.sys") -Force

$service = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
if (-not (Test-Path $service)) {
    & sc.exe create $name type= filesys start= demand error= normal `
        binPath= "\SystemRoot\System32\drivers\$name.sys" `
        group= "FSFilter Activity Monitor" depend= FltMgr DisplayName= "SignDrop Guard" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed with $LASTEXITCODE" }
}

function Set-Key([string]$Path) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path | Out-Null }
}

New-ItemProperty -Path $service -Name SupportedFeatures -PropertyType DWord -Value 3 -Force | Out-Null
Set-Key "$service\Parameters"
New-ItemProperty -Path "$service\Parameters" -Name Mode -PropertyType DWord -Value $modeValue -Force | Out-Null

# Filter Manager reads Parameters\Instances on Windows 11 24H2 and later, and
# Instances before that. Both are written.
foreach ($instances in "$service\Instances", "$service\Parameters\Instances") {
    Set-Key $instances
    Set-Key "$instances\$instance"
    New-ItemProperty -Path $instances -Name DefaultInstance -Value $instance -Force | Out-Null
    New-ItemProperty -Path "$instances\$instance" -Name Altitude -Value $altitude -Force | Out-Null
    New-ItemProperty -Path "$instances\$instance" -Name Flags -PropertyType DWord -Value 0 -Force | Out-Null
}

# The System event log source, so Event Viewer and ITriage can read its events.
$log = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\$name"
Set-Key $log
New-ItemProperty -Path $log -Name EventMessageFile -PropertyType ExpandString `
    -Value "%SystemRoot%\System32\IoLogMsg.dll;%SystemRoot%\System32\drivers\$name.sys" -Force | Out-Null
New-ItemProperty -Path $log -Name TypesSupported -PropertyType DWord -Value 7 -Force | Out-Null

& fltmc.exe load $name
if ($LASTEXITCODE -ne 0) { throw "fltmc load failed with $LASTEXITCODE. Check that test signing is on and the certificate imported." }

& fltmc.exe filters | Select-String -SimpleMatch $name
Write-Host "SignDrop Guard is loaded in $Mode mode. Its events: Event Viewer > Windows Logs > System, source sdguard (IDs 100-103)."

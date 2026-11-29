<#
.SYNOPSIS
    Removes SignDrop Guard from a lab machine.

.DESCRIPTION
    Unloads the filter, deletes its service, event log source and driver
    file. The lab certificate stays in the machine's Root and
    TrustedPublisher stores: remove "SignDrop Guard lab test" with
    certlm.msc when you're done, and turn test signing off:

        bcdedit /set testsigning off
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param()

$name = 'sdguard'
& fltmc.exe unload $name 2>$null | Out-Null
& sc.exe delete $name | Out-Null
Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\$name" -Recurse -ErrorAction SilentlyContinue
$sys = Join-Path (Join-Path ([Environment]::GetFolderPath('System')) 'drivers') "$name.sys"
Remove-Item -LiteralPath $sys -ErrorAction SilentlyContinue
Write-Host "SignDrop Guard removed. If 'sc delete' said the service is marked for deletion, restart to finish."

<#
.SYNOPSIS
    Tauri's sign command for SignPath releases.

.DESCRIPTION
    The Release workflow has SignPath sign itriage.exe first, then builds the
    installers with this as Tauri's bundle.windows.signCommand. Tauri calls it
    for each file it would sign (-Path is its "%1"):

      * itriage.exe gets the copy SignPath signed, so both installers carry it;
      * anything else is left alone: the installers are signed by SignPath in
        the next request, and the NSIS uninstaller stays unsigned.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Signed,
    [Parameter(Mandatory)] [string]$Path
)

$ErrorActionPreference = 'Stop'
if ((Split-Path -Leaf $Path) -ieq 'itriage.exe') {
    Copy-Item -LiteralPath $Signed -Destination $Path -Force
    Write-Host "use-signed-app: $Path is now the SignPath-signed itriage.exe"
} else {
    Write-Host "use-signed-app: leaving $Path for the installer signing request"
}

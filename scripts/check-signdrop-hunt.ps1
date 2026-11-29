<#
.SYNOPSIS
    Checks a SignDrop hunt (sec.signdrop-hunt) result in a JSON report.
    Used by .github/workflows/signdrop-detections.yml.

.PARAMETER Report
    The report from `triage sec.signdrop-hunt --json`.
.PARAMETER Critical
    Finding labels that must be there, as critical.
.PARAMETER Absent
    Finding labels that must not be there.
.PARAMETER NoCritical
    Fail on any critical finding (the run before anything is planted).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Report,
    [string[]]$Critical = @(),
    [string[]]$Absent = @(),
    [switch]$NoCritical
)

$ErrorActionPreference = 'Stop'
$result = (Get-Content -LiteralPath $Report -Raw | ConvertFrom-Json).results |
    Where-Object module_id -eq 'sec.signdrop-hunt'
if (-not $result) { throw "$Report has no sec.signdrop-hunt result." }
if ($result.error) { throw "SignDrop hunt didn't run: $($result.error)" }

"SignDrop hunt: $($result.summary)"
foreach ($f in $result.findings) { "  [$($f.severity)] $($f.label): $($f.value)" }

$problems = @()
foreach ($label in $Critical) {
    if (-not ($result.findings | Where-Object { $_.label -eq $label -and $_.severity -eq 'critical' })) {
        $problems += "expected a critical '$label'"
    }
}
foreach ($label in $Absent) {
    if ($result.findings | Where-Object label -eq $label) { $problems += "didn't expect '$label'" }
}
if ($NoCritical) {
    foreach ($f in $result.findings | Where-Object severity -eq 'critical') { $problems += "unexpected critical '$($f.label)'" }
}
if ($problems) {
    $problems | ForEach-Object { Write-Host "::error::SignDrop hunt: $_" }
    throw "$($problems.Count) check(s) failed."
}
"All checks passed."

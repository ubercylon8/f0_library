<#
.SYNOPSIS
    Defense guidance for the sample test af6b2c67-2b9d-42c0-bbee-2a40c03bfb08 (T1074.001).

.DESCRIPTION
    Reports, and with -Apply turns on, file-system auditing (success and
    failure), so file staging such as the sample's shows up in the Security
    event log. -Undo turns it off again. Without a switch the script only
    reports.

    An example of the defense file each test carries.

.PARAMETER Apply
    Turn on file-system auditing.

.PARAMETER Undo
    Turn file-system auditing off.
#>
param(
    [switch]$Apply,
    [switch]$Undo
)

# Run with -ExecutionPolicy Bypass for this process only.
if ((Get-ExecutionPolicy -Scope Process) -ne 'Bypass') {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    Write-Error 'Run this script as Administrator.'
    exit 1
}

# The subcategory GUID avoids the localized name "File System".
$fileSystem = '{0CCE921D-69AE-11D9-BED3-505054503030}'

if ($Apply -and $Undo) {
    Write-Error 'Use -Apply or -Undo, not both.'
    exit 1
}
if ($Apply) {
    auditpol /set /subcategory:$fileSystem /success:enable /failure:enable | Out-Null
    Write-Output 'File-system auditing turned on.'
} elseif ($Undo) {
    auditpol /set /subcategory:$fileSystem /success:disable /failure:disable | Out-Null
    Write-Output 'File-system auditing turned off.'
}
auditpol /get /subcategory:$fileSystem

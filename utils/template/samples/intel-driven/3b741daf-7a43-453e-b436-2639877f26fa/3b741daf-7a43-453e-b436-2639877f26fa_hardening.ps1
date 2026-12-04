<#
.SYNOPSIS
    Defense guidance for the sample test 3b741daf-7a43-453e-b436-2639877f26fa (T1082, T1083).

.DESCRIPTION
    Discovery techniques are hard to prevent; the defense is visibility.
    Reports, and with -Apply turns on, process-creation auditing with the
    command line, so discovery tools started by an implant are recorded
    (Security event 4688). -Undo turns both off again. Without a switch the
    script only reports.

    An example of the defense file each test carries.

.PARAMETER Apply
    Turn on process-creation auditing and command-line capture.

.PARAMETER Undo
    Turn them off.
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

# The subcategory GUID avoids the localized name "Process Creation".
$processCreation = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$cmdLineKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'

if ($Apply -and $Undo) {
    Write-Error 'Use -Apply or -Undo, not both.'
    exit 1
}
if ($Apply) {
    auditpol /set /subcategory:$processCreation /success:enable | Out-Null
    New-Item -Path $cmdLineKey -Force | Out-Null
    Set-ItemProperty -Path $cmdLineKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
    Write-Output 'Process-creation auditing with command line turned on.'
} elseif ($Undo) {
    auditpol /set /subcategory:$processCreation /success:disable | Out-Null
    Remove-ItemProperty -Path $cmdLineKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
    Write-Output 'Process-creation auditing with command line turned off.'
}
auditpol /get /subcategory:$processCreation
Get-ItemProperty -Path $cmdLineKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue

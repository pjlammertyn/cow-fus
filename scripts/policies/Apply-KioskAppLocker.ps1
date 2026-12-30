<#
.SYNOPSIS
    Applies or reverts the cow-fus kiosk AppLocker policy locally.

.DESCRIPTION
    Backs up any existing local AppLocker policy to -BackupPath (default:
    C:\ProgramData\cow-fus\applocker-backup.xml) on first apply, then merges
    the cow-fus policy by default (-Merge). Pass -ReplaceExistingPolicy to
    overwrite existing local rules instead.

    -Mode Revert restores the saved backup from -BackupPath. If no backup
    exists, it refuses to clear all local AppLocker rules globally unless
    -ForceClearAllLocalAppLocker is explicitly specified.

.PARAMETER Mode
    AuditOnly (default), Enforce, or Revert.

.PARAMETER PolicyPath
    Path to the AppLocker XML template (default: applocker-kiosk.xml next to this script).

.PARAMETER BackupPath
    Path used to save and restore the pre-existing local AppLocker policy XML.

.PARAMETER ReplaceExistingPolicy
    Replace the existing local AppLocker policy instead of merging (-Merge).

.PARAMETER ForceClearAllLocalAppLocker
    Allow -Mode Revert to clear the entire local AppLocker policy if no backup file exists.

.EXAMPLE
    .\scripts\policies\Apply-KioskAppLocker.ps1 -Mode AuditOnly

.EXAMPLE
    .\scripts\policies\Apply-KioskAppLocker.ps1 -Mode Enforce
#>
[CmdletBinding()]
param(
    [ValidateSet("AuditOnly", "Enforce", "Revert")]
    [string]$Mode = "AuditOnly",

    [string]$PolicyPath = "",

    [string]$BackupPath = "C:\ProgramData\cow-fus\applocker-backup.xml",

    [switch]$ReplaceExistingPolicy,

    [switch]$ForceClearAllLocalAppLocker
)

$ErrorActionPreference = "Stop"

if ($Mode -eq "Revert") {
    if (Test-Path $BackupPath) {
        Set-AppLockerPolicy -XmlPolicy $BackupPath
        Remove-Item -Path $BackupPath -Force -ErrorAction SilentlyContinue
        Write-Host "Restored previous local AppLocker policy from '$BackupPath'." -ForegroundColor Green
        return
    }
    if (-not $ForceClearAllLocalAppLocker) {
        throw "AppLocker backup not found at '$BackupPath'. Refusing to clear all local AppLocker rules globally. Re-run with -ForceClearAllLocalAppLocker to clear the entire local policy."
    }
    Write-Warning "Clearing ALL local AppLocker rules globally (-ForceClearAllLocalAppLocker)."
    $emptyXml = '<AppLockerPolicy Version="1" />'
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-applocker-revert-" + [Guid]::NewGuid().ToString("N") + ".xml")
    try {
        [System.IO.File]::WriteAllText($tmp, $emptyXml, (New-Object System.Text.UTF8Encoding($false)))
        Set-AppLockerPolicy -XmlPolicy $tmp
        Write-Host "AppLocker policy cleared globally." -ForegroundColor Green
    } finally {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
    }
    return
}

if ([string]::IsNullOrWhiteSpace($PolicyPath)) {
    $PolicyPath = Join-Path $PSScriptRoot "applocker-kiosk.xml"
}
if (-not (Test-Path $PolicyPath)) {
    throw "AppLocker policy template not found: $PolicyPath"
}

$xml = New-Object System.Xml.XmlDocument
$xml.Load((Resolve-Path $PolicyPath).Path)

$enforcement = if ($Mode -eq "Enforce") { "Enabled" } else { "AuditOnly" }
foreach ($rc in $xml.SelectNodes("//RuleCollection")) {
    $rc.SetAttribute("EnforcementMode", $enforcement)
}

Set-Service -Name "AppIDSvc" -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service -Name "AppIDSvc" -ErrorAction SilentlyContinue

if (-not (Test-Path $BackupPath)) {
    $backupDir = Split-Path -Path $BackupPath -Parent
    if ($backupDir) {
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    }
    $existingXml = Get-AppLockerPolicy -Local -Xml -ErrorAction SilentlyContinue
    if ([string]::IsNullOrWhiteSpace($existingXml)) {
        $existingXml = '<AppLockerPolicy Version="1" />'
    }
    [System.IO.File]::WriteAllText($BackupPath, $existingXml, (New-Object System.Text.UTF8Encoding($false)))
    icacls $BackupPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
    Write-Host "Backed up previous local AppLocker policy to '$BackupPath'." -ForegroundColor Cyan
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-applocker-" + [Guid]::NewGuid().ToString("N") + ".xml")
try {
    $xml.Save($tmp)
    if ($ReplaceExistingPolicy) {
        Set-AppLockerPolicy -XmlPolicy $tmp
        Write-Host "AppLocker policy replaced (Mode=$Mode, EnforcementMode=$enforcement)." -ForegroundColor Green
    } else {
        Set-AppLockerPolicy -XmlPolicy $tmp -Merge
        Write-Host "AppLocker policy merged (Mode=$Mode, EnforcementMode=$enforcement)." -ForegroundColor Green
    }
} finally {
    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
}

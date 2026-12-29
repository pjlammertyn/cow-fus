<#
.SYNOPSIS
    Applies or reverts the cow-fus kiosk AppLocker policy locally.

.PARAMETER Mode
    AuditOnly (default), Enforce, or Revert.

.PARAMETER PolicyPath
    Path to the AppLocker XML template (default: applocker-kiosk.xml next to this script).

.EXAMPLE
    .\scripts\policies\Apply-KioskAppLocker.ps1 -Mode AuditOnly

.EXAMPLE
    .\scripts\policies\Apply-KioskAppLocker.ps1 -Mode Enforce
#>
[CmdletBinding()]
param(
    [ValidateSet("AuditOnly", "Enforce", "Revert")]
    [string]$Mode = "AuditOnly",

    [string]$PolicyPath = ""
)

$ErrorActionPreference = "Stop"

if ($Mode -eq "Revert") {
    $emptyXml = '<AppLockerPolicy Version="1" />'
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-applocker-revert-" + [Guid]::NewGuid().ToString("N") + ".xml")
    try {
        [System.IO.File]::WriteAllText($tmp, $emptyXml, (New-Object System.Text.UTF8Encoding($false)))
        Set-AppLockerPolicy -XmlPolicy $tmp
        Write-Host "AppLocker policy cleared." -ForegroundColor Green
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

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-applocker-" + [Guid]::NewGuid().ToString("N") + ".xml")
try {
    $xml.Save($tmp)
    Set-AppLockerPolicy -XmlPolicy $tmp
    Write-Host "AppLocker policy applied (Mode=$Mode, EnforcementMode=$enforcement)." -ForegroundColor Green
} finally {
    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
}

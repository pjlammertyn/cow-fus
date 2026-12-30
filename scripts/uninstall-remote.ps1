<#
.SYNOPSIS
    Uninstalls the cow-fus service and cleans up files locally or on remote computer(s).

.DESCRIPTION
    1. Stops and deletes the cow-fus Windows service.
    2. Terminates any running cow-fus.exe processes (the helper automatically switches back to the Default desktop on exit).
    3. Removes C:\Program Files\cow-fus and C:\ProgramData\cow-fus (unless -KeepData is set).
    4. Optionally reverts the machine-wide AppLocker/FastUserSwitching hardening (-RevertHardening).
    5. Disables Autologon, logs off any active session for 'CowKiosk', removes its user profile, and deletes the local 'CowKiosk' user account.

.EXAMPLE
    # Uninstall from remote computer CWICT1
    .\scripts\uninstall-remote.ps1 -ComputerName "CWICT1" -Credential (Get-Credential)

.EXAMPLE
    # Uninstall locally (run as Administrator)
    .\scripts\uninstall-remote.ps1
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]]$ComputerName = @("localhost"),

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$KeepData,
    [switch]$RevertHardening,
    [switch]$ForceClearAllLocalAppLocker,
    [switch]$SkipReboot,
    [switch]$UseSSL,
    [string]$KioskUser = "CowKiosk",
    [string]$LockUser = "CowLockUI"
)

$ErrorActionPreference = "Stop"

if ($KioskUser -and (($KioskUser -in @(".", "..")) -or ($KioskUser -notmatch '^[a-zA-Z0-9._-]+$'))) {
    throw "Invalid KioskUser '$KioskUser': only alphanumeric, '.', '_', and '-' characters (not '.' or '..') are allowed."
}
if ($LockUser -and (($LockUser -in @(".", "..")) -or ($LockUser -notmatch '^[a-zA-Z0-9._-]+$'))) {
    throw "Invalid LockUser '$LockUser': only alphanumeric, '.', '_', and '-' characters (not '.' or '..') are allowed."
}

$UninstallBlock = {
    param($KeepDataFlag, $RevertHardeningFlag, $ForceClearAppLockerFlag, $User, $LockAccount)
    $ErrorActionPreference = "Stop"

    $BinDirs  = @("C:\Program Files\cow-fus")
    $DataDirs = @("C:\ProgramData\cow-fus")
    $Services = @("cow-fus")
    $Processes = @("cow-fus")

    # 1. Stop and remove the Windows services
    foreach ($svc in $Services) {
        if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
            Write-Host "[$env:COMPUTERNAME] Stopping $svc service..." -ForegroundColor Cyan
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1

            foreach ($bDir in $BinDirs) {
                $bExe = "$bDir\$($svc.ToLower()).exe"
                if (Test-Path $bExe) {
                    try {
                        & $bExe uninstall 2>$null | Out-Null
                    } catch {
                        Write-Warning "[$env:COMPUTERNAME] Could not run '$bExe uninstall' ($($_.Exception.Message)); falling back to sc.exe delete."
                    }
                }
            }
            if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
                sc.exe delete $svc | Out-Null
            }
            Write-Host "[$env:COMPUTERNAME] $svc service removed." -ForegroundColor Green
        }
    }

    # 2. Terminate any remaining processes
    foreach ($proc in $Processes) {
        Get-Process -Name $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 500

    # 2.5 Optionally revert AppLocker policy BEFORE removing C:\ProgramData\cow-fus
    # so the saved pre-cow-fus backup XML is still available to restore.
    if ($RevertHardeningFlag) {
        $backupPol = "C:\ProgramData\cow-fus\applocker-backup.xml"
        if (Test-Path $backupPol) {
            Write-Host "[$env:COMPUTERNAME] Restoring previous local AppLocker policy from '$backupPol'..." -ForegroundColor Cyan
            Set-AppLockerPolicy -XmlPolicy $backupPol
            Remove-Item -Path $backupPol -Force -ErrorAction SilentlyContinue
            Write-Host "[$env:COMPUTERNAME] Previous local AppLocker policy restored." -ForegroundColor Green
        } elseif ($ForceClearAppLockerFlag) {
            Write-Warning "[$env:COMPUTERNAME] No backup found at '$backupPol'; clearing ALL local AppLocker rules globally (-ForceClearAllLocalAppLocker)."
            $tmpPol = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-applocker-revert-" + [Guid]::NewGuid().ToString("N") + ".xml")
            try {
                [System.IO.File]::WriteAllText($tmpPol, '<AppLockerPolicy Version="1" />', (New-Object System.Text.UTF8Encoding($false)))
                Set-AppLockerPolicy -XmlPolicy $tmpPol -ErrorAction SilentlyContinue
                Write-Host "[$env:COMPUTERNAME] AppLocker policy cleared globally." -ForegroundColor Green
            } finally {
                Remove-Item -Path $tmpPol -Force -ErrorAction SilentlyContinue
            }
        } else {
            Write-Warning "[$env:COMPUTERNAME] AppLocker backup not found at '$backupPol'; skipping AppLocker revert to avoid clearing unrelated local rules. Re-run with -ForceClearAllLocalAppLocker to wipe all local AppLocker rules globally."
        }
    }

    # 3. Remove installation and data directories
    foreach ($bDir in $BinDirs) {
        if (Test-Path $bDir) {
            Write-Host "[$env:COMPUTERNAME] Removing $bDir..." -ForegroundColor Cyan
            & takeown.exe /f $bDir /r /d y 2>$null | Out-Null
            & icacls.exe $bDir /grant "*S-1-5-32-544:(OI)(CI)F" /t /q 2>$null | Out-Null
            Remove-Item -Path $bDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not $KeepDataFlag) {
        foreach ($dDir in $DataDirs) {
            if (Test-Path $dDir) {
                Write-Host "[$env:COMPUTERNAME] Removing $dDir..." -ForegroundColor Cyan
                & takeown.exe /f $dDir /r /d y 2>$null | Out-Null
                & icacls.exe $dDir /grant "*S-1-5-32-544:(OI)(CI)F" /t /q 2>$null | Out-Null
                Remove-Item -Path $dDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # 4. Revert machine-wide and per-user kiosk policies (TaskMgr, CAD, Explorer)
    Write-Host "[$env:COMPUTERNAME] Reverting machine-wide kiosk policies..." -ForegroundColor Cyan
    $SysPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    foreach ($val in @("DisableTaskMgr", "DisableLockWorkstation", "DisableChangePassword", "HideFastUserSwitching", "InactivityTimeoutSecs")) {
        Remove-ItemProperty -Path $SysPol -Name $val -ErrorAction SilentlyContinue
    }
    $ExpPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    foreach ($val in @("NoLogoff", "StartMenuLogOff", "NoClose")) {
        Remove-ItemProperty -Path $ExpPol -Name $val -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization" -Name "NoLockScreen" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FlyoutMenuSettings" -Name "ShowLockOption" -ErrorAction SilentlyContinue
    foreach ($pm in @("HideSignOut", "HideLock", "HideSwitchAccount")) {
        $pmPath = "HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Start\$pm"
        if (Test-Path $pmPath) {
            Set-ItemProperty -Path $pmPath -Name "value" -Value 0 -Type DWord -ErrorAction SilentlyContinue
        }
    }
    Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "DisableChangePassword" -ErrorAction SilentlyContinue

    # Clean up per-user kiosk policies in loaded HKU hives
    Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | ForEach-Object {
        $uRoot = $_.PSPath
        foreach ($val in @("DisableTaskMgr", "DisableLockWorkstation", "DisableChangePassword", "HideFastUserSwitching")) {
            Remove-ItemProperty -Path "$uRoot\Software\Microsoft\Windows\CurrentVersion\Policies\System" -Name $val -ErrorAction SilentlyContinue
        }
        foreach ($val in @("NoLogoff", "StartMenuLogOff", "NoClose")) {
            Remove-ItemProperty -Path "$uRoot\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name $val -ErrorAction SilentlyContinue
        }
        Remove-ItemProperty -Path "$uRoot\Software\Policies\Microsoft\Windows\System" -Name "DisableChangePassword" -ErrorAction SilentlyContinue
    }

    # 5. Always disable Windows Autologon (Winlogon registry + LSA DefaultPassword secret)
    $Winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    $DefUser = (Get-ItemProperty -Path $Winlogon -Name "DefaultUserName" -ErrorAction SilentlyContinue).DefaultUserName
    Write-Host "[$env:COMPUTERNAME] Disabling Windows Autologon (current DefaultUserName='$DefUser')..." -ForegroundColor Cyan
    Set-ItemProperty -Path $Winlogon -Name "AutoAdminLogon" -Value "0" -Type String -ErrorAction SilentlyContinue
    foreach ($prop in @("ForceAutoLogon", "DefaultUserName", "DefaultDomainName", "DefaultPassword", "AutoLogonCount")) {
        Remove-ItemProperty -Path $Winlogon -Name $prop -ErrorAction SilentlyContinue
    }

    # Clear the LSA DefaultPassword secret via advapi32.dll
    try {
        if (-not ("Win32LsaClear" -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Win32LsaClear {
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }
    [DllImport("advapi32.dll", SetLastError = true, PreserveSig = true)]
    private static extern uint LsaOpenPolicy(IntPtr SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, uint DesiredAccess, out IntPtr PolicyHandle);
    [DllImport("advapi32.dll", SetLastError = true, PreserveSig = true)]
    private static extern uint LsaStorePrivateData(IntPtr PolicyHandle, ref LSA_UNICODE_STRING KeyName, IntPtr PrivateData);
    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);

    public static void ClearDefaultPassword() {
        LSA_OBJECT_ATTRIBUTES attrs = new LSA_OBJECT_ATTRIBUTES();
        attrs.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
        IntPtr hPolicy = IntPtr.Zero;
        if (LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x000F0FFF, out hPolicy) == 0) {
            try {
                string keyStr = "DefaultPassword";
                LSA_UNICODE_STRING key = new LSA_UNICODE_STRING();
                key.Buffer = Marshal.StringToHGlobalUni(keyStr);
                key.Length = (ushort)(keyStr.Length * 2);
                key.MaximumLength = (ushort)((keyStr.Length + 1) * 2);
                try {
                    LsaStorePrivateData(hPolicy, ref key, IntPtr.Zero);
                } finally {
                    Marshal.FreeHGlobal(key.Buffer);
                }
            } finally {
                LsaClose(hPolicy);
            }
        }
    }
}
"@
        }
        [Win32LsaClear]::ClearDefaultPassword()
    } catch {}
    Write-Host "[$env:COMPUTERNAME] Windows Autologon disabled and LSA secret cleared." -ForegroundColor Green

    # 6. Remove legacy local kiosk user and isolated lock-UI account if present
    foreach ($acctName in @($User, $LockAccount)) {
        if (-not $acctName) { continue }
        if (Get-LocalUser -Name $acctName -ErrorAction SilentlyContinue) {
            Write-Host "[$env:COMPUTERNAME] Removing local user '$acctName' and its profile..." -ForegroundColor Cyan

            # Log off any active session for this user so the profile is not locked
            $quserOut = cmd.exe /c "quser 2>nul"
            foreach ($line in $quserOut) {
                if ($line -match "^\s*>?\s*$([regex]::Escape($acctName))\s+(?:\S+\s+)?(\d+)\s+") {
                    $sessId = $Matches[1]
                    cmd.exe /c "logoff $sessId >nul 2>&1"
                    Start-Sleep -Seconds 1
                }
            }

            # Remove Win32_UserProfile if registered
            try {
                $Account = New-Object System.Security.Principal.NTAccount($acctName)
                $Sid = $Account.Translate([System.Security.Principal.SecurityIdentifier]).Value
                Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$Sid'" -ErrorAction SilentlyContinue |
                    Remove-CimInstance -ErrorAction SilentlyContinue
            } catch {}

            Remove-LocalUser -Name $acctName -ErrorAction SilentlyContinue

            $UserProfileDir = "C:\Users\$acctName"
            if (Test-Path $UserProfileDir) {
                & takeown.exe /f $UserProfileDir /r /d y 2>$null | Out-Null
                & icacls.exe $UserProfileDir /grant "*S-1-5-32-544:(OI)(CI)F" /t /q 2>$null | Out-Null
                Remove-Item -Path $UserProfileDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            Write-Host "[$env:COMPUTERNAME] Local user '$acctName' removed." -ForegroundColor Green
        }
    }

    Write-Host "[$env:COMPUTERNAME] Uninstall complete." -ForegroundColor Green
}

foreach ($Target in $ComputerName) {
    if ($Target -in @("localhost", "127.0.0.1", ".", $env:COMPUTERNAME)) {
        Write-Host "`n=== Uninstalling cow-fus locally ($env:COMPUTERNAME) ===" -ForegroundColor Cyan
        & $UninstallBlock $KeepData.IsPresent $RevertHardening.IsPresent $ForceClearAllLocalAppLocker.IsPresent $KioskUser $LockUser
    } else {
        Write-Host "`n=== Uninstalling cow-fus from $Target ===" -ForegroundColor Cyan
        $SessParams = @{ ComputerName = $Target }
        if ($Credential) {
            $SessParams.Credential = $Credential
        }
        if ($UseSSL) {
            $SessParams.UseSSL = $true
        } else {
            Write-Warning "[$Target] Connecting without -UseSSL; pass -UseSSL to require WinRM HTTPS."
        }
        $Session = New-PSSession @SessParams
        try {
            Invoke-Command -Session $Session -ScriptBlock $UninstallBlock -ArgumentList $KeepData.IsPresent, $RevertHardening.IsPresent, $ForceClearAllLocalAppLocker.IsPresent, $KioskUser, $LockUser
            if (-not $SkipReboot) {
                Invoke-Command -Session $Session -ScriptBlock {
                    Write-Host "[$env:COMPUTERNAME] Rebooting remote computer..." -ForegroundColor Cyan
                    shutdown.exe /r /t 2 /f /c "cow-fus uninstalled - rebooting"
                }
            } else {
                Write-Host "[$Target] -SkipReboot specified: skipping automatic reboot." -ForegroundColor Yellow
            }
        } finally {
            Remove-PSSession -Session $Session -ErrorAction SilentlyContinue
        }
    }
}

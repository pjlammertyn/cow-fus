<#
.SYNOPSIS
    Disables Windows Autologon on one or more remote (or local) computers without uninstalling cow-fus.

.DESCRIPTION
    1. Connects to each remote computer over PowerShell Remoting (WinRM), or runs locally for localhost/./127.0.0.1.
    2. Sets HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon AutoAdminLogon = "0".
    3. Removes ForceAutoLogon, legacy plaintext DefaultPassword, and AutoLogonCount from Winlogon.
    4. Removes DefaultUserName and DefaultDomainName from Winlogon (unless -KeepDefaultUser is specified).
    5. Clears the DefaultPassword LSA private secret via advapi32.dll (LsaStorePrivateData).
    6. Optionally reboots the target computer when -Reboot is specified.

    Does NOT uninstall cow-fus binaries, services, data files, or kiosk policies.

.EXAMPLE
    # Disable autologon on a remote PC
    .\scripts\disable-autologon-remote.ps1 -ComputerName "CWICT1" -Credential (Get-Credential)

.EXAMPLE
    # Disable autologon on multiple PCs over WinRM HTTPS, keep DefaultUserName/DefaultDomainName, and reboot
    .\scripts\disable-autologon-remote.ps1 -ComputerName "CWICT1","CWICT2" -Credential (Get-Credential) -KeepDefaultUser -UseSSL -Reboot

.EXAMPLE
    # Disable autologon locally (run as Administrator)
    .\scripts\disable-autologon-remote.ps1 -ComputerName "localhost"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$KeepDefaultUser,
    [switch]$UseSSL,
    [switch]$Reboot
)

$ErrorActionPreference = "Stop"

# --- 1. Remote/Local Autologon Disable Script Block ---
$DisableBlock = {
    param([bool]$keepDefaultUser)
    $ErrorActionPreference = "Stop"

    $Winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    $current  = Get-ItemProperty -Path $Winlogon -ErrorAction SilentlyContinue
    Write-Host ("[$env:COMPUTERNAME] Disabling Windows Autologon (current AutoAdminLogon='{0}', DefaultDomainName='{1}', DefaultUserName='{2}')..." -f `
        $current.AutoAdminLogon, $current.DefaultDomainName, $current.DefaultUserName) -ForegroundColor Cyan

    Set-ItemProperty -Path $Winlogon -Name "AutoAdminLogon" -Value "0" -Type String
    foreach ($prop in @("ForceAutoLogon", "DefaultPassword", "AutoLogonCount")) {
        Remove-ItemProperty -Path $Winlogon -Name $prop -ErrorAction SilentlyContinue
    }
    if (-not $keepDefaultUser) {
        foreach ($prop in @("DefaultUserName", "DefaultDomainName")) {
            Remove-ItemProperty -Path $Winlogon -Name $prop -ErrorAction SilentlyContinue
        }
    }

    if (-not ("Win32LsaAutologonClear" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Win32LsaAutologonClear {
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
    private static extern uint LsaOpenPolicy(
        IntPtr SystemName,
        ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
        uint DesiredAccess,
        out IntPtr PolicyHandle);

    [DllImport("advapi32.dll", SetLastError = true, PreserveSig = true)]
    private static extern uint LsaStorePrivateData(
        IntPtr PolicyHandle,
        ref LSA_UNICODE_STRING KeyName,
        IntPtr PrivateData);

    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);

    public static void ClearDefaultPassword() {
        LSA_OBJECT_ATTRIBUTES attrs = new LSA_OBJECT_ATTRIBUTES();
        attrs.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
        IntPtr hPolicy = IntPtr.Zero;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x000F0FFF, out hPolicy);
        if (status != 0) {
            throw new Exception("LsaOpenPolicy failed: 0x" + status.ToString("X8"));
        }

        try {
            string keyStr = "DefaultPassword";
            LSA_UNICODE_STRING key = new LSA_UNICODE_STRING();
            key.Buffer = IntPtr.Zero;

            try {
                key.Buffer = Marshal.StringToHGlobalUni(keyStr);
                key.Length = (ushort)(keyStr.Length * 2);
                key.MaximumLength = (ushort)((keyStr.Length + 1) * 2);

                uint st = LsaStorePrivateData(hPolicy, ref key, IntPtr.Zero);
                // STATUS_SUCCESS (0x00000000) or STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)
                if (st != 0 && st != 0xC0000034) {
                    throw new Exception("LsaStorePrivateData failed: 0x" + st.ToString("X8"));
                }
            } finally {
                if (key.Buffer != IntPtr.Zero) {
                    Marshal.FreeHGlobal(key.Buffer);
                }
            }
        } finally {
            if (hPolicy != IntPtr.Zero) {
                LsaClose(hPolicy);
            }
        }
    }
}
"@
    }

    [Win32LsaAutologonClear]::ClearDefaultPassword()

    $verify = Get-ItemProperty -Path $Winlogon -ErrorAction SilentlyContinue
    Write-Host ("[$env:COMPUTERNAME] Autologon disabled and LSA secret cleared: AutoAdminLogon='{0}', ForceAutoLogon='{1}', DefaultDomainName='{2}', DefaultUserName='{3}'" -f `
        $verify.AutoAdminLogon, $verify.ForceAutoLogon, $verify.DefaultDomainName, $verify.DefaultUserName) -ForegroundColor Green
}

# --- 2. Execute on Each Target Computer ---
foreach ($Target in $ComputerName) {
    if ($Target -in @("localhost", "127.0.0.1", ".", $env:COMPUTERNAME)) {
        Write-Host "`n=== Disabling Windows Autologon locally ($env:COMPUTERNAME) ===" -ForegroundColor Cyan
        & $DisableBlock $KeepDefaultUser.IsPresent
        if ($Reboot) {
            Write-Host "[$env:COMPUTERNAME] Rebooting local computer..." -ForegroundColor Cyan
            shutdown.exe /r /t 2 /f /c "Windows Autologon disabled - rebooting"
        } else {
            Write-Host "[$env:COMPUTERNAME] Reboot required for changes to take full effect (pass -Reboot to reboot automatically)." -ForegroundColor Yellow
        }
    } else {
        Write-Host "`n=== Disabling Windows Autologon on $Target ===" -ForegroundColor Cyan
        $SessParams = @{ ComputerName = $Target }
        if ($Credential) {
            $SessParams.Credential = $Credential
        }
        if ($UseSSL) {
            $SessParams.UseSSL = $true
        }

        $Session = New-PSSession @SessParams
        try {
            Invoke-Command -Session $Session -ScriptBlock $DisableBlock -ArgumentList $KeepDefaultUser.IsPresent
            if ($Reboot) {
                Invoke-Command -Session $Session -ScriptBlock {
                    Write-Host "[$env:COMPUTERNAME] Rebooting remote computer..." -ForegroundColor Cyan
                    shutdown.exe /r /t 2 /f /c "Windows Autologon disabled - rebooting"
                }
            } else {
                Write-Host "[$Target] Reboot required for changes to take full effect (pass -Reboot to reboot automatically)." -ForegroundColor Yellow
            }
        } finally {
            Remove-PSSession -Session $Session -ErrorAction SilentlyContinue
        }
    }
}

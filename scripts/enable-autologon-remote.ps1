<#
.SYNOPSIS
    Configures Windows Autologon on one or more remote (or local) computers without installing cow-fus.

.DESCRIPTION
    1. Resolves the target Windows account (DOMAIN\user, user@domain, .\user, or user) and password securely as a SecureString.
    2. Connects to each remote computer over PowerShell Remoting (WinRM), or runs locally for localhost/./127.0.0.1.
    3. Stores the DefaultPassword LSA private secret via advapi32.dll (LsaStorePrivateData) without keeping a plaintext password string in managed memory.
    4. Configures HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon (AutoAdminLogon, ForceAutoLogon, DefaultDomainName, DefaultUserName) and removes any legacy plaintext DefaultPassword or AutoLogonCount value.
    5. Optionally reboots the target computer when -Reboot is specified.

    Does NOT install cow-fus binaries, copy configuration files, create services, or modify kiosk/Explorer policies.

.EXAMPLE
    # Enable autologon on a remote PC (prompts for account and password securely)
    .\scripts\enable-autologon-remote.ps1 -ComputerName "CWICT1" -Credential (Get-Credential)

.EXAMPLE
    # Enable autologon for AZO\cow-user using a PSCredential for the logon account and reboot afterward
    .\scripts\enable-autologon-remote.ps1 -ComputerName "CWICT1","CWICT2" -Credential (Get-Credential) -LogonCredential (Get-Credential) -Reboot

.EXAMPLE
    # Enable autologon on boot only (without ForceAutoLogon on sign-out) over WinRM HTTPS
    .\scripts\enable-autologon-remote.ps1 -ComputerName "CWICT1" -User "AZO\cow-user" -NoForceAutoLogon -UseSSL
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [Alias("KioskUser")]
    [string]$User,

    [Alias("KioskDomain")]
    [string]$Domain,

    [System.Security.SecureString]$Password,

    [Alias("KioskCredential")]
    [System.Management.Automation.PSCredential]$LogonCredential,

    [switch]$NoForceAutoLogon,
    [switch]$UseSSL,
    [switch]$Reboot
)

$ErrorActionPreference = "Stop"

function Split-AccountName {
    param([string]$Account)
    if ($Account -match '^([^\\/@]+)[\\/](.+)$') {
        return @{ Domain = $Matches[1]; User = $Matches[2] }
    }
    if ($Account -match '^(.+)@(.+)$') {
        return @{ Domain = $Matches[2]; User = $Matches[1] }
    }
    return @{ Domain = ""; User = $Account }
}

# --- 1. Resolve Default Domain & Target Logon Account ---
$RepoRoot      = Split-Path -Path $PSScriptRoot -Parent
$DefaultDomain = $env:USERDNSDOMAIN
$TomlPath      = Join-Path $RepoRoot "cow-fus.toml"
if (Test-Path $TomlPath) {
    $tomlContent = Get-Content -Path $TomlPath -Raw -Encoding UTF8
    if ($tomlContent -match '(?m)^\s*domain\s*=\s*["'']([^"'']+)["'']') {
        $DefaultDomain = $Matches[1]
    }
}

if ($LogonCredential) {
    $parsed = Split-AccountName -Account $LogonCredential.UserName
    $User = $parsed.User
    if ($parsed.Domain) {
        $Domain = $parsed.Domain
    }
    $Password = $LogonCredential.Password
} elseif ($User) {
    $parsed = Split-AccountName -Account $User
    $User = $parsed.User
    if ($parsed.Domain -and -not $Domain) {
        $Domain = $parsed.Domain
    }
} else {
    $hint = if ($DefaultDomain) { "$DefaultDomain\cow-user" } else { ".\kioskuser" }
    $inputUser = Read-Host "Enter Windows autologon username (e.g. '$hint' or 'username')"
    $parsed = Split-AccountName -Account $inputUser
    $User = $parsed.User
    if ($parsed.Domain -and -not $Domain) {
        $Domain = $parsed.Domain
    }
}

if (-not $Domain) {
    $Domain = $DefaultDomain
}

if ([string]::IsNullOrWhiteSpace($User) -or ($User -in @(".", "..")) -or ($User -notmatch '^[a-zA-Z0-9._-]+$')) {
    throw "Invalid User '$User': only alphanumeric, '.', '_', and '-' characters (not '.' or '..') are allowed."
}
if ($Domain -and ($Domain -ne ".") -and ($Domain -notmatch '^[a-zA-Z0-9._-]+$')) {
    throw "Invalid Domain '$Domain': only alphanumeric, '.', '_', and '-' characters (or '.') are allowed."
}

$promptUser = if (-not [string]::IsNullOrWhiteSpace($Domain)) { "$Domain\$User" } else { $User }

if (-not $Password) {
    $Password = Read-Host "Enter password for '$promptUser'" -AsSecureString
}
if (-not $Password -or $Password.Length -le 0) {
    throw "Password cannot be empty for Windows Autologon."
}

$RemoteLogonCred = New-Object System.Management.Automation.PSCredential($promptUser, $Password)

# --- 2. Remote/Local Autologon Script Block ---
$EnableBlock = {
    param(
        [string]$domainName,
        [string]$user,
        [System.Management.Automation.PSCredential]$cred,
        [bool]$noForce
    )
    $ErrorActionPreference = "Stop"

    $resolvedDomain = if ([string]::IsNullOrWhiteSpace($domainName) -or $domainName -eq ".") {
        $env:COMPUTERNAME
    } else {
        $domainName
    }

    # Best-effort: ensure the target account is in local Users (S-1-5-32-545)
    try {
        $fullUser = "$resolvedDomain\$user"
        $UsersGroup = Get-LocalGroup -SID "S-1-5-32-545"
        Add-LocalGroupMember -Group $UsersGroup -Member $fullUser -ErrorAction SilentlyContinue
    } catch {}

    Write-Host "[$env:COMPUTERNAME] Configuring Windows Autologon (LSA DefaultPassword + Winlogon) for $resolvedDomain\$user..." -ForegroundColor Cyan

    if (-not ("Win32LsaAutologonSecure" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Security;

public static class Win32LsaAutologonSecure {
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
        ref LSA_UNICODE_STRING PrivateData);

    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);

    public static void SetDefaultPassword(SecureString password) {
        if (password == null || password.Length <= 0) {
            throw new ArgumentException("Password must not be null or empty.");
        }
        if (password.Length > 32766) {
            throw new ArgumentException("Password exceeds maximum LSA length.");
        }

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
            LSA_UNICODE_STRING val = new LSA_UNICODE_STRING();
            key.Buffer = IntPtr.Zero;
            val.Buffer = IntPtr.Zero;

            try {
                key.Buffer = Marshal.StringToHGlobalUni(keyStr);
                key.Length = (ushort)(keyStr.Length * 2);
                key.MaximumLength = (ushort)((keyStr.Length + 1) * 2);

                val.Buffer = Marshal.SecureStringToGlobalAllocUnicode(password);
                val.Length = (ushort)(password.Length * 2);
                val.MaximumLength = (ushort)((password.Length + 1) * 2);

                uint st = LsaStorePrivateData(hPolicy, ref key, ref val);
                if (st != 0) {
                    throw new Exception("LsaStorePrivateData failed: 0x" + st.ToString("X8"));
                }
            } finally {
                if (val.Buffer != IntPtr.Zero) {
                    Marshal.ZeroFreeGlobalAllocUnicode(val.Buffer);
                }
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

    [Win32LsaAutologonSecure]::SetDefaultPassword($cred.Password)

    $Winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    Set-ItemProperty -Path $Winlogon -Name "AutoAdminLogon"    -Value "1"             -Type String
    Set-ItemProperty -Path $Winlogon -Name "DefaultDomainName" -Value $resolvedDomain -Type String
    Set-ItemProperty -Path $Winlogon -Name "DefaultUserName"   -Value $user           -Type String

    if ($noForce) {
        Remove-ItemProperty -Path $Winlogon -Name "ForceAutoLogon" -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -Path $Winlogon -Name "ForceAutoLogon" -Value "1" -Type String
    }

    # Remove legacy plaintext registry password and one-shot counter if present
    Remove-ItemProperty -Path $Winlogon -Name "DefaultPassword" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $Winlogon -Name "AutoLogonCount"  -ErrorAction SilentlyContinue

    $verify = Get-ItemProperty -Path $Winlogon
    Write-Host ("[$env:COMPUTERNAME] Autologon enabled: AutoAdminLogon='{0}', ForceAutoLogon='{1}', DefaultDomainName='{2}', DefaultUserName='{3}'" -f `
        $verify.AutoAdminLogon, $verify.ForceAutoLogon, $verify.DefaultDomainName, $verify.DefaultUserName) -ForegroundColor Green
}

# --- 3. Execute on Each Target Computer ---
foreach ($Target in $ComputerName) {
    if ($Target -in @("localhost", "127.0.0.1", ".", $env:COMPUTERNAME)) {
        Write-Host "`n=== Enabling Windows Autologon locally ($env:COMPUTERNAME) ===" -ForegroundColor Cyan
        & $EnableBlock $Domain $User $RemoteLogonCred $NoForceAutoLogon.IsPresent
        if ($Reboot) {
            Write-Host "[$env:COMPUTERNAME] Rebooting local computer..." -ForegroundColor Cyan
            shutdown.exe /r /t 2 /f /c "Windows Autologon enabled - rebooting"
        } else {
            Write-Host "[$env:COMPUTERNAME] Reboot required for Windows Autologon to take effect (pass -Reboot to reboot automatically)." -ForegroundColor Yellow
        }
    } else {
        Write-Host "`n=== Enabling Windows Autologon on $Target ===" -ForegroundColor Cyan
        $SessParams = @{ ComputerName = $Target }
        if ($Credential) {
            $SessParams.Credential = $Credential
        }
        if ($UseSSL) {
            $SessParams.UseSSL = $true
        }

        $Session = New-PSSession @SessParams
        try {
            Invoke-Command -Session $Session -ScriptBlock $EnableBlock -ArgumentList $Domain, $User, $RemoteLogonCred, $NoForceAutoLogon.IsPresent
            if ($Reboot) {
                Invoke-Command -Session $Session -ScriptBlock {
                    Write-Host "[$env:COMPUTERNAME] Rebooting remote computer..." -ForegroundColor Cyan
                    shutdown.exe /r /t 2 /f /c "Windows Autologon enabled - rebooting"
                }
            } else {
                Write-Host "[$Target] Reboot required for Windows Autologon to take effect (pass -Reboot to reboot automatically)." -ForegroundColor Yellow
            }
        } finally {
            Remove-PSSession -Session $Session -ErrorAction SilentlyContinue
        }
    }
}

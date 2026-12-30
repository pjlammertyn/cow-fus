<#
.SYNOPSIS
    Deploys and installs the cow-fus Kiosk Launcher service onto one or more remote computers,
    and configures Windows Autologon for an existing Active Directory user.

.DESCRIPTION
    1. Downloads and SHA256-verifies cow-fus.exe from the latest GitHub release zip (or builds locally with -LocalBuild / uses -ExePath).
    2. Resolves the existing AD kiosk account and credentials.
    3. Connects to the remote computer(s) over PowerShell Remoting (WinRM).
    4. Stops any existing cow-fus service and processes.
    5. Copies cow-fus.exe and cow-fus.toml to the remote computer.
    6. Configures Windows Autologon (LSA DefaultPassword + Winlogon) for the specified AD user.
    7. Provisions an isolated lock-screen local user (CowLockUI) by default (skip with -SkipLockUserIsolation).
    8. Configures folder permissions and installs/starts the cow-fus service.

.EXAMPLE
    # Deploy latest GitHub release using AD user AZO\cow-user (prompts securely for password)
    .\scripts\deploy-remote.ps1 -ComputerName "CWICT1" -Credential (Get-Credential) -KioskUser "AZO\cow-user" -UseSSL -SkipReboot

.EXAMPLE
    # Deploy a pinned GitHub release version over WinRM HTTPS
    .\scripts\deploy-remote.ps1 -ComputerName "COW01" -Version "v0.1.0" -Credential (Get-Credential) -KioskCredential (Get-Credential) -UseSSL

.EXAMPLE
    # Build cow-fus.exe locally (requires web/dist built first) instead of downloading a release
    .\scripts\deploy-remote.ps1 -ComputerName "CWICT1" -LocalBuild -Credential (Get-Credential) -KioskCredential (Get-Credential) -UseSSL
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [string]$ExePath = "",
    [string]$ConfigPath = "",
    [string]$Repo = "pjlammertyn/cow-fus",
    [string]$Version = "latest",
    [string]$ExpectedSha256 = "",
    [switch]$RequireSignature,
    [string]$ExpectedSignerSubject = "",
    [string]$ExpectedSignerThumbprint = "",
    [switch]$IsolateLockUser,
    [switch]$SkipLockUserIsolation,
    [string]$LockUser = "CowLockUI",
    [ValidateSet("None", "AuditOnly", "Enforce")]
    [string]$AppLockerMode = "None",
    [switch]$ReplaceAppLockerPolicy,
    [switch]$LocalBuild,

    [switch]$Windowed,
    [switch]$SkipReboot,

    [string]$KioskUser,
    [string]$KioskDomain,
    [System.Security.SecureString]$KioskPassword,
    [System.Management.Automation.PSCredential]$KioskCredential,
    [System.Security.SecureString]$DesfireKey,
    [switch]$UseSSL
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $RepoRoot "cow-fus.toml"
} elseif (-not [System.IO.Path]::IsPathRooted($ConfigPath)) {
    $ConfigPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ConfigPath))
}

$TempReleaseDir = $null
try {
# --- 1. Verify config exists and resolve cow-fus.exe (GitHub release, -ExePath, or -LocalBuild) ---
if (-not (Test-Path $ConfigPath)) {
    throw "Configuration file not found: $ConfigPath"
}

if ($LocalBuild) {
    if ([string]::IsNullOrWhiteSpace($ExePath)) {
        $ExePath = Join-Path $RepoRoot "cow-fus.exe"
    } elseif (-not [System.IO.Path]::IsPathRooted($ExePath)) {
        $ExePath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ExePath))
    }
    Write-Host "Building $ExePath locally..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        go build -o $ExePath .
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed"
        }
    } finally {
        Pop-Location
    }
    $ResolvedExe = (Resolve-Path $ExePath).Path
} elseif (-not [string]::IsNullOrWhiteSpace($ExePath)) {
    if (-not [System.IO.Path]::IsPathRooted($ExePath)) {
        $ExePath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ExePath))
    }
    if (-not (Test-Path $ExePath)) {
        throw "Executable not found: $ExePath"
    }
    $ResolvedExe = (Resolve-Path $ExePath).Path
    Write-Host "Using local executable: $ResolvedExe" -ForegroundColor Cyan
} else {
    if ($Repo -notmatch '^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$') {
        throw "Invalid Repo '$Repo': expected 'owner/name'."
    }
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    $headers = @{ "User-Agent" = "cow-fus-deploy" }
    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        $headers["Authorization"] = "Bearer $env:GITHUB_TOKEN"
    }

    if ([string]::IsNullOrWhiteSpace($Version) -or $Version -eq "latest") {
        Write-Host "Fetching latest release metadata from https://github.com/$Repo ..." -ForegroundColor Cyan
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
        $tag = [string]$release.tag_name
    } else {
        $tag = $Version.Trim()
    }

    if ([string]::IsNullOrWhiteSpace($tag) -or ($tag -notmatch '^[a-zA-Z0-9._+-]+$')) {
        throw "Invalid release tag '$tag'."
    }

    $archiveName  = "cow-fus_${tag}_windows_amd64.zip"
    $zipUrl       = "https://github.com/$Repo/releases/download/$tag/$archiveName"
    $checksumUrl  = "https://github.com/$Repo/releases/download/$tag/checksums.txt"

    $TempReleaseDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-release-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TempReleaseDir | Out-Null
    $zipPath      = Join-Path $TempReleaseDir $archiveName
    $checksumPath = Join-Path $TempReleaseDir "checksums.txt"
    $extractDir   = Join-Path $TempReleaseDir "extracted"

    Write-Host "Downloading $zipUrl ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -Headers $headers -UseBasicParsing
    Write-Host "Downloading $checksumUrl ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumPath -Headers $headers -UseBasicParsing

    $checksumContent = Get-Content -Path $checksumPath -Raw -Encoding UTF8
    $hashPattern = "(?im)^([0-9a-f]{64})\s+\*?$([regex]::Escape($archiveName))\s*$"
    if ($checksumContent -notmatch $hashPattern) {
        throw "Checksum entry for '$archiveName' not found in checksums.txt."
    }
    $expectedHash = $Matches[1].ToLowerInvariant()
    $actualHash   = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA256 mismatch for $archiveName (expected $expectedHash, got $actualHash)."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        $pinnedHash = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($pinnedHash -notmatch '^[0-9a-f]{64}$') {
            throw "Invalid -ExpectedSha256: expected 64 hexadecimal characters."
        }
        if ($actualHash -ne $pinnedHash) {
            throw "Pinned SHA256 mismatch for $archiveName (expected $pinnedHash, got $actualHash)."
        }
    }

    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $extractedExe = Join-Path $extractDir "cow-fus.exe"
    if (-not (Test-Path $extractedExe)) {
        throw "cow-fus.exe not found inside $archiveName."
    }
    $ResolvedExe = (Resolve-Path $extractedExe).Path
    Write-Host "Verified release $tag ($archiveName, SHA256 $actualHash)." -ForegroundColor Green
}

if ($RequireSignature -or -not [string]::IsNullOrWhiteSpace($ExpectedSignerSubject) -or -not [string]::IsNullOrWhiteSpace($ExpectedSignerThumbprint)) {
    $sig = Get-AuthenticodeSignature -FilePath $ResolvedExe
    if ($sig.Status -ne "Valid") {
        throw "Authenticode signature check failed for $ResolvedExe (Status=$($sig.Status): $($sig.StatusMessage))."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSignerSubject) -and ($sig.SignerCertificate.Subject -notlike "*$ExpectedSignerSubject*")) {
        throw "Unexpected signer subject '$($sig.SignerCertificate.Subject)' (expected match for '$ExpectedSignerSubject')."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSignerThumbprint)) {
        $wantTp = ($ExpectedSignerThumbprint -replace '[\s:]', '').ToUpperInvariant()
        $gotTp  = ($sig.SignerCertificate.Thumbprint -replace '[\s:]', '').ToUpperInvariant()
        if ($gotTp -ne $wantTp) {
            throw "Unexpected signer thumbprint '$gotTp' (expected '$wantTp')."
        }
    }
    Write-Host "Authenticode signature valid ($($sig.SignerCertificate.Thumbprint))." -ForegroundColor Green
}

if ($IsolateLockUser -and $SkipLockUserIsolation) {
    throw "Cannot specify both -IsolateLockUser and -SkipLockUserIsolation."
}
$enableLockUserIsolation = -not $SkipLockUserIsolation

if ($enableLockUserIsolation -and ([string]::IsNullOrWhiteSpace($LockUser) -or ($LockUser -in @(".", "..")) -or ($LockUser -notmatch '^[a-zA-Z0-9._-]+$'))) {
    throw "Invalid LockUser '$LockUser': only alphanumeric, '.', '_', and '-' characters (not '.' or '..') are allowed."
}
$TomlContent = Get-Content -Path $ConfigPath -Raw -Encoding UTF8

# On remote machines, default windowed = false unless -Windowed was explicitly passed
if (-not $Windowed) {
    $TomlContent = $TomlContent -replace '(?m)^(\s*windowed\s*=\s*)true\b', '${1}false'
}

# If badge_id_mode = "desfire" and desfire_key is empty in TOML, prompt securely at deploy time
# and keep the key in a SecureString (never converted to a plaintext string outside remote DPAPI).
if (($TomlContent -match '(?mi)^\s*badge_id_mode\s*=\s*["'']desfire["'']') -and
    ($TomlContent -match '(?m)^\s*desfire_key\s*=\s*["'']\s*["'']')) {
    if (-not $DesfireKey) {
        $DesfireKey = Read-Host "Enter 32-hex-char DESFire EV1 AES key (will be DPAPI-encrypted on target)" -AsSecureString
    }
    $dfPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($DesfireKey)
    try {
        $tmpKey = [System.Runtime.InteropServices.Marshal]::PtrToStringUni($dfPtr)
        $cleanDesfire = ($tmpKey -replace '[\s-]', '')
        if ($cleanDesfire -notmatch '^[0-9a-fA-F]{32}$') {
            throw "Invalid DESFire key: expected 32 hexadecimal characters (16-byte AES key)."
        }
        if ($cleanDesfire -ne $tmpKey) {
            $DesfireKey = New-Object System.Security.SecureString
            foreach ($ch in $cleanDesfire.ToCharArray()) { $DesfireKey.AppendChar($ch) }
            $DesfireKey.MakeReadOnly()
        }
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($dfPtr)
        Remove-Variable -Name tmpKey, cleanDesfire -ErrorAction SilentlyContinue
    }
}

# --- 2. Resolve Active Directory Kiosk Credentials ---
$DefaultDomain = "azo.lan"
if ($TomlContent -match '(?m)^\s*domain\s*=\s*["'']([^"'']+)["'']') {
    $DefaultDomain = $Matches[1]
}

if ($KioskCredential) {
    $KioskUser = $KioskCredential.UserName
    $KioskPassword = $KioskCredential.Password
}

if ($KioskUser) {
    if ($KioskUser -match '^([^\\/@]+)[\\/](.+)$') {
        $KioskDomain = $Matches[1]
        $KioskUser   = $Matches[2]
    } elseif ($KioskUser -match '^(.+)@(.+)$') {
        $KioskUser   = $Matches[1]
        $KioskDomain = $Matches[2]
    }
} else {
    $inputUser = Read-Host "Enter existing Active Directory kiosk username (e.g. '$DefaultDomain\cow-user' or 'cow-user')"
    if ($inputUser -match '^([^\\/@]+)[\\/](.+)$') {
        $KioskDomain = $Matches[1]
        $KioskUser   = $Matches[2]
    } elseif ($inputUser -match '^(.+)@(.+)$') {
        $KioskUser   = $Matches[1]
        $KioskDomain = $Matches[2]
    } else {
        $KioskUser = $inputUser
    }
}

if (-not $KioskDomain) {
    $KioskDomain = $DefaultDomain
}

if ([string]::IsNullOrWhiteSpace($KioskUser) -or ($KioskUser -in @(".", "..")) -or ($KioskUser -notmatch '^[a-zA-Z0-9._-]+$')) {
    throw "Invalid KioskUser '$KioskUser': only alphanumeric, '.', '_', and '-' characters (not '.' or '..') are allowed."
}
if ($KioskDomain -and (($KioskDomain -in @(".", "..")) -or ($KioskDomain -notmatch '^[a-zA-Z0-9._-]+$'))) {
    throw "Invalid KioskDomain '$KioskDomain': only alphanumeric, '.', '_', and '-' characters (not '.' or '..') are allowed."
}

if (-not $KioskPassword) {
    $promptUser = if ($KioskDomain) { "$KioskDomain\$KioskUser" } else { $KioskUser }
    $KioskPassword = Read-Host "Enter password for AD user '$promptUser'" -AsSecureString
}
$RemoteKioskCred = New-Object System.Management.Automation.PSCredential("$KioskDomain\$KioskUser", $KioskPassword)
$RemoteDesfireCred = if ($DesfireKey) {
    New-Object System.Management.Automation.PSCredential("desfire", $DesfireKey)
} else {
    $null
}

# --- 3. Deploy to Each Remote Computer ---
foreach ($Target in $ComputerName) {
    Write-Host "`n=== Deploying cow-fus to $Target ===" -ForegroundColor Cyan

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
        # 1. Stop existing service/processes and prepare directories on remote host
        Invoke-Command -Session $Session -ScriptBlock {
            $ErrorActionPreference = "Stop"
            $BinDir  = "C:\Program Files\cow-fus"
            $DataDir = "C:\ProgramData\cow-fus"
            $ProfDir = "$DataDir\profiles"

            if (Get-Service -Name "cow-fus" -ErrorAction SilentlyContinue) {
                Write-Host "[$env:COMPUTERNAME] Stopping existing cow-fus service..."
                Stop-Service -Name "cow-fus" -Force -ErrorAction SilentlyContinue
                & "$BinDir\cow-fus.exe" uninstall 2>$null | Out-Null
            }
            Get-Process -Name "cow-fus" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500

            # Ensure Secondary Logon service (seclogon) is running (required by CreateProcessWithLogonW)
            Set-Service -Name "seclogon" -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name "seclogon" -ErrorAction SilentlyContinue

            # Ensure Windows Smart Card service (SCardSvr) is running (for DT584TM integrated RFID/Mifare)
            Set-Service -Name "SCardSvr" -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name "SCardSvr" -ErrorAction SilentlyContinue

            New-Item -ItemType Directory -Force -Path $BinDir, $ProfDir | Out-Null
        }

        # 2. Copy cow-fus.exe (if hash differs) and cow-fus.toml to remote host
        $LocalExeHash = (Get-FileHash -Path $ResolvedExe -Algorithm SHA256).Hash
        $RemoteExeHash = Invoke-Command -Session $Session -ScriptBlock {
            $RemoteExe = "C:\Program Files\cow-fus\cow-fus.exe"
            if (Test-Path $RemoteExe) {
                return (Get-FileHash -Path $RemoteExe -Algorithm SHA256).Hash
            }
            return ""
        }
        if ($LocalExeHash -ne $RemoteExeHash) {
            Write-Host "[$Target] Copying cow-fus.exe (SHA256 changed)..."
            Copy-Item -Path $ResolvedExe -Destination "C:\Program Files\cow-fus\cow-fus.exe" -ToSession $Session -Force
        } else {
            Write-Host "[$Target] cow-fus.exe is already up to date (SHA256 matches)." -ForegroundColor Gray
        }

        Write-Host "[$Target] Copying cow-fus.toml (encrypting desfire_key with DPAPI and restricting ACLs)..."
        Invoke-Command -Session $Session -ArgumentList $TomlContent, $RemoteDesfireCred -ScriptBlock {
            param($Toml, [System.Management.Automation.PSCredential]$InjectedDesfireCred)
            $ErrorActionPreference = "Stop"
            $DataDir = "C:\ProgramData\cow-fus"
            $CfgDest = "$DataDir\cow-fus.toml"

            # Restrict C:\ProgramData\cow-fus before writing config so files inside never inherit Users:RX
            icacls $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:RX" | Out-Null

            # Encrypt plaintext desfire_key in-memory using machine-scoped DPAPI before writing to disk
            $Toml = [regex]::Replace($Toml, '(?m)^(\s*desfire_key\s*=\s*)(["''])([^"'']*)\2', {
                param($m)
                $prefix = $m.Groups[1].Value
                $val    = $m.Groups[3].Value.Trim()
                $ptr    = [IntPtr]::Zero
                $plainBytes = $null
                try {
                    if ([string]::IsNullOrWhiteSpace($val) -and $InjectedDesfireCred -and $InjectedDesfireCred.Password) {
                        $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($InjectedDesfireCred.Password)
                        $val = [System.Runtime.InteropServices.Marshal]::PtrToStringUni($ptr).Trim()
                    }
                    if ([string]::IsNullOrWhiteSpace($val) -or $val.StartsWith("dpapi:")) {
                        return $m.Value
                    }
                    Add-Type -AssemblyName System.Security
                    $entropy    = [System.Text.Encoding]::UTF8.GetBytes("cow-fus-desfire-v1")
                    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($val)
                    $encBytes   = [System.Security.Cryptography.ProtectedData]::Protect(
                        $plainBytes,
                        $entropy,
                        [System.Security.Cryptography.DataProtectionScope]::LocalMachine
                    )
                    $b64 = [Convert]::ToBase64String($encBytes)
                    return "${prefix}`"dpapi:$b64`""
                } finally {
                    if ($plainBytes) { [Array]::Clear($plainBytes, 0, $plainBytes.Length) }
                    if ($ptr -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr) }
                }
            })

            [System.IO.File]::WriteAllText($CfgDest, $Toml, (New-Object System.Text.UTF8Encoding($false)))
            icacls $CfgDest /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
        }

        # 3. Configure automatic sign-in (LSA DefaultPassword + Winlogon) for existing AD user
        Invoke-Command -Session $Session -ArgumentList $KioskDomain, $KioskUser, $RemoteKioskCred -ScriptBlock {
            param(
                [string]$domainName,
                [string]$user,
                [System.Management.Automation.PSCredential]$cred
            )
            $ErrorActionPreference = "Stop"

            # Ensure the domain user is a member of the local Users group (S-1-5-32-545)
            try {
                $fullUser = if ($domainName) { "$domainName\$user" } else { $user }
                $UsersGroup = Get-LocalGroup -SID "S-1-5-32-545"
                Add-LocalGroupMember -Group $UsersGroup -Member $fullUser -ErrorAction SilentlyContinue
            } catch {}

            Write-Host "[$env:COMPUTERNAME] Configuring automatic sign-in (LSA DefaultPassword + Winlogon) for $domainName\$user..."

            # Write the DefaultPassword LSA secret directly via advapi32.dll from SecureString
            # without keeping a plaintext password string in managed memory.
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

            # Ensure Winlogon registry keys are set for automatic logon
            $Winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
            Set-ItemProperty -Path $Winlogon -Name "AutoAdminLogon"    -Value "1" -Type String
            Set-ItemProperty -Path $Winlogon -Name "ForceAutoLogon"    -Value "1" -Type String
            Set-ItemProperty -Path $Winlogon -Name "DefaultDomainName" -Value $domainName -Type String
            Set-ItemProperty -Path $Winlogon -Name "DefaultUserName"   -Value $user -Type String
            Remove-ItemProperty -Path $Winlogon -Name "DefaultPassword" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $Winlogon -Name "AutoLogonCount"  -ErrorAction SilentlyContinue

            # Enable 'Launch folder windows in a separate process' (SeparateProcess = 1) system-wide
            # so secondary user Explorer instances do not hand off to the desktop shell process.
            $ExpAdvanced = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
            if (-not (Test-Path $ExpAdvanced)) { New-Item -Path $ExpAdvanced -Force | Out-Null }
            Set-ItemProperty -Path $ExpAdvanced -Name "SeparateProcess" -Value 1 -Type DWord

            # Pre-configure HKLM policies before reboot so Explorer/StartMenuExperienceHost hides
            # Windows Sign out, Lock, and Switch Account immediately at autologon (Win+L is handled by cow-fus).
            $SysPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
            if (-not (Test-Path $SysPol)) { New-Item -Path $SysPol -Force | Out-Null }
            Set-ItemProperty -Path $SysPol -Name "DisableLockWorkstation" -Value 1 -Type DWord
            Set-ItemProperty -Path $SysPol -Name "HideFastUserSwitching"  -Value 1 -Type DWord

            $ExpPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
            if (-not (Test-Path $ExpPol)) { New-Item -Path $ExpPol -Force | Out-Null }
            Set-ItemProperty -Path $ExpPol -Name "NoLogoff"        -Value 1 -Type DWord
            Set-ItemProperty -Path $ExpPol -Name "StartMenuLogOff" -Value 1 -Type DWord

            foreach ($pm in @("HideSignOut", "HideLock", "HideSwitchAccount")) {
                $pmPath = "HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Start\$pm"
                if (-not (Test-Path $pmPath)) { New-Item -Path $pmPath -Force | Out-Null }
                Set-ItemProperty -Path $pmPath -Name "value" -Value 1 -Type DWord
            }

            Write-Host "[$env:COMPUTERNAME] Autologon configured for $domainName\$user." -ForegroundColor Green
        }

        # 4. Configure permissions and ensure clean shell environment
        if ($enableLockUserIsolation) {
            Write-Host "[$Target] Provisioning isolated lock-screen user '$LockUser'..." -ForegroundColor Cyan
            Invoke-Command -Session $Session -ArgumentList $LockUser -ScriptBlock {
                param($lu)
                $ErrorActionPreference = "Stop"
                $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
                $bytes = New-Object byte[] 24
                $rng.GetBytes($bytes)
                $rng.Dispose()
                $plainPwd = [Convert]::ToBase64String($bytes) + "aA1!"
                [Array]::Clear($bytes, 0, $bytes.Length)
                $secPwd = New-Object System.Security.SecureString
                foreach ($ch in $plainPwd.ToCharArray()) { $secPwd.AppendChar($ch) }
                $secPwd.MakeReadOnly()

                if (Get-LocalUser -Name $lu -ErrorAction SilentlyContinue) {
                    Set-LocalUser -Name $lu -Password $secPwd -PasswordNeverExpires $true
                } else {
                    New-LocalUser -Name $lu -Password $secPwd -FullName "cow-fus Lock UI" -Description "Isolated account for CowLock browser" -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
                }
                $usersGrp = Get-LocalGroup -SID "S-1-5-32-545"
                Add-LocalGroupMember -Group $usersGrp -Member $lu -ErrorAction SilentlyContinue

                Add-Type -AssemblyName System.Security
                $entropy = [System.Text.Encoding]::UTF8.GetBytes("cow-fus-desfire-v1")
                $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($plainPwd)
                $encBytes = [System.Security.Cryptography.ProtectedData]::Protect(
                    $plainBytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
                $b64Pwd = [Convert]::ToBase64String($encBytes)
                [Array]::Clear($plainBytes, 0, $plainBytes.Length)
                Remove-Variable -Name plainPwd -ErrorAction SilentlyContinue

                $cfgPath = "C:\ProgramData\cow-fus\cow-fus.toml"
                $toml = Get-Content -Path $cfgPath -Raw -Encoding UTF8
                if ($toml -match '(?m)^\s*lock_user\s*=') {
                    $toml = [regex]::Replace($toml, '(?m)^(\s*lock_user\s*=\s*).*$', "`${1}`"$lu`"")
                } else {
                    $toml += "`nlock_user = `"$lu`"`n"
                }
                if ($toml -match '(?m)^\s*lock_password\s*=') {
                    $toml = [regex]::Replace($toml, '(?m)^(\s*lock_password\s*=\s*).*$', "`${1}`"dpapi:$b64Pwd`"")
                } else {
                    $toml += "lock_password = `"dpapi:$b64Pwd`"`n"
                }
                [System.IO.File]::WriteAllText($cfgPath, $toml, (New-Object System.Text.UTF8Encoding($false)))
                icacls $cfgPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null

                $lockProf = "C:\ProgramData\cow-fus\lock-profiles"
                New-Item -ItemType Directory -Force -Path $lockProf | Out-Null
                icacls $lockProf /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${lu}:RX" "${lu}:(OI)(CI)(IO)M" | Out-Null
            }
        }

        if ($AppLockerMode -ne "None") {
            $policyFile = Join-Path $PSScriptRoot "policies\applocker-kiosk.xml"
            if (-not (Test-Path $policyFile)) {
                throw "AppLocker policy template not found: $policyFile"
            }
            $policyXml = Get-Content -Path $policyFile -Raw -Encoding UTF8
            Write-Host "[$Target] Applying kiosk AppLocker policy (Mode=$AppLockerMode, Merge=$(-not $ReplaceAppLockerPolicy.IsPresent))..." -ForegroundColor Cyan
            Invoke-Command -Session $Session -ArgumentList $policyXml, $AppLockerMode, $ReplaceAppLockerPolicy.IsPresent -ScriptBlock {
                param($xmlText, $mode, $replaceExisting)
                $ErrorActionPreference = "Stop"
                $xml = New-Object System.Xml.XmlDocument
                $xml.LoadXml($xmlText)
                $enf = if ($mode -eq "Enforce") { "Enabled" } else { "AuditOnly" }
                foreach ($rc in $xml.SelectNodes("//RuleCollection")) {
                    $rc.SetAttribute("EnforcementMode", $enf)
                }
                Set-Service -Name "AppIDSvc" -StartupType Automatic -ErrorAction SilentlyContinue
                Start-Service -Name "AppIDSvc" -ErrorAction SilentlyContinue

                $backupPath = "C:\ProgramData\cow-fus\applocker-backup.xml"
                if (-not (Test-Path $backupPath)) {
                    $backupDir = Split-Path -Path $backupPath -Parent
                    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
                    $existingXml = Get-AppLockerPolicy -Local -Xml -ErrorAction SilentlyContinue
                    if ([string]::IsNullOrWhiteSpace($existingXml)) {
                        $existingXml = '<AppLockerPolicy Version="1" />'
                    }
                    [System.IO.File]::WriteAllText($backupPath, $existingXml, (New-Object System.Text.UTF8Encoding($false)))
                    icacls $backupPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
                    Write-Host "[$env:COMPUTERNAME] Backed up previous local AppLocker policy to '$backupPath'." -ForegroundColor Cyan
                }

                $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-applocker-" + [Guid]::NewGuid().ToString("N") + ".xml")
                try {
                    $xml.Save($tmp)
                    if ($replaceExisting) {
                        Set-AppLockerPolicy -XmlPolicy $tmp
                    } else {
                        Set-AppLockerPolicy -XmlPolicy $tmp -Merge
                    }
                } finally {
                    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
                }
            }
        }

        Invoke-Command -Session $Session -ArgumentList $KioskDomain, $KioskUser -ScriptBlock {
            param($domainName, $user)
            $fullUser = if ($domainName) { "$domainName\$user" } else { $user }
            icacls "C:\Program Files\cow-fus" /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
            icacls "C:\ProgramData\cow-fus" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:RX" | Out-Null
            icacls "C:\ProgramData\cow-fus\cow-fus.toml" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
            icacls "C:\ProgramData\cow-fus\profiles" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${fullUser}:RX" "${fullUser}:(OI)(CI)(IO)M" | Out-Null

            try {
                $Account = New-Object System.Security.Principal.NTAccount($fullUser)
                $Sid = $Account.Translate([System.Security.Principal.SecurityIdentifier]).Value
                $HivePath = "C:\Users\$user\NTUSER.DAT"
                $UnloadedHive = $false
                if (-not (Test-Path "Registry::HKEY_USERS\$Sid") -and (Test-Path $HivePath)) {
                    reg load "HKU\$Sid" $HivePath 2>$null | Out-Null
                    $UnloadedHive = $true
                }
                if (Test-Path "Registry::HKEY_USERS\$Sid") {
                    $UserWinlogon = "Registry::HKEY_USERS\$Sid\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
                    Remove-ItemProperty -Path $UserWinlogon -Name "Shell" -ErrorAction SilentlyContinue
                }
                if ($UnloadedHive) {
                    [gc]::Collect()
                    Start-Sleep -Milliseconds 300
                    reg unload "HKU\$Sid" 2>$null | Out-Null
                }
            } catch {}
        }

        # 5. Install and start the cow-fus Windows service
        Invoke-Command -Session $Session -ArgumentList $SkipReboot.IsPresent, $KioskDomain, $KioskUser -ScriptBlock {
            param($NoReboot, $domainName, $user)
            $BinExe   = "C:\Program Files\cow-fus\cow-fus.exe"
            $CfgDest  = "C:\ProgramData\cow-fus\cow-fus.toml"
            $fullUser = if ($domainName) { "$domainName\$user" } else { $user }

            Write-Host "[$env:COMPUTERNAME] Installing cow-fus service..."
            & $BinExe install -config $CfgDest -kiosk-user $fullUser
            if ($LASTEXITCODE -ne 0) {
                throw "cow-fus.exe install failed with exit code $LASTEXITCODE"
            }

            if (-not $NoReboot) {
                Write-Host "[$env:COMPUTERNAME] Rebooting remote computer (skipping service start before reboot)..." -ForegroundColor Cyan
                shutdown.exe /r /t 2 /f /c "cow-fus installed - rebooting"
            } else {
                Write-Host "[$env:COMPUTERNAME] Starting cow-fus service..."
                Start-Service -Name "cow-fus"
                Start-Sleep -Seconds 2
                $svc = Get-Service -Name "cow-fus"
                Write-Host "[$env:COMPUTERNAME] Service status: $($svc.Status)" -ForegroundColor Green

                $LogFile = "C:\ProgramData\cow-fus\launcher.log"
                if (Test-Path $LogFile) {
                    Write-Host "[$env:COMPUTERNAME] Recent log output:" -ForegroundColor Gray
                    Get-Content -Path $LogFile -Tail 10
                }
                Write-Host "[$env:COMPUTERNAME] -SkipReboot specified: skipping automatic reboot." -ForegroundColor Yellow
            }
        }
    } finally {
        Remove-PSSession -Session $Session -ErrorAction SilentlyContinue
    }
}
} finally {
    if ($TempReleaseDir -and (Test-Path $TempReleaseDir)) {
        Remove-Item -Path $TempReleaseDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

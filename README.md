# 🐄 cow-fus

**Open-source Fast User Switching (FUS) for healthcare Computers on Wheels (COWs / WOWs).**

`cow-fus` is a lightweight, self-hosted alternative to enterprise tap-and-go platforms like Imprivata OneSign. It enables clinicians to rapidly switch sessions on shared hospital workstations using PC/SC RFID/NFC proximity badges—preserving active workflows, enforcing idle lockouts, and keeping clinical carts moving without per-seat license lock-in.

[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6.svg)](#requirements)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#build--quick-start)
[![Website](https://img.shields.io/badge/website-GitHub%20Pages-2e7dd1.svg)](https://pjlammertyn.github.io/cow-fus/)

---

## Why cow-fus?

Shared clinical workstations require rapid authentication without sacrificing security. Creating or switching full Windows user profiles typically takes 10–30+ seconds, slowing down care delivery. `cow-fus` runs clinicians on a single shared Windows autologon kiosk account and swaps only the authenticated user session:

- **PC/SC Smart Card & DESFire EV1 Support:** Reads badges exclusively from physical Windows Smart Card (`winscard.dll`) readers (e.g., integrated DT Research DT584TM readers, HID Global OMNIKEY 5022)—keyboard-wedge input is disabled. Supports explicit `"desfire"` (AES-authenticated DESFire EV1 data) or `"uid"` (MIFARE card UID) modes.
- **Shift Credential Cache (`shift_ttl`):** Clinicians enter their password once per shift; it is held in memory encrypted with AES-256-GCM (`shiftStore`, default `12h`, set `shift_ttl = "0s"` to disable caching). Plaintext passwords are never written to disk or logs.
- **Tap-to-Lock & Tap-to-Switch:** Tapping the active clinician's own badge immediately locks the cart; tapping another clinician's badge switches straight to their session (or clears the previous session and prompts for a password if not yet cached).
- **One-Time Badge Self-Enrollment:** Unrecognized badges show a 60-second enrollment prompt requiring explicit opt-in checkbox confirmation (with a cancel option) before linking on valid AD login. A 1-to-1 mapping is stored in `C:\ProgramData\cow-fus\badges.json` and automatically pruned after 12 hours.
- **Active Directory & Entra ID Seamless SSO:** Binds via native Windows LDAP (`wldap32.dll` with `LDAP_OPT_SIGN` and `LDAP_OPT_ENCRYPT`) for badge lookups (`employeeID`) and password verification. Configuring `tenant_id`/`client_id` disables the mock IdP fallback and adds Microsoft Entra Seamless SSO domains to the work browser's `--auth-server-allowlist` (password verification remains AD LDAP; no OIDC/PKCE flow is implemented).
- **Per-User Network Drives & Hub (`/app`):** Synchronously maps `G:` (`share_shared`) and `U:` (`share_personal` with `{username}`) using the active clinician's AD credentials and redirects the `Documents` known folder to `U:\`. Launches a disposable Microsoft Edge profile pointing at `/app` (quick buttons for Outlook Online, optional configured Intranet via `intranet_url`, Lock via `/lock`, and Sign-off via `/signout`), automatically reopening if closed.
- **Optional EHR SSO (Multi-Toolkit):** Automates login/logout for Java Swing (`jab` via `windowsaccessbridge-64.dll`), WPF/.NET (`wpf`), general UI Automation (`uia`), browsers (`browser`, with optional `ehr_logout_url`), classic Win32 (`win32`), keyboard fallback (`keys`), or auto-detection (`auto`) via `ehr_type` in `cow-fus.toml`. Fails closed by terminating the EHR process if logout fails.
- **Energy-Saving Screensaver:** Blanks the lock screen to black and lowers polling frequency after 5 minutes of inactivity; any mouse, touch, keyboard, or badge event wakes it immediately.

---

## Architecture

`cow-fus` is a single Go binary (`cow-fus.exe`) running in cooperating roles:

1. **Launcher Service / Controller (`main.go`, Session 0):** Manages the session state machine (`machine.go`), monitors PC/SC smart card readers (`badge.go`), spawns child processes inside Windows Job Objects (`winproc.go`), and hosts the loopback HTTP server (`server.go`).
2. **Interactive UI Helper (`helper.go`, Session 1):** Runs in the console session, creates and switches between the `winsta0\Default` and `winsta0\CowLock` desktops (`SwitchDesktop`), tracks idle time (`GetLastInputInfo`) every second, manages `G:`/`U:` network drives, enforces low-level keyboard hooks (`Win+E`, `Win+L`), handles Java Access Bridge EHR SSO, and closes non-protected user windows on user switch.
3. **Loopback IdP & Work-App Hub (`server.go`, `127.0.0.1:8765`):** Serves `/authorize`, `/login`, `/badge-poll`, `/badge-clear`, `/app` (with `/lock`, `/signout`, `/app/hb`, and `/app/closed`), and AES-256-GCM encrypted `/helper/*` IPC endpoints.

```mermaid
flowchart TB
    subgraph S0["Session 0: cow-fus service (SYSTEM)"]
        SM["State Machine (machine.go)<br/>BOOT / READY / ACTIVE / LOCKED / RESETTING"]
        IDP["Loopback Server (server.go)<br/>/authorize, /login, /badge-poll, /app, /helper/*"]
        SC["PC/SC Smart Card Watcher (badge.go)<br/>winscard.dll + DESFire EV1 + AD LDAP"]
        SP["Process Spawner + Job Objects (winproc.go)<br/>KILL_ON_JOB_CLOSE + Protected Helper DACL"]
        SM <--> IDP
        SC --> IDP
        SM --> SP
    end

    subgraph S1["Session 1: Interactive Console (Shared AD Kiosk Account)"]
        subgraph DLock["Desktop: winsta0\CowLock"]
            LB["Lock/Login Browser (m.screen)<br/>Edge Kiosk Mode (--kiosk) + 5m Screensaver"]
        end

        subgraph DDef["Desktop: winsta0\Default"]
            HLP["UI Helper (helper.go)<br/>SwitchDesktop, GetLastInputInfo, Drives, WM_CLOSE"]
            WB["Work Browser (m.work)<br/>Edge (/app: Outlook, Intranet, Lock)"]
            EHR["Optional EHR Fat Client (JAB SSO)"]
            EXP["File Explorer (explorer.exe)<br/>Mapped drives: G: and U:"]
        end
    end

    LB -- "POST /login & GET /badge-poll" --> IDP
    WB -- "GET /cb & POST /lock, /signout, /app/hb" --> IDP
    HLP <-- "1s Heartbeat & AES-GCM Commands (/helper/poll)" --> IDP
    SP -- "CreateProcessAsUser (CowLock)" --> LB
    SP -- "CreateProcessAsUser (Default)" --> HLP
    SP -- "CreateProcessAsUser (Default)" --> WB
    SP -- "CreateProcessAsUser (Default)" --> EHR
```

### State Machine Lifecycle

```mermaid
stateDiagram-v2
    [*] --> BOOT
    BOOT --> RESETTING : Helper active (startup)
    RESETTING --> READY : Wipe profiles, restart EHR, show CowLock login

    READY --> ACTIVE : Badge scan / login (map G:/U:, open work browser, switch to Default)

    ACTIVE --> LOCKED : Idle >= T1, Lock button, Win+L, or owner badge tap
    LOCKED --> ACTIVE : Same user badge (instant resume)
    LOCKED --> ACTIVE : Other cached user badge (switchOwner)

    ACTIVE --> RESETTING : Other uncached user badge / Helper lost / Session change
    LOCKED --> RESETTING : Locked >= T2 / Other uncached user badge / Session change
```

---

## Windows OS Primitives & Security

- **Dual Desktops (`winsta0\Default` vs. `winsta0\CowLock`):** Clinician apps and the work browser run on `Default`; the lock/login browser runs isolated on `CowLock`. Window station and desktop ACEs exclude `WRITE_DAC`, `WRITE_OWNER`, `DELETE`, `DESKTOP_HOOKCONTROL`, `DESKTOP_JOURNALRECORD`, `DESKTOP_JOURNALPLAYBACK`, and `DESKTOP_SWITCHDESKTOP` for interactive processes. `CowLock` and the helper process receive Protected DACLs owned by `SYSTEM` with `(A;;RC;;;OW)` (removing implicit `WRITE_DAC` from the owner). `deploy-remote.ps1` provisions a dedicated local `CowLockUI` lock-screen user by default (pass `-SkipLockUserIsolation` to opt out); with `lock_user` configured, the lock browser runs under that account, `CowLock` drops `INTERACTIVE` completely, and `/authorize` / `/cb` tokens redirect via a `0600` `launch.html` file instead of appearing on Edge's command line.
- **Job Objects, Protected Helper IPC & EHR Worker:** Every spawned process runs inside a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. `cow-fus.exe helper` receives its IPC token through the `COW_FUS_HELPER_TOKEN` environment variable (cleared immediately via `os.Unsetenv`, never passed on the command line), applies a Protected Process/Thread DACL and fails closed if restricting `TokenDefaultDacl` on a duplicated primary token fails (preventing kiosk user access to secondary Go runtime threads), and receives AES-256-GCM encrypted, timestamp-checked commands over `/helper/poll`. EHR SSO runs in a short-lived `cow-fus.exe ehr-worker` process spawned directly by the service with the normal user token (no helper IPC token, no `CowLock` handle; config and password sent over an anonymous stdin pipe) so Java Access Bridge (`CreateFileMapping`) and UIA work without weakening the helper token, and `explorer.exe` is launched directly by the service under the normal user token.
- **Clean Per-User Session & Drive Isolation:** On logout, lock-timeout reset, or user switch, `unmapUserDrivesLocked` clears the clipboard, closes Explorer windows, restores the `Documents` folder, cancels `G:`/`U:`, runs `net use * /delete /y`, and purges `HKCU\Network` and `MountPoints2` caches so the next clinician never inherits an SMB session. Reset/switch also cleans kiosk `%TEMP%`, `Downloads`, and `Desktop`, and protects shell processes by verified executable path.
- **Session & CSRF Protection:** `/authorize` exchanges a single-use bootstrap claim for an `HttpOnly`, `SameSite=Strict` `flow_tok` cookie (never placed on Edge's command line). Both `/authorize` and `/cb` return a `200 OK` same-origin `<meta http-equiv="refresh">` instead of an HTTP `303` redirect after setting `SameSite=Strict` cookies (`flow_tok`, `sid`), because `file://` `launch.html` initiates a cross-site navigation that would otherwise withhold `Strict` cookies across a redirect chain. Actions on `/app` require a valid `X-CSRF-Token`. Browser profiles disable Edge's password manager and WAM implicit sign-in (`msSingleSignOn`, `msImplicitSignin`).
- **Kiosk Lockdown Policies:** While active, `cow-fus` manages HKLM and per-user `HKEY_USERS\<KioskUserSID>` policies (`DisableLockWorkstation`, `HideFastUserSwitching`, `DisableTaskMgr`, `NoLogoff`, `StartMenuLogOff`, and lock-screen `DisableChangePassword` / `NoClose`) so clinicians never fall into the underlying kiosk account's Windows lock screen. `Win+L` is intercepted and routed to `cow-fus` lock.
- **Strict ACLs, AppLocker & DPAPI Secrets:** Both `cow-fus.exe install` and `scripts\deploy-remote.ps1` disable NTFS inheritance on `C:\ProgramData\cow-fus` and restrict `cow-fus.toml` exclusively to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`. `C:\ProgramData\cow-fus\profiles` (and `lock-profiles` when `lock_user` is enabled) grants `RX` on the root and inherit-only `Modify` (`(OI)(CI)(IO)M`) on children, rejecting reparse points before wiping. Plaintext `desfire_key` and `lock_password` values are encrypted with machine-scoped Windows DPAPI (`LocalMachine`, entropy `cow-fus-desfire-v1`) as `"dpapi:<base64>"`. Optional `desfire_diversify = true` enables NXP AN10922 AES-128 per-card key diversification; this limits the blast radius of a compromised card (preventing one card's key from cloning other cards), while a compromised cart still holds the DPAPI-protected master key (protecting against cart compromise requires a hardware SAM in the smartcard reader). An AppLocker policy template (`scripts/policies/applocker-kiosk.xml`) covers `Exe` and `Script` rule collections (not `Dll`, `Msi`, or `Appx`, which require per-cart `AuditOnly` profiling) to block user execution outside `%ProgramFiles%` and non-writable `%WINDIR%` folders. Both `scripts\deploy-remote.ps1` and `scripts\policies\Apply-KioskAppLocker.ps1` back up any existing local AppLocker policy to `C:\ProgramData\cow-fus\applocker-backup.xml` (SYSTEM/Admins ACL) and apply with `-Merge` by default (`-ReplaceAppLockerPolicy` / `-ReplaceExistingPolicy` to overwrite); reverting via `Apply-KioskAppLocker.ps1 -Mode Revert` or `uninstall-remote.ps1 -RevertHardening` restores the saved backup and refuses to wipe local rules globally unless `-ForceClearAllLocalAppLocker` is explicitly passed.

---

## Requirements

- **OS:** Windows 10 (21H2+) or Windows 11 (Pro / Enterprise).
- **Directory:** On-premises Active Directory (LDAP/Kerberos); optional Microsoft Entra ID tenant for Seamless SSO browser allowlisting.
- **Hardware:** Physical USB or integrated PC/SC RFID/NFC smart card reader (e.g., DT584TM integrated reader, HID OMNIKEY 5022).
- **Privileges:** Local Administrator rights for service installation, policy enforcement, and autologon configuration.
- **Build Toolchain:** Go 1.25+ on Windows (only dependency outside stdlib is `golang.org/x/sys`) and Node.js 24+ (for bundling the Vite frontend).

---

## Build & Quick Start

### 1. Build from Source

```powershell
npm --prefix web ci
npm --prefix web run build
go build -o cow-fus.exe .
```

`web/dist/` is gitignored and must be built with Vite before running `go build`, which embeds the built assets into `cow-fus.exe`.

### 2. Configure (`cow-fus.toml`)

Copy [`cow-fus.toml.example`](cow-fus.toml.example) to `cow-fus.toml` (gitignored) and customize for your environment. At runtime the service reads `C:\ProgramData\cow-fus\cow-fus.toml`:

```toml
addr           = "127.0.0.1:8765"
app            = "" # Optional fat client EHR command line (leave empty to disable)
browser        = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
domain         = "example.lan"
share          = '::{20D04FE0-3AEA-1069-A2D8-08002B30309D}'
share_shared   = '\\filesrvr.example.lan\Shared'
share_personal = '\\filesrvr.example.lan\personal\{username}'

# Optional intranet link shown on /app (must start with https:// or http://)
intranet_url = ""

# Optional comma-separated extra domains for Edge --auth-server-allowlist
auth_allowlist = ""

# Optional Entra ID Seamless SSO settings (disables mock IdP and adds Entra domains to --auth-server-allowlist)
tenant_id = ""
client_id = ""

windowed    = false
debug       = false # Show a live scrollable debug log panel on login and menu screens
t1          = "120s"
t2          = "3600s"
close_grace = "5s"
profiles    = "" # Default: C:\ProgramData\cow-fus\profiles

# Badge identification mode: "uid" (card UID) or "desfire" (encrypted DESFire data)
# Required in service mode unless desfire_key is set.
badge_id_mode = "desfire"

# DESFire EV1 AES settings (never commit a plaintext key; supply at deploy time)
desfire_key    = ""
desfire_aid    = "EE0003"
desfire_key_no = 1
desfire_file   = 1
desfire_offset = 0
desfire_length = 3
desfire_format = "binary_be"
desfire_digits = 6
```

Run locally in debug mode (everything in the current session):

```powershell
.\cow-fus.exe run -config .\cow-fus.toml
```

### 3. Deploy Remotely (`scripts\deploy-remote.ps1`)

Deploy to one or more COWs over WinRM with an existing Active Directory account for Windows Autologon:

```powershell
.\scripts\deploy-remote.ps1 `
    -ComputerName "COW01" `
    -Credential (Get-Credential) `
    -KioskUser "example.lan\kioskuser" `
    -UseSSL `
    -SkipReboot
```

By default, `deploy-remote.ps1` downloads and SHA256-verifies the latest GitHub release (`cow-fus_<tag>_windows_amd64.zip` + `checksums.txt`) and provisions an isolated `CowLockUI` lock-screen user (pass `-SkipLockUserIsolation` to opt out; `-IsolateLockUser` remains accepted for compatibility), so no Go or Node.js toolchain is required on the admin workstation. Pass `-Version "v0.1.0"` to pin a release, `-ExpectedSha256 <hash>` to pin the zip digest out-of-band, `-RequireSignature` / `-ExpectedSignerSubject` / `-ExpectedSignerThumbprint` to enforce Authenticode verification (when `WINDOWS_SIGN_PFX_B64` / `WINDOWS_SIGN_PFX_PASSWORD` secrets are configured in `.github/workflows/release.yml`), `-AppLockerMode AuditOnly|Enforce` to apply `scripts/policies/applocker-kiosk.xml`, `-ExePath <path>` to deploy a prebuilt binary, or `-LocalBuild` to run `go build` locally (requires `web/dist/` built first via `npm --prefix web ci && npm --prefix web run build`). Pass `-KioskCredential` (or use the interactive `SecureString` prompts) for the kiosk password and DESFire key.

`deploy-remote.ps1` automates:
1. Downloading and SHA256-verifying `cow-fus.exe` from the latest GitHub release (or using `-Version` / `-ExePath` / `-LocalBuild`), then stopping any existing `cow-fus` service/processes.
2. Ensuring **Secondary Logon (`seclogon`)** and **Windows Smart Card (`SCardSvr`)** are running and set to Automatic.
3. Copying `cow-fus.exe` (when SHA256 changes), encrypting `desfire_key` with machine-scoped DPAPI (`cow-fus-desfire-v1`), writing `C:\ProgramData\cow-fus\cow-fus.toml`, and locking down ACLs.
4. Configuring Windows Autologon via the `DefaultPassword` LSA secret (`advapi32.dll`, memory zeroed after use) and Winlogon registry keys.
5. Granting `Modify` on `C:\ProgramData\cow-fus\profiles` to the kiosk account and installing/starting the `cow-fus` service.

### 4. Uninstall (`scripts\uninstall-remote.ps1`)

Remove `cow-fus`, revert kiosk policies, disable Windows Autologon, and clear the `DefaultPassword` LSA secret:

```powershell
.\scripts\uninstall-remote.ps1 -ComputerName "COW01" -Credential (Get-Credential) -UseSSL
```

### 5. Manage Windows Autologon Independently

Enable or disable Windows Autologon without modifying `cow-fus` binaries, services, or kiosk policies:

```powershell
.\scripts\enable-autologon-remote.ps1 -ComputerName "COW01" -Credential (Get-Credential)
.\scripts\disable-autologon-remote.ps1 -ComputerName "COW01" -Credential (Get-Credential)
```

### 6. Build, Test & Release

The frontend uses Vite to bundle `web/{login,app,retry,debug}.js` and `web/style.css` (with `lit` and `@lit-labs/signals`) into `web/dist/`, which Go embeds into `cow-fus.exe`:

```powershell
npm --prefix web ci
npm --prefix web run build
npm --prefix web test
go test -race ./...
```

GitHub Actions CI (`.github/workflows/ci.yml`) runs frontend and Windows Go checks; pushing a `v*` tag triggers `.github/workflows/release.yml` to publish a Windows-only release (`cow-fus_<tag>_windows_amd64.zip` and `checksums.txt`). The static project website in `docs/` deploys to GitHub Pages via `.github/workflows/pages.yml` once `Settings -> Pages -> Source: GitHub Actions` is enabled.

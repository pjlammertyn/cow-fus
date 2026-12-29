//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWtsapi32         = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuery        = modWtsapi32.NewProc("WTSQueryUserToken")
	modUser32           = windows.NewLazySystemDLL("user32.dll")
	modKernel32         = windows.NewLazySystemDLL("kernel32.dll")
	modAdvapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW      = modAdvapi32.NewProc("LogonUserW")
	procImpersonate     = modAdvapi32.NewProc("ImpersonateLoggedOnUser")
	procCreateWithLogon = modAdvapi32.NewProc("CreateProcessWithLogonW")
	modWldap32          = windows.NewLazySystemDLL("wldap32.dll")
	procLdapInitW       = modWldap32.NewProc("ldap_initW")
	procLdapSetOptionW  = modWldap32.NewProc("ldap_set_optionW")
	procLdapBindSW      = modWldap32.NewProc("ldap_bind_sW")
	procLdapSearchSW    = modWldap32.NewProc("ldap_search_sW")
	procLdapFirstEntry  = modWldap32.NewProc("ldap_first_entry")
	procLdapNextEntry   = modWldap32.NewProc("ldap_next_entry")
	procLdapGetValuesW  = modWldap32.NewProc("ldap_get_valuesW")
	procLdapValueFreeW  = modWldap32.NewProc("ldap_value_freeW")
	procLdapMsgFree     = modWldap32.NewProc("ldap_msgfree")
	procLdapUnbind      = modWldap32.NewProc("ldap_unbind")
	procOpenDesktop     = modUser32.NewProc("OpenDesktopW")
	procCloseDesktop    = modUser32.NewProc("CloseDesktop")
)

const (
	logon32LogonInteractive    = 2
	logon32LogonNewCredentials = 9
	logon32ProviderDefault     = 0
	logon32ProviderWinNT50     = 3
	logonNetCredentialsOnly    = 0x00000002
)

// ---------------------------------------------------------------- Job objects

// Job wraps a Windows Job Object. Killing the job kills every process in it,
// including children, and KILL_ON_JOB_CLOSE makes everything die if the
// service itself dies (fail closed).
type Job struct{ h windows.Handle }

func NewJob() (*Job, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &Job{h: h}, nil
}

func (j *Job) Kill() {
	if j == nil || j.h == 0 {
		return
	}
	windows.TerminateJobObject(j.h, 1)
	windows.CloseHandle(j.h)
	j.h = 0
}

// ------------------------------------------------------------ Session / token

// Spawner starts processes in the interactive console session.
// debug: start as the current user (no session 0 / token needed).
type Spawner struct {
	token windows.Token
	sid   uint32
	debug bool
}

func (s *Spawner) Debug() bool       { return s.debug }
func (s *Spawner) SessionID() uint32 { return s.sid }

// UserSIDString returns the SID string (e.g. "S-1-5-21-...") of the interactive console user
// (or the current process user in debug mode), used to apply per-user HKCU policies as SYSTEM.
func (s *Spawner) UserSIDString() string {
	tok := s.token
	if tok == 0 {
		tok = windows.GetCurrentProcessToken()
	}
	u, err := tok.GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return ""
	}
	return u.User.Sid.String()
}

// Refresh acquires the primary token of the user logged on at the console.
// Needs SYSTEM (SE_TCB). Fails while nobody is logged on yet.
func (s *Spawner) Refresh() error {
	if s.token != 0 {
		s.token.Close()
		s.token = 0
	}
	sid := windows.WTSGetActiveConsoleSessionId()
	if sid == 0xFFFFFFFF {
		return errors.New("no active console session")
	}
	var t windows.Token
	r, _, e := procWTSQuery.Call(uintptr(sid), uintptr(unsafe.Pointer(&t)))
	if r == 0 {
		return fmt.Errorf("WTSQueryUserToken(session %d): %v", sid, e)
	}
	s.token = t
	s.sid = sid
	return nil
}

// Start launches exe in the given desktop ("default" or a custom name) of
// WinSta0 and puts it in job before it runs a single instruction.
func (s *Spawner) Start(job *Job, exe string, args []string, desktop string) (uint32, error) {
	return s.start(job, exe, args, nil, desktop, 0, false)
}

// StartHidden is Start without a console window (used for the console-subsystem
// helper, which otherwise shows a closable "DOS" window on the user's desktop).
func (s *Spawner) StartHidden(job *Job, exe string, args []string, extraEnv []string, desktop string) (uint32, error) {
	const createNoWindow = 0x08000000
	return s.start(job, exe, args, extraEnv, desktop, createNoWindow, true)
}

func buildEnvBlock(base *uint16, extra []string) ([]uint16, error) {
	var out []uint16
	if base != nil {
		const maxEnvUnits = 32768
		ptr := unsafe.Pointer(base)
		var prev uint16
		for i := 0; i < maxEnvUnits; i++ {
			cur := *(*uint16)(unsafe.Add(ptr, uintptr(i)*unsafe.Sizeof(uint16(0))))
			if (i == 0 && cur == 0) || (i > 0 && prev == 0 && cur == 0) {
				break
			}
			out = append(out, cur)
			prev = cur
		}
	}
	for _, kv := range extra {
		u, err := windows.UTF16FromString(kv)
		if err != nil {
			return nil, err
		}
		out = append(out, u...)
	}
	out = append(out, 0)
	return out, nil
}

const protectedProcessSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RC;;;OW)"

type tokenDefaultDacl struct {
	DefaultDacl *windows.ACL
}

// duplicateTokenWithProtectedDefaultDACL clones src into a primary token whose
// TokenDefaultDacl restricts newly created kernel objects (including secondary
// Go runtime threads) to SYSTEM, Administrators, and OWNER RIGHTS READ_CONTROL.
func duplicateTokenWithProtectedDefaultDACL(src windows.Token) (windows.Token, error) {
	const desired = windows.TOKEN_ASSIGN_PRIMARY |
		windows.TOKEN_DUPLICATE |
		windows.TOKEN_QUERY |
		windows.TOKEN_ADJUST_DEFAULT |
		windows.TOKEN_ADJUST_SESSIONID
	var dup windows.Token
	if err := windows.DuplicateTokenEx(src, desired, nil, windows.SecurityIdentification, windows.TokenPrimary, &dup); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(protectedProcessSDDL)
	if err != nil {
		dup.Close()
		return 0, fmt.Errorf("SecurityDescriptorFromString: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		dup.Close()
		if err == nil {
			err = errors.New("empty DACL")
		}
		return 0, fmt.Errorf("sd.DACL: %w", err)
	}
	tdd := tokenDefaultDacl{DefaultDacl: dacl}
	err = windows.SetTokenInformation(dup, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&tdd)), uint32(unsafe.Sizeof(tdd)))
	runtime.KeepAlive(sd)
	if err != nil {
		dup.Close()
		return 0, fmt.Errorf("SetTokenInformation(TokenDefaultDacl): %w", err)
	}
	return dup, nil
}

// protectProcessDACL locks the process and thread kernel objects with a Protected DACL
// granting GENERIC_ALL only to SYSTEM (SY) and Administrators (BA), restricting
// OWNER RIGHTS (OW) to READ_CONTROL, and assigning ownership to SYSTEM when permitted
// so the console kiosk user cannot restore WRITE_DAC or read the helper IPC token.
func protectProcessDACL(handles ...windows.Handle) {
	sd, err := windows.SecurityDescriptorFromString(protectedProcessSDDL)
	if err != nil {
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return
	}
	owner, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	for _, h := range handles {
		if h == 0 {
			continue
		}
		if owner != nil {
			if err := windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				owner, nil, dacl, nil); err == nil {
				continue
			}
		}
		_ = windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil, nil, dacl, nil)
	}
}

func (s *Spawner) start(job *Job, exe string, args []string, extraEnv []string, desktop string, extraFlags uint32, protectDACL bool) (uint32, error) {
	cmdline := windows.ComposeCommandLine(append([]string{exe}, args...))
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return 0, err
	}
	si := windows.StartupInfo{Desktop: windows.StringToUTF16Ptr(`winsta0\` + desktop)}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT) | extraFlags

	var curDir *uint16
	if filepath.IsAbs(exe) {
		if dir := filepath.Dir(exe); dir != "" {
			if fi, statErr := os.Stat(dir); statErr == nil && fi.IsDir() {
				curDir, _ = windows.UTF16PtrFromString(dir)
			}
		}
	}

	if s.token == 0 {
		var envPtr *uint16
		if len(extraEnv) > 0 {
			envBlock, err := buildEnvBlock(nil, append(os.Environ(), extraEnv...))
			if err != nil {
				return 0, err
			}
			envPtr = &envBlock[0]
			defer clear(envBlock)
		}
		err = windows.CreateProcess(nil, cl, nil, nil, false, flags, envPtr, curDir, &si, &pi)
	} else {
		var env *uint16
		if err := windows.CreateEnvironmentBlock(&env, s.token, false); err != nil {
			return 0, fmt.Errorf("CreateEnvironmentBlock: %w", err)
		}
		defer windows.DestroyEnvironmentBlock(env)
		envPtr := env
		if len(extraEnv) > 0 {
			envBlock, err := buildEnvBlock(env, extraEnv)
			if err != nil {
				return 0, err
			}
			envPtr = &envBlock[0]
			defer clear(envBlock)
		}
		tok := s.token
		if protectDACL {
			dupTok, err := duplicateTokenWithProtectedDefaultDACL(s.token)
			if err != nil {
				return 0, fmt.Errorf("restrict helper TokenDefaultDacl: %w", err)
			}
			defer dupTok.Close()
			tok = dupTok
		}
		err = windows.CreateProcessAsUser(tok, nil, cl, nil, nil, false, flags, envPtr, curDir, &si, &pi)
	}
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", exe, err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	if protectDACL && s.token != 0 {
		protectProcessDACL(pi.Process, pi.Thread)
	}

	if job != nil {
		if err := windows.AssignProcessToJobObject(job.h, pi.Process); err != nil {
			windows.TerminateProcess(pi.Process, 1)
			return 0, fmt.Errorf("assign to job: %w", err)
		}
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return 0, err
	}
	logf("spawned %s (PID %d) on desktop %s", exe, pi.ProcessId, desktop)
	return pi.ProcessId, nil
}

func system32Exe(name string) string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		return filepath.Join(sysDir, name)
	}
	return filepath.Join(`C:\Windows\System32`, name)
}

func windowsExe(name string) string {
	if winDir, err := windows.GetWindowsDirectory(); err == nil && winDir != "" {
		return filepath.Join(winDir, name)
	}
	return filepath.Join(`C:\Windows`, name)
}

// RunHiddenWithPipes runs a short-lived child process under the normal s.token
// (no restricted TokenDefaultDacl, no helper IPC token, no CowLock handle) inside
// a dedicated Job Object, passing stdinData via an anonymous pipe and capturing up
// to 4096 bytes of combined stdout/stderr while draining the rest until EOF.
func (s *Spawner) RunHiddenWithPipes(exe string, args []string, desktop string, stdinData []byte, timeout time.Duration) (string, error) {
	job, err := NewJob()
	if err != nil {
		return "", fmt.Errorf("create worker job: %w", err)
	}
	defer job.Kill()

	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var stdinRead, stdinWrite, outRead, outWrite windows.Handle
	closeIfOpen := func(h *windows.Handle) {
		if *h != 0 {
			_ = windows.CloseHandle(*h)
			*h = 0
		}
	}
	defer closeIfOpen(&stdinRead)
	defer closeIfOpen(&stdinWrite)
	defer closeIfOpen(&outRead)
	defer closeIfOpen(&outWrite)

	if err := windows.CreatePipe(&stdinRead, &stdinWrite, &sa, 0); err != nil {
		return "", fmt.Errorf("CreatePipe stdin: %w", err)
	}
	if err := windows.SetHandleInformation(stdinWrite, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return "", fmt.Errorf("SetHandleInformation stdinWrite: %w", err)
	}
	if err := windows.CreatePipe(&outRead, &outWrite, &sa, 0); err != nil {
		return "", fmt.Errorf("CreatePipe output: %w", err)
	}
	if err := windows.SetHandleInformation(outRead, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return "", fmt.Errorf("SetHandleInformation outRead: %w", err)
	}

	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return "", fmt.Errorf("NewProcThreadAttributeList: %w", err)
	}
	defer attrList.Delete()

	inheritHandles := [2]windows.Handle{stdinRead, outWrite}
	if err := attrList.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inheritHandles[0]), unsafe.Sizeof(inheritHandles)); err != nil {
		return "", fmt.Errorf("Update(HANDLE_LIST): %w", err)
	}

	cmdline := windows.ComposeCommandLine(append([]string{exe}, args...))
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return "", err
	}
	var curDir *uint16
	if filepath.IsAbs(exe) {
		if dir := filepath.Dir(exe); dir != "" {
			if fi, statErr := os.Stat(dir); statErr == nil && fi.IsDir() {
				curDir, _ = windows.UTF16PtrFromString(dir)
			}
		}
	}

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = windows.StringToUTF16Ptr(`winsta0\` + desktop)
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = stdinRead
	si.StdOutput = outWrite
	si.StdErr = outWrite
	si.ProcThreadAttributeList = attrList.List()

	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW | windows.EXTENDED_STARTUPINFO_PRESENT)
	var pi windows.ProcessInformation
	if s.token == 0 {
		err = windows.CreateProcess(nil, cl, nil, nil, true, flags, nil, curDir, &si.StartupInfo, &pi)
	} else {
		var env *uint16
		if envErr := windows.CreateEnvironmentBlock(&env, s.token, false); envErr != nil {
			return "", fmt.Errorf("CreateEnvironmentBlock: %w", envErr)
		}
		defer windows.DestroyEnvironmentBlock(env)
		err = windows.CreateProcessAsUser(s.token, nil, cl, nil, nil, true, flags, env, curDir, &si.StartupInfo, &pi)
	}
	runtime.KeepAlive(&inheritHandles)
	if err != nil {
		return "", fmt.Errorf("create worker %s: %w", exe, err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	// Close parent copies of child-inherited pipe ends so EOF propagates cleanly.
	closeIfOpen(&stdinRead)
	closeIfOpen(&outWrite)

	if err := windows.AssignProcessToJobObject(job.h, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return "", fmt.Errorf("assign worker to job: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return "", fmt.Errorf("resume worker: %w", err)
	}

	// Write stdin payload and close stdinWrite to send EOF.
	writeHandle := stdinWrite
	stdinWrite = 0
	go func() {
		defer windows.CloseHandle(writeHandle)
		off := 0
		for off < len(stdinData) {
			var n uint32
			if err := windows.WriteFile(writeHandle, stdinData[off:], &n, nil); err != nil || n == 0 {
				return
			}
			off += int(n)
		}
	}()

	// Drain stdout/stderr until EOF, retaining only the first 4096 bytes.
	readHandle := outRead
	outRead = 0
	outDone := make(chan string, 1)
	go func() {
		defer windows.CloseHandle(readHandle)
		const maxCapture = 4096
		var buf bytes.Buffer
		var chunk [1024]byte
		for {
			var n uint32
			err := windows.ReadFile(readHandle, chunk[:], &n, nil)
			if n > 0 && buf.Len() < maxCapture {
				rem := maxCapture - buf.Len()
				if int(n) < rem {
					rem = int(n)
				}
				buf.Write(chunk[:rem])
			}
			if err != nil || n == 0 {
				break
			}
		}
		outDone <- strings.TrimSpace(buf.String())
	}()

	waitMs := uint32(timeout / time.Millisecond)
	if waitMs < 1000 {
		waitMs = 1000
	}
	ev, waitErr := windows.WaitForSingleObject(pi.Process, waitMs)
	if waitErr != nil {
		job.Kill()
		out := <-outDone
		return out, fmt.Errorf("wait worker: %w", waitErr)
	}
	if ev == uint32(windows.WAIT_TIMEOUT) {
		job.Kill()
		out := <-outDone
		return out, fmt.Errorf("worker timed out after %s", timeout)
	}
	var exitCode uint32
	codeErr := windows.GetExitCodeProcess(pi.Process, &exitCode)
	job.Kill()
	out := <-outDone
	if codeErr != nil {
		return out, fmt.Errorf("worker exit code: %w", codeErr)
	}
	if exitCode != 0 {
		snippet := out
		if len(snippet) > 256 {
			snippet = snippet[:256]
		}
		if snippet != "" {
			return out, fmt.Errorf("worker exited %d: %s", exitCode, snippet)
		}
		return out, fmt.Errorf("worker exited %d", exitCode)
	}
	return out, nil
}

func splitDomainUser(raw, defDomain string) (domain, user string) {
	if i := strings.IndexByte(raw, '\\'); i >= 0 {
		return raw[:i], raw[i+1:]
	}
	if i := strings.IndexByte(raw, '@'); i >= 0 {
		return raw[i+1:], raw[:i]
	}
	if defDomain != "" {
		return defDomain, raw
	}
	return ".", raw
}

const (
	// Scoped permissions for user processes on WindowStation and Desktop objects:
	// excludes WRITE_DAC, WRITE_OWNER, DELETE, DESKTOP_HOOKCONTROL (0x0008),
	// DESKTOP_JOURNALRECORD (0x0010), DESKTOP_JOURNALPLAYBACK (0x0020),
	// and DESKTOP_SWITCHDESKTOP (0x0100).
	winstaClientAccess  = windows.ACCESS_MASK(0x0002037F)
	desktopClientAccess = windows.ACCESS_MASK(0x000200C7)
)

// StartAsUserNet launches exe on the given desktop running locally as the
// generic kiosk user (for 0 ms startup and desktop access) while using the
// logged-in nurse's credentials (LOGON32_LOGON_NEW_CREDENTIALS) for network
// connections (SMB shares \\server\share).
func (s *Spawner) StartAsUserNet(job *Job, exe string, args []string, desktop, defDomain, username, password string) (uint32, error) {
	cmdline := windows.ComposeCommandLine(append([]string{exe}, args...))
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return 0, err
	}
	domStr, usrStr := splitDomainUser(username, defDomain)
	dom, err := windows.UTF16PtrFromString(domStr)
	if err != nil {
		return 0, err
	}
	usr, err := windows.UTF16PtrFromString(usrStr)
	if err != nil {
		return 0, err
	}
	pwdSlice, err := windows.UTF16FromString(password)
	if err != nil {
		return 0, err
	}
	defer clear(pwdSlice)
	pwd := &pwdSlice[0]

	si := windows.StartupInfo{Desktop: windows.StringToUTF16Ptr(`winsta0\` + desktop)}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT)

	if s.token == 0 {
		// Debug mode (running in current user session without SE_ASSIGNPRIMARYTOKEN):
		// Use CreateProcessWithLogonW + LOGON_NETCREDENTIALS_ONLY.
		r, _, e := procCreateWithLogon.Call(
			uintptr(unsafe.Pointer(usr)),
			uintptr(unsafe.Pointer(dom)),
			uintptr(unsafe.Pointer(pwd)),
			logonNetCredentialsOnly,
			0,
			uintptr(unsafe.Pointer(cl)),
			uintptr(flags),
			0,
			0,
			uintptr(unsafe.Pointer(&si)),
			uintptr(unsafe.Pointer(&pi)),
		)
		if r == 0 {
			return 0, fmt.Errorf("CreateProcessWithLogonW(%s): %w", exe, e)
		}
	} else {
		// Service mode (running as SYSTEM in Session 0):
		// Impersonate the console kiosk user so LOGON32_LOGON_NEW_CREDENTIALS
		// clones the kiosk user's local identity while attaching the nurse's
		// network credentials in a dedicated Logon Session LUID.
		netTok, err := s.newNetToken(usr, dom, pwd)
		if err != nil {
			return 0, err
		}
		defer netTok.Close()

		var env *uint16
		if err := windows.CreateEnvironmentBlock(&env, s.token, false); err != nil {
			return 0, fmt.Errorf("CreateEnvironmentBlock: %w", err)
		}
		defer windows.DestroyEnvironmentBlock(env)

		if err := windows.CreateProcessAsUser(netTok, nil, cl, nil, nil, false, flags, env, nil, &si, &pi); err != nil {
			return 0, fmt.Errorf("CreateProcessAsUser(%s): %w", exe, err)
		}
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	if job != nil {
		if err := windows.AssignProcessToJobObject(job.h, pi.Process); err != nil {
			windows.TerminateProcess(pi.Process, 1)
			return 0, fmt.Errorf("assign to job: %w", err)
		}
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return 0, err
	}
	logf("spawned %s (PID %d) on desktop %s", exe, pi.ProcessId, desktop)
	return pi.ProcessId, nil
}

// LookupAccountSIDString resolves a local or domain account name to its SID string.
func LookupAccountSIDString(account string) (string, error) {
	acct := strings.TrimSpace(account)
	if acct == "" {
		return "", errors.New("empty account name")
	}
	sid, _, _, err := windows.LookupSID("", acct)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

// StartAsLocalUser launches exe on desktop under a dedicated local Windows account
// (e.g. CowLockUI) in the active console session, isolating lock-screen processes from
// the shared clinician kiosk user account.
func (s *Spawner) StartAsLocalUser(job *Job, exe string, args []string, desktop, lockUser, lockPass string) (uint32, error) {
	cmdline := windows.ComposeCommandLine(append([]string{exe}, args...))
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return 0, err
	}
	domStr, usrStr := splitDomainUser(lockUser, ".")
	dom, err := windows.UTF16PtrFromString(domStr)
	if err != nil {
		return 0, err
	}
	usr, err := windows.UTF16PtrFromString(usrStr)
	if err != nil {
		return 0, err
	}
	pwdSlice, err := windows.UTF16FromString(lockPass)
	if err != nil {
		return 0, err
	}
	defer clear(pwdSlice)
	pwd := &pwdSlice[0]

	var tok windows.Token
	r, _, logErr := procLogonUserW.Call(
		uintptr(unsafe.Pointer(usr)),
		uintptr(unsafe.Pointer(dom)),
		uintptr(unsafe.Pointer(pwd)),
		logon32LogonInteractive,
		logon32ProviderDefault,
		uintptr(unsafe.Pointer(&tok)),
	)
	if r == 0 {
		return 0, fmt.Errorf("LogonUserW(%s\\%s): %w", domStr, usrStr, logErr)
	}
	defer tok.Close()

	sid := s.sid
	if sid == 0 {
		sid = windows.WTSGetActiveConsoleSessionId()
	}
	if sid != 0 && sid != 0xFFFFFFFF {
		if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4); err != nil {
			return 0, fmt.Errorf("SetTokenInformation(SessionId=%d): %w", sid, err)
		}
	}

	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return 0, fmt.Errorf("CreateEnvironmentBlock(lock_user): %w", err)
	}
	defer windows.DestroyEnvironmentBlock(env)

	var curDir *uint16
	if filepath.IsAbs(exe) {
		if dir := filepath.Dir(exe); dir != "" {
			if fi, statErr := os.Stat(dir); statErr == nil && fi.IsDir() {
				curDir, _ = windows.UTF16PtrFromString(dir)
			}
		}
	}

	si := windows.StartupInfo{Desktop: windows.StringToUTF16Ptr(`winsta0\` + desktop)}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT)
	if err := windows.CreateProcessAsUser(tok, nil, cl, nil, nil, false, flags, env, curDir, &si, &pi); err != nil {
		return 0, fmt.Errorf("CreateProcessAsUser(lock_user %s): %w", exe, err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	protectProcessDACL(pi.Process, pi.Thread)

	if job != nil {
		if err := windows.AssignProcessToJobObject(job.h, pi.Process); err != nil {
			windows.TerminateProcess(pi.Process, 1)
			return 0, fmt.Errorf("assign to job: %w", err)
		}
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return 0, err
	}
	logf("spawned %s (PID %d) on desktop %s as %s\\%s", exe, pi.ProcessId, desktop, domStr, usrStr)
	return pi.ProcessId, nil
}

func (s *Spawner) newNetToken(usr, dom, pwd *uint16) (windows.Token, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if r, _, e := procImpersonate.Call(uintptr(s.token)); r == 0 {
		return 0, fmt.Errorf("ImpersonateLoggedOnUser: %w", e)
	}
	var netTok windows.Token
	r, _, logErr := procLogonUserW.Call(
		uintptr(unsafe.Pointer(usr)),
		uintptr(unsafe.Pointer(dom)),
		uintptr(unsafe.Pointer(pwd)),
		logon32LogonNewCredentials,
		logon32ProviderWinNT50,
		uintptr(unsafe.Pointer(&netTok)),
	)
	_ = windows.RevertToSelf()
	if r == 0 {
		return 0, fmt.Errorf("LogonUserW(NEW_CREDENTIALS): %w", logErr)
	}

	// Ensure the new token targets the interactive console session (Session 1).
	var sid uint32
	var retLen uint32
	if err := windows.GetTokenInformation(s.token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4, &retLen); err == nil {
		_ = windows.SetTokenInformation(netTok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4)
	}
	return netTok, nil
}

// ------------------------------------------------------------ Job membership

type jobPidList struct {
	Assigned uint32 // processes currently alive in the job
	InList   uint32
	Pids     [128]uintptr
}

const jobObjectBasicProcessIdList = 3

// PIDs returns the processes currently alive in the job (children included).
func (j *Job) PIDs() []uint32 {
	if j == nil || j.h == 0 {
		return nil
	}
	var l jobPidList
	if err := windows.QueryInformationJobObject(j.h, jobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&l)), uint32(unsafe.Sizeof(l)), nil); err != nil {
		// ERROR_MORE_DATA still fills the list; anything else: report nothing
		if err != windows.ERROR_MORE_DATA {
			return nil
		}
	}
	out := make([]uint32, 0, l.InList)
	for i := uint32(0); i < l.InList && i < uint32(len(l.Pids)); i++ {
		out = append(out, uint32(l.Pids[i]))
	}
	return out
}

func (j *Job) Active() int { return len(j.PIDs()) }

// ------------------------------------------------------------ AD LDAP lookup

type secWinNTAuthIdentityW struct {
	User           *uint16
	UserLength     uint32
	Domain         *uint16
	DomainLength   uint32
	Password       *uint16
	PasswordLength uint32
	Flags          uint32
}

// lookupADUser binds to the AD domain controller (e.g. azo.lan:389) and resolves:
//   - samAccountName (e.g. "pietlamm")
//   - entraUPN       (e.g. "Pieter-Jan.Lammertyn@azoudenaarde.be")
//   - ehrUser        (value of ehrAttr such as extensionAttribute1, if configured)
// regardless of whether loginInput is "pietlamm", "azo\pietlamm", "pietlamm@azo.lan",
// or "Pieter-Jan.Lammertyn@azoudenaarde.be", and verifies the user's AD password.
func lookupADUser(adDomain, loginInput, password, ehrAttr string) (samAccountName, entraUPN, ehrUser string, err error) {
	if adDomain == "" || loginInput == "" || password == "" {
		return "", "", "", errors.New("empty domain, user, or password")
	}
	host, _ := windows.UTF16PtrFromString(adDomain)
	ld, _, _ := procLdapInitW.Call(uintptr(unsafe.Pointer(host)), 389)
	if ld == 0 {
		return "", "", "", fmt.Errorf("ldap_initW(%s) failed", adDomain)
	}
	defer procLdapUnbind.Call(ld)

	const (
		ldapOptProtocolVersion = 0x11
		ldapOptTimelimit       = 0x04
		ldapOptSign            = 0x95
		ldapOptEncrypt         = 0x96
		ldapVersion3           = 3
		ldapAuthNegotiate      = 0x0486
		secWinNTUnicode        = 0x2
		ldapScopeSubtree       = 2
	)
	ver := uint32(ldapVersion3)
	procLdapSetOptionW.Call(ld, ldapOptProtocolVersion, uintptr(unsafe.Pointer(&ver)))
	timeoutSec := uint32(5)
	procLdapSetOptionW.Call(ld, ldapOptTimelimit, uintptr(unsafe.Pointer(&timeoutSec)))
	on := uint32(1)
	if rc, _, _ := procLdapSetOptionW.Call(ld, ldapOptSign, uintptr(unsafe.Pointer(&on))); rc != 0 {
		return "", "", "", fmt.Errorf("ldap_set_option(SIGN) failed (rc=%d)", rc)
	}
	if rc, _, _ := procLdapSetOptionW.Call(ld, ldapOptEncrypt, uintptr(unsafe.Pointer(&on))); rc != 0 {
		return "", "", "", fmt.Errorf("ldap_set_option(ENCRYPT) failed (rc=%d)", rc)
	}

	bindAsUser := func(sam, dom, pw string) error {
		u16, _ := windows.UTF16FromString(sam)
		d16, _ := windows.UTF16FromString(dom)
		p16, _ := windows.UTF16FromString(pw)
		defer clear(p16)
		ident := secWinNTAuthIdentityW{
			User:           &u16[0],
			UserLength:     uint32(len(u16) - 1),
			Domain:         &d16[0],
			DomainLength:   uint32(len(d16) - 1),
			Password:       &p16[0],
			PasswordLength: uint32(len(p16) - 1),
			Flags:          secWinNTUnicode,
		}
		if rc, _, _ := procLdapBindSW.Call(ld, 0, uintptr(unsafe.Pointer(&ident)), ldapAuthNegotiate); rc != 0 {
			return fmt.Errorf("AD bind failed for %s\\%s (ldap rc=%d)", dom, sam, rc)
		}
		return nil
	}

	raw := strings.TrimSpace(loginInput)
	isExternalUPN := false
	searchKey := raw
	if i := strings.IndexByte(raw, '\\'); i >= 0 {
		searchKey = raw[i+1:]
	} else if i := strings.IndexByte(raw, '@'); i >= 0 {
		if strings.EqualFold(raw[i+1:], adDomain) {
			searchKey = raw[:i]
		} else {
			isExternalUPN = true
		}
	}

	if !isExternalUPN {
		if err := bindAsUser(searchKey, adDomain, password); err != nil {
			return "", "", "", err
		}
	} else {
		// User entered Entra UPN (e.g. Pieter-Jan.Lammertyn@azoudenaarde.be):
		// First bind using machine account (or UPN) to look up their sAMAccountName in AD.
		if rc, _, _ := procLdapBindSW.Call(ld, 0, 0, ldapAuthNegotiate); rc != 0 {
			if err := bindAsUser(raw, "", password); err != nil {
				return "", "", "", err
			}
		}
	}

	// Build base DN from domain (e.g. "azo.lan" -> "DC=azo,DC=lan")
	parts := strings.Split(adDomain, ".")
	dnParts := make([]string, 0, len(parts))
	for _, pt := range parts {
		if pt != "" {
			dnParts = append(dnParts, "DC="+pt)
		}
	}
	baseDN, _ := windows.UTF16PtrFromString(strings.Join(dnParts, ","))
	esc := ldapEscape(searchKey)
	filterStr := fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(sAMAccountName=%s)(mail=%s)(userPrincipalName=%s)))", esc, esc, esc)
	filter, _ := windows.UTF16PtrFromString(filterStr)

	attrSAM, _ := windows.UTF16PtrFromString("sAMAccountName")
	attrMail, _ := windows.UTF16PtrFromString("mail")
	attrUPN, _ := windows.UTF16PtrFromString("userPrincipalName")
	var attrEHR *uint16
	attrs := []*uint16{attrSAM, attrMail, attrUPN}
	ea := strings.TrimSpace(ehrAttr)
	if ea != "" && !strings.EqualFold(ea, "sAMAccountName") {
		attrEHR, _ = windows.UTF16PtrFromString(ea)
		attrs = append(attrs, attrEHR)
	}
	attrs = append(attrs, nil)

	var msg uintptr
	rc, _, _ := procLdapSearchSW.Call(
		ld,
		uintptr(unsafe.Pointer(baseDN)),
		ldapScopeSubtree,
		uintptr(unsafe.Pointer(filter)),
		uintptr(unsafe.Pointer(&attrs[0])),
		0,
		uintptr(unsafe.Pointer(&msg)),
	)
	if msg != 0 {
		defer procLdapMsgFree.Call(msg)
	}
	if rc != 0 || msg == 0 {
		return "", "", "", fmt.Errorf("ldap_search_sW rc=%d", rc)
	}
	entry, _, _ := procLdapFirstEntry.Call(ld, msg)
	if entry == 0 {
		return "", "", "", fmt.Errorf("AD user not found in %s", adDomain)
	}

	sam := ldapAttrValue(ld, entry, attrSAM)
	if sam == "" && !isExternalUPN {
		sam = searchKey
	}
	if sam == "" {
		return "", "", "", errors.New("AD user has empty sAMAccountName")
	}
	mail := ldapAttrValue(ld, entry, attrMail)
	upn := ldapAttrValue(ld, entry, attrUPN)
	if attrEHR != nil {
		ehrUser = strings.TrimSpace(ldapAttrValue(ld, entry, attrEHR))
	} else {
		ehrUser = sam
	}

	// If user entered an external UPN, verify their AD password now using their resolved sAMAccountName.
	if isExternalUPN {
		if err := bindAsUser(sam, adDomain, password); err != nil {
			return "", "", "", err
		}
	}

	// Prefer mail if userPrincipalName in AD is still @azo.lan
	if mail != "" && (upn == "" || strings.HasSuffix(strings.ToLower(upn), "@"+strings.ToLower(adDomain))) {
		return sam, mail, ehrUser, nil
	}
	if upn != "" {
		return sam, upn, ehrUser, nil
	}
	if mail != "" {
		return sam, mail, ehrUser, nil
	}
	if isExternalUPN {
		return sam, raw, ehrUser, nil
	}
	return "", "", "", fmt.Errorf("no mail or userPrincipalName on AD user %s", sam)
}

func ldapAttrValue(ld, entry uintptr, attr *uint16) string {
	vals, _, _ := procLdapGetValuesW.Call(ld, entry, uintptr(unsafe.Pointer(attr)))
	if vals == 0 {
		return ""
	}
	defer procLdapValueFreeW.Call(vals)
	var valsPtr **uint16
	*(*uintptr)(unsafe.Pointer(&valsPtr)) = vals
	if valsPtr == nil || *valsPtr == nil {
		return ""
	}
	return windows.UTF16PtrToString(*valsPtr)
}

func ldapEscape(s string) string {
	replacer := strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`)
	return replacer.Replace(s)
}

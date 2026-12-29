//go:build windows

package main

import (
	"encoding/json"
	"slices"
	"testing"

	"cow-fus/internal/ehr"
)

func TestEHRWorkerRequestRoundtrip(t *testing.T) {
	in := ehrWorkerRequest{
		Action:    "login",
		Username:  "nurse1",
		Password:  "s3cr3t!",
		TimeoutMs: 30000,
		Config: ehr.Config{
			Type:           "jab",
			DLLPath:        `C:\Program Files\Java\jre\bin\windowsaccessbridge-64.dll`,
			WindowTitle:    "KWS",
			WindowClass:    "SunAwtFrame",
			LoginDialog:    "Login",
			UserField:      "Loginnaam",
			UserID:         "uid",
			PassField:      "Paswoord",
			PassID:         "pid",
			OKButton:       "OK",
			OKID:           "okid",
			LogoutButton:   "Logout",
			LogoutID:       "logoutid",
			LogoutShortcut: "Ctrl+L",
			LogoutURL:      "https://ehr.hospital.lan/logout",
			AllowedPIDs:    []uint32{101, 202},
		},
	}

	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got ehrWorkerRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != in.Action || got.Username != in.Username || got.Password != in.Password || got.TimeoutMs != in.TimeoutMs {
		t.Fatalf("top-level mismatch: got %+v, want %+v", got, in)
	}
	if got.Config.Type != in.Config.Type ||
		got.Config.DLLPath != in.Config.DLLPath ||
		got.Config.WindowTitle != in.Config.WindowTitle ||
		got.Config.WindowClass != in.Config.WindowClass ||
		got.Config.LoginDialog != in.Config.LoginDialog ||
		got.Config.UserField != in.Config.UserField ||
		got.Config.UserID != in.Config.UserID ||
		got.Config.PassField != in.Config.PassField ||
		got.Config.PassID != in.Config.PassID ||
		got.Config.OKButton != in.Config.OKButton ||
		got.Config.OKID != in.Config.OKID ||
		got.Config.LogoutButton != in.Config.LogoutButton ||
		got.Config.LogoutID != in.Config.LogoutID ||
		got.Config.LogoutShortcut != in.Config.LogoutShortcut ||
		got.Config.LogoutURL != in.Config.LogoutURL ||
		!slices.Equal(got.Config.AllowedPIDs, in.Config.AllowedPIDs) {
		t.Fatalf("config mismatch: got %+v, want %+v", got.Config, in.Config)
	}
}

func TestValidateEHRWorkerRequest(t *testing.T) {
	tests := []struct {
		name    string
		req     ehrWorkerRequest
		wantErr bool
	}{
		{"valid login", ehrWorkerRequest{Action: "login", Username: "nurse1", Password: "pw"}, false},
		{"valid logout", ehrWorkerRequest{Action: "logout"}, false},
		{"unknown action", ehrWorkerRequest{Action: "exec"}, true},
		{"missing username", ehrWorkerRequest{Action: "login", Password: "pw"}, true},
		{"blank username", ehrWorkerRequest{Action: "login", Username: "   ", Password: "pw"}, true},
		{"missing password", ehrWorkerRequest{Action: "login", Username: "nurse1"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEHRWorkerRequest(tc.req)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateEHRWorkerRequest(%+v) err=%v, wantErr=%v", tc.req, err, tc.wantErr)
			}
		})
	}
}

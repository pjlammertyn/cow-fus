//go:build windows && mockidp

package main

import "crypto/subtle"

const mockIDPEnabled = true

// Hardcoded POC users. Only compiled when built with -tags mockidp.
var pocUsers = map[string]string{ // username -> password
	"nurse1": "pass1",
	"nurse2": "pass2",
}

func authenticateMockUser(u, pw string) (sub, baseUser string, ok bool) {
	_, baseUser = splitDomainUser(u, "")
	want, known := pocUsers[baseUser]
	if !known || subtle.ConstantTimeCompare([]byte(want), []byte(pw)) != 1 {
		return "", "", false
	}
	return u, baseUser, true
}

//go:build windows && !mockidp

package main

const mockIDPEnabled = false

func authenticateMockUser(u, pw string) (string, string, bool) {
	return "", "", false
}

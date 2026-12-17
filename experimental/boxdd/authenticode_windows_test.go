//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The publisher's identity of real signed files, as the daemon takes it:
//
//	set VPN4TV_SIGNED_FILES=C:\a.exe;C:\b.exe
//	boxdd.test.exe -test.run TestAuthenticodeSignerOfFiles -test.v
//
// Prints one line per file and fails when the files are not of one publisher,
// or, with VPN4TV_SIGNED_FILES_DIFFER=1, when they are. Skipped without files.
func TestAuthenticodeSignerOfFiles(t *testing.T) {
	list := os.Getenv("VPN4TV_SIGNED_FILES")
	if list == "" {
		t.Skip("no files named")
	}
	var identities []string
	for _, path := range strings.Split(list, ";") {
		file, err := openLockedExecutable(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		finalPath, err := finalWindowsPath(file)
		if err != nil {
			windows.CloseHandle(file)
			t.Fatalf("%s: %v", path, err)
		}
		identity, err := authenticodeSigner(finalPath, file)
		windows.CloseHandle(file)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		shown := string(identity)
		if !strings.HasPrefix(shown, artifactSigningIdentity) {
			sum := sha256.Sum256(identity)
			shown = "certificate sha256 " + hex.EncodeToString(sum[:8])
		}
		t.Logf("%s: %s", path, shown)
		identities = append(identities, string(identity))
	}
	same := true
	for _, identity := range identities[1:] {
		if identity != identities[0] {
			same = false
		}
	}
	if wantDifferent := os.Getenv("VPN4TV_SIGNED_FILES_DIFFER") == "1"; same == wantDifferent {
		t.Errorf("one publisher: %v, expected the opposite", same)
	}
}

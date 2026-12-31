//go:build !windows

package vpn4tvbridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A tt:// link that cannot be read leaves its server out, the client of the other
// one runs; an error only when there is no other.
func TestStartTrustTunnelLeavesOutABadLink(t *testing.T) {
	directory := t.TempDir()
	client := filepath.Join(directory, "client")
	if err := os.WriteFile(client, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	binary, workDir := TrustTunnelBinary, TrustTunnelWorkDir
	TrustTunnelBinary, TrustTunnelWorkDir = client, directory
	t.Cleanup(func() {
		_ = StopTrustTunnel()
		TrustTunnelBinary, TrustTunnelWorkDir = binary, workDir
	})
	start := func(urls ...string) error {
		var config TrustTunnelConfig
		for index, url := range urls {
			config.Endpoints = append(config.Endpoints, TrustTunnelEndpoint{URL: url, Port: 46890 + index, Listen: "127.0.0.1"})
		}
		encoded, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return StartTrustTunnel(string(encoded))
	}
	if err := start("tt://?AAEB", testDeepLink); err != nil {
		t.Fatalf("a bad link ended the start: %v", err)
	}
	if len(trustTunnelProcesses) != 1 {
		t.Fatalf("%d clients run", len(trustTunnelProcesses))
	}
	if err := start("tt://?AAEB"); err == nil {
		t.Fatal("no working server has to be an error")
	}
}

package vpn4tvbridge

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// The test binary run again as a client that never ends by itself: "deaf"
// does not end at an interrupt either, "polite" ends at one as any process
// does. Each says "ready" once it is set up.
const testClientKind = "VPN4TV_TT_TEST_CLIENT"

func TestMain(m *testing.M) {
	switch os.Getenv(testClientKind) {
	case "deaf":
		signal.Ignore(os.Interrupt)
		fmt.Println("ready")
		time.Sleep(time.Hour)
		os.Exit(3)
	case "polite":
		fmt.Println("ready")
		time.Sleep(time.Hour)
		os.Exit(3)
	}
	os.Exit(m.Run())
}

type readyOutput struct {
	once  sync.Once
	ready chan struct{}
	seen  bytes.Buffer
}

func (o *readyOutput) Write(p []byte) (int, error) {
	o.seen.Write(p)
	if bytes.Contains(o.seen.Bytes(), []byte("ready")) {
		o.once.Do(func() { close(o.ready) })
	}
	return len(p), nil
}

// startTestClients puts count clients of the kind where StartTrustTunnel
// puts the real ones, each with its config file and its output through a
// pipe, as the real ones have it.
func startTestClients(t *testing.T, kind string, count int) []*trustTunnelProcess {
	t.Helper()
	directory := t.TempDir()
	var processes []*trustTunnelProcess
	for index := 0; index < count; index++ {
		configPath := filepath.Join(directory, fmt.Sprintf("trusttunnel-%d.toml", index))
		if err := os.WriteFile(configPath, []byte("# test"), 0o600); err != nil {
			t.Fatal(err)
		}
		output := &readyOutput{ready: make(chan struct{})}
		command := exec.Command(os.Args[0])
		command.Env = append(os.Environ(), testClientKind+"="+kind)
		command.Stdout = output
		command.Stderr = output
		command.WaitDelay = 3 * time.Second
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		process := &trustTunnelProcess{command: command, configPath: configPath}
		processes = append(processes, process)
		t.Cleanup(func() { _ = command.Process.Kill() })
		select {
		case <-output.ready:
		case <-time.After(20 * time.Second):
			t.Fatalf("client %d did not start", index)
		}
	}
	return processes
}

func stopTestClients(t *testing.T, processes []*trustTunnelProcess) time.Duration {
	t.Helper()
	trustTunnelMu.Lock()
	trustTunnelProcesses = processes
	started := time.Now()
	stopTrustTunnelLocked()
	took := time.Since(started)
	left := len(trustTunnelProcesses)
	trustTunnelMu.Unlock()
	if left != 0 {
		t.Errorf("%d clients are still on the list", left)
	}
	for index, process := range processes {
		if process.command.ProcessState == nil {
			t.Errorf("client %d was not waited for", index)
		}
		if _, err := os.Stat(process.configPath); !os.IsNotExist(err) {
			t.Errorf("client %d: its config is still there (%v)", index, err)
		}
	}
	return took
}

// Clients that do not end at an interrupt are killed when their wait is
// over, and the wait is one for all of them: one after another, a key with
// eight endpoints held a disconnect for 24 s.
func TestStopTrustTunnelWaitsOnceForAll(t *testing.T) {
	wait := trustTunnelStopWait
	trustTunnelStopWait = 700 * time.Millisecond
	defer func() { trustTunnelStopWait = wait }()
	took := stopTestClients(t, startTestClients(t, "deaf", 5))
	t.Logf("5 clients that do not end at an interrupt: %v", took.Round(time.Millisecond))
	if took > 2*trustTunnelStopWait {
		t.Errorf("stopped in %v: more than one wait of %v", took, trustTunnelStopWait)
	}
}

// With the wait as it ships. Where a process can be sent an interrupt the
// clients end at it; where it cannot (Windows: os.Process.Signal knows only
// Kill there) they are killed at once and not after the wait, which nothing
// could shorten.
func TestStopTrustTunnelDoesNotWaitForNothing(t *testing.T) {
	took := stopTestClients(t, startTestClients(t, "polite", 3))
	t.Logf("3 clients on %s: %v", runtime.GOOS, took.Round(time.Millisecond))
	if took > time.Second {
		t.Errorf("stopped in %v with nothing to wait for", took)
	}
}

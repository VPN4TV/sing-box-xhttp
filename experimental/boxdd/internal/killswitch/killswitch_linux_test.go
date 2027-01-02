package killswitch

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func reaches(address string) bool {
	connection, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return false
	}
	connection.Close()
	return true
}

// Of another program, in another group of processes.
func othersReach(address string) bool {
	host, port, _ := net.SplitHostPort(address)
	return exec.Command("systemd-run", "--wait", "--quiet", "--collect", "timeout", "4", "bash", "-c", "exec 3<>/dev/tcp/"+host+"/"+port).Run() == nil
}

// As root in a service of its own, and for a few seconds:
// systemd-run --pipe --wait -E VPN4TV_KILL_SWITCH=<a local address that answers, 192.168.1.1:80> ./killswitch.test -test.v
func TestBlock(t *testing.T) {
	local := os.Getenv("VPN4TV_KILL_SWITCH")
	if local == "" {
		t.Skip("closes the internet of this computer for a moment")
	}
	const outside = "1.1.1.1:443"
	require.NoError(t, Disable(), "nothing to take away")
	require.True(t, othersReach(outside) && othersReach(local), "before")
	tunnel := []netip.Addr{netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")}
	defer Disable()
	require.NoError(t, Enable(Options{TunnelAddresses: tunnel}))
	require.False(t, othersReach(outside), "the internet")
	require.True(t, othersReach(local), "the local network")
	require.True(t, reaches(outside), "the VPN itself")
	require.NoError(t, Enable(Options{TunnelAddresses: tunnel}), "in the place of the first")
	require.False(t, othersReach(outside))
	require.NoError(t, Disable())
	require.True(t, othersReach(outside), "after")
}

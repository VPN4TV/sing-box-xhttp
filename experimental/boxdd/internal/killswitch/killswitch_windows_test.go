//go:build windows && (amd64 || arm64)

package killswitch

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestLayouts(t *testing.T) {
	require.EqualValues(t, 200, unsafe.Sizeof(filter{}))
	require.EqualValues(t, 128, unsafe.Offsetof(filter{}.action))
	require.EqualValues(t, 152, unsafe.Offsetof(filter{}.providerContext))
	require.EqualValues(t, 40, unsafe.Sizeof(condition{}))
	require.EqualValues(t, 24, unsafe.Offsetof(condition{}.value))
	require.EqualValues(t, 72, unsafe.Sizeof(sublayer{}))
	require.EqualValues(t, 64, unsafe.Sizeof(provider{}))
	require.EqualValues(t, 17, unsafe.Offsetof(addrMask6{}.length)+unsafe.Sizeof(addrMask6{}.length))
}

func reaches(address string) bool {
	connection, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return false
	}
	connection.Close()
	return true
}

// On a real computer only, and for a few seconds: VPN4TV_KILL_SWITCH is a local
// address that answers, as the router's «192.168.1.1:80».
func TestBlock(t *testing.T) {
	local := os.Getenv("VPN4TV_KILL_SWITCH")
	if local == "" || local == "release" {
		t.Skip("closes the internet of this computer for a moment")
	}
	const outside = "1.1.1.1:443"
	require.NoError(t, Disable(), "nothing to take away")
	require.True(t, reaches(outside) && reaches(local), "before")
	tunnel := []netip.Addr{netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")}
	defer Disable()
	require.NoError(t, Enable(Options{TunnelAddresses: tunnel}))
	require.False(t, reaches(outside), "the internet")
	require.True(t, reaches(local), "the local network")
	// Once more in the place of the first, and with this program among ours.
	own, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, Enable(Options{Programs: []string{own}, TunnelAddresses: tunnel}))
	require.True(t, reaches(outside), "the VPN's own program")
	require.NoError(t, Disable())
	require.True(t, reaches(outside), "after")
}

// VPN4TV_KILL_SWITCH=release takes away what a check that was cut short has left.
func TestRelease(t *testing.T) {
	if os.Getenv("VPN4TV_KILL_SWITCH") == "release" {
		require.NoError(t, Disable())
	}
}

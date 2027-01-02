package main

import (
	"errors"
	"testing"

	"github.com/sagernet/sing-box/experimental/boxdd/internal/killswitch"

	"github.com/stretchr/testify/require"
)

const tunnelConfig = `{"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"]}]}`

func TestKillSwitch(t *testing.T) {
	workingDirectory = t.TempDir()
	var calls []string
	var failure error
	enableKillSwitch = func(options killswitch.Options) error {
		require.Len(t, options.TunnelAddresses, 2)
		require.NotEmpty(t, options.Programs)
		calls = append(calls, "on")
		return failure
	}
	disableKillSwitch = func() error { calls = append(calls, "off"); return nil }
	t.Cleanup(func() {
		enableKillSwitch, disableKillSwitch, blocksInternet = killswitch.Enable, killswitch.Disable, true
	})
	seen := func() []string { now := calls; calls = nil; return now }

	// What the daemon before has left goes away with the first start that does not want it, and is not looked for again.
	blocksInternet = true
	require.NoError(t, setKillSwitch(tunnelConfig, false))
	require.NoError(t, setKillSwitch(tunnelConfig, false))
	require.Equal(t, []string{"off"}, seen())

	require.NoError(t, setKillSwitch(tunnelConfig, true))
	releaseKillSwitch()
	releaseKillSwitch()
	require.Equal(t, []string{"on", "off"}, seen())

	// A proxy has no tunnel to hold.
	require.NoError(t, setKillSwitch(tunnelConfig, true))
	require.NoError(t, setKillSwitch(`{"inbounds":[{"type":"mixed"}]}`, true))
	require.Equal(t, []string{"on", "off"}, seen())

	// Who has asked for it is not to go on without it, and a half of it is taken away.
	failure = errors.New("no")
	require.Error(t, setKillSwitch(tunnelConfig, true))
	releaseKillSwitch()
	require.Equal(t, []string{"on", "off"}, seen())
}

func TestKillSwitchDoesNotHoldForEver(t *testing.T) {
	workingDirectory = t.TempDir()
	require.NoError(t, saveStartOptions("somebody", startOptions{WasRunning: true, KillSwitch: true}))
	for restore := 1; restore <= restoresHeld+1; restore++ {
		options, err := loadStartOptions("somebody")
		require.NoError(t, err)
		require.Equal(t, restore <= restoresHeld, countRestore("somebody", options).KillSwitch, restore)
	}
	options, err := loadStartOptions("somebody")
	require.NoError(t, err)
	require.True(t, options.KillSwitch, "the person's wish stays")
}

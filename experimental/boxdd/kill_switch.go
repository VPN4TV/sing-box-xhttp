package main

import (
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sagernet/sing-box/experimental/boxdd/internal/killswitch"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

// VPN4TV: no internet past a VPN that has fallen, for those who have asked for
// it (StartOptions.kill_switch). The block goes up before the tunnel does and
// stays while the daemon that crashed or hung is started again and brings the
// connection back. Whoever ends the connection, and a start that comes to
// nothing, take it away: nobody is to be left without a network and not know
// why. A restart of the computer takes it away too, whatever became of the daemon.

var (
	// blocksInternet tells whether a block may be up. At the beginning the daemon
	// does not know: the one before may have left it.
	blocksInternet = true

	// Apart for the tests.
	enableKillSwitch  = killswitch.Enable
	disableKillSwitch = killswitch.Disable
)

const (
	// A connection that takes the daemon down every time it is brought back must
	// not keep the computer without a network for ever.
	restoresHeld = 3
	// One that has stood so long is a good one.
	restoreSettled = 2 * time.Minute
)

// A configuration without a tunnel (a proxy on this computer) has nothing to
// hold: there every other program goes past the VPN by the person's wish.
func setKillSwitch(configContent string, wanted bool) error {
	addresses := tunLocalAddresses(configContent)
	if !wanted || len(addresses) == 0 {
		releaseKillSwitch()
		return nil
	}
	blocksInternet = true
	err := enableKillSwitch(killswitch.Options{Programs: ownPrograms(), TunnelAddresses: addresses})
	if err != nil {
		return E.Cause(err, "block the internet outside the VPN")
	}
	log.Info("the internet outside the VPN is blocked until the connection is ended")
	return nil
}

func releaseKillSwitch() {
	if !blocksInternet {
		return
	}
	err := disableKillSwitch()
	if err != nil {
		log.Error(E.Cause(err, "unblock the internet outside the VPN"))
		return
	}
	blocksInternet = false
}

// countRestore is for a connection that is about to be brought back; what it
// returns is how it is to be started this time.
func countRestore(ownerUserID string, options startOptions) startOptions {
	options.Restores++
	_ = saveStartOptions(ownerUserID, options)
	if options.KillSwitch && options.Restores > restoresHeld {
		log.Error("the daemon has ended ", options.Restores-1, " times in a row: the internet outside the VPN is not blocked any more")
		options.KillSwitch = false
	}
	return options
}

// settleRestore forgets the count once the connection has proved to be good.
func (d *Daemon) settleRestore(ownerUserID string) {
	time.AfterFunc(restoreSettled, func() {
		d.lifecycleAccess.Lock()
		defer d.lifecycleAccess.Unlock()
		options, err := loadStartOptions(ownerUserID)
		if d.closed || err != nil || options.Restores == 0 {
			return
		}
		options.Restores = 0
		_ = saveStartOptions(ownerUserID, options)
	})
}

// ownPrograms are the daemon, the bridges that are programs of their own, and
// the application: it fetches the keys, also when the VPN has fallen.
func ownPrograms() []string {
	executablePath, err := os.Executable()
	if err != nil {
		return nil
	}
	programs := []string{executablePath}
	if runtime.GOOS == "windows" {
		directory := filepath.Dir(executablePath)
		for _, program := range []string{
			filepath.Join(directory, "trusttunnel_client.exe"),
			filepath.Join(directory, "..", "..", "VPN4TV.exe"),
		} {
			if _, err = os.Stat(program); err == nil {
				programs = append(programs, program)
			}
		}
	}
	return programs
}

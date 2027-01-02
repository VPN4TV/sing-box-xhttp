package main

import (
	"runtime/debug"
	"time"
)

// VPN4TV: a start, a reload or a stop that never ends inside the core leaves a
// tunnel nothing reads from: every program is without a network, and the
// application only says that the service does not answer. Nothing but the end
// of the process takes such a tunnel away. So the process ends itself, and the
// system starts the daemon again (recovery actions on Windows, systemd,
// launchd). As HangWatch.kt on Android, where a customer's TV was cured by
// pulling its plug.
const (
	// The application waits 90 and 30 seconds for the answers.
	startLimit = 80 * time.Second
	stopLimit  = 25 * time.Second
)

// endHungProcess is apart for the test.
var endHungProcess = func(message string) {
	// A panic of a goroutine of its own writes all the others into the crash
	// report, which the application sends like any other.
	debug.SetTraceback("all")
	panic(message)
}

// watchLifecycle ends the process when the work is not over within the limit.
// done is to be called when it is.
func watchLifecycle(ownerUserID string, work string, limit time.Duration, stopping bool) (done func()) {
	timer := time.AfterFunc(limit, func() {
		_ = settleHungLifecycle(ownerUserID, stopping)
		endHungProcess("vpn4tv: the " + work + " of the core has not ended within " + limit.String())
	})
	return func() { timer.Stop() }
}

// settleHungLifecycle says what the next daemon is to do. A stop that hung is a
// stop all the same. A connection that hung is brought back once, and not again
// after that: a configuration that always hangs would go round for ever.
func settleHungLifecycle(ownerUserID string, stopping bool) error {
	options, err := loadStartOptions(ownerUserID)
	if err != nil {
		return err
	}
	if stopping || options.Hung {
		options.WasRunning = false
		options.Hung = false
	} else {
		options.Hung = true
	}
	return saveStartOptions(ownerUserID, options)
}

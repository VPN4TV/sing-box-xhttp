package libbox

import "sync"

// The mobile apps read the xhttp bridge's own log (xray_problems.go on their
// branch); the desktop has the core's log only. The last reasons are kept for the
// tests.
var (
	xrayLeftOutAccess  sync.Mutex
	xrayLeftOutReasons string
)

func xrayServerLeftOut(reason string) {
	xrayLeftOutAccess.Lock()
	xrayLeftOutReasons = reason
	xrayLeftOutAccess.Unlock()
	bridgeServerLeftOut("xhttp", reason)
}

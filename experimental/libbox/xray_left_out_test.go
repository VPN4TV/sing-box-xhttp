package libbox

// xrayLeftOutLog: where TestXrayBridgeLeavesOutABadServer looks for the reason.
func xrayLeftOutLog() string {
	xrayLeftOutAccess.Lock()
	defer xrayLeftOutAccess.Unlock()
	return xrayLeftOutReasons
}

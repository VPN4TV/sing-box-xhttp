package libbox

import "github.com/sagernet/sing-box/log"

// VPN4TV: a bridge goes on without a server it cannot start. The reason goes to
// the core's log too: the desktop reads no log of a bridge.
func bridgeServerLeftOut(bridge string, reason string) {
	log.Warn("vpn4tv: ", bridge, ": ", reason)
}

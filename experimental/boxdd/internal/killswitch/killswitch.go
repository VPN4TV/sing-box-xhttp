// Package killswitch keeps the computer off the internet while the VPN has
// fallen: what is not the VPN's own goes nowhere but the local network until
// the connection is back or the person ends it. The block belongs to the
// system, not to this process, so it holds while the daemon that crashed is
// started again; it does not outlive a restart of the computer, whatever
// happens to the daemon.
package killswitch

import "net/netip"

// Options is who may pass.
type Options struct {
	// Programs are the executables of the VPN itself.
	Programs []string
	// TunnelName is the interface of the tunnel where its name is known.
	TunnelName string
	// TunnelAddresses are those of the tunnel: what a program sends through the
	// tunnel leaves from them.
	TunnelAddresses []netip.Addr
}

// localNetworks are no internet: a printer, the router, another computer, and
// what the addresses of a network itself are found out with.
var localNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff00::/8"),
}

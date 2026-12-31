package libbox

import (
	"strings"
	"syscall"
	_ "unsafe"

	_ "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// controlFn must match conn.controlFn exactly.
type controlFn = func(network, address string, c syscall.RawConn) error

// Link to the unexported package-level slice of control functions inside
// amneziawg-go/conn. We need to append our VpnService.protect hook to this
// list so the UDP sockets wireguard-go opens for its outbound bind are
// protected BEFORE the first packet is sent — otherwise the handshake
// initiation goes out through the sing-box TUN and loops back through our
// own outbound, which never delivers the handshake to the remote peer.
//
//go:linkname awgControlFns github.com/amnezia-vpn/amneziawg-go/v3/conn.controlFns
var awgControlFns []controlFn

func init() {
	awgControlFns = append(awgControlFns, controlAwgSocket)
}

// controlAwgSocket: a device opens an IPv4 and an IPv6 socket. Where the
// interface has no IPv6, Windows does not take it for an IPv6 socket ("An
// invalid argument was supplied"), and that ended the start of a server reached
// over IPv4. EAFNOSUPPORT is the one error the device goes on from, with the
// other socket alone.
func controlAwgSocket(network, address string, c syscall.RawConn) error {
	err := bridgeControl(network, address, c)
	if err != nil && strings.HasSuffix(network, "6") {
		wireproxyLog("no IPv6 socket: %v", err)
		return syscall.EAFNOSUPPORT
	}
	return err
}

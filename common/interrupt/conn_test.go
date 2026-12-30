package interrupt

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// namedConn is a server's UDP connection that takes destinations by name, as VLESS's XUDP does.
type namedConn struct {
	N.NetPacketConn
	got M.Socksaddr
}

func (c *namedConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer.Release()
	c.got = destination
	return nil
}

func (c *namedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.got = M.SocksaddrFromNet(addr)
	return len(p), nil
}

func (c *namedConn) Close() error { return nil }

// With FakeDNS an app's UDP leaves with the name of the site, not an address. A group ("auto") wraps the connection of its server to be
// able to cut it, and the wrapper let the name go: the server got a datagram to nowhere, and every UDP flow by name was silent.
func TestAGroupKeepsTheNameOfAUDPDestination(t *testing.T) {
	server := &namedConn{}
	wrapped := NewGroup().NewPacketConn(server, false)
	destination := M.Socksaddr{Fqdn: "stun.example", Port: 19302}
	if err := bufio.NewPacketConn(wrapped).WritePacket(buf.As([]byte("hello")), destination); err != nil {
		t.Fatal(err)
	}
	if server.got != destination {
		t.Fatalf("the server was told %q, want %q", server.got, destination)
	}
}

// slowConn closes slowly and, while at it, something of its own asks the group.
type slowConn struct {
	net.Conn
	group *Group
}

func (c *slowConn) Close() error {
	done := make(chan struct{})
	go func() { c.group.NewConn(nil, false); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(3 * time.Second):
		panic("the group is held while a connection closes")
	}
}

func TestInterruptDoesNotHoldTheGroupWhileConnectionsClose(t *testing.T) {
	group := NewGroup()
	group.NewConn(&slowConn{group: group}, false)
	group.Interrupt(false)
}

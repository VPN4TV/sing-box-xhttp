package socks

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// namesRouter answers for one name and remembers how it was asked.
type namesRouter struct {
	adapter.DNSRouter
	asked []adapter.DNSQueryOptions
}

func (r *namesRouter) Lookup(_ context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.asked = append(r.asked, options)
	if domain != "stun.example" {
		return nil, E.New("no such name: ", domain)
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}, nil
}

type namedTransport struct {
	adapter.DNSTransport
	tag string
}

func (t *namedTransport) Tag() string { return t.tag }

type transports struct {
	adapter.DNSTransportManager
	known *namedTransport
}

func (m *transports) Transport(tag string) (adapter.DNSTransport, bool) {
	return m.known, tag == m.known.tag
}

// addressRelay is a SOCKS5 server whose UDP relay behaves as that of a TrustTunnel client: a datagram to a name is
// dropped, a datagram to an address comes back from this address.
func addressRelay(t *testing.T) (server M.Socksaddr, names, addresses chan string) {
	names, addresses = make(chan string, 16), make(chan string, 16)
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close(); listener.Close() })
	go func() {
		packet := make([]byte, 2048)
		for {
			n, from, err := relay.ReadFrom(packet)
			if err != nil {
				return
			}
			destination, err := M.SocksaddrSerializer.ReadAddrPort(bytes.NewReader(packet[3:n]))
			if err != nil {
				continue
			}
			if destination.IsDomain() {
				names <- destination.String()
				continue
			}
			addresses <- destination.String()
			_, _ = relay.WriteTo(packet[:n], from)
		}
	}()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				head := make([]byte, 2)
				if _, err := io.ReadFull(conn, head); err != nil {
					return
				}
				_, _ = io.ReadFull(conn, make([]byte, head[1]))
				_, _ = conn.Write([]byte{5, 0})
				if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
					return
				}
				if _, err := M.SocksaddrSerializer.ReadAddrPort(conn); err != nil {
					return
				}
				port := relay.LocalAddr().(*net.UDPAddr).Port
				_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr()), names, addresses
}

func newOutbound(t *testing.T, server M.Socksaddr, router adapter.DNSRouter, resolver *option.DomainResolveOptions) (adapter.Outbound, error) {
	ctx := service.ContextWith[adapter.DNSRouter](context.Background(), router)
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &transports{known: &namedTransport{tag: "dns-remote"}})
	options := option.SOCKSOutboundOptions{UDPDomainResolver: resolver}
	options.Server, options.ServerPort = server.AddrString(), server.Port
	return NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("socks"), "tt", options)
}

var stun = M.ParseSocksaddrHostPort("stun.example", 3478)

func receive(t *testing.T, from chan string) string {
	select {
	case got := <-from:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("the relay has seen nothing")
		return ""
	}
}

// With udp_domain_resolver the relay gets an address, and the flow is answered by the name it was sent to.
func TestUDPToANameGoesByAddress(t *testing.T) {
	server, names, addresses := addressRelay(t)
	router := &namesRouter{}
	outbound, err := newOutbound(t, server, router, &option.DomainResolveOptions{Server: "dns-remote", Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv4)})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := outbound.ListenPacket(context.Background(), stun)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.WriteTo([]byte("hello"), stun); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, addresses); got != "192.0.2.7:3478" {
		t.Fatalf("the relay was asked for %s", got)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := buf.NewPacket()
	defer buffer.Release()
	from, err := bufio.NewPacketConn(conn).ReadPacket(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if string(buffer.Bytes()) != "hello" || from != stun {
		t.Fatalf("%q from %s", buffer.Bytes(), from)
	}
	if len(names) != 0 {
		t.Fatalf("the name went to the relay as well: %s", <-names)
	}
	if len(router.asked) != 1 || router.asked[0].Transport.Tag() != "dns-remote" || router.asked[0].Strategy != C.DomainStrategyPreferIPv4 {
		t.Fatalf("asked %+v", router.asked)
	}

	// The same for a flow that is bound to its destination (DialContext).
	bound, err := outbound.DialContext(context.Background(), "udp", stun)
	if err != nil {
		t.Fatal(err)
	}
	defer bound.Close()
	if _, err = bound.Write([]byte("bound")); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, addresses); got != "192.0.2.7:3478" {
		t.Fatalf("the relay was asked for %s", got)
	}
	_ = bound.SetReadDeadline(time.Now().Add(3 * time.Second))
	answer := make([]byte, 64)
	if n, err := bound.Read(answer); err != nil || string(answer[:n]) != "bound" {
		t.Fatalf("%q, %v", answer[:n], err)
	}
}

// Addresses pass as they are, without a question to DNS; a name that does not resolve is an error, not a silent flow.
func TestUDPToAnAddressAsksNobody(t *testing.T) {
	server, _, addresses := addressRelay(t)
	router := &namesRouter{}
	outbound, err := newOutbound(t, server, router, &option.DomainResolveOptions{Server: "dns-remote"})
	if err != nil {
		t.Fatal(err)
	}
	destination := M.ParseSocksaddrHostPort("198.51.100.9", 443)
	conn, err := outbound.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.WriteTo([]byte("hello"), destination); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, addresses); got != "198.51.100.9:443" {
		t.Fatalf("the relay was asked for %s", got)
	}
	if len(router.asked) != 0 {
		t.Fatalf("DNS was asked for an address: %+v", router.asked)
	}
	if _, err = outbound.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("nobody.example", 443)); err == nil {
		t.Fatal("a flow to a name nobody knows")
	}
}

// Without the option a name goes to the server, as before: any other SOCKS server resolves it itself.
func TestUDPNameGoesToAnOrdinaryServer(t *testing.T) {
	server, names, _ := addressRelay(t)
	router := &namesRouter{}
	outbound, err := newOutbound(t, server, router, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := outbound.ListenPacket(context.Background(), stun)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.WriteTo([]byte("hello"), stun); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, names); got != "stun.example:3478" {
		t.Fatalf("the server was asked for %s", got)
	}
	if len(router.asked) != 0 {
		t.Fatalf("DNS was asked: %+v", router.asked)
	}
}

func TestAnUnknownResolverIsAnError(t *testing.T) {
	server, _, _ := addressRelay(t)
	if _, err := newOutbound(t, server, &namesRouter{}, &option.DomainResolveOptions{Server: "nowhere"}); err == nil {
		t.Fatal("accepted a DNS server that is not in the config")
	}
}

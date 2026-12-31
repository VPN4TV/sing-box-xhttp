package libbox

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/experimental/vpn4tvbridge"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"golang.org/x/net/dns/dnsmessage"
	wgconn "golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"
)

// End to end, in one process: the real bridges against real servers, driven
// by sing-box's own SOCKS and UDP-over-TCP clients — what the socks outbounds
// of the apps do.

// freeDualPort finds a port free for both TCP and UDP on 127.0.0.1.
func freeDualPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		l.Close()
		if err == nil {
			u.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

func startUDPEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go servePacketEcho(c)
	return M.SocksaddrFromNet(c.LocalAddr())
}

func servePacketEcho(c net.PacketConn) {
	b := make([]byte, 65536)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		_, _ = c.WriteTo(b[:n], from)
	}
}

func serveStreamEcho(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

// tcpRoundTrip checks a CONNECT through the bridge still carries TCP.
func tcpRoundTrip(t *testing.T, server M.Socksaddr, dest M.Socksaddr) {
	t.Helper()
	conn, err := singClient(server, "bridge", "pass-1234").DialContext(context.Background(), N.NetworkTCP, dest)
	if err != nil {
		t.Fatalf("tcp to %s: %v", dest, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("tcp through the bridge")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, payload) {
		t.Fatalf("tcp echo %q %v", reply, err)
	}
}

// udpSessions opens the three kinds of UDP session sing-box can open through
// a bridge: UDP over TCP connected and not, and UDP ASSOCIATE.
func udpSessions(t *testing.T, server M.Socksaddr, dest M.Socksaddr) map[string]packetClient {
	t.Helper()
	client := singClient(server, "bridge", "pass-1234")
	uotClient := &uot.Client{Dialer: client, Version: uot.Version}
	sessions := map[string]packetClient{}
	unconnected, err := uotClient.ListenPacket(context.Background(), dest)
	if err != nil {
		t.Fatalf("udp over tcp: %v", err)
	}
	sessions["udp over tcp"] = unconnected.(packetClient)
	connected, err := uotClient.DialContext(context.Background(), N.NetworkUDP, dest)
	if err != nil {
		t.Fatalf("udp over tcp, connected: %v", err)
	}
	sessions["udp over tcp, connected"] = connected.(packetClient)
	associated, err := client.ListenPacket(context.Background(), dest)
	if err != nil {
		t.Fatalf("udp associate: %v", err)
	}
	sessions["udp associate"] = associated.(packetClient)
	t.Cleanup(func() {
		unconnected.Close()
		connected.Close()
		associated.Close()
	})
	return sessions
}

// echoThrough sends datagrams of a few sizes to dest and expects each back
// from want.
func echoThrough(t *testing.T, name string, conn packetClient, dest, want M.Socksaddr) {
	t.Helper()
	for _, size := range []int{1, 512, 1200, 8000} {
		payload := make([]byte, size)
		_, _ = rand.Read(payload)
		if _, err := conn.WriteTo(payload, dest); err != nil {
			t.Fatalf("%s: write %d bytes to %s: %v", name, size, dest, err)
		}
		buffer := buf.NewSize(16384)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		src, err := conn.ReadPacket(buffer)
		if err != nil {
			t.Fatalf("%s: %d bytes to %s: no answer: %v", name, size, dest, err)
		}
		if !bytes.Equal(buffer.Bytes(), payload) {
			t.Fatalf("%s: %d bytes to %s: answer differs (%d bytes)", name, size, dest, buffer.Len())
		}
		// A connected UDP-over-TCP session does not carry addresses.
		if !strings.HasSuffix(name, "connected") && src != want {
			t.Fatalf("%s: answer from %v, want %v", name, src, want)
		}
		buffer.Release()
	}
}

// ---- Outline ----

func startShadowsocksServer(t *testing.T, method, password string) int {
	t.Helper()
	port := freeDualPort(t)
	ctx := baseContext(nil)
	options, err := parseConfig(ctx, fmt.Sprintf(`{
		"log": {"level": "error"},
		"inbounds": [{"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": %d, "method": %q, "password": %q}],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`, port, method, password))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
	return port
}

// An Outline key with a TLS-looking prefix: TCP goes with the prefix, UDP as
// plain Shadowsocks AEAD packets, and a Shadowsocks server that knows nothing
// about prefixes (sing-box's) takes both.
func TestOutlineBridgeUDPThroughShadowsocks(t *testing.T) {
	for _, method := range []string{"chacha20-ietf-poly1305", "aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			ssPort := startShadowsocksServer(t, method, "outline-secret")
			udpEcho := startUDPEcho(t)
			tcpEchoListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcpEchoListener.Close()
			go serveStreamEcho(tcpEchoListener)

			userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":outline-secret"))
			bridgePort := freePort(t)
			config, _ := json.Marshal(outlineConfig{Endpoints: []outlineEndpoint{{
				URL:      fmt.Sprintf("ss://%s@127.0.0.1:%d/?outline=1&prefix=%%16%%03%%01%%00%%C2%%A8%%01%%01#e2e", userInfo, ssPort),
				Port:     bridgePort,
				Listen:   "127.0.0.1",
				Username: "bridge",
				Password: "pass-1234",
				// udpSessions opens an association too.
				UDPAssociate: true,
			}}})
			if err := StartOutlineBridge(string(config)); err != nil {
				t.Fatal(err)
			}
			defer StopOutlineBridge()
			server := M.ParseSocksaddrHostPort("127.0.0.1", uint16(bridgePort))

			tcpRoundTrip(t, server, M.SocksaddrFromNet(tcpEchoListener.Addr()))
			for name, conn := range udpSessions(t, server, udpEcho) {
				echoThrough(t, name, conn, udpEcho, udpEcho)
			}
		})
	}
}

// startSingBox runs a sing-box instance from a JSON config in this process.
func startSingBox(t *testing.T, config string) {
	t.Helper()
	ctx := baseContext(nil)
	options, err := parseConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
}

// The whole chain as the apps build it: an app's UDP enters sing-box (here a
// SOCKS inbound instead of the TUN), the router sends it to the socks
// outbound the generator writes for an Outline bridge (password,
// udp_over_tcp, no network limit), and it comes back from the Shadowsocks
// server's side.
func TestOutlineBridgeUDPThroughSingBoxOutbound(t *testing.T) {
	ssPort := startShadowsocksServer(t, "chacha20-ietf-poly1305", "outline-secret")
	udpEcho := startUDPEcho(t)
	userInfo := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:outline-secret"))
	bridgePort := freePort(t)
	config, _ := json.Marshal(outlineConfig{Endpoints: []outlineEndpoint{{
		URL:      fmt.Sprintf("ss://%s@127.0.0.1:%d/?prefix=%%16%%03%%01#e2e", userInfo, ssPort),
		Port:     bridgePort,
		Listen:   "127.0.0.1",
		Username: "bridge",
		Password: "pass-1234",
	}}})
	if err := StartOutlineBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopOutlineBridge()

	inboundPort := freeDualPort(t)
	startSingBox(t, fmt.Sprintf(`{
		"log": {"level": "error"},
		"inbounds": [{"type": "socks", "tag": "app-in", "listen": "127.0.0.1", "listen_port": %d}],
		"outbounds": [{
			"type": "socks", "tag": "OL", "server": "127.0.0.1", "server_port": %d, "version": "5",
			"username": "bridge", "password": "pass-1234",
			"udp_over_tcp": {"enabled": true, "version": 2}
		}],
		"route": {"final": "OL"}
	}`, inboundPort, bridgePort))

	app := singClient(M.ParseSocksaddrHostPort("127.0.0.1", uint16(inboundPort)), "", "")
	conn, err := app.ListenPacket(context.Background(), udpEcho)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// With udp_over_tcp the outbound never sends UDP ASSOCIATE: a bridge
	// without UDP over TCP would have dialled sp.v2.udp-over-tcp.arpa as TCP
	// and failed here.
	echoThrough(t, "sing-box outbound", conn.(packetClient), udpEcho, udpEcho)
}

// ---- AmneziaWG ----

func x25519Pair(t *testing.T) (private, public []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key.Bytes(), key.PublicKey().Bytes()
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// serveTestDNS answers A queries for names inside the tunnel. The first
// question about a name that begins with "lost-" gets no answer, as if the
// datagram had not arrived.
func serveTestDNS(c net.PacketConn, names map[string]netip.Addr) {
	b := make([]byte, 1500)
	lost := make(map[string]bool)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		var parser dnsmessage.Parser
		header, err := parser.Start(b[:n])
		if err != nil {
			continue
		}
		question, err := parser.Question()
		if err != nil {
			continue
		}
		if name := question.Name.String(); strings.HasPrefix(name, "lost-") && !lost[name] {
			lost[name] = true
			continue
		}
		response := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID: header.ID, Response: true, Authoritative: true, RecursionAvailable: true,
			},
			Questions: []dnsmessage.Question{question},
		}
		if addr, ok := names[question.Name.String()]; !ok {
			response.RCode = dnsmessage.RCodeNameError
		} else if question.Type == dnsmessage.TypeA {
			response.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: addr.As4()},
			}}
		}
		packed, err := response.Pack()
		if err == nil {
			_, _ = c.WriteTo(packed, from)
		}
	}
}

// startWireGuardServer runs upstream wireguard-go (not the AmneziaWG fork) on
// 127.0.0.1 with a netstack behind it serving, at 10.77.0.1: UDP echo on 7, TCP
// echo on 80 and DNS on 53 (echo.test, lost-tcp.test and lost-udp.test →
// 10.77.0.1). Returns the client INI.
func startWireGuardServer(t *testing.T) string {
	t.Helper()
	serverPrivate, serverPublic := x25519Pair(t)
	clientPrivate, clientPublic := x25519Pair(t)
	serverIP := netip.MustParseAddr("10.77.0.1")
	tunDevice, tnet, err := wgnetstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	port := freeUDPPort(t)
	device := wgdevice.NewDevice(tunDevice, wgconn.NewDefaultBind(), wgdevice.NewLogger(wgdevice.LogLevelSilent, ""))
	t.Cleanup(device.Close)
	if err := device.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.77.0.2/32\n",
		hex.EncodeToString(serverPrivate), port, hex.EncodeToString(clientPublic))); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}

	udpEcho, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 7))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpEcho.Close() })
	go servePacketEcho(udpEcho)
	dns, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Close() })
	go serveTestDNS(dns, map[string]netip.Addr{"echo.test.": serverIP, "lost-tcp.test.": serverIP, "lost-udp.test.": serverIP})
	tcpEcho, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, 80))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpEcho.Close() })
	go serveStreamEcho(tcpEcho)

	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32
DNS = 10.77.0.1
MTU = 1420

[Peer]
PublicKey = %s
AllowedIPs = 10.77.0.0/24
Endpoint = 127.0.0.1:%d
`, base64.StdEncoding.EncodeToString(clientPrivate), base64.StdEncoding.EncodeToString(serverPublic), port)
}

// The AmneziaWG bridge with no obfuscation parameters is plain WireGuard;
// against upstream wireguard-go, UDP reaches the far side of the tunnel by IP
// and by a name the tunnel's own DNS resolves, and TCP still works.
func TestWireproxyBridgeUDPThroughWireGuard(t *testing.T) {
	ini := startWireGuardServer(t)
	bridgePort := freePort(t)
	config, _ := json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{
		INI:      ini,
		Port:     bridgePort,
		Listen:   "127.0.0.1",
		Username: "bridge",
		Password: "pass-1234",
		// udpSessions opens an association too.
		UDPAssociate: true,
	}}})
	if err := StartWireproxyBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopWireproxyBridge()
	server := M.ParseSocksaddrHostPort("127.0.0.1", uint16(bridgePort))
	echo := M.ParseSocksaddrHostPort("10.77.0.1", 7)
	byName := M.ParseSocksaddrHostPort("echo.test", 7)

	tcpRoundTrip(t, server, M.ParseSocksaddrHostPort("10.77.0.1", 80))
	for name, conn := range udpSessions(t, server, echo) {
		echoThrough(t, name, conn, echo, echo)
	}
	// By name: resolved through the tunnel, the answer comes from the address.
	for name, conn := range udpSessions(t, server, byName) {
		echoThrough(t, name, conn, byName, echo)
	}
	// A destination the tunnel cannot reach costs that datagram, not the
	// session.
	sessions := udpSessions(t, server, echo)
	conn := sessions["udp over tcp"]
	if _, err := conn.WriteTo([]byte("nowhere"), M.ParseSocksaddrHostPort("2001:db8::1", 7)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo([]byte("nobody.test"), M.ParseSocksaddrHostPort("nobody.test", 7)); err != nil {
		t.Fatal(err)
	}
	echoThrough(t, "udp over tcp after drops", conn, echo, echo)
}

// startAwg31Server is startWireGuardServer with AmneziaWG 3.1 on both ends:
// padding, a protected header, random trailers. The client INI it returns is
// what the apps hand over.
func startAwg31Server(t *testing.T) string {
	t.Helper()
	serverPrivate, serverPublic := x25519Pair(t)
	clientPrivate, clientPublic := x25519Pair(t)
	headerKey := make([]byte, 32)
	if _, err := rand.Read(headerKey); err != nil {
		t.Fatal(err)
	}
	serverIP := netip.MustParseAddr("10.77.0.1")
	tunDevice, tnet, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	port := freeUDPPort(t)
	held := newAwgHeldTun(tunDevice) // the server's own first answer counts too
	server := device.NewDevice(held, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(server.Close)
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\ns1=24\ns2=24\ns3=24\ns4=24\nh1=1\nh2=2\nh3=3\nh4=4\nheader_protection_key=%s\nrandom_trailers=true\npublic_key=%s\nallowed_ip=10.77.0.2/32\n",
		hex.EncodeToString(serverPrivate), port, hex.EncodeToString(headerKey), hex.EncodeToString(clientPublic))); err != nil {
		t.Fatal(err)
	}
	held.release()
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	tcpEcho, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, 80))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpEcho.Close() })
	go serveStreamEcho(tcpEcho)
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32
MTU = 1280
Jc = 4
Jmin = 10
Jmax = 50
S1 = 24
S2 = 24
S3 = 24
S4 = 24
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = %s
RandomTrailers = on

[Peer]
PublicKey = %s
AllowedIPs = 10.77.0.0/24
Endpoint = 127.0.0.1:%d
PersistentKeepalive = 25
`, base64.StdEncoding.EncodeToString(clientPrivate), base64.StdEncoding.EncodeToString(headerKey), base64.StdEncoding.EncodeToString(serverPublic), port)
}

// The first packet through a fresh AmneziaWG tunnel arrives, start after start
// (awgHeldTun). It is the SYN here: lost, it is repeated only after a second.
func TestWireproxyBridgeKeepsTheFirstPacket(t *testing.T) {
	ini := startAwg31Server(t)
	for start := 1; start <= 8; start++ {
		bridgePort := freePort(t)
		config, _ := json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{
			INI: ini, Port: bridgePort, Listen: "127.0.0.1", Username: "bridge", Password: "pass-1234",
		}}})
		if err := StartWireproxyBridge(string(config)); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		tcpRoundTrip(t, M.ParseSocksaddrHostPort("127.0.0.1", uint16(bridgePort)), M.ParseSocksaddrHostPort("10.77.0.1", 80))
		if took := time.Since(began); took > 700*time.Millisecond {
			t.Errorf("start %d: the first connection took %s: its first packet was lost", start, took)
		}
		_ = StopWireproxyBridge()
		// The server takes a second handshake within 20 ms for a flood.
		time.Sleep(100 * time.Millisecond)
	}
}

// The desktop daemon starts the bridges before sing-box, and until sing-box runs
// there is no interface to bind a socket to: every AmneziaWG and WireGuard key
// ended there with "listen udp4 :0: no route to internet". The ports listen, the
// clients wait, and the sockets open with StartLate.
func TestHeldWireproxyBridgeOpensItsSocketsLate(t *testing.T) {
	ini := startAwg31Server(t)
	bridgePort := freePort(t)
	config, _ := json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{
		INI: ini, Port: bridgePort, Listen: "127.0.0.1", Username: "bridge", Password: "pass-1234",
	}}})
	server := M.ParseSocksaddrHostPort("127.0.0.1", uint16(bridgePort))
	echo := M.ParseSocksaddrHostPort("10.77.0.1", 80)
	var running atomic.Bool
	var bound atomic.Int32
	hook := vpn4tvbridge.ProtectHook
	vpn4tvbridge.ProtectHook = func(network string, _ string, _ syscall.RawConn) error {
		if !running.Load() {
			return errors.New("no route to internet")
		}
		if network == "udp6" { // as Windows says of an interface without IPv6
			return errors.New("an invalid argument was supplied")
		}
		bound.Add(1)
		return nil
	}
	defer func() { vpn4tvbridge.ProtectHook = hook }()

	if err := vpn4tvbridge.StartWireproxyHook(string(config)); err != nil {
		t.Fatalf("the bridge does not start before sing-box: %v", err)
	}
	defer StopWireproxyBridge()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tcpRoundTrip(t, server, echo)
	}()
	select {
	case <-done:
		t.Fatal("a connection got through a device without a socket")
	case <-time.After(300 * time.Millisecond):
	}
	running.Store(true)
	raised := time.Now()
	if err := vpn4tvbridge.RaiseWireproxyHook(); err != nil {
		t.Fatal(err)
	}
	<-done
	if took := time.Since(raised); took > 700*time.Millisecond {
		t.Fatalf("the connection that had waited took %s more", took)
	}
	// The computer has moved to another network.
	before := bound.Load()
	vpn4tvbridge.Rebind()
	if bound.Load() == before {
		t.Fatal("the sockets were not opened anew")
	}
	tcpRoundTrip(t, server, echo)
}

func TestHeldWireproxyBridgeThatCannotOpenItsSockets(t *testing.T) {
	ini := startAwg31Server(t)
	bridgePort := freePort(t)
	config, _ := json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{INI: ini, Port: bridgePort, Listen: "127.0.0.1"}}})
	hook := vpn4tvbridge.ProtectHook
	vpn4tvbridge.ProtectHook = func(string, string, syscall.RawConn) error { return errors.New("no route to internet") }
	defer func() { vpn4tvbridge.ProtectHook = hook }()
	if err := holdWireproxyBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopWireproxyBridge()
	client, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", bridgePort))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := raiseWireproxyBridge(); err == nil || !strings.Contains(err.Error(), "no route to internet") {
		t.Fatalf("got %v, want the reason", err)
	}
	// Nobody is left waiting.
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the waiting client was not let go: %v", err)
	}
	if err := raiseWireproxyBridge(); err != nil {
		t.Fatalf("nothing to raise is not an error: %v", err)
	}
}

// A device that refuses its configuration closes: the held reader must not keep it.
func TestAwgHeldTunClosesUnconfigured(t *testing.T) {
	tunDevice, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(newAwgHeldTun(tunDevice), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	closed := make(chan struct{})
	go func() {
		dev.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the device does not close while its reader is held")
	}
}

// A question lost on the way to the tunnel's DNS is asked again within a second
// or so: the netstack alone waits five.
func TestWireproxyBridgeAsksALostNameAgain(t *testing.T) {
	ini := startWireGuardServer(t)
	bridgePort := freePort(t)
	config, _ := json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{
		INI: ini, Port: bridgePort, Listen: "127.0.0.1", Username: "bridge", Password: "pass-1234",
		// udpSessions opens an association too.
		UDPAssociate: true,
	}}})
	if err := StartWireproxyBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopWireproxyBridge()
	server := M.ParseSocksaddrHostPort("127.0.0.1", uint16(bridgePort))

	start := time.Now()
	tcpRoundTrip(t, server, M.ParseSocksaddrHostPort("lost-tcp.test", 80))
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("a TCP connection by a name whose first question was lost took %s", took)
	}
	lost := M.ParseSocksaddrHostPort("lost-udp.test", 7)
	session := udpSessions(t, server, lost)["udp over tcp"]
	start = time.Now()
	echoThrough(t, "udp over tcp", session, lost, M.ParseSocksaddrHostPort("10.77.0.1", 7))
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("UDP to a name whose first question was lost took %s", took)
	}
}

// lateResolver answers the question of the given number, and leaves the earlier
// ones hanging until they are given up.
type lateResolver struct {
	answers int
	err     error
	asked   atomic.Int32
}

func (r *lateResolver) LookupContextHost(ctx context.Context, _ string) ([]string, error) {
	if int(r.asked.Add(1)) < r.answers {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return []string{"192.0.2.1"}, r.err
}

func TestAwgLookup(t *testing.T) {
	pauses := awgAskAgain
	awgAskAgain = []time.Duration{40 * time.Millisecond, 40 * time.Millisecond}
	defer func() { awgAskAgain = pauses }()
	noSuchName := &net.DNSError{Err: "no such host", IsNotFound: true}
	for name, test := range map[string]struct {
		answers int   // the number of the question that is answered
		answer  error // with this error, or with an address
		asked   int32
		err     error
	}{
		"answered at once: one question":            {1, nil, 1, nil},
		"no such name: an answer too, asked once":   {1, noSuchName, 1, noSuchName},
		"the first question lost: the second":       {2, nil, 2, nil},
		"two questions lost: the third":             {3, nil, 3, nil},
		"nothing comes: until the lookup's own end": {9, nil, 3, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()
			resolver := &lateResolver{answers: test.answers, err: test.answer}
			addrs, err := awgLookup(ctx, resolver, "echo.test")
			if !errors.Is(err, test.err) || (err == nil && len(addrs) != 1) {
				t.Fatalf("got %v, %v; want error %v", addrs, err, test.err)
			}
			if asked := resolver.asked.Load(); asked != test.asked {
				t.Fatalf("asked %d times, want %d", asked, test.asked)
			}
		})
	}
}

// ---- what the endpoints serve unless asked ----

// uotRoundTrip opens an unconnected UDP-over-TCP session through the bridge,
// as the apps' socks outbounds do, and expects one datagram echoed.
func uotRoundTrip(t *testing.T, server, dest M.Socksaddr) {
	t.Helper()
	uotClient := &uot.Client{Dialer: singClient(server, "bridge", "pass-1234"), Version: uot.Version}
	conn, err := uotClient.ListenPacket(context.Background(), dest)
	if err != nil {
		t.Fatalf("udp over tcp: %v", err)
	}
	defer conn.Close()
	echoThrough(t, "udp over tcp", conn.(packetClient), dest, dest)
}

// associateReply runs the greeting, the password and a UDP ASSOCIATE by hand
// and returns the reply code.
func associateReply(t *testing.T, server M.Socksaddr) byte {
	t.Helper()
	control, err := net.DialTimeout("tcp", server.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	mustWrite(t, control, []byte{0x05, 0x01, 0x02})
	mustRead(t, control, []byte{0x05, 0x02})
	mustWrite(t, control, userPass("bridge", "pass-1234"))
	mustRead(t, control, []byte{0x01, 0x00})
	mustWrite(t, control, append([]byte{0x05, 0x03, 0x00}, anyAddress...))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil {
		t.Fatal(err)
	}
	return reply[1]
}

// The real bridges, configured as the apps configure them: UDP ASSOCIATE is
// refused (0x07), UDP over TCP is served.
func TestBridgesRefuseUDPAssociateUnlessAsked(t *testing.T) {
	ssPort := startShadowsocksServer(t, "chacha20-ietf-poly1305", "outline-secret")
	udpEcho := startUDPEcho(t)
	userInfo := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:outline-secret"))
	outlinePort := freePort(t)
	config, _ := json.Marshal(outlineConfig{Endpoints: []outlineEndpoint{{
		URL:      fmt.Sprintf("ss://%s@127.0.0.1:%d/#plain", userInfo, ssPort),
		Port:     outlinePort,
		Listen:   "127.0.0.1",
		Username: "bridge",
		Password: "pass-1234",
	}}})
	if err := StartOutlineBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopOutlineBridge()
	outline := M.ParseSocksaddrHostPort("127.0.0.1", uint16(outlinePort))
	if reply := associateReply(t, outline); reply != socks5ReplyNoCommand {
		t.Fatalf("outline: UDP ASSOCIATE answered %#x, want 0x07", reply)
	}
	uotRoundTrip(t, outline, udpEcho)

	ini := startWireGuardServer(t)
	wgPort := freePort(t)
	config, _ = json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{
		INI:      ini,
		Port:     wgPort,
		Listen:   "127.0.0.1",
		Username: "bridge",
		Password: "pass-1234",
	}}})
	if err := StartWireproxyBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopWireproxyBridge()
	wireproxy := M.ParseSocksaddrHostPort("127.0.0.1", uint16(wgPort))
	if reply := associateReply(t, wireproxy); reply != socks5ReplyNoCommand {
		t.Fatalf("wireproxy: UDP ASSOCIATE answered %#x, want 0x07", reply)
	}
	uotRoundTrip(t, wireproxy, M.ParseSocksaddrHostPort("10.77.0.1", 7))
}

// The cap counts the sessions of the whole bridge, every endpoint together.
func TestOutlineBridgeUDPCapCoversEveryEndpoint(t *testing.T) {
	bridgeUDPMaxOverride.Store(1)
	defer bridgeUDPMaxOverride.Store(0)
	ssPort := startShadowsocksServer(t, "chacha20-ietf-poly1305", "outline-secret")
	udpEcho := startUDPEcho(t)
	userInfo := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:outline-secret"))
	first, second := freePort(t), freePort(t)
	var endpoints []outlineEndpoint
	for _, port := range []int{first, second} {
		endpoints = append(endpoints, outlineEndpoint{
			URL:      fmt.Sprintf("ss://%s@127.0.0.1:%d/#cap", userInfo, ssPort),
			Port:     port,
			Listen:   "127.0.0.1",
			Username: "bridge",
			Password: "pass-1234",
		})
	}
	config, _ := json.Marshal(outlineConfig{Endpoints: endpoints})
	if err := StartOutlineBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopOutlineBridge()
	conn, raw, err := dialUoTRaw(M.ParseSocksaddrHostPort("127.0.0.1", uint16(first)), udpEcho)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := uotEcho(conn, udpEcho, []byte("first endpoint")); err != nil {
		t.Fatal(err)
	}
	if _, raw2, err := dialUoTRaw(M.ParseSocksaddrHostPort("127.0.0.1", uint16(second)), udpEcho); err == nil {
		raw2.Close()
		t.Fatal("the second endpoint opened a session over the bridge's cap")
	}
	if log := OutlineLog().Value; !strings.Contains(log, "udp: 1 sessions at once, the limit of this bridge") {
		t.Fatalf("bridge log:\n%s", log)
	}
}

// A datagram from the tunnel larger than the session's buffer — it came in
// fragments past four MTUs — is dropped, not passed on cut short; the
// session goes on.
func TestWireproxyBridgeDropsOversizedDatagrams(t *testing.T) {
	ini := startWireGuardServer(t)
	bridgePort := freePort(t)
	config, _ := json.Marshal(wireproxyConfig{Endpoints: []wireproxyEndpoint{{
		INI:      ini,
		Port:     bridgePort,
		Listen:   "127.0.0.1",
		Username: "bridge",
		Password: "pass-1234",
	}}})
	if err := StartWireproxyBridge(string(config)); err != nil {
		t.Fatal(err)
	}
	defer StopWireproxyBridge()
	echo := M.ParseSocksaddrHostPort("10.77.0.1", 7)
	conn, raw, err := dialUoTRaw(M.ParseSocksaddrHostPort("127.0.0.1", uint16(bridgePort)), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	limit := awgMaxDatagram(1420)
	if _, err := conn.WriteTo(make([]byte, limit+500), echo); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	if n, _, err := conn.ReadFrom(make([]byte, 65536)); err == nil {
		t.Fatalf("a %d-byte answer came through, cut to %d", limit+500, n)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if err := uotEcho(conn, echo, make([]byte, limit)); err != nil {
		t.Fatalf("a datagram of exactly %d bytes: %v", limit, err)
	}
	want := fmt.Sprintf("udp: a datagram over %d bytes from", limit)
	if log := WireproxyLog().Value; !strings.Contains(log, want) {
		t.Fatalf("bridge log lacks %q:\n%s", want, log)
	}
}

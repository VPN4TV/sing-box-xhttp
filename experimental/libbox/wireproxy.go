package libbox

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	wireproxy "github.com/artem-russkikh/wireproxy-awg"
	"github.com/go-ini/ini"
	M "github.com/sagernet/sing/common/metadata"
)

// Wireproxy bridge for AmneziaWG subscriptions (1.0 through 3.1; the INI is
// handed over verbatim, so whatever the fork parses is supported).
//
// Mirrors the xray and outline bridge pattern: each WG/AWG endpoint is
// represented as a SOCKS5 inbound on 127.0.0.127:<port> that sing-box talks
// to via a regular socks outbound. Inside the bridge, traffic is handed to
// an in-process userspace WireGuard device (amneziawg-go via netstack) that
// speaks the real AWG protocol with its obfuscation params to the remote peer.
//
// The outer UDP socket of the WireGuard device is protected via the shared
// platformInterfaceWrapper.AutoDetectInterfaceControl (Android's
// VpnService.protect) so it bypasses the sing-box TUN — otherwise the WG
// datagrams would loop back through the TUN and deadlock. Because
// amneziawg-go's conn.controlFns slice is unexported, we cannot install a
// pre-bind Control hook; instead we type-assert the bind to *conn.StdNetBind
// and call its exported PeekLookAtSocketFd4/6 methods after dev.Up() to
// protect the already-bound sockets.

// WireproxyEndpointConfig describes one AWG endpoint passed in from Kotlin.
// Format: JSON with an array of endpoints. Each endpoint carries the WG INI
// string verbatim (we don't try to type-check field-by-field on the Kotlin
// side — the amneziawg-go parser is the source of truth).
type wireproxyConfig struct {
	// DNS servers for the [Peer] Endpoint names of every endpoint that has
	// none of its own; see bridgeDNSServers. Absent: the system resolver, as
	// before.
	DNS       bridgeDNSServers    `json:"dns,omitempty"`
	Endpoints []wireproxyEndpoint `json:"endpoints"`
}

type wireproxyEndpoint struct {
	// See outlineEndpoint.Listen — same reason, same default.
	Listen string `json:"listen,omitempty"`
	INI    string `json:"ini"`
	Port   int    `json:"port"`
	// Optional username/password for the SOCKS5 inbound; see bridgeSocksAuth.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// DNS servers for this endpoint's [Peer] Endpoint names, instead of the
	// config's. The INI's own DNS = is the DNS inside the tunnel and stays so.
	DNS bridgeDNSServers `json:"dns,omitempty"`
	// UDPAssociate lets SOCKS UDP ASSOCIATE in; off, it is refused (0x07).
	// UDP over TCP, which the apps use, needs nothing.
	UDPAssociate bool `json:"udp_associate,omitempty"`
}

type awgRunner struct {
	name     string // for the log
	listener net.Listener
	device   *device.Device
	bind     conn.Bind
	raised   chan struct{} // closed by raise
	closed   chan struct{} // closed by close
}

// raise opens the device's sockets to the server and lets the clients in.
func (r *awgRunner) raise() error {
	if err := r.device.Up(); err != nil {
		return fmt.Errorf("device up: %w", err)
	}
	// Protect the bound UDP sockets so WG traffic bypasses our own TUN.
	protectAwgBind(r.bind)
	close(r.raised)
	return nil
}

func (r *awgRunner) isRaised() bool {
	select {
	case <-r.raised:
		return true
	default:
		return false
	}
}

func (r *awgRunner) close() {
	close(r.closed)
	_ = r.listener.Close()
	r.device.Close()
}

var (
	wireproxyMu      sync.Mutex
	wireproxyRunners []*awgRunner
)

// StartWireproxyBridge parses the config JSON, starts one AmneziaWG device
// plus one SOCKS5 inbound per endpoint, and returns nil when at least one of
// them runs. If a previous bridge is running it is stopped first.
func StartWireproxyBridge(configJSON string) error {
	return startWireproxyBridge(configJSON, true)
}

// holdWireproxyBridge is StartWireproxyBridge for a process that learns its way
// past the tunnel only once sing-box runs (the desktop daemon, the command
// line). Before that bridgeControl knows no interface to bind a socket to, and
// a device's socket could not be opened: "listen udp4 :0: no route to
// internet", for every AmneziaWG and WireGuard key. The SOCKS ports listen at
// once, so the first connections of sing-box find them, and those wait there
// until raiseWireproxyBridge.
func holdWireproxyBridge(configJSON string) error {
	return startWireproxyBridge(configJSON, false)
}

// raiseWireproxyBridge opens the sockets of a held bridge. An endpoint that
// cannot is left out; an error only when none is left.
func raiseWireproxyBridge() error {
	wireproxyMu.Lock()
	defer wireproxyMu.Unlock()
	var firstErr error
	var raised []*awgRunner
	for _, runner := range wireproxyRunners {
		if !runner.isRaised() {
			if err := runner.raise(); err != nil {
				runner.close()
				firstErr = cmp.Or(firstErr, leaveAwgEndpointOut(runner.name, err))
				continue
			}
		}
		raised = append(raised, runner)
	}
	wireproxyRunners = raised
	if len(raised) == 0 {
		return firstErr
	}
	return nil
}

// rebindWireproxyBridge opens the devices' sockets anew: bound to an interface,
// they stay with the network the computer has just left.
func rebindWireproxyBridge() {
	wireproxyMu.Lock()
	defer wireproxyMu.Unlock()
	for _, runner := range wireproxyRunners {
		if !runner.isRaised() {
			continue
		}
		if err := runner.device.BindUpdate(); err != nil {
			wireproxyLog("%s: sockets not opened anew: %v", runner.name, err)
		}
	}
}

func leaveAwgEndpointOut(name string, err error) error {
	wireproxyLog("%s left out: %v", name, err)
	bridgeServerLeftOut("AmneziaWG", fmt.Sprintf("%s left out: %v", name, err))
	return fmt.Errorf("wireproxy: %s: %w", name, err)
}

func startWireproxyBridge(configJSON string, raise bool) error {
	wireproxyMu.Lock()
	defer wireproxyMu.Unlock()

	stopWireproxyLocked()

	var cfg wireproxyConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("wireproxy: parse config: %w", err)
	}
	if len(cfg.Endpoints) == 0 {
		return errors.New("wireproxy: no endpoints")
	}

	// One cap on UDP sessions for the whole bridge.
	sessions := newBridgeUDPSessions(wireproxyLog)
	// An endpoint that does not start (a value this version does not take, a name
	// that does not resolve) is left out, as in the Outline bridge: nobody listens
	// on its port, sing-box marks the server dead, the others work. One bad server
	// used to end the start of the whole VPN. An error only when none started.
	var firstErr error
	for i, ep := range cfg.Endpoints {
		resolver := newBridgeResolver(pickBridgeDNS(ep.DNS, cfg.DNS), wireproxyLog)
		if resolver != nil {
			wireproxyLog("endpoint %d: peer endpoints through DNS %s", i, resolver)
		}
		name := fmt.Sprintf("endpoint %d (port %d)", i, ep.Port)
		runner, err := startOneAwgEndpoint(name, ep, resolver, sessions)
		if err == nil && raise {
			if err = runner.raise(); err != nil {
				runner.close()
			}
		}
		if err != nil {
			firstErr = cmp.Or(firstErr, leaveAwgEndpointOut(name, err))
			continue
		}
		wireproxyRunners = append(wireproxyRunners, runner)
		wireproxyLog("started endpoint %d on 127.0.0.127:%d", i, ep.Port)
	}
	if len(wireproxyRunners) == 0 {
		return firstErr
	}
	return nil
}

// StopWireproxyBridge stops every running awg device + SOCKS inbound.
func StopWireproxyBridge() error {
	wireproxyMu.Lock()
	defer wireproxyMu.Unlock()
	stopWireproxyLocked()
	return nil
}

func stopWireproxyLocked() {
	for _, r := range wireproxyRunners {
		r.close()
	}
	wireproxyRunners = nil
}

// startOneAwgEndpoint parses one wg-quick INI string, configures an
// amneziawg-go device against a netstack tun and spawns a SOCKS5 inbound
// bound to <listen>:port that dials through the netstack. The device has no
// socket yet and the clients wait: raise. With a resolver the [Peer] Endpoint
// names are resolved through it first.
func startOneAwgEndpoint(name string, ep wireproxyEndpoint, resolver *bridgeResolver, sessions *bridgeUDPSessions) (*awgRunner, error) {
	iniOpt := ini.LoadOptions{
		Insensitive:            true,
		AllowShadows:           true,
		AllowNonUniqueSections: true,
	}
	cfg, err := ini.LoadSources(iniOpt, []byte(ep.INI))
	if ini.IsErrDelimiterNotFound(err) {
		// Its text quotes the line, which can hold a key, and goes to the log.
		return nil, errors.New("load INI: a line without \"=\"")
	}
	if err != nil {
		return nil, fmt.Errorf("load INI: %w", err)
	}
	if resolver != nil {
		if err := resolveAwgEndpoints(cfg, resolver); err != nil {
			return nil, err
		}
	}

	deviceConf := &wireproxy.DeviceConfig{MTU: 1420}
	if err := wireproxy.ParseInterface(cfg, deviceConf); err != nil {
		return nil, fmt.Errorf("parse interface: %w", err)
	}
	if err := wireproxy.ParsePeers(cfg, &deviceConf.Peers); err != nil {
		return nil, fmt.Errorf("parse peers: %w", err)
	}
	// Optional AWG obfuscation params in [Interface]
	if section, err := cfg.GetSection("Interface"); err == nil {
		if awgCfg, err := wireproxy.ParseASecConfig(section); err == nil && awgCfg != nil {
			deviceConf.ASecConfig = awgCfg
		}
	}

	ipcRequest, err := wireproxy.CreateIPCRequest(deviceConf)
	if err != nil {
		return nil, fmt.Errorf("create IPC request: %w", err)
	}

	tunDev, tnet, err := netstack.CreateNetTUN(ipcRequest.DeviceAddr, ipcRequest.DNS, ipcRequest.MTU)
	if err != nil {
		return nil, fmt.Errorf("create netTUN: %w", err)
	}

	bind := conn.NewStdNetBind()
	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			wireproxyLog("wg: "+format, args...)
		},
		Errorf: func(format string, args ...any) {
			wireproxyLog("wg ERR: "+format, args...)
		},
	}
	heldTun := newAwgHeldTun(tunDev)
	dev := device.NewDevice(heldTun, bind, wgLogger)
	if err := dev.IpcSet(ipcRequest.IpcRequest); err != nil {
		dev.Close()
		return nil, fmt.Errorf("ipc set: %w", err)
	}
	heldTun.release()

	listenAddr := fmt.Sprintf("%s:%d", endpointListenHost(ep.Listen), ep.Port)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("listen %s: %w", listenAddr, err)
	}

	udp := &bridgeUDP{
		open:      newAwgPacketOpener(tnet, ipcRequest.DeviceAddr, ipcRequest.MTU),
		associate: ep.UDPAssociate,
		sessions:  sessions,
		logf:      wireproxyLog,
	}
	runner := &awgRunner{
		name:     name,
		listener: ln,
		device:   dev,
		bind:     bind,
		raised:   make(chan struct{}),
		closed:   make(chan struct{}),
	}
	go runner.serve(tnet, udp, newBridgeSocksAuth(ep.Username, ep.Password))
	return runner, nil
}

// awgHeldTun keeps the device from reading the tunnel before it is configured.
//
// amneziawg-go (v3.1.20260814, and master as of November 2026) starts its
// reader in NewDevice, before IpcSet. The reader takes the transport padding
// (S4) and the read offset that follows from it, and then waits for a packet:
// the first packet of the tunnel went out with the padding the device had
// before it was configured, none, and the server threw it away without a word.
// Three starts out of four, unless the reader happened to be slower than
// IpcSet. Here the first read waits for the configuration and returns nothing,
// so the reader goes round and takes the padding anew.
type awgHeldTun struct {
	tun.Device
	configured chan struct{}
	once       sync.Once
	passed     bool // touched by the device's reader only
}

func newAwgHeldTun(device tun.Device) *awgHeldTun {
	return &awgHeldTun{Device: device, configured: make(chan struct{})}
}

// release lets the reader go; the device is configured, or closing.
func (t *awgHeldTun) release() {
	t.once.Do(func() { close(t.configured) })
}

func (t *awgHeldTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if !t.passed {
		<-t.configured
		t.passed = true
		return 0, nil
	}
	return t.Device.Read(bufs, sizes, offset)
}

func (t *awgHeldTun) Close() error {
	t.release()
	return t.Device.Close()
}

// resolveAwgEndpoints writes the address of every [Peer] Endpoint given by
// name into the INI, found through the bridge's resolver, so the parser that
// reads it next (wireproxy.ParsePeers) never asks the system resolver.
func resolveAwgEndpoints(cfg *ini.File, resolver *bridgeResolver) error {
	sections, err := cfg.SectionsByName("Peer")
	if err != nil {
		return nil // the parser reports it
	}
	for _, section := range sections {
		key, err := section.GetKey("Endpoint")
		if err != nil {
			continue
		}
		host, port, err := net.SplitHostPort(strings.TrimSpace(key.String()))
		if err != nil {
			continue // the parser reports it
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), bridgeDNSTimeout+time.Second)
		addrs, err := resolver.lookup(ctx, host)
		cancel()
		if err != nil {
			return fmt.Errorf("resolve peer endpoint %s: %w", host, err)
		}
		// IPv4 first, as the system resolver chose.
		addr := orderAddrs(addrs)[0]
		key.SetValue(net.JoinHostPort(addr.String(), port))
		wireproxyLog("peer endpoint %s is %s", host, addr)
	}
	return nil
}

// protectAwgBind grabs the UDP4/UDP6 fds from an amneziawg-go StdNetBind and
// passes each to platformInterfaceWrapper.AutoDetectInterfaceControl. Reuses
// the xrayPlatformWrap global that xray and outline bridges already use.
func protectAwgBind(bind conn.Bind) {
	wrapper := xrayPlatformWrap
	if wrapper == nil {
		return
	}
	type fdPeeker interface {
		PeekLookAtSocketFd4() (int, error)
		PeekLookAtSocketFd6() (int, error)
	}
	peeker, ok := bind.(fdPeeker)
	if !ok {
		wireproxyLog("bind does not expose fd peekers; protect skipped")
		return
	}
	if fd, err := peeker.PeekLookAtSocketFd4(); err == nil && fd > 0 {
		if err := wrapper.AutoDetectInterfaceControl(fd); err != nil {
			wireproxyLog("protect v4 fd=%d failed: %v", fd, err)
		} else {
			wireproxyLog("protect v4 fd=%d ok", fd)
		}
	}
	if fd, err := peeker.PeekLookAtSocketFd6(); err == nil && fd > 0 {
		if err := wrapper.AutoDetectInterfaceControl(fd); err != nil {
			wireproxyLog("protect v6 fd=%d failed: %v", fd, err)
		} else {
			wireproxyLog("protect v6 fd=%d ok", fd)
		}
	}
}

// serve accepts SOCKS5 clients, once the device is raised, and forwards each accepted
// connection through tnet.DialContext, which routes through the userspace
// AmneziaWG device to the real peer. UDP goes through the same netstack, from
// the interface addresses (Address = in the INI).
func (r *awgRunner) serve(tnet *netstack.Net, udp *bridgeUDP, auth *bridgeSocksAuth) {
	for {
		client, err := r.listener.Accept()
		if err != nil {
			return
		}
		go func() {
			select {
			case <-r.raised:
				handleAwgClient(client, tnet, udp, auth)
			case <-r.closed:
				_ = client.Close()
			}
		}()
	}
}

func handleAwgClient(client net.Conn, tnet *netstack.Net, udp *bridgeUDP, auth *bridgeSocksAuth) {
	defer client.Close()
	request, err := socks5Handshake(client, auth, udp.associateAllowed())
	if err != nil {
		wireproxyLog("socks5 handshake failed: %v", err)
		return
	}
	if serveBridgeUDP(client, request, udp) {
		return
	}
	realDest := request.dest()
	wireproxyLog("dialing %s via awg netstack", realDest)
	remote, err := dialAwg(tnet, realDest)
	if err != nil {
		wireproxyLog("netstack dial(%s) failed: %v", realDest, err)
		return
	}
	defer remote.Close()
	// Reply REP=0 with dummy bind addr — sing-box ignores it.
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipe(client, remote)
}

// dialAwg opens a TCP connection through the tunnel, as tnet.DialContext does,
// with the name looked up by awgLookup.
func dialAwg(tnet *netstack.Net, dest string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	addrs, err := awgLookup(context.Background(), tnet, host)
	if err != nil {
		return nil, err
	}
	var firstErr error
	for _, addr := range addrs {
		c, err := tnet.DialContext(context.Background(), "tcp", net.JoinHostPort(addr, port))
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no address for %s", host)
	}
	return nil, firstErr
}

// awgAskAgain: after how long a name is asked once more when the question
// before has no answer yet. A variable so tests can shorten it.
var awgAskAgain = []time.Duration{time.Second, 2 * time.Second}

type awgResolver interface {
	LookupContextHost(ctx context.Context, host string) ([]string, error)
}

// awgLookup asks the tunnel's DNS for a name. The netstack's own lookup waits
// five seconds before it repeats a question, so one lost datagram held a
// connection that long. Here the question is asked again after a second, and
// once more two seconds later; whichever lookup ends first, with addresses or
// with an error, is the answer.
func awgLookup(ctx context.Context, resolver awgResolver, host string) ([]string, error) {
	type answer struct {
		addrs []string
		err   error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan answer, 1+len(awgAskAgain))
	ask := func() {
		addrs, err := resolver.LookupContextHost(ctx, host)
		answers <- answer{addrs, err}
	}
	go ask()
	for _, pause := range awgAskAgain {
		timer := time.NewTimer(pause)
		select {
		case a := <-answers:
			timer.Stop()
			return a.addrs, a.err
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
			go ask()
		}
	}
	select {
	case a := <-answers:
		return a.addrs, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// awgResolveTimeout bounds a name lookup through the tunnel; awgNegativeTTL is
// how long a name that did not resolve is not asked again — the lookup blocks
// the session's datagrams, and an app keeps sending while it waits.
const (
	awgResolveTimeout = 5 * time.Second
	awgNegativeTTL    = 10 * time.Second
	awgNameCacheSize  = 64
)

// awgMaxDatagram is the largest datagram from the tunnel a session takes
// whole: four tunnel MTUs, 8 KiB at least — room for a datagram that came in
// fragments (a large DNS answer), where QUIC, calls and games stay within one.
// The netstack reassembles up to 64 KiB but cannot say a read was cut short,
// so a datagram over this is dropped rather than passed on truncated.
func awgMaxDatagram(mtu int) int {
	return min(max(8*1024, 4*mtu), 65535)
}

// newAwgPacketOpener: local are the tunnel's own addresses. The UDP sockets
// bind to one of them, not to 0.0.0.0 — gvisor takes a bound 0.0.0.0 for an
// address the interface lacks and finds no route ("network is unreachable").
func newAwgPacketOpener(tnet *netstack.Net, local []netip.Addr, mtu int) bridgePacketOpener {
	maxDatagram := awgMaxDatagram(mtu)
	// One byte over the largest datagram: a read that fills it was cut short.
	buffers := bridgeBuffers(socks5UDPMaxHeader + maxDatagram + 1)
	var local4, local6 netip.Addr
	for _, addr := range local {
		addr = addr.Unmap()
		if addr.Is4() && !local4.IsValid() {
			local4 = addr
		} else if addr.Is6() && !local6.IsValid() {
			local6 = addr
		}
	}
	return func(_ context.Context, handler bridgePacketHandler) (bridgePacketSession, error) {
		return &awgPacketSession{
			tnet:        tnet,
			handler:     handler,
			local4:      local4,
			local6:      local6,
			buffers:     buffers,
			maxDatagram: maxDatagram,
			names:       make(map[string]awgName),
			addrs:       make(map[netip.AddrPort]*net.UDPAddr),
		}, nil
	}
}

type awgName struct {
	addr  netip.Addr
	err   error
	until time.Time
}

// awgPacketSession is one SOCKS UDP session inside the AmneziaWG netstack: an
// unconnected UDP socket per address family, opened with the first datagram
// of that family, so replies come back from any address the way they would
// through a NAT. Names are resolved by the tunnel's DNS (the INI's DNS =),
// exactly as tnet.DialContext does for TCP.
type awgPacketSession struct {
	tnet           *netstack.Net
	handler        bridgePacketHandler
	local4, local6 netip.Addr
	buffers        *bridgeBufferPool
	maxDatagram    int
	oversized      atomic.Bool // logged once per session

	mu     sync.Mutex
	closed bool
	v4, v6 net.PacketConn // *gonet.UDPConn

	// Touched by WriteTo only, which runs on one goroutine.
	names map[string]awgName
	addrs map[netip.AddrPort]*net.UDPAddr
}

func (s *awgPacketSession) WriteTo(p []byte, dest M.Socksaddr) error {
	addr, err := s.resolve(dest)
	if err != nil {
		return err
	}
	c, err := s.socket(addr.Addr().Is4())
	if err != nil {
		return err
	}
	_, err = c.WriteTo(p, s.udpAddr(addr))
	return err
}

func (s *awgPacketSession) resolve(dest M.Socksaddr) (netip.AddrPort, error) {
	dest = dest.Unwrap()
	if dest.IsIP() {
		return dest.AddrPort(), nil
	}
	if !dest.IsDomain() {
		return netip.AddrPort{}, errSocks5UDPAddress
	}
	now := time.Now()
	if name, ok := s.names[dest.Fqdn]; ok && (name.err == nil || now.Before(name.until)) {
		if name.err != nil {
			return netip.AddrPort{}, name.err
		}
		return netip.AddrPortFrom(name.addr, dest.Port), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), awgResolveTimeout)
	defer cancel()
	var name awgName
	answers, err := awgLookup(ctx, s.tnet, dest.Fqdn)
	if err != nil {
		name.err = err
	} else if name.addr = pickAwgAddr(answers); !name.addr.IsValid() {
		name.err = fmt.Errorf("no address for %s", dest.Fqdn)
	}
	name.until = now.Add(awgNegativeTTL)
	if len(s.names) >= awgNameCacheSize {
		clear(s.names)
	}
	s.names[dest.Fqdn] = name
	if name.err != nil {
		wireproxyLog("udp: resolve %s: %v", dest.Fqdn, name.err)
		return netip.AddrPort{}, name.err
	}
	return netip.AddrPortFrom(name.addr, dest.Port), nil
}

// pickAwgAddr prefers IPv4: there is no trying an address with UDP, and most
// AmneziaWG tunnels carry IPv4 only.
func pickAwgAddr(answers []string) netip.Addr {
	var v6 netip.Addr
	for _, answer := range answers {
		addr, err := netip.ParseAddr(answer)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			return addr
		}
		if !v6.IsValid() {
			v6 = addr
		}
	}
	return v6
}

func (s *awgPacketSession) udpAddr(addr netip.AddrPort) *net.UDPAddr {
	if cached, ok := s.addrs[addr]; ok {
		return cached
	}
	if len(s.addrs) >= awgNameCacheSize {
		clear(s.addrs)
	}
	// gonet takes the IP bytes as they are: 4 for IPv4, 16 for IPv6.
	udpAddr := &net.UDPAddr{IP: addr.Addr().AsSlice(), Port: int(addr.Port())}
	s.addrs[addr] = udpAddr
	return udpAddr
}

func (s *awgPacketSession) socket(v4 bool) (net.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	slot, local := &s.v6, s.local6
	if v4 {
		slot, local = &s.v4, s.local4
	}
	if *slot != nil {
		return *slot, nil
	}
	if !local.IsValid() {
		return nil, errors.New("the tunnel has no address of this family")
	}
	c, err := s.tnet.ListenUDPAddrPort(netip.AddrPortFrom(local, 0))
	if err != nil {
		return nil, err
	}
	*slot = c
	go s.read(c)
	return c, nil
}

func (s *awgPacketSession) read(c net.PacketConn) {
	b := s.buffers.get()
	defer s.buffers.put(b)
	for {
		n, addr, err := c.ReadFrom((*b)[socks5UDPMaxHeader:])
		if err != nil {
			s.handler.handleEnd(err)
			return
		}
		if n > s.maxDatagram {
			if !s.oversized.Swap(true) {
				wireproxyLog("udp: a datagram over %d bytes from %v dropped", s.maxDatagram, addr)
			}
			continue
		}
		s.handler.handlePacket((*b)[:socks5UDPMaxHeader+n], socks5UDPMaxHeader, M.SocksaddrFromNet(addr).Unwrap())
	}
}

func (s *awgPacketSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.v4 != nil {
		_ = s.v4.Close()
	}
	if s.v6 != nil {
		_ = s.v6.Close()
	}
	return nil
}

// wireproxyLog pushes one line into the shared bridge log ring buffer, same
// pattern as outlineLog so the Kotlin OutlineBridge.startLogDumper can be
// reused (we'll add a WireproxyLog exported accessor below).
var (
	wireproxyLogMu    sync.Mutex
	wireproxyLogLines []string
)

const wireproxyLogMax = 200

func wireproxyLog(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	wireproxyLogMu.Lock()
	defer wireproxyLogMu.Unlock()
	wireproxyLogLines = append(wireproxyLogLines, line)
	if len(wireproxyLogLines) > wireproxyLogMax {
		wireproxyLogLines = wireproxyLogLines[len(wireproxyLogLines)-wireproxyLogMax:]
	}
}

// WireproxyLog returns up to the last wireproxyLogMax log lines emitted by
// the AWG bridge, separated by newlines. Exposed via gomobile for diagnostics.
// Wrapped — same 32-bit ARM unaligned-string-return reason as OutlineLog.
func WireproxyLog() *StringBox {
	wireproxyLogMu.Lock()
	defer wireproxyLogMu.Unlock()
	return wrapString(strings.Join(wireproxyLogLines, "\n"))
}

// Reference io to make sure it stays imported across refactors.
var _ = io.EOF

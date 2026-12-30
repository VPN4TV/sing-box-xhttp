//go:build with_naive_outbound

package naive

import (
	"context"
	"encoding/pem"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/sagernet/cronet-go"
	_ "github.com/sagernet/cronet-go/all"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	mDNS "github.com/miekg/dns"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.NaiveOutboundOptions](registry, C.TypeNaive, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	ctx    context.Context
	logger logger.ContextLogger
	client *cronet.NaiveClient
	// VPN4TV: the connections to the server (connection_pool.go), and UDP over TCP, nil without it: QUIC and the rest of UDP.
	tcp     *naiveDialer
	uotQUIC *uot.Client
	uotRest *uot.Client
	// VPN4TV: the Cronet engine starts beside the service (iOS/tvOS: at the
	// first connection), see engine_start.go. startEngine and closeEngine are
	// the client's, fields for the tests.
	engine      *engineStart
	startEngine func() error
	closeEngine func() error
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NaiveOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	if options.TLS.DisableSNI {
		return nil, E.New("disable_sni is not supported on naive outbound")
	}
	if options.TLS.Insecure {
		return nil, E.New("insecure is not supported on naive outbound")
	}
	if len(options.TLS.ALPN) > 0 {
		return nil, E.New("alpn is not supported on naive outbound")
	}
	if options.TLS.MinVersion != "" {
		return nil, E.New("min_version is not supported on naive outbound")
	}
	if options.TLS.MaxVersion != "" {
		return nil, E.New("max_version is not supported on naive outbound")
	}
	if len(options.TLS.CipherSuites) > 0 {
		return nil, E.New("cipher_suites is not supported on naive outbound")
	}
	if len(options.TLS.CurvePreferences) > 0 {
		return nil, E.New("curve_preferences is not supported on naive outbound")
	}
	if len(options.TLS.ClientCertificate) > 0 || options.TLS.ClientCertificatePath != "" {
		return nil, E.New("client_certificate is not supported on naive outbound")
	}
	if len(options.TLS.ClientKey) > 0 || options.TLS.ClientKeyPath != "" {
		return nil, E.New("client_key is not supported on naive outbound")
	}
	if options.TLS.Fragment || options.TLS.RecordFragment {
		return nil, E.New("fragment is not supported on naive outbound")
	}
	if options.TLS.KernelTx || options.TLS.KernelRx {
		return nil, E.New("kernel TLS is not supported on naive outbound")
	}
	if options.TLS.UTLS != nil && options.TLS.UTLS.Enabled {
		return nil, E.New("uTLS is not supported on naive outbound")
	}
	if options.TLS.Reality != nil && options.TLS.Reality.Enabled {
		return nil, E.New("reality is not supported on naive outbound")
	}

	serverAddress := options.ServerOptions.Build()

	var serverName string
	if options.TLS.ServerName != "" {
		serverName = options.TLS.ServerName
	} else {
		serverName = serverAddress.AddrString()
	}

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}

	var trustedRootCertificates string
	if len(options.TLS.Certificate) > 0 {
		trustedRootCertificates = strings.Join(options.TLS.Certificate, "\n")
	} else if options.TLS.CertificatePath != "" {
		content, err := filemanager.ReadFile(ctx, options.TLS.CertificatePath)
		if err != nil {
			return nil, E.Cause(err, "read certificate")
		}
		trustedRootCertificates = string(content)
	}

	extraHeaders := make(map[string]string)
	for key, values := range options.ExtraHeaders.Build() {
		if len(values) > 0 {
			extraHeaders[key] = values[0]
		}
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	var dnsResolver cronet.DNSResolverFunc
	if dnsRouter != nil {
		dnsResolver = func(dnsContext context.Context, request *mDNS.Msg) *mDNS.Msg {
			response, err := dnsRouter.Exchange(dnsContext, request, outboundDialer.(dialer.ResolveDialer).QueryOptions())
			if err != nil {
				logger.Error("DNS exchange failed: ", err)
				return dns.FixedResponseStatus(request, mDNS.RcodeServerFailure)
			}
			return response
		}
	}

	var echEnabled bool
	var echConfigList []byte
	var echQueryServerName string
	if options.TLS.ECH != nil && options.TLS.ECH.Enabled {
		echEnabled = true
		echQueryServerName = options.TLS.ECH.QueryServerName
		var echConfig []byte
		if len(options.TLS.ECH.Config) > 0 {
			echConfig = []byte(strings.Join(options.TLS.ECH.Config, "\n"))
		} else if options.TLS.ECH.ConfigPath != "" {
			content, err := filemanager.ReadFile(ctx, options.TLS.ECH.ConfigPath)
			if err != nil {
				return nil, E.Cause(err, "read ECH config")
			}
			echConfig = content
		}
		if len(echConfig) > 0 {
			block, rest := pem.Decode(echConfig)
			if block == nil || block.Type != "ECH CONFIGS" || len(rest) > 0 {
				return nil, E.New("invalid ECH configs pem")
			}
			echConfigList = block.Bytes
		}
	}
	var quicCongestionControl cronet.QUICCongestionControl
	switch options.QUICCongestionControl {
	case "":
		quicCongestionControl = cronet.QUICCongestionControlDefault
	case "bbr":
		quicCongestionControl = cronet.QUICCongestionControlBBR
	case "bbr2":
		quicCongestionControl = cronet.QUICCongestionControlBBRv2
	case "cubic":
		quicCongestionControl = cronet.QUICCongestionControlCubic
	case "reno":
		quicCongestionControl = cronet.QUICCongestionControlReno
	default:
		return nil, E.New("unknown quic congestion control: ", options.QUICCongestionControl)
	}
	client, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{
		Context:                 ctx,
		Logger:                  probeLogger{logger},
		ServerAddress:           serverAddress,
		ServerName:              serverName,
		Username:                options.Username,
		Password:                options.Password,
		InsecureConcurrency:     options.InsecureConcurrency,
		ExtraHeaders:            extraHeaders,
		TrustedRootCertificates: trustedRootCertificates,
		Dialer:                  outboundDialer,
		DNSResolver:             dnsResolver,
		ECHEnabled:              echEnabled,
		ECHConfigList:           echConfigList,
		ECHQueryServerName:      echQueryServerName,
		QUIC:                    options.QUIC,
		QUICCongestionControl:   quicCongestionControl,
	})
	if err != nil {
		return nil, err
	}
	var uotQUIC, uotRest *uot.Client
	uotOptions := common.PtrValueOrDefault(options.UDPOverTCP)
	if uotOptions.Enabled {
		uotQUIC = &uot.Client{Dialer: &packetDialer{naiveDialer{ctx, client, newUDPPool("quic")}}, Version: uotOptions.Version}
		uotRest = &uot.Client{Dialer: &packetDialer{naiveDialer{ctx, client, newUDPPool("udp")}}, Version: uotOptions.Version}
	}
	var networks []string
	if uotQUIC != nil {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	} else {
		networks = []string{N.NetworkTCP}
	}
	h := &Outbound{
		Adapter:     outbound.NewAdapterWithDialerOptions(C.TypeNaive, tag, networks, options.DialerOptions),
		ctx:         ctx,
		logger:      logger,
		client:      client,
		tcp:         &naiveDialer{ctx, client, newTCPPool()},
		uotQUIC:     uotQUIC,
		uotRest:     uotRest,
		engine:      newEngineStart(),
		closeEngine: client.Close,
	}
	h.startEngine = h.startClient
	return h, nil
}

func (h *Outbound) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	// VPN4TV: begun, not waited for; on iOS/tvOS at the first connection.
	if !C.IsIos {
		h.beginStart()
	}
	return nil
}

func (h *Outbound) startClient() error {
	err := h.client.Start()
	if err != nil {
		return err
	}
	h.logger.Info("NaiveProxy started, version: ", h.client.Engine().Version())
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := h.ensureStarted(ctx); err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		conn, err := h.tcp.dial(ctx, destination)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case N.NetworkUDP:
		if h.uotQUIC == nil {
			return nil, E.New("UDP is not supported unless UDP over TCP is enabled")
		}
		h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		return h.uotFor(destination).DialContext(ctx, network, destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.uotQUIC == nil {
		return nil, E.New("UDP is not supported unless UDP over TCP is enabled")
	}
	if err := h.ensureStarted(ctx); err != nil {
		return nil, err
	}
	h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
	return h.uotFor(destination).ListenPacket(ctx, destination)
}

func (h *Outbound) uotFor(destination M.Socksaddr) *uot.Client {
	if destination.Port == 443 {
		return h.uotQUIC
	}
	return h.uotRest
}

func (h *Outbound) InterfaceUpdated() {
	// VPN4TV: an engine not started yet has nothing to close.
	if !h.engine.running.Load() {
		return
	}
	h.client.Engine().CloseAllConnections()
}

func (h *Outbound) Close() error {
	return h.closeOutbound()
}

func (h *Outbound) Client() *cronet.NaiveClient {
	return h.client
}

// naiveDialer opens streams to the server in the connections of a pool.
type naiveDialer struct {
	ctx    context.Context
	client *cronet.NaiveClient
	pool   *connectionPool
}

func (d *naiveDialer) dial(ctx context.Context, destination M.Socksaddr) (*pooledConn, error) {
	connection, mine, err := d.pool.enter(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := d.client.DialEarlyIn(ctx, destination, connection.name)
	if err != nil {
		if mine != nil {
			d.pool.opened(connection, mine, err)
		}
		d.pool.leave(connection, true)
		return nil, err
	}
	if mine != nil {
		// Its own data goes at once; the others wait to hear that the connection is there.
		go func() {
			waiting, cancel := context.WithTimeout(d.ctx, openingTimeout)
			defer cancel()
			d.pool.opened(connection, mine, conn.WaitConnected(waiting))
		}()
	}
	return &pooledConn{NaiveConn: conn, leave: func(broken bool) { d.pool.leave(connection, broken) }}, nil
}

// pooledConn gives its place in the connection back when it is closed.
type pooledConn struct {
	cronet.NaiveConn
	once  sync.Once
	leave func(broken bool)
}

func (c *pooledConn) Close() error {
	c.once.Do(func() { c.leave(c.NaiveConn.Failed()) })
	return c.NaiveConn.Close()
}

func (c *pooledConn) Upstream() any           { return c.NaiveConn }
func (c *pooledConn) ReaderReplaceable() bool { return true }
func (c *pooledConn) WriterReplaceable() bool { return true }

// packetDialer opens the streams UDP over TCP runs in.
//
// VPN4TV: UDP over TCP is asked for as a connection to a name the server knows (uot.MagicAddress), and the name comes with no port.
// A naive server passes the CONNECT on: Caddy's forwardproxy refuses port 0 itself, and with an upstream by SOCKS5 its client
// (golang.org/x/net) does. The other end looks at the name alone, so the port is an ordinary one.
type packetDialer struct {
	naiveDialer
}

func (d *packetDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.IsDomain() && destination.Port == 0 {
		destination.Port = 443
	}
	conn, err := d.dial(ctx, destination)
	if err != nil {
		return nil, err
	}
	return newPacketStream(conn, packetStreamIdle, nil), nil
}

func (d *packetDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

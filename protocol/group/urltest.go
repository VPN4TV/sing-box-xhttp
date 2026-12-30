package group

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterURLTest(registry *outbound.Registry) {
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, NewURLTest)
}

var (
	_ adapter.OutboundGroup           = (*URLTest)(nil)
	_ adapter.InterfaceUpdateListener = (*URLTest)(nil)
)

type URLTest struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	connection                   adapter.ConnectionManager
	logger                       log.ContextLogger
	tags                         []string
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	group                        *URLTestGroup
	interruptExternalConnections bool
	disableDataCheck             bool
}

func NewURLTest(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.URLTestOutboundOptions) (adapter.Outbound, error) {
	outbound := &URLTest{
		Adapter:                      outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		link:                         options.URL,
		interval:                     time.Duration(options.Interval),
		tolerance:                    options.Tolerance,
		idleTimeout:                  time.Duration(options.IdleTimeout),
		interruptExternalConnections: options.InterruptExistConnections,
		disableDataCheck:             options.DisableDataCheck,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	return outbound, nil
}

func (s *URLTest) Start() error {
	outbounds := make([]adapter.Outbound, 0, len(s.tags))
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		outbounds = append(outbounds, detour)
	}
	group, err := NewURLTestGroup(s.ctx, s.outbound, s.logger, outbounds, s.link, s.interval, s.tolerance, s.idleTimeout, s.interruptExternalConnections)
	if err != nil {
		return err
	}
	if !s.disableDataCheck {
		group.EnableDataCheck()
		group.EnableYouTubeCheck()
	}
	s.group = group
	return nil
}

func (s *URLTest) PostStart() error {
	s.group.PostStart()
	return nil
}

func (s *URLTest) Close() error {
	return common.Close(
		common.PtrOrNil(s.group),
	)
}

func (s *URLTest) Now() string {
	// nil until Start; readers such as the daemon's group list can ask
	// before that.
	group := s.group
	if group == nil {
		return ""
	}
	if tcp := group.loadSelectedTCP(); tcp != nil {
		return tcp.Tag()
	} else if udp := group.loadSelectedUDP(); udp != nil {
		return udp.Tag()
	}
	return ""
}

func (s *URLTest) All() []string {
	return s.tags
}

func (s *URLTest) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *URLTest) CheckOutbounds() {
	s.group.CheckOutbounds(true)
}

func (s *URLTest) InterfaceUpdated() {
	group := s.group
	if group == nil {
		return
	}
	if group.pause.IsDevicePaused() || group.pause.IsNetworkPaused() {
		return
	}
	// VPN4TV: what was learned about the servers' data belongs to the network that is gone.
	group.forgetDataChecks()
	go group.CheckOutbounds(true)
}

func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	var outbound adapter.Outbound
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		outbound = s.group.loadSelectedTCP()
	case N.NetworkUDP:
		outbound = s.group.serverForUDP()
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.DialContext(ctx, network, destination)
	if err == nil {
		return s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	s.group.history.DeleteURLTestHistory(outbound.Tag())
	return nil, err
}

func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	outbound := s.group.serverForUDP()
	if outbound == nil {
		outbound, _ = s.group.Select(N.NetworkUDP)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.ListenPacket(ctx, destination)
	if err == nil {
		return s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	s.group.history.DeleteURLTestHistory(outbound.Tag())
	return nil, err
}

func (s *URLTest) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx)
	s.connection.NewConnection(ctx, s, conn, metadata, onClose)
}

func (s *URLTest) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx)
	s.connection.NewPacketConnection(ctx, s, conn, metadata, onClose)
}

type URLTestGroup struct {
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	logger                       log.Logger
	outbounds                    []adapter.Outbound
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	history                      *urltest.HistoryStorage
	checking                     atomic.Bool
	// selectedTCPRef/UDPRef hold the currently picked outbound. Direct
	// `adapter.Outbound` interface fields used to be read concurrently
	// from gomobile-thread (URLTest.Now via SubscribeGroups) and written
	// from the periodic ticker goroutine (performUpdateCheck). On 32-bit
	// ARM an interface is two 4-byte words, so a torn read produced
	// "bad pointer in Go heap" runtime.throw clusters across vc50318+
	// (cgocheck=1 in vc50322 confirmed urltest.go:101 as the call site).
	// atomic.Pointer makes the swap a single word operation.
	selectedTCPRef               atomic.Pointer[outboundRef]
	selectedUDPRef               atomic.Pointer[outboundRef]
	// VPN4TV: whether any server of the group has answered yet (selectFirstAnswer).
	answeredTCP                  atomic.Bool
	answeredUDP                  atomic.Bool
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	ticker                       *time.Ticker
	close                        chan struct{}
	started                      bool
	lastActive                   common.TypedValue[time.Time]
	// VPN4TV: the data check of the picked server (urltest_data_check.go); off while dataTest is nil.
	dataTest    func(ctx context.Context, detour N.Dialer) error
	dataPenalty time.Duration
	dataAccess  sync.Mutex
	dataFailed  map[string]dataFailure
	dataPassed  map[string]time.Time
	// VPN4TV: servers that do not open YouTube come last (urltest_youtube.go); off while youtubeTest is nil. Under dataAccess.
	youtubeTest      func(ctx context.Context, detour N.Dialer) error
	youtubeAnswers   map[string]youtubeAnswer
	youtubeRestsTill time.Time
	youtubeHoldFor   time.Duration
}

func NewURLTestGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, tolerance uint16, idleTimeout time.Duration, interruptExternalConnections bool) (*URLTestGroup, error) {
	if interval == 0 {
		interval = C.DefaultURLTestInterval
	}
	if tolerance == 0 {
		tolerance = 50
	}
	if idleTimeout == 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if history == nil {
		return nil, E.New("missing URL test history storage")
	}
	return &URLTestGroup{
		ctx:                          ctx,
		outbound:                     outboundManager,
		logger:                       logger,
		outbounds:                    outbounds,
		link:                         link,
		interval:                     interval,
		tolerance:                    tolerance,
		idleTimeout:                  idleTimeout,
		history:                      history,
		close:                        make(chan struct{}),
		pause:                        service.FromContext[pause.Manager](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: interruptExternalConnections,
	}, nil
}

// VPN4TV: on iOS/tvOS, inside the 50 MiB Network Extension, the first round
// waits a few seconds after the start, so its probes (and the upstream sessions
// they leave open) do not pile onto the start itself, and probes fewer servers
// at a time (urlTestConcurrency). Until the first answer the group uses its
// first outbound (see selectFirstAnswer).
const iosFirstURLTestDelay = 3 * time.Second

func urlTestConcurrency() int {
	if C.IsIos {
		return 4
	}
	return 10
}

func (g *URLTestGroup) PostStart() {
	g.access.Lock()
	defer g.access.Unlock()
	g.started = true
	g.lastActive.Store(time.Now())
	if C.IsIos {
		time.AfterFunc(iosFirstURLTestDelay, func() {
			if g.ctx.Err() != nil {
				return
			}
			g.CheckOutbounds(false)
		})
		return
	}
	go g.CheckOutbounds(false)
}

func (g *URLTestGroup) Touch() {
	if !g.started {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		return
	}
	ticker := time.NewTicker(g.interval)
	g.ticker = ticker
	g.pauseCallback = pause.RegisterTicker(g.pause, ticker, g.interval, nil)
	go g.loopCheck(ticker, g.close)
}

func (g *URLTestGroup) Close() error {
	g.access.Lock()
	defer g.access.Unlock()
	if g.ticker == nil {
		return nil
	}
	g.ticker.Stop()
	g.ticker = nil
	g.pause.UnregisterCallback(g.pauseCallback)
	g.pauseCallback = nil
	close(g.close)
	return nil
}

func (g *URLTestGroup) Select(network string) (adapter.Outbound, bool) {
	var minDelay uint16
	var minOutbound adapter.Outbound
	// VPN4TV: a server that does not open YouTube comes after every other, whatever the delays (urltest_youtube.go).
	var minLast bool
	switch network {
	case N.NetworkTCP:
		if cur := g.loadSelectedTCP(); cur != nil && !g.dataLeftOut(RealTag(cur)) {
			if history := g.history.LoadURLTestHistory(RealTag(cur)); history != nil {
				minOutbound = cur
				minDelay = history.Delay
				minLast = g.withoutYouTube(RealTag(cur))
			}
		}
	case N.NetworkUDP:
		if cur := g.loadSelectedUDP(); cur != nil && !g.dataLeftOut(RealTag(cur)) {
			if history := g.history.LoadURLTestHistory(RealTag(cur)); history != nil {
				minOutbound = cur
				minDelay = history.Delay
				minLast = g.withoutYouTube(RealTag(cur))
			}
		}
	}
	for _, detour := range g.outbounds {
		if !common.Contains(detour.Network(), network) {
			continue
		}
		if g.dataLeftOut(RealTag(detour)) {
			continue
		}
		history := g.history.LoadURLTestHistory(RealTag(detour))
		if history == nil {
			continue
		}
		last := g.withoutYouTube(RealTag(detour))
		if minDelay == 0 || minLast && !last || minLast == last && minDelay > history.Delay+g.tolerance {
			minDelay = history.Delay
			minOutbound = detour
			minLast = last
		}
	}
	if minOutbound == nil {
		for _, detour := range g.outbounds {
			if !common.Contains(detour.Network(), network) {
				continue
			}
			return detour, false
		}
		return nil, false
	}
	return minOutbound, true
}

func (g *URLTestGroup) loopCheck(ticker *time.Ticker, closeChan <-chan struct{}) {
	if time.Since(g.lastActive.Load()) > g.interval {
		g.lastActive.Store(time.Now())
		g.CheckOutbounds(false)
	}
	for {
		select {
		case <-closeChan:
			return
		case <-ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout {
			g.access.Lock()
			if g.ticker == ticker {
				g.ticker.Stop()
				g.ticker = nil
				g.pause.UnregisterCallback(g.pauseCallback)
				g.pauseCallback = nil
			}
			g.access.Unlock()
			return
		}
		g.CheckOutbounds(false)
	}
}

func (g *URLTestGroup) CheckOutbounds(force bool) {
	_, _ = g.urlTest(g.ctx, force)
}

func (g *URLTestGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	return g.urlTest(ctx, false)
}

func (g *URLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	result := make(map[string]uint16)
	if g.checking.Swap(true) {
		return result, nil
	}
	defer g.checking.Store(false)
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](urlTestConcurrency()))
	checked := make(map[string]bool)
	var resultAccess sync.Mutex
	for _, detour := range g.outbounds {
		member := detour
		tag := detour.Tag()
		realTag := RealTag(detour)
		if checked[realTag] {
			continue
		}
		// VPN4TV: a server left out by the data check is not probed until its time is up:
		// the probe would only say again that it answers.
		if g.dataLeftOut(realTag) {
			continue
		}
		history := g.history.LoadURLTestHistory(realTag)
		if !force && history != nil && time.Since(history.Time) < g.interval {
			continue
		}
		checked[realTag] = true
		p, loaded := g.outbound.Outbound(realTag)
		if !loaded {
			continue
		}
		b.Go(realTag, func() (any, error) {
			testCtx, cancel := context.WithTimeout(g.ctx, C.TCPTimeout)
			defer cancel()
			t, err := urltest.URLTest(testCtx, g.link, p)
			if err != nil {
				g.logger.Debug("outbound ", tag, " unavailable: ", err)
				g.history.DeleteURLTestHistory(realTag)
			} else {
				g.logger.Debug("outbound ", tag, " available: ", t, "ms")
				g.history.StoreURLTestHistory(realTag, &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: t,
				})
				resultAccess.Lock()
				result[tag] = t
				resultAccess.Unlock()
				g.selectFirstAnswer(member)
			}
			return nil, nil
		})
	}
	b.Wait()
	g.pickChecked()
	return result, nil
}

// VPN4TV: until some server of the group has answered (the first round after
// a start or a reload, or every round until one answers), the first server
// that answers is picked at once. Before, the group sent everything through
// its first outbound until the whole round had ended: 6-7 s with 56 servers
// probed 10 at a time, 18-20 s while a few of them could only time out. The
// round's end then picks the best as always (performUpdateCheck, within the
// tolerance): at most one switch, and with interrupt_exist_connections off it
// moves only new connections. Once a server has answered, nothing changes
// before a round ends: a later round starts with the previous round's delays,
// and a switch is decided on the whole round only.
func (g *URLTestGroup) selectFirstAnswer(member adapter.Outbound) {
	if common.Contains(member.Network(), N.NetworkTCP) && !g.answeredTCP.Swap(true) {
		g.storeSelectedTCP(member)
		g.logger.Debug("first answer: ", member.Tag(), " until the round ends")
	}
	if common.Contains(member.Network(), N.NetworkUDP) && !g.answeredUDP.Swap(true) {
		g.storeSelectedUDP(member)
	}
}

func (g *URLTestGroup) performUpdateCheck() {
	var updated bool
	curTCP := g.loadSelectedTCP()
	if outbound, exists := g.Select(N.NetworkTCP); outbound != nil && (curTCP == nil || (exists && outbound != curTCP)) {
		if curTCP != nil {
			updated = true
		}
		g.storeSelectedTCP(outbound)
	}
	curUDP := g.loadSelectedUDP()
	if outbound, exists := g.Select(N.NetworkUDP); outbound != nil && (curUDP == nil || (exists && outbound != curUDP)) {
		if curUDP != nil {
			updated = true
		}
		g.storeSelectedUDP(outbound)
	}
	if updated {
		g.interruptGroup.Interrupt(g.interruptExternalConnections)
	}
}

// outboundRef wraps adapter.Outbound for atomic.Pointer storage.
// Single-word atomic swap of *outboundRef is race-free even on 32-bit
// ARM, where the underlying interface (2 words) cannot be swapped
// atomically without this indirection.
type outboundRef struct{ value adapter.Outbound }

func (g *URLTestGroup) loadSelectedTCP() adapter.Outbound {
	if r := g.selectedTCPRef.Load(); r != nil {
		return r.value
	}
	return nil
}

func (g *URLTestGroup) loadSelectedUDP() adapter.Outbound {
	if r := g.selectedUDPRef.Load(); r != nil {
		return r.value
	}
	return nil
}

// VPN4TV: the server UDP goes through: the one picked for TCP whenever it carries UDP. The group keeps a choice of its
// own for UDP, the best of the servers that carry it, and the two parted: with naive picked (TCP only) always, and within
// the tolerance with any other. So an app's QUIC left the tunnel at one address and its TCP at another, while the screen
// named the one server. YouTube ties the address of a video stream to the visitor who asked for it: got through one
// server it answers 200 there and 403 through any other, the same machine's IPv4 instead of IPv6 included (2026-12-30).
// Its apps ask over one and fetch over the other. The own choice for UDP is what is left when the picked server carries
// TCP only: calls and games go through it, and QUIC is refused by the router (route/udp_refused.go).
func (g *URLTestGroup) serverForUDP() adapter.Outbound {
	if picked := g.loadSelectedTCP(); picked != nil && common.Contains(picked.Network(), N.NetworkUDP) {
		return picked
	}
	return g.loadSelectedUDP()
}

func (g *URLTestGroup) storeSelectedTCP(o adapter.Outbound) {
	if o == nil {
		g.selectedTCPRef.Store(nil)
	} else {
		g.selectedTCPRef.Store(&outboundRef{value: o})
	}
}

func (g *URLTestGroup) storeSelectedUDP(o adapter.Outbound) {
	if o == nil {
		g.selectedUDPRef.Store(nil)
	} else {
		g.selectedUDPRef.Store(&outboundRef{value: o})
	}
}

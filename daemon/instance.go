package daemon

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/experimental/locale"
	"github.com/sagernet/sing-box/experimental/vpn4tvbridge"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

type Instance struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	instance              *box.Box
	connectionManager     adapter.ConnectionManager
	clashServer           adapter.ClashServer
	trafficManager        *trafficcontrol.Manager
	cacheFile             adapter.CacheFile
	pauseManager          pause.Manager
	urlTestHistoryStorage *urltest.HistoryStorage
	outboundManager       adapter.OutboundManager
	endpointManager       adapter.EndpointManager
	logFactory            log.Factory
	// VPN4TV: bridge configs carried by the profile, started with the instance.
	bridgeConfig *vpn4tvbridge.Config
	// VPN4TV: the outbounds to the bridges by port, and the servers with a
	// probe on its way (bridgeServerConnected).
	bridgeServerTags map[int]string
	probeAccess      sync.Mutex
	probePending     map[string]bool
	// VPN4TV: ends followInterface.
	unfollowInterface func()
}

// VPN4TV: how long after a bridge's client has connected its server is
// probed: a round's probe refused just before it has ended by then and cannot
// erase the answer, and connections of one server within it are one probe.
const bridgeProbeSettle = 700 * time.Millisecond

// VPN4TV: the tags of the socks outbounds to this machine, by port: the
// outbounds to the bridges.
func bridgeServerTags(options option.Options) map[int]string {
	tags := make(map[int]string)
	for _, outbound := range options.Outbounds {
		socksOptions, isSOCKS := outbound.Options.(*option.SOCKSOutboundOptions)
		if !isSOCKS || outbound.Tag == "" || socksOptions.ServerPort == 0 {
			continue
		}
		address, err := netip.ParseAddr(socksOptions.Server)
		if err != nil || !address.IsLoopback() {
			continue
		}
		tags[int(socksOptions.ServerPort)] = outbound.Tag
	}
	return tags
}

// VPN4TV: the client of the bridge endpoint on port has connected to its
// server (TrustTunnel: at a start and after every lost connection). Its SOCKS
// listener serves only while it is connected, so a probe of a round that found
// it otherwise left the server without a delay, out of "auto" and with a dash
// in the list until a later round, five minutes. On the desktop the client
// starts after the core, whose first round therefore always came first; and a
// session that sat idle for some minutes is dropped by the network on the way
// (a NAT) without a word, which the client learns from the next request, the
// probe of an idle server: its health check goes unanswered for 7 s, then it
// reconnects (measured on Android, 2026-12-13). The server is probed again,
// alone, as the URLTest command does for one outbound. As Android's
// ConnectedProbes.
func (i *Instance) bridgeServerConnected(port int) {
	tag, loaded := i.bridgeServerTags[port]
	if !loaded {
		return
	}
	i.probeAccess.Lock()
	if i.probePending[tag] {
		i.probeAccess.Unlock()
		return
	}
	if i.probePending == nil {
		i.probePending = make(map[string]bool)
	}
	i.probePending[tag] = true
	i.probeAccess.Unlock()
	time.AfterFunc(bridgeProbeSettle, func() {
		i.probeAccess.Lock()
		delete(i.probePending, tag)
		i.probeAccess.Unlock()
		select {
		case <-i.ctx.Done():
			return
		default:
		}
		outbound, loaded := i.outboundManager.Outbound(tag)
		if !loaded {
			return
		}
		delay, err := urltest.URLTest(i.ctx, "", outbound)
		if err != nil {
			i.urlTestHistoryStorage.DeleteURLTestHistory(tag)
			return
		}
		i.urlTestHistoryStorage.StoreURLTestHistory(tag, &adapter.URLTestHistory{
			Time:  time.Now(),
			Delay: delay,
		})
	})
}

func (s *StartedService) CheckConfig(ctx context.Context, configContent string) error {
	selectedLocale := locale.FromContext(ctx)
	ctx, _ = locale.ContextWithLocale(s.ctx, selectedLocale.Locale)
	// VPN4TV: the profile may carry the embedded bridge configs under a private
	// key. newInstance already strips it before parsing; this path did not, so
	// importing any profile with a bridge failed with `unknown field "vpn4tv"`.
	configContent, _, err := vpn4tvbridge.Extract(configContent)
	if err != nil {
		return err
	}
	options, err := parseConfig(ctx, configContent)
	if err != nil {
		return err
	}
	// VPN4TV: with services of its own, as newInstance. The instance registers
	// its managers in the context; two checks at once in one process replaced
	// each other's, and a healthy profile was refused with «domain resolver not
	// found» or «rule-set not found». The desktop client checks the keys it
	// refreshes side by side, and takes such an error for a server the core
	// cannot set up: it left the server out of the key until the next refresh.
	ctx, cancel := context.WithCancel(service.ExtendContext(ctx))
	defer cancel()
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err == nil {
		instance.Close()
	}
	return err
}

func (s *StartedService) FormatConfig(ctx context.Context, configContent string) (string, error) {
	selectedLocale := locale.FromContext(ctx)
	ctx, _ = locale.ContextWithLocale(s.ctx, selectedLocale.Locale)
	// VPN4TV: same as CheckConfig, but the bridge configs have to go back in —
	// formatting a profile must not quietly drop them.
	configContent, bridgeConfig, err := vpn4tvbridge.Extract(configContent)
	if err != nil {
		return "", err
	}
	options, err := parseConfig(ctx, configContent)
	if err != nil {
		return "", err
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(options)
	if err != nil {
		return "", err
	}
	return vpn4tvbridge.Attach(buffer.String(), bridgeConfig)
}

type OverrideOptions struct {
	AutoRedirect   bool
	IncludePackage []string
	ExcludePackage []string
}

func (s *StartedService) newInstance(ctx context.Context, profileContent string, overrideOptions *OverrideOptions) (*Instance, error) {
	selectedLocale := locale.FromContext(ctx)
	ctx, _ = locale.ContextWithLocale(s.ctx, selectedLocale.Locale)
	ctx = service.ExtendContext(ctx)
	service.MustRegister[deprecated.Manager](ctx, new(deprecatedManager))
	ctx, cancel := context.WithCancel(ctx)
	// VPN4TV: the profile may carry the embedded bridge configs (xray/outline/
	// wireproxy) under a private key. Pull them out before parsing — sing-box
	// rejects unknown fields — and start them below, once the config is valid.
	profileContent, bridgeConfig, err := vpn4tvbridge.Extract(profileContent)
	if err != nil {
		cancel()
		return nil, err
	}
	options, err := parseConfig(ctx, profileContent)
	if err != nil {
		cancel()
		return nil, err
	}
	if overrideOptions != nil {
		for _, inbound := range options.Inbounds {
			if tunInboundOptions, isTUN := inbound.Options.(*option.TunInboundOptions); isTUN {
				tunInboundOptions.AutoRedirect = overrideOptions.AutoRedirect
				tunInboundOptions.IncludePackage = append(tunInboundOptions.IncludePackage, overrideOptions.IncludePackage...)
				tunInboundOptions.ExcludePackage = append(tunInboundOptions.ExcludePackage, overrideOptions.ExcludePackage...)
				break
			}
		}
	}
	if s.oomKillerEnabled {
		if !common.Any(options.Services, func(it option.Service) bool {
			return it.Type == C.TypeOOMKiller
		}) {
			oomOptions := &option.OOMKillerServiceOptions{
				KillerDisabled:      s.oomKillerDisabled,
				MemoryLimitOverride: s.oomMemoryLimit,
			}
			options.Services = append(options.Services, option.Service{
				Type:    C.TypeOOMKiller,
				Options: oomOptions,
			})
		}
	}
	urlTestHistoryStorage := urltest.NewHistoryStorage()
	ctx = service.ContextWithPtr(ctx, urlTestHistoryStorage)
	i := &Instance{
		ctx:                   ctx,
		cancel:                cancel,
		urlTestHistoryStorage: urlTestHistoryStorage,
		bridgeConfig:          bridgeConfig,
	}
	if !bridgeConfig.IsEmpty() {
		i.bridgeServerTags = bridgeServerTags(options)
	}
	boxInstance, err := box.New(box.Options{
		Context:           ctx,
		Options:           options,
		PlatformLogWriter: s,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	i.instance = boxInstance
	i.connectionManager = service.FromContext[adapter.ConnectionManager](ctx)
	i.clashServer = service.FromContext[adapter.ClashServer](ctx)
	i.trafficManager = service.PtrFromContext[trafficcontrol.Manager](ctx)
	i.pauseManager = service.FromContext[pause.Manager](ctx)
	i.cacheFile = service.FromContext[adapter.CacheFile](ctx)
	i.outboundManager = service.FromContext[adapter.OutboundManager](ctx)
	i.endpointManager = service.FromContext[adapter.EndpointManager](ctx)
	i.logFactory = boxInstance.LogFactory()
	log.SetStdLogger(boxInstance.LogFactory().Logger())
	return i, nil
}

func attachInstance(ctx context.Context) *Instance {
	return &Instance{
		ctx:                   ctx,
		connectionManager:     service.FromContext[adapter.ConnectionManager](ctx),
		clashServer:           service.FromContext[adapter.ClashServer](ctx),
		trafficManager:        service.PtrFromContext[trafficcontrol.Manager](ctx),
		pauseManager:          service.FromContext[pause.Manager](ctx),
		cacheFile:             service.FromContext[adapter.CacheFile](ctx),
		urlTestHistoryStorage: service.PtrFromContext[urltest.HistoryStorage](ctx),
		outboundManager:       service.FromContext[adapter.OutboundManager](ctx),
		endpointManager:       service.FromContext[adapter.EndpointManager](ctx),
		logFactory:            service.FromContext[log.Factory](ctx),
	}
}

func (i *Instance) Start() error {
	// VPN4TV: an instance manages only the bridges its own profile carries
	// (the desktop daemon: the "vpn4tv" key). On Android and Apple the app
	// starts the bridges itself, from the sidecars, before sing-box, and keeps
	// them across a reload — so an instance without bridge config must not
	// touch them at all.
	if !i.ownsBridges() {
		return i.instance.Start()
	}
	// The daemon has no VpnService.protect; sing-tun's auto_route sends
	// every unbound socket of this process into the TUN, so a bridge dialling
	// its server would loop through the tunnel it feeds. Hand the bridges the
	// same interface binder sing-box's own dialers use.
	if networkManager := service.FromContext[adapter.NetworkManager](i.ctx); networkManager != nil {
		vpn4tvbridge.ProtectHook = networkManager.AutoDetectInterfaceFunc()
	}
	// Before the bridges start: a client may connect at any moment after.
	vpn4tvbridge.SetTrustTunnelConnectedHook(i.bridgeServerConnected)
	// Bridges must listen before sing-box dials its socks outbounds.
	if err := vpn4tvbridge.Start(i.bridgeConfig); err != nil {
		return err
	}
	i.logBridgesLeftOut()
	err := i.instance.Start()
	if err != nil {
		vpn4tvbridge.Stop()
		return err
	}
	// olcrtc dials out the moment it starts; the binder above can only answer
	// once the box's interface monitor is running, hence after Start.
	if err := vpn4tvbridge.StartLate(i.bridgeConfig); err != nil {
		vpn4tvbridge.Stop()
		_ = i.instance.Close()
		return err
	}
	i.logBridgesLeftOut()
	i.followInterface()
	return nil
}

// followInterface: an AmneziaWG device keeps the socket it started with, bound
// to the interface of that moment. When the computer moves to another network
// (Wi-Fi to a cable) the socket has to follow.
func (i *Instance) followInterface() {
	networkManager := service.FromContext[adapter.NetworkManager](i.ctx)
	if networkManager == nil || !i.bridgeConfig.NeedsRebind() {
		return
	}
	monitor := networkManager.InterfaceMonitor()
	if monitor == nil {
		return
	}
	callback := monitor.RegisterCallback(func(defaultInterface *control.Interface, _ int) {
		if defaultInterface != nil {
			vpn4tvbridge.Rebind()
		}
	})
	i.unfollowInterface = func() { monitor.UnregisterCallback(callback) }
}

func (i *Instance) logBridgesLeftOut() {
	for _, err := range i.bridgeConfig.LeftOut() {
		log.Warn(err, "; the VPN goes on with the other servers")
	}
}

func (i *Instance) Close() error {
	i.cancel()
	// Only the bridges this instance started. Stopping them unconditionally
	// killed the app-managed bridges on every reload on Android: the old
	// instance closed, took xray/outline/wireproxy/olcrtc with it, and the new
	// one (no bridge config) started nothing — every bridged server stayed dead
	// until the user reconnected.
	if i.ownsBridges() {
		if i.unfollowInterface != nil {
			i.unfollowInterface()
		}
		vpn4tvbridge.Stop()
	}
	i.urlTestHistoryStorage.Close()
	return i.instance.Close()
}

// ownsBridges reports whether this instance's profile carries bridge configs,
// i.e. whether starting and stopping the bridges is this instance's job.
func (i *Instance) ownsBridges() bool {
	return !i.bridgeConfig.IsEmpty()
}

func (i *Instance) Box() *box.Box {
	return i.instance
}

func (i *Instance) PauseManager() pause.Manager {
	return i.pauseManager
}

func (i *Instance) TrafficManager() *trafficcontrol.Manager {
	return i.trafficManager
}

func parseConfig(ctx context.Context, configContent string) (option.Options, error) {
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(configContent))
	if err != nil {
		return option.Options{}, E.Cause(err, "decode config")
	}
	return options, nil
}

package daemon

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

// The outbounds to the bridges are the socks outbounds to this machine; a
// proxy of the user's own elsewhere is not one of them.
func TestBridgeServerTags(t *testing.T) {
	socks := func(tag string, server string, port uint16) option.Outbound {
		return option.Outbound{Type: "socks", Tag: tag, Options: &option.SOCKSOutboundOptions{
			ServerOptions: option.ServerOptions{Server: server, ServerPort: port},
		}}
	}
	tags := bridgeServerTags(option.Options{Outbounds: []option.Outbound{
		{Type: "urltest", Tag: "auto", Options: &option.URLTestOutboundOptions{Outbounds: []string{"FI10T", "FI10"}}},
		socks("FI10T", "127.0.0.127", 46890),
		socks("FI10T h3", "127.0.0.1", 46891),
		socks("someone's own proxy", "192.0.2.7", 1080),
		socks("by name", "proxy.example.org", 1080),
		socks("", "127.0.0.127", 46892),
		socks("no port", "127.0.0.127", 0),
		{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}},
	}})
	if len(tags) != 2 || tags[46890] != "FI10T" || tags[46891] != "FI10T h3" {
		t.Fatalf("unexpected tags: %v", tags)
	}
}

type probedOutbound struct {
	adapter.Outbound
	dials atomic.Int32
}

func (o *probedOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	return nil, errors.New("no way out in a test")
}

type oneOutbound struct {
	adapter.OutboundManager
	tag      string
	outbound adapter.Outbound
}

func (m *oneOutbound) Outbound(tag string) (adapter.Outbound, bool) {
	if tag != m.tag {
		return nil, false
	}
	return m.outbound, true
}

// A server is probed once after its bridge's client has connected, however
// many times the client says so within the settle time; a port that is no
// bridge's, and an instance that has closed, are not probed.
func TestBridgeServerConnectedProbesOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	outbound := &probedOutbound{}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("FI10T", &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
	instance := &Instance{
		ctx:                   ctx,
		outboundManager:       &oneOutbound{tag: "FI10T", outbound: outbound},
		urlTestHistoryStorage: history,
		bridgeServerTags:      map[int]string{46890: "FI10T"},
	}
	instance.bridgeServerConnected(46890)
	instance.bridgeServerConnected(46890)
	instance.bridgeServerConnected(1080)
	if outbound.dials.Load() != 0 {
		t.Fatal("probed before the connection settled")
	}
	time.Sleep(bridgeProbeSettle + 300*time.Millisecond)
	if dials := outbound.dials.Load(); dials != 1 {
		t.Fatalf("probes: %d, want 1", dials)
	}
	// The probe failed (the test has no way out): the server has no delay, as after any failed probe.
	if history.LoadURLTestHistory("FI10T") != nil {
		t.Fatal("a failed probe left the old delay")
	}
	// A later connection is probed again.
	instance.bridgeServerConnected(46890)
	time.Sleep(bridgeProbeSettle + 300*time.Millisecond)
	if dials := outbound.dials.Load(); dials != 2 {
		t.Fatalf("probes after the second connection: %d, want 2", dials)
	}
	// A closed instance probes nothing.
	instance.bridgeServerConnected(46890)
	cancel()
	time.Sleep(bridgeProbeSettle + 300*time.Millisecond)
	if dials := outbound.dials.Load(); dials != 2 {
		t.Fatalf("probes after the instance closed: %d, want 2", dials)
	}
}

package daemon

import (
	"context"
	"fmt"
	"testing"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/protocol/direct"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

// The desktop client refreshes several keys side by side and checks each in one
// worker process. A check must not see what belongs to another: here every
// profile names a resolver only it has.
func TestCheckConfigSideBySide(t *testing.T) {
	outboundRegistry := outbound.NewRegistry()
	direct.RegisterOutbound(outboundRegistry)
	dnsTransportRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsTransportRegistry)
	ctx := box.Context(context.Background(), inbound.NewRegistry(), outboundRegistry, endpoint.NewRegistry(), dnsTransportRegistry, boxService.NewRegistry(), certificate.NewRegistry())
	s := NewStartedService(ServiceOptions{Context: ctx, LogMaxLines: 16})
	defer s.Close()
	var checks errgroup.Group
	for client := range 8 {
		profile := fmt.Sprintf(`{
	"log": {"disabled": true},
	"dns": {"servers": [{"type": "local", "tag": "dns-%[1]d"}]},
	"outbounds": [{"type": "direct", "tag": "out-%[1]d", "domain_resolver": "dns-%[1]d"}]
}`, client)
		checks.Go(func() error {
			for range 100 {
				err := s.CheckConfig(context.Background(), profile)
				if err != nil {
					return err
				}
			}
			return nil
		})
	}
	require.NoError(t, checks.Wait())
}

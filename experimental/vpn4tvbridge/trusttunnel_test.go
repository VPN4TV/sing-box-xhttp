package vpn4tvbridge

import (
	"strings"
	"testing"
)

// The link the endpoint on bell exported for the test user; the password in
// it was rotated afterwards.
const testDeepLink = "tt://?AAEBAQtiZWxsLmE0ZS5hcgULdnBuNHR2LXRlc3QGGGNkNzY1OWFmM2QzM2I3NDllMjIwYTcyOAIQYmVsbC5hNGUuYXI6ODQ0MwwOVlBONFRWIFRUIHRlc3Q"

func TestDecodeDeepLink(t *testing.T) {
	link, err := DecodeDeepLink(testDeepLink)
	if err != nil {
		t.Fatal(err)
	}
	if link.Hostname != "bell.a4e.ar" || link.Username != "vpn4tv-test" || link.Name != "VPN4TV TT test" {
		t.Fatalf("unexpected fields: %+v", link)
	}
	if len(link.Addresses) != 1 || link.Addresses[0] != "bell.a4e.ar:8443" {
		t.Fatalf("unexpected addresses: %v", link.Addresses)
	}
	if link.Password != "cd7659af3d33b749e220a728" || link.UpstreamProtocol != "http2" || !link.HasIPv6 || link.SkipVerification {
		t.Fatalf("unexpected fields: %+v", link)
	}
	toml := link.ClientTOML("127.0.0.1", 46890, "", "")
	for _, want := range []string{`vpn_mode = "general"`, `killswitch_enabled = true`, `system_dns_servers = ["127.0.0.1:9"]`, `hostname = "bell.a4e.ar"`, `addresses = ["bell.a4e.ar:8443"]`, `username = "vpn4tv-test"`, "[listener.socks]", `address = "127.0.0.1:46890"`} {
		if !strings.Contains(toml, want) {
			t.Errorf("TOML lacks %q:\n%s", want, toml)
		}
	}
	if strings.Count(toml, "username = ") != 1 {
		t.Errorf("listener without credentials has a username:\n%s", toml)
	}
	// With credentials the listener asks for them.
	if toml := link.ClientTOML("127.0.0.1", 46890, "u1", `p"2`); !strings.Contains(toml, "[listener.socks]\naddress = \"127.0.0.1:46890\"\nusername = \"u1\"\npassword = \"p\\\"2\"\n") {
		t.Errorf("listener lacks its credentials:\n%s", toml)
	}
	// A link that names DNS upstreams does not get the client's own DNS proxy,
	// a password-less loopback listener that resolves through the tunnel.
	link.DNSUpstreams = []string{"8.8.8.8", "tls://1.1.1.1"}
	if toml := link.ClientTOML("127.0.0.1", 46890, "", ""); strings.Contains(toml, "dns_upstreams") {
		t.Errorf("TOML has dns_upstreams:\n%s", toml)
	}
	// The same link without the '?' is the older spelling.
	if _, err := DecodeDeepLink("tt://" + strings.TrimPrefix(testDeepLink, "tt://?")); err != nil {
		t.Errorf("old spelling rejected: %v", err)
	}
	// A subscription may append "#label"; the key is the part before it.
	if _, err := DecodeDeepLink(testDeepLink + "#US10T%20%C2%B7%20960663"); err != nil {
		t.Errorf("labelled link rejected: %v", err)
	}
	for _, bad := range []string{"ss://x", "tt://?AAEB", "tt://?" + strings.TrimPrefix(testDeepLink, "tt://?")[:10]} {
		if _, err := DecodeDeepLink(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The client's output goes on as it came, and each line that says the client
// has connected is reported with the endpoint's port, however the lines are
// cut into writes.
func TestTrustTunnelOutputReportsConnections(t *testing.T) {
	var passed strings.Builder
	var connected []int
	output := &trustTunnelOutput{
		port:      46890,
		sink:      func(p []byte) { passed.Write(p) },
		connected: func(port int) { connected = append(connected, port) },
	}
	lines := "13.12.2026 22:11:46.304 INFO  [24622280] VPNCORE raise_state: [0] VPN_SS_CONNECTING\n" +
		"13.12.2026 22:11:48.260 INFO  [24622280] VPNCORE raise_state: [0] VPN_SS_CONNECTED\r\n" +
		"13.12.2026 22:11:48.261 INFO  [24622280] TRUSTTUNNEL_CLIENT_APP operator(): Successfully connected to endpoint\n" +
		"13.12.2026 22:21:50.100 INFO  [24622280] VPNCORE raise_state: [0] VPN_SS_WAITING_RECOVERY\n" +
		"13.12.2026 22:21:51.100 INFO  [24622280] VPNCORE raise_state: [0] VPN_SS_RECOVERING\n" +
		"13.12.2026 22:21:51.700 INFO  [24622280] VPNCORE raise_state: [0] VPN_SS_CONNECTED\n" +
		"a line about the word VPN_SS_CONNECTED that is not the state\n" +
		"13.12.2026 22:21:52.000 INFO  [24622280] VPNCORE raise_state: [0] VPN_SS_CONNECTED" // no line end yet
	for start := 0; start < len(lines); start += 37 {
		end := start + 37
		if end > len(lines) {
			end = len(lines)
		}
		n, err := output.Write([]byte(lines[start:end]))
		if err != nil || n != end-start {
			t.Fatalf("Write: %d, %v", n, err)
		}
	}
	if passed.String() != lines {
		t.Fatalf("the output was not passed on as it came")
	}
	if len(connected) != 2 || connected[0] != 46890 || connected[1] != 46890 {
		t.Fatalf("connections reported: %v, want two on port 46890", connected)
	}
	_, _ = output.Write([]byte("\n"))
	if len(connected) != 3 {
		t.Fatalf("the line that ended later was not reported: %v", connected)
	}
}

// A client line that never ends does not grow the buffer without a limit.
func TestTrustTunnelOutputDropsAnEndlessLine(t *testing.T) {
	output := &trustTunnelOutput{sink: func([]byte) {}, connected: func(int) {}}
	chunk := []byte(strings.Repeat("x", 4096))
	for i := 0; i < 64; i++ {
		_, _ = output.Write(chunk)
	}
	if len(output.pending) > trustTunnelLineLimit {
		t.Fatalf("pending grew to %d", len(output.pending))
	}
}

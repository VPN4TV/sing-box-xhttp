package vpn4tvbridge

import (
	"encoding/json"
	"net/netip"
	"slices"
)

// VPN4TV: a bridge none of whose servers can start ends the start of the VPN only
// when the profile has nothing else. With other servers in it the VPN starts
// without that bridge: nobody listens on its ports, and sing-box takes its servers
// for dead.

// The bridges by the names of their sections.
const (
	kindXray        = "xray"
	kindOutline     = "outline"
	kindWireproxy   = "wireproxy"
	kindOlcrtc      = "olcrtc"
	kindTrustTunnel = "trusttunnel"
)

// notServers are the outbounds a person does not choose as a server.
var notServers = []string{"", "direct", "block", "dns", "selector", "urltest"}

// countServers fills how many servers of the profile each bridge carries; those
// sing-box reaches itself are under "".
func (c *Config) countServers(root map[string]json.RawMessage) {
	kindByPort := make(map[int]string)
	for _, section := range []struct {
		kind    string
		content json.RawMessage
	}{
		{kindXray, c.Xray}, {kindOutline, c.Outline}, {kindWireproxy, c.Wireproxy},
		{kindOlcrtc, c.Olcrtc}, {kindTrustTunnel, c.TrustTunnel},
	} {
		type listener struct {
			Port int `json:"port"`
		}
		var ports struct {
			Inbounds  []listener `json:"inbounds"`
			Endpoints []listener `json:"endpoints"`
		}
		if json.Unmarshal(section.content, &ports) != nil {
			continue
		}
		for _, one := range append(ports.Inbounds, ports.Endpoints...) {
			kindByPort[one.Port] = section.kind
		}
	}
	c.servers = make(map[string]int)
	for _, field := range []string{"outbounds", "endpoints"} {
		var outbounds []struct {
			Type       string `json:"type"`
			Server     string `json:"server"`
			ServerPort int    `json:"server_port"`
		}
		if json.Unmarshal(root[field], &outbounds) != nil {
			continue
		}
		for _, outbound := range outbounds {
			if slices.Contains(notServers, outbound.Type) {
				continue
			}
			kind := ""
			if address, err := netip.ParseAddr(outbound.Server); err == nil && address.IsLoopback() {
				kind = kindByPort[outbound.ServerPort]
			}
			c.servers[kind]++
		}
	}
}

// leaveOut remembers that a bridge did not start and reports whether the profile
// has a server without it and without those that did not start before.
func (c *Config) leaveOut(kind string, err error) bool {
	c.failed = append(c.failed, kind)
	for other, count := range c.servers {
		if count > 0 && !slices.Contains(c.failed, other) {
			c.leftOut = append(c.leftOut, err)
			return true
		}
	}
	return false
}

// LeftOut returns the errors of the bridges the VPN goes on without, once.
func (c *Config) LeftOut() []error {
	if c == nil {
		return nil
	}
	leftOut := c.leftOut
	c.leftOut = nil
	return leftOut
}

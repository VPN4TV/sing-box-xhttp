package main

import (
	"bytes"
	"net/netip"
	"unicode/utf16"

	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

// VPN4TV: what the tunnel leaves in Windows and the daemon takes back, the parts
// that do not need Windows (windows_traces_windows.go has the rest).

// tunLocalAddresses returns the addresses the tunnels of a configuration have on
// this computer, nothing when the configuration has no tunnel or cannot be read.
func tunLocalAddresses(configContent string) []netip.Addr {
	configuration, err := json.UnmarshalExtended[struct {
		Inbounds []struct {
			Type    string                           `json:"type"`
			Address badoption.Listable[netip.Prefix] `json:"address"`
		} `json:"inbounds"`
	}]([]byte(configContent))
	if err != nil {
		return nil
	}
	var addresses []netip.Addr
	for _, inbound := range configuration.Inbounds {
		if inbound.Type != "tun" {
			continue
		}
		for _, prefix := range inbound.Address {
			addresses = append(addresses, prefix.Addr())
		}
	}
	return addresses
}

// isWintunDriver tells the description file of the Wintun driver from the others in
// C:\Windows\INF. Such files are plain text or UTF-16.
func isWintunDriver(content []byte) bool {
	if len(content) >= 2 && content[0] == 0xFF && content[1] == 0xFE {
		units := make([]uint16, 0, len(content)/2)
		for index := 2; index+1 < len(content); index += 2 {
			units = append(units, uint16(content[index])|uint16(content[index+1])<<8)
		}
		content = []byte(string(utf16.Decode(units)))
	}
	return bytes.Contains(bytes.ToLower(content), []byte("wintun.cat"))
}

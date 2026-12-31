package main

import (
	"net/netip"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

func TestTunLocalAddresses(t *testing.T) {
	t.Parallel()
	require.Equal(t,
		[]netip.Addr{netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")},
		tunLocalAddresses(`{
			// comments are allowed, like in every sing-box configuration
			"vpn4tv": {"servers": []},
			"inbounds": [
				{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080},
				{"type": "tun", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "stack": "mixed", "auto_route": true}
			],
			"outbounds": [{"type": "direct"}]
		}`))
	require.Equal(t,
		[]netip.Addr{netip.MustParseAddr("10.0.0.1")},
		tunLocalAddresses(`{"inbounds": [{"type": "tun", "address": "10.0.0.1/24"}]}`))
	require.Empty(t, tunLocalAddresses(`{"inbounds": [{"type": "mixed"}]}`))
	require.Empty(t, tunLocalAddresses(`{}`))
	require.Empty(t, tunLocalAddresses(`not a configuration`))
}

func TestIsWintunDriver(t *testing.T) {
	t.Parallel()
	const wintun = "[Version]\r\nSignature = \"$Windows NT$\"\r\nCatalogFile = wintun.cat\r\n"
	require.True(t, isWintunDriver([]byte(wintun)))
	units := utf16.Encode([]rune(wintun))
	encoded := []byte{0xFF, 0xFE}
	for _, unit := range units {
		encoded = append(encoded, byte(unit), byte(unit>>8))
	}
	require.True(t, isWintunDriver(encoded))
	require.False(t, isWintunDriver([]byte("[Version]\r\nCatalogFile = wireguard.cat\r\n")))
	require.False(t, isWintunDriver(nil))
	require.False(t, isWintunDriver([]byte{0xFF}))
}

// Package vpn4tvbridge lets a sing-box config carry the configuration of the
// embedded VPN4TV bridges (xray / outline / wireproxy) so the CORE can start
// them itself.
//
// On mobile the app drives the bridges explicitly (libbox.StartXrayInstance and
// friends are gomobile exports called from Swift/Kotlin before the tunnel comes
// up). The desktop client has no such channel — it only talks gRPC to the
// daemon — so instead the bridge configs travel inside the profile under a
// private top-level "vpn4tv" key:
//
//	{
//	  "vpn4tv": {
//	    "xray":      { ... xray-core config ... },
//	    "outline":   { "endpoints": [ { "url": "ss://...", "port": 43890 } ] },
//	    "wireproxy": { "endpoints": [ { "ini": "[Interface]...", "port": 44890 } ] },
//	    "olcrtc":    { "endpoints": [ { "url": "olcrtc://...", "port": 45890 } ] },
//	    "trusttunnel": { "endpoints": [ { "url": "tt://?...", "port": 46890 } ] }
//	  },
//	  "outbounds": [ ... socks outbounds pointing at those ports ... ]
//	}
//
// sing-box parses configs strictly, so Extract must remove the key before the
// rest of the pipeline sees it.
package vpn4tvbridge

import (
	"encoding/json"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

// Hooks installed by experimental/libbox at init time. This package must not
// import libbox: libbox imports daemon, and daemon imports this package, so a
// direct dependency would close an import cycle. Inverting it keeps the bridge
// implementations (which need libbox's platform interface for socket
// protection on Android) exactly where they are.
var (
	StartXrayHook      func(configJSON string) error
	StartOutlineHook   func(configJSON string) error
	StartWireproxyHook func(configJSON string) error
	StartOlcrtcHook    func(configJSON string) error
	StopXrayHook       func() error
	StopOutlineHook    func() error
	StopWireproxyHook  func() error
	StopOlcrtcHook     func() error

	// An AmneziaWG device keeps one socket to its server. StartWireproxyHook
	// sets the devices up and opens the SOCKS ports; RaiseWireproxyHook opens
	// the sockets (StartLate); RebindWireproxyHook opens them anew, on the
	// interface the computer has moved to (Rebind).
	RaiseWireproxyHook  func() error
	RebindWireproxyHook func()
)

// ProtectHook keeps a bridge socket out of the tunnel where there is no
// platform protect call (the desktop daemon). On Android and Apple the bridges
// go through VpnService.protect / the NE's interface control; the daemon has
// neither, and sing-tun's auto_route sends every unbound socket of the process
// into the TUN — a bridge dialling its own server through the tunnel it feeds
// loops until the descriptors run out. The daemon installs sing-box's own
// interface binder here (adapter.NetworkManager.AutoDetectInterfaceFunc).
var ProtectHook func(network, address string, conn syscall.RawConn) error

// Key is the private top-level config field carrying the bridge configs.
const Key = "vpn4tv"

// Config holds the three bridge configurations, each in the exact shape its
// libbox entry point already expects.
type Config struct {
	Xray      json.RawMessage `json:"xray,omitempty"`
	Outline   json.RawMessage `json:"outline,omitempty"`
	Wireproxy json.RawMessage `json:"wireproxy,omitempty"`
	// olcRTC: TCP over a WebRTC "video call" on a whitelisted meeting service.
	// Started late (see StartLate): it dials out the moment it starts, so on
	// the desktop it must not run before the interface binder can answer.
	Olcrtc json.RawMessage `json:"olcrtc,omitempty"`
	// TrustTunnel: the official CLI as a child process, desktop only (see
	// trusttunnel.go). Started late like olcrtc — it dials out at once.
	TrustTunnel json.RawMessage `json:"trusttunnel,omitempty"`

	// See servers.go.
	servers map[string]int
	failed  []string
	leftOut []error
}

// IsEmpty reports whether there is nothing to start.
func (c *Config) IsEmpty() bool {
	return c == nil || (len(c.Xray) == 0 && len(c.Outline) == 0 && len(c.Wireproxy) == 0 && len(c.Olcrtc) == 0 && len(c.TrustTunnel) == 0)
}

// Extract pulls the "vpn4tv" key out of a profile and returns the profile
// without it plus the parsed bridge config (nil when the key is absent).
// A profile that is not a JSON object is returned untouched.
func Extract(configContent string) (string, *Config, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(configContent), &root); err != nil {
		// Not an object (or invalid) — let the normal parser report it.
		return configContent, nil, nil
	}
	raw, loaded := root[Key]
	if !loaded {
		return configContent, nil, nil
	}
	delete(root, Key)
	cleaned, err := json.Marshal(root)
	if err != nil {
		return configContent, nil, E.Cause(err, "vpn4tv: re-encode config")
	}
	var config Config
	if err = json.Unmarshal(raw, &config); err != nil {
		return string(cleaned), nil, E.Cause(err, "vpn4tv: parse bridge config")
	}
	config.countServers(root)
	return string(cleaned), &config, nil
}

// Attach puts the bridge configs back into a config that Extract stripped.
// Formatting a profile must not silently drop them: the client stores what it
// gets back, and the bridges would be gone from the next start onwards.
func Attach(configContent string, config *Config) (string, error) {
	if config == nil || config.IsEmpty() {
		return configContent, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(configContent), &root); err != nil {
		return "", E.Cause(err, "attach bridge config")
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return "", E.Cause(err, "encode bridge config")
	}
	root[Key] = encoded
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", E.Cause(err, "encode config")
	}
	return string(out), nil
}

// Start brings up every bridge present in the config. Bridges are process-wide
// singletons in libbox, so starting replaces whatever ran before. A bridge that
// does not start is left out while the profile has other servers (LeftOut says
// which); without them the bridges already started are stopped again, so a failed
// start never leaves half a chain running.
func Start(config *Config) error {
	if config.IsEmpty() {
		return nil
	}
	config.failed, config.leftOut = nil, nil
	// The hooks are installed by experimental/libbox. A binary that carries
	// bridge configs but never linked libbox would otherwise start with the
	// socks outbounds pointing at nothing — fail loudly instead.
	if StartXrayHook == nil && StartOutlineHook == nil && StartWireproxyHook == nil && StartOlcrtcHook == nil {
		return E.New("vpn4tv: config carries bridges but no bridge runtime is linked into this binary")
	}
	for _, bridge := range []struct {
		kind    string
		content json.RawMessage
		start   func(configJSON string) error
	}{
		{kindXray, config.Xray, StartXrayHook},
		{kindOutline, config.Outline, StartOutlineHook},
		{kindWireproxy, config.Wireproxy, StartWireproxyHook},
	} {
		if len(bridge.content) == 0 || bridge.start == nil {
			continue
		}
		if err := bridge.start(string(bridge.content)); err != nil {
			err = E.Cause(err, "vpn4tv: start ", bridge.kind, " bridge")
			if !config.leaveOut(bridge.kind, err) {
				Stop()
				return err
			}
		}
	}
	return nil
}

// StartLate brings up the bridges that dial out as soon as they start, and so
// must wait until the tunnel's interface binder is live. The daemon calls it
// after the box has started; the mobile apps, whose protect call works at any
// time, may call it right after Start.
func StartLate(config *Config) error {
	if config == nil {
		return nil
	}
	if len(config.Wireproxy) > 0 && RaiseWireproxyHook != nil {
		if err := RaiseWireproxyHook(); err != nil {
			err = E.Cause(err, "vpn4tv: start ", kindWireproxy, " bridge")
			if !config.leaveOut(kindWireproxy, err) {
				Stop()
				return err
			}
		}
	}
	if len(config.Olcrtc) > 0 {
		if StartOlcrtcHook == nil {
			return E.New("vpn4tv: config carries an olcrtc bridge but this binary was built without it")
		}
		if err := StartOlcrtcHook(string(config.Olcrtc)); err != nil {
			Stop()
			return E.Cause(err, "vpn4tv: start olcrtc bridge")
		}
	}
	if len(config.TrustTunnel) > 0 {
		if err := StartTrustTunnel(string(config.TrustTunnel)); err != nil {
			err = E.Cause(err, "vpn4tv: start trusttunnel bridge")
			if !config.leaveOut(kindTrustTunnel, err) {
				Stop()
				return err
			}
		}
	}
	return nil
}

// NeedsRebind reports whether the profile has a bridge that keeps a socket to
// its server for as long as it runs.
func (c *Config) NeedsRebind() bool {
	return c != nil && len(c.Wireproxy) > 0
}

// Rebind moves such bridges to the network the computer is on now.
func Rebind() {
	if RebindWireproxyHook != nil {
		RebindWireproxyHook()
	}
}

// Stop tears down every bridge. Safe to call when nothing is running.
func Stop() {
	for _, stop := range []func() error{StopXrayHook, StopOutlineHook, StopWireproxyHook, StopOlcrtcHook, StopTrustTunnel} {
		if stop != nil {
			_ = stop()
		}
	}
}

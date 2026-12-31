package vpn4tvbridge

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// Ports as the clients give them out: xray 41890…, wireproxy 44890…
const mixedProfile = `{
	"vpn4tv": {
		"xray": {"inbounds": [{"tag": "vless-in-0", "port": 41890}], "outbounds": []},
		"wireproxy": {"endpoints": [{"ini": "[Interface]", "port": 44890}]}
	},
	"outbounds": [
		{"type": "selector", "tag": "select"},
		{"type": "urltest", "tag": "auto"},
		%s
		{"type": "vless", "tag": "EE1MOBILE", "server": "127.0.0.127", "server_port": 41890},
		{"type": "socks", "tag": "EE1AWG", "server": "127.0.0.127", "server_port": 44890},
		{"type": "direct", "tag": "direct"}
	]
}`

func startWith(t *testing.T, own string, failing ...string) (error, []error, []string) {
	t.Helper()
	var started []string
	hook := func(kind string) func(string) error {
		return func(string) error {
			if slices.Contains(failing, kind) {
				return errors.New("no")
			}
			started = append(started, kind)
			return nil
		}
	}
	stopped := false
	StartXrayHook, StartOutlineHook, StartWireproxyHook = hook(kindXray), hook(kindOutline), hook(kindWireproxy)
	StopXrayHook = func() error { stopped = true; return nil }
	t.Cleanup(func() {
		StartXrayHook, StartOutlineHook, StartWireproxyHook, StopXrayHook = nil, nil, nil, nil
	})
	_, config, err := Extract(fmt.Sprintf(mixedProfile, own))
	if err != nil {
		t.Fatal(err)
	}
	err = Start(config)
	if (err != nil) != stopped {
		t.Fatalf("error %v, but the bridges stopped: %v", err, stopped)
	}
	return err, config.LeftOut(), started
}

func TestABridgeThatFailsIsLeftOutWhileThereAreOtherServers(t *testing.T) {
	const ownServer = `{"type": "vless", "tag": "EE1", "server": "203.0.113.7", "server_port": 443},`
	// A server sing-box reaches itself is enough, even with both bridges down.
	err, leftOut, started := startWith(t, ownServer, kindXray, kindWireproxy)
	if err != nil || len(leftOut) != 2 || len(started) != 0 {
		t.Fatalf("error %v, left out %v, started %v", err, leftOut, started)
	}
	// So is a server of another bridge.
	err, leftOut, started = startWith(t, "", kindWireproxy)
	if err != nil || len(leftOut) != 1 || !slices.Equal(started, []string{kindXray}) {
		t.Fatalf("error %v, left out %v, started %v", err, leftOut, started)
	}
	err, _, started = startWith(t, "", kindXray)
	if err != nil || !slices.Equal(started, []string{kindWireproxy}) {
		t.Fatalf("error %v, started %v", err, started)
	}
}

func TestABridgeThatFailsIsAnErrorWithoutOtherServers(t *testing.T) {
	// Both bridges carry servers, and both fail: nothing would work.
	if err, _, _ := startWith(t, "", kindXray, kindWireproxy); err == nil {
		t.Fatal("a profile without a working server started")
	}
	// Another start of the same config begins anew.
	_, config, err := Extract(fmt.Sprintf(mixedProfile, ""))
	if err != nil {
		t.Fatal(err)
	}
	StartXrayHook = func(string) error { return errors.New("no") }
	StartWireproxyHook = func(string) error { return nil }
	t.Cleanup(func() { StartXrayHook, StartWireproxyHook = nil, nil })
	for attempt := range 2 {
		if err = Start(config); err != nil {
			t.Fatalf("start %d: %v", attempt, err)
		}
		if leftOut := config.LeftOut(); len(leftOut) != 1 {
			t.Fatalf("start %d: left out %v", attempt, leftOut)
		}
	}
	if again := config.LeftOut(); len(again) != 0 {
		t.Fatalf("told twice: %v", again)
	}
}

// The sockets of the AmneziaWG bridge open after sing-box has started. One that
// cannot open them is left out like one that does not start.
func TestAWireproxyBridgeThatCannotOpenItsSockets(t *testing.T) {
	const ownServer = `{"type": "vless", "tag": "EE1", "server": "203.0.113.7", "server_port": 443},`
	RaiseWireproxyHook = func() error { return errors.New("no route to internet") }
	t.Cleanup(func() { RaiseWireproxyHook = nil })
	for _, test := range []struct {
		own     string
		failing []string
		wantErr bool
	}{
		{ownServer, []string{kindXray}, false},
		{"", nil, false}, // xray has servers
		{"", []string{kindXray}, true},
	} {
		StartXrayHook = func(string) error {
			if slices.Contains(test.failing, kindXray) {
				return errors.New("no")
			}
			return nil
		}
		StartWireproxyHook = func(string) error { return nil }
		_, config, err := Extract(fmt.Sprintf(mixedProfile, test.own))
		if err != nil {
			t.Fatal(err)
		}
		if err = Start(config); err != nil {
			t.Fatal(err)
		}
		_ = config.LeftOut()
		if err = StartLate(config); (err != nil) != test.wantErr {
			t.Fatalf("own %q, failing %v: %v", test.own, test.failing, err)
		}
		if err == nil && len(config.LeftOut()) != 1 {
			t.Fatal("the server left out is not named")
		}
	}
	StartXrayHook, StartWireproxyHook = nil, nil
}

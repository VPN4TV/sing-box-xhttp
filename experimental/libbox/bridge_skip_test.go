package libbox

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// VPN4TV: one server a bridge cannot start is left out, the others work, and
// only a bridge without a single working server is an error.

func freeBridgePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func listensOn(port int) bool {
	connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return false
	}
	connection.Close()
	return true
}

func bridgeEndpoints(t *testing.T, endpoints ...map[string]any) string {
	t.Helper()
	for _, endpoint := range endpoints {
		endpoint["listen"] = "127.0.0.1"
	}
	encoded, err := json.Marshal(map[string]any{"endpoints": endpoints})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestWireproxyBridgeLeavesOutABadServer(t *testing.T) {
	t.Cleanup(func() { _ = StopWireproxyBridge() })
	good, bad, broken := freeBridgePort(t), freeBridgePort(t), freeBridgePort(t)
	const secret = "yAnz5TF"
	badINI := strings.Replace(awg31Config, "Jc = 4", "Jc = 0", 1)
	brokenINI := strings.Replace(awg31Config, "PrivateKey = ", "PrivateKey ", 1)
	config := bridgeEndpoints(t,
		map[string]any{"ini": badINI, "port": bad},
		map[string]any{"ini": brokenINI, "port": broken},
		map[string]any{"ini": awg31Config, "port": good},
	)
	if err := StartWireproxyBridge(config); err != nil {
		t.Fatalf("a bad server ended the start: %v", err)
	}
	if !listensOn(good) {
		t.Fatal("the good server is not served")
	}
	if listensOn(bad) || listensOn(broken) {
		t.Fatal("a server left out still has a listener")
	}
	log := WireproxyLog().Value
	if !strings.Contains(log, fmt.Sprintf("endpoint 0 (port %d) left out", bad)) || !strings.Contains(log, "Jc") {
		t.Fatalf("the reason is not in the log: %s", log)
	}
	if strings.Contains(log, secret) {
		t.Fatal("the key is in the log")
	}
	err := StartWireproxyBridge(bridgeEndpoints(t, map[string]any{"ini": badINI, "port": bad}))
	if err == nil || !strings.Contains(err.Error(), "Jc") {
		t.Fatalf("no working server has to be an error, got %v", err)
	}
}

func TestOutlineBridgeLeavesOutABadServer(t *testing.T) {
	t.Cleanup(func() { _ = StopOutlineBridge() })
	good, bad := freeBridgePort(t), freeBridgePort(t)
	goodKey := map[string]any{"url": outlineKeyByName("127.0.0.1", 8388), "port": good}
	badKey := map[string]any{"url": "ss://SECRETKEY@host:notaport/?outline=1", "port": bad}
	if err := StartOutlineBridge(bridgeEndpoints(t, badKey, goodKey)); err != nil {
		t.Fatalf("a bad server ended the start: %v", err)
	}
	if !listensOn(good) || listensOn(bad) {
		t.Fatal("the wrong server is served")
	}
	log := OutlineLog().Value
	if !strings.Contains(log, fmt.Sprintf("endpoint 0 (port %d) left out", bad)) {
		t.Fatalf("the reason is not in the log: %s", log)
	}
	if strings.Contains(log, "SECRETKEY") {
		t.Fatalf("the key is in the log: %s", log)
	}
	if err := StartOutlineBridge(bridgeEndpoints(t, badKey)); err == nil || strings.Contains(err.Error(), "SECRETKEY") {
		t.Fatalf("no working server has to be an error without the key in it, got %v", err)
	}
	// A key that is not known yet is no error, as before.
	if err := StartOutlineBridge(bridgeEndpoints(t, map[string]any{"url": "", "port": bad})); err != nil {
		t.Fatalf("a missing key became an error: %v", err)
	}
}

func xrayBridgeTestConfig(t *testing.T, publicKeys []string, ports []int) string {
	t.Helper()
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	var inbounds, outbounds, rules []any
	for index, key := range publicKeys {
		inboundTag, outboundTag := fmt.Sprintf("vless-in-%d", index), fmt.Sprintf("proxy-%d", index)
		inbounds = append(inbounds, map[string]any{
			"tag": inboundTag, "listen": "127.0.0.1", "port": ports[index], "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": id}}, "decryption": "none"},
		})
		outbounds = append(outbounds, map[string]any{
			"tag": outboundTag, "protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{"address": "203.0.113.7", "port": 443,
				"users": []any{map[string]any{"id": id, "encryption": "none"}}}}},
			"streamSettings": map[string]any{"network": "xhttp", "security": "reality",
				"xhttpSettings":   map[string]any{"path": "/x", "mode": "auto"},
				"realitySettings": map[string]any{"serverName": "example.com", "fingerprint": "chrome", "publicKey": key, "shortId": "ab"}},
		})
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []any{inboundTag}, "outboundTag": outboundTag})
	}
	outbounds = append(outbounds, map[string]any{"tag": "direct", "protocol": "freedom"})
	encoded, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds,
		"routing": map[string]any{"domainStrategy": "AsIs", "rules": rules},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestXrayBridgeLeavesOutABadServer(t *testing.T) {
	t.Cleanup(func() { _ = StopXrayInstance() })
	const goodKey, badKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg", "not a key"
	ports := []int{freeBridgePort(t), freeBridgePort(t), freeBridgePort(t)}
	if err := StartXrayInstance(xrayBridgeTestConfig(t, []string{goodKey, badKey, goodKey}, ports)); err != nil {
		t.Fatalf("a bad server ended the start: %v", err)
	}
	if !listensOn(ports[0]) || !listensOn(ports[2]) {
		t.Fatal("a good server is not served")
	}
	// Its inbound would send the traffic through another server.
	if listensOn(ports[1]) {
		t.Fatal("the server left out still has a listener")
	}
	if log := xrayLeftOutLog(); !strings.Contains(log, "server left out: proxy-1") {
		t.Fatalf("the reason is not in the log: %s", log)
	}
	if err := StartXrayInstance(xrayBridgeTestConfig(t, []string{badKey}, ports)); err == nil {
		t.Fatal("no working server has to be an error")
	}
}

func TestXrayBridgeKeepsAnErrorThatIsNotAServers(t *testing.T) {
	config := strings.Replace(xrayBridgeTestConfig(t, []string{"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg"}, []int{freeBridgePort(t)}),
		`"decryption":"none"`, `"decryption":"nonsense"`, 1)
	if err := StartXrayInstance(config); err == nil {
		_ = StopXrayInstance()
		t.Fatal("a broken inbound was taken")
	}
}

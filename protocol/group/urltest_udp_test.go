package group

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// UDP leaves through the server picked for TCP: a site sees one address of a visitor, whichever way his apps go. YouTube refuses a
// video stream to any other address than the one that asked for it.
func TestUDPFollowsTheServerPickedForTCP(t *testing.T) {
	d := newDataGroup(t, nil, []string{"naive", "fast", "slow"})
	d.outbounds[0].(*probeOutbound).tcpOnly = true
	answers := func(delays map[string]uint16) {
		for tag, delay := range delays {
			d.history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: time.Now(), Delay: delay})
		}
		d.performUpdateCheck()
	}
	picked := func() (tcp, own, udp string) {
		return d.loadSelectedTCP().Tag(), d.loadSelectedUDP().Tag(), d.serverForUDP().Tag()
	}

	// naive is the best and carries TCP only: what UDP is left goes through the best that carries it.
	answers(map[string]uint16{"naive": 100, "slow": 200, "fast": 300})
	if tcp, _, udp := picked(); tcp != "naive" || udp != "slow" {
		t.Fatalf("TCP through %s, UDP through %s, want naive and slow", tcp, udp)
	}

	// naive is gone. "fast" is the best now, yet "slow" is within the tolerance of it: the group's own choice for UDP stays where it was.
	d.history.DeleteURLTestHistory("naive")
	d.storeSelectedTCP(nil)
	answers(map[string]uint16{"slow": 200, "fast": 170})
	tcp, own, udp := picked()
	if tcp != "fast" || own != "slow" {
		t.Fatalf("the case is not made: TCP through %s, the own choice for UDP %s", tcp, own)
	}
	if udp != "fast" {
		t.Fatalf("UDP goes through %s while TCP goes through %s", udp, tcp)
	}
}

// Before anybody has answered there is no pick for TCP, and UDP asks the group as before.
func TestUDPBeforeTheFirstPick(t *testing.T) {
	d := newDataGroup(t, nil, []string{"a", "b"})
	if server := d.serverForUDP(); server != nil {
		t.Fatalf("a server for UDP out of nowhere: %s", server.Tag())
	}
}

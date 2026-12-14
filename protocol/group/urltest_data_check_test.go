package group

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// dataGroup makes a group of servers that answer the delay probe after the given times,
// with a data check that fails for the tags in frozen (and counts what it was asked).
type dataGroup struct {
	*URLTestGroup
	ctx     context.Context
	history *urltest.HistoryStorage
	access  sync.Mutex
	frozen  map[string]bool
	once    map[string]int // fail that many times, then pass
	asked   []string
}

func newDataGroup(t *testing.T, delays map[string]time.Duration, order []string) *dataGroup {
	t.Helper()
	var outbounds []adapter.Outbound
	manager := &probeManager{outbounds: make(map[string]adapter.Outbound)}
	for _, tag := range order {
		o := newProbeOutbound(tag, delays[tag])
		outbounds = append(outbounds, o)
		manager.outbounds[tag] = o
	}
	history := urltest.NewHistoryStorage()
	ctx := service.ContextWithPtr(context.Background(), history)
	g, err := NewURLTestGroup(ctx, manager, log.NewNOPFactory().Logger(), outbounds, "http://probe.test/generate_204", 0, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	d := &dataGroup{URLTestGroup: g, ctx: ctx, history: history, frozen: make(map[string]bool), once: make(map[string]int)}
	g.dataTest = func(ctx context.Context, detour N.Dialer) error {
		tag := detour.(adapter.Outbound).Tag()
		d.access.Lock()
		defer d.access.Unlock()
		d.asked = append(d.asked, tag)
		if d.once[tag] > 0 {
			d.once[tag]--
			return errors.New("no data this once")
		}
		if d.frozen[tag] {
			return errors.New("the answer ended after 10150 of 32768 bytes")
		}
		return nil
	}
	return d
}

func (d *dataGroup) round() { _, _ = d.urlTest(d.ctx, true) }

func (d *dataGroup) askedOf() []string {
	d.access.Lock()
	defer d.access.Unlock()
	asked := d.asked
	d.asked = nil
	return asked
}

func (d *dataGroup) freeze(tag string, frozen bool) {
	d.access.Lock()
	d.frozen[tag] = frozen
	d.access.Unlock()
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The fastest server answers the probe and carries no data: the group never moves to it,
// takes the next best, and the frozen one loses its delay and is neither probed nor
// checked again until its time is up.
func TestDataCheckSkipsAFrozenServer(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{
		"frozen": 10 * time.Millisecond, "good": 80 * time.Millisecond, "slow": 300 * time.Millisecond,
	}, []string{"slow", "frozen", "good"})
	d.freeze("frozen", true)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "good" {
		t.Fatalf("picked %q, want good", got)
	}
	if asked := d.askedOf(); !equal(asked, []string{"frozen", "good"}) {
		t.Fatalf("data checks of %v, want frozen then good", asked)
	}
	if d.history.LoadURLTestHistory("frozen") != nil {
		t.Fatal("the frozen server kept its delay")
	}
	// The next round, within the time of the penalty: the frozen server is left alone.
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "good" {
		t.Fatalf("second round picked %q, want good", got)
	}
	if d.history.LoadURLTestHistory("frozen") != nil {
		t.Fatal("the frozen server was probed again within its penalty")
	}
	for _, tag := range d.askedOf() {
		if tag == "frozen" {
			t.Fatal("the frozen server was checked again within its penalty")
		}
	}
}

// When the penalty is over the server is probed again and, being the fastest, checked
// before the group would move to it: still frozen, the group stays where it is.
func TestDataCheckComesBackAfterThePenalty(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{
		"frozen": 10 * time.Millisecond, "good": 80 * time.Millisecond,
	}, []string{"frozen", "good"})
	d.dataPenalty = 150 * time.Millisecond
	d.freeze("frozen", true)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "good" {
		t.Fatalf("picked %q, want good", got)
	}
	d.askedOf()
	time.Sleep(200 * time.Millisecond)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "good" {
		t.Fatalf("after the penalty picked %q, want good (the other is still frozen)", got)
	}
	if asked := d.askedOf(); len(asked) == 0 || asked[0] != "frozen" {
		t.Fatalf("after the penalty checked %v, want the returned server first", asked)
	}
	// And once its path is clear it is taken.
	time.Sleep(200 * time.Millisecond)
	d.freeze("frozen", false)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "frozen" {
		t.Fatalf("with a clear path picked %q, want the fastest", got)
	}
}

// The server in use stops carrying data between rounds: it is checked twice (one failure
// may be a hiccup) and then left for the next best.
func TestDataCheckLeavesTheServerInUse(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{
		"best": 10 * time.Millisecond, "next": 80 * time.Millisecond,
	}, []string{"best", "next"})
	d.interval = 20 * time.Millisecond // so that the second round checks again
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "best" {
		t.Fatalf("picked %q, want best", got)
	}
	d.askedOf()
	time.Sleep(30 * time.Millisecond)
	d.freeze("best", true)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "next" {
		t.Fatalf("picked %q after the server in use froze, want next", got)
	}
	if asked := d.askedOf(); !equal(asked, []string{"best", "best", "next"}) {
		t.Fatalf("data checks of %v, want best twice and then next", asked)
	}
}

// One failed check of the server in use is not a reason to leave it.
func TestDataCheckForgivesOneFailure(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{
		"best": 10 * time.Millisecond, "next": 80 * time.Millisecond,
	}, []string{"best", "next"})
	d.interval = 20 * time.Millisecond
	d.round()
	d.askedOf()
	time.Sleep(30 * time.Millisecond)
	d.access.Lock()
	d.once["best"] = 1
	d.access.Unlock()
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "best" {
		t.Fatalf("picked %q after one failed check, want best kept", got)
	}
	if d.history.LoadURLTestHistory("best") == nil {
		t.Fatal("the server lost its delay for one failed check")
	}
}

// A server that passed a moment ago is not checked at every round.
func TestDataCheckIsNotRepeatedAtOnce(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{"only": 10 * time.Millisecond}, []string{"only"})
	d.round()
	d.round()
	if asked := d.askedOf(); !equal(asked, []string{"only"}) {
		t.Fatalf("data checks of %v, want one", asked)
	}
}

// Every server tried fails: the check itself is the likelier cause, so nobody is left out
// and the round picks by delay as it did before the check existed.
func TestDataCheckIsNotTrustedWhenAllFail(t *testing.T) {
	delays := map[string]time.Duration{}
	order := []string{}
	for i, tag := range []string{"a", "b", "c", "d", "e", "f"} {
		delays[tag] = time.Duration(10+60*i) * time.Millisecond
		order = append(order, tag)
	}
	d := newDataGroup(t, delays, order)
	for _, tag := range order {
		d.freeze(tag, true)
	}
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "a" {
		t.Fatalf("picked %q, want the fastest when the check cannot be trusted", got)
	}
	if asked := d.askedOf(); len(asked) != dataCheckAttempts {
		t.Fatalf("%d data checks, want %d", len(asked), dataCheckAttempts)
	}
	for _, tag := range order {
		if d.history.LoadURLTestHistory(tag) == nil {
			t.Fatalf("server %s lost its delay to a check that is not trusted", tag)
		}
	}
}

// A new network: what the old one did to a server is forgotten.
func TestDataCheckForgetsOnANewNetwork(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{
		"frozen": 10 * time.Millisecond, "good": 80 * time.Millisecond,
	}, []string{"frozen", "good"})
	d.freeze("frozen", true)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "good" {
		t.Fatalf("picked %q, want good", got)
	}
	d.freeze("frozen", false)
	d.forgetDataChecks()
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "frozen" {
		t.Fatalf("on the new network picked %q, want the fastest", got)
	}
}

// Without the check (a group made the old way) nothing of the above happens.
func TestDataCheckOffByDefaultInAGroup(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{"a": 10 * time.Millisecond, "b": 80 * time.Millisecond}, []string{"a", "b"})
	d.dataTest = nil
	d.freeze("a", true)
	d.round()
	if got := selectedTag(d.URLTestGroup); got != "a" {
		t.Fatalf("picked %q, want the fastest", got)
	}
}

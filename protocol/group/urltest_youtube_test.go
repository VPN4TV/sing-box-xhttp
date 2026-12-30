package group

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"
)

// youtubeGroup is a dataGroup of servers of which some do not open YouTube, and counts what was asked.
type youtubeGroup struct {
	*dataGroup
	lock   sync.Mutex
	closed map[string]bool
	once   map[string]int // fail that many times, then open
	takes  time.Duration  // before any answer
	asked  []string
}

func newYouTubeGroup(t *testing.T, delays map[string]time.Duration, order []string, closed ...string) *youtubeGroup {
	t.Helper()
	y := &youtubeGroup{dataGroup: newDataGroup(t, delays, order), closed: make(map[string]bool), once: make(map[string]int)}
	for _, tag := range closed {
		y.closed[tag] = true
	}
	y.youtubeTest = func(ctx context.Context, detour N.Dialer) error {
		tag := detour.(adapter.Outbound).Tag()
		time.Sleep(y.takes)
		y.lock.Lock()
		defer y.lock.Unlock()
		y.asked = append(y.asked, tag)
		if y.once[tag] > 0 {
			y.once[tag]--
			return errors.New("no answer this once")
		}
		if y.closed[tag] {
			return context.DeadlineExceeded
		}
		return nil
	}
	return y
}

// askedYouTube lists the servers YouTube was asked through since the last call, in the order of their names.
func (y *youtubeGroup) askedYouTube() []string {
	y.lock.Lock()
	defer y.lock.Unlock()
	asked := y.asked
	y.asked = nil
	sort.Strings(asked)
	return asked
}

func (y *youtubeGroup) close(tag string, closed bool) {
	y.lock.Lock()
	y.closed[tag] = closed
	y.lock.Unlock()
}

func (y *youtubeGroup) expect(t *testing.T, want string) {
	t.Helper()
	if got := selectedTag(y.URLTestGroup); got != want {
		t.Fatalf("picked %q, want %q", got, want)
	}
}

func (y *youtubeGroup) expectAsked(t *testing.T, want ...string) {
	t.Helper()
	if asked := y.askedYouTube(); !equal(asked, want) {
		t.Fatalf("YouTube asked through %v, want %v", asked, want)
	}
}

const ms = time.Millisecond

// The case of 2026-12-30: the two Russian servers of a key are the nearest. The group takes the best
// of those that open YouTube; the Russian ones keep their delay, stay in the list and are probed on.
func TestYouTubeTheNearestServerDoesNotOpenIt(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"ru1": 10 * ms, "ru2": 80 * ms, "nl": 160 * ms, "us": 300 * ms}, []string{"us", "ru1", "nl", "ru2"}, "ru1", "ru2")
	y.round()
	y.expect(t, "nl")
	y.expectAsked(t, "nl", "ru1", "ru2", "us")
	for _, tag := range []string{"ru1", "ru2"} {
		if y.history.LoadURLTestHistory(tag) == nil {
			t.Fatalf("%s lost its delay", tag)
		}
	}
	// What is known stands: the next round asks nobody and stays.
	y.round()
	y.expect(t, "nl")
	y.expectAsked(t)
}

// The screens hear that the group has moved: the checks end seconds after the last delay came, which is what they were told of.
func TestYouTubeTheMoveIsAnnounced(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"ru": 10 * ms, "nl": 150 * ms}, []string{"nl", "ru"}, "ru")
	y.takes = 200 * ms
	hook := observable.NewSubscriber[struct{}](16)
	notices, _ := hook.Subscription()
	y.history.AddUpdateHook(hook)
	var shown string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-notices:
				shown = selectedTag(y.URLTestGroup)
			case <-time.After(700 * ms):
				return
			}
		}
	}()
	y.round()
	<-done
	y.expect(t, "nl")
	if shown != "nl" {
		t.Fatalf("the last thing the screens were told is %q, the group is on nl", shown)
	}
}

// The best server opens it: one request, and none in the next round.
func TestYouTubeTheBestServerOpensIt(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"nl": 10 * ms, "ru": 120 * ms}, []string{"ru", "nl"}, "ru")
	y.round()
	y.expect(t, "nl")
	y.expectAsked(t, "nl")
	y.round()
	y.expectAsked(t)
}

// A key of Russian servers only, for somebody abroad: the delays alone decide, as before, and nobody is asked for a while.
func TestYouTubeNobodyOpensIt(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"ru1": 10 * ms, "ru2": 150 * ms}, []string{"ru2", "ru1"}, "ru1", "ru2")
	y.round()
	y.expect(t, "ru1")
	y.expectAsked(t, "ru1", "ru2")
	y.round()
	y.expect(t, "ru1")
	y.expectAsked(t)
	// The rest over, a server that opens it now is found.
	y.close("ru2", false)
	y.youtubeRestsTill = time.Now().Add(-time.Second)
	y.round()
	y.expect(t, "ru2")
}

// More servers than are asked at once: the next ones follow until one opens it.
func TestYouTubeGoesDownTheListUntilOneOpensIt(t *testing.T) {
	delays := map[string]time.Duration{"far": 700 * ms}
	order := []string{"far"}
	var closed []string
	for i := 0; i < urlTestConcurrency()+3; i++ {
		tag := "ru" + string(rune('a'+i))
		delays[tag] = time.Duration(10+i*10) * ms
		order = append(order, tag)
		closed = append(closed, tag)
	}
	y := newYouTubeGroup(t, delays, order, closed...)
	y.round()
	y.expect(t, "far")
	if asked := y.askedYouTube(); len(asked) != len(order) {
		t.Fatalf("asked %d times, want each of %d once", len(asked), len(order))
	}
}

// The server in use fails once: it is asked again and stays. It fails twice: the group leaves it.
func TestYouTubeForgivesTheServerInUseOneFailure(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"nl": 10 * ms, "us": 200 * ms}, []string{"nl", "us"})
	y.youtubeHoldFor = time.Nanosecond
	y.round()
	y.expect(t, "nl")
	y.askedYouTube()
	y.once["nl"] = 1
	y.round()
	y.expect(t, "nl")
	y.expectAsked(t, "nl", "nl")
	y.youtubeHoldFor = 0
	y.youtubeAnswers = map[string]youtubeAnswer{"nl": {at: time.Now().Add(-time.Hour), opens: true}}
	y.close("nl", true)
	y.round()
	y.expect(t, "us")
	y.expectAsked(t, "nl", "nl", "us")
}

// What was found about a server is looked at again after its time, and a new network forgets it all.
func TestYouTubeIsAskedAgainAfterAWhile(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"ru": 10 * ms, "nl": 150 * ms}, []string{"nl", "ru"}, "ru")
	y.round()
	y.expect(t, "nl")
	y.close("ru", false)
	y.round()
	y.expect(t, "nl")
	y.dataAccess.Lock()
	for tag, answer := range y.youtubeAnswers {
		answer.at = answer.at.Add(-youtubeHold)
		y.youtubeAnswers[tag] = answer
	}
	y.dataAccess.Unlock()
	y.round()
	y.expect(t, "ru")

	y.close("ru", true)
	y.forgetDataChecks()
	y.round()
	y.expect(t, "nl")
}

// A server that opens YouTube and carries no data is left out as before; the group does not fall back to the Russian one.
func TestYouTubeAndTheDataCheckTogether(t *testing.T) {
	y := newYouTubeGroup(t, map[string]time.Duration{"ru": 10 * ms, "frozen": 80 * ms, "nl": 160 * ms}, []string{"nl", "ru", "frozen"}, "ru")
	y.freeze("frozen", true)
	y.round()
	y.expect(t, "nl")
	if y.history.LoadURLTestHistory("frozen") != nil {
		t.Fatal("the frozen server kept its delay")
	}
	// Nobody else carries data: a Russian server is better than none.
	y.freeze("nl", true)
	y.dataAccess.Lock()
	y.dataPassed["nl"] = time.Now().Add(-time.Hour)
	y.dataAccess.Unlock()
	y.round()
	y.expect(t, "ru")
}

func TestYouTubeCheckOffByDefaultInAGroup(t *testing.T) {
	d := newDataGroup(t, map[string]time.Duration{"a": 10 * ms, "b": 100 * ms}, []string{"a", "b"})
	if d.youtubeTest != nil || d.withoutYouTube("a") {
		t.Fatal("the check is on in a group that was not told to")
	}
}

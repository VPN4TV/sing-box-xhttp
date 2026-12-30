package naive

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestFlowsFillOneConnectionAfterAnother(t *testing.T) {
	pool := newUDPPool("udp")
	flows := make(map[string][]*poolConnection)
	for i := range connectionsPerKind * flowsPerConnection {
		connection, opens, err := pool.enter(context.Background())
		if err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
		if first := i%flowsPerConnection == 0; first != opens {
			t.Fatalf("flow %d: opens %v", i, opens)
		}
		if opens {
			pool.opened(connection, nil)
		}
		flows[connection.name] = append(flows[connection.name], connection)
	}
	if len(flows) != connectionsPerKind || len(flows["udp-0"]) != flowsPerConnection || len(flows["udp-3"]) != flowsPerConnection {
		t.Fatalf("%d connections, %d flows in the first, %d in the last", len(flows), len(flows["udp-0"]), len(flows["udp-3"]))
	}
	if _, _, err := pool.enter(context.Background()); err == nil {
		t.Fatal("no end to the flows")
	}
	pool.leave(flows["udp-1"][0], false)
	if connection, opens, err := pool.enter(context.Background()); err != nil || connection.name != "udp-1" || opens {
		t.Fatalf("%v, %v, %v, want the connection a flow has left, open", connection, opens, err)
	}
}

type entered struct {
	opens bool
	err   error
}

// behind lets that many flows in after the one that opens the connection, and returns when all of them wait.
func behind(pool *connectionPool, first *poolConnection, others int) <-chan entered {
	pool.access.Lock()
	all := first.flows + others
	pool.access.Unlock()
	results := make(chan entered, others)
	for range others {
		go func() {
			_, opens, err := pool.enter(context.Background())
			results <- entered{opens, err}
		}()
	}
	for {
		pool.access.Lock()
		flows := first.flows
		pool.access.Unlock()
		if flows == all {
			return results
		}
		time.Sleep(time.Millisecond)
	}
}

func nobody(t *testing.T, results <-chan entered, within time.Duration) {
	t.Helper()
	select {
	case early := <-results:
		t.Fatalf("a flow did not wait for the connection: opens %v, %v", early.opens, early.err)
	case <-time.After(within):
	}
}

func next(t *testing.T, results <-chan entered) entered {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("a flow still waits")
		return entered{}
	}
}

func allIn(t *testing.T, results <-chan entered, flows int) {
	t.Helper()
	for range flows {
		if result := next(t, results); result.err != nil || result.opens {
			t.Fatalf("opens %v, %v, want a place in the open connection", result.opens, result.err)
		}
	}
}

// A burst of flows opens one connection: the first flow, and the others wait until it is there.
func TestABurstOpensOneConnection(t *testing.T) {
	pool := newUDPPool("udp")
	first, opens, err := pool.enter(context.Background())
	if err != nil || !opens {
		t.Fatal(opens, err)
	}
	results := behind(pool, first, 100)
	nobody(t, results, 100*time.Millisecond)
	pool.opened(first, nil)
	allIn(t, results, 100)
}

// An app closes the flow that opens the connection before it is there: another flow opens it, and nobody else notices.
func TestTheNextFlowOpensWhatTheFirstGaveUp(t *testing.T) {
	for _, closed := range []error{net.ErrClosed, context.Canceled} {
		pool := newTCPPool()
		first, _, _ := pool.enter(context.Background())
		results := behind(pool, first, 100)
		pool.leave(first, false)
		// More often than a connection may fail.
		for left := 100; left > 90; left-- {
			pool.opened(first, closed)
			if result := next(t, results); result.err != nil || !result.opens {
				t.Fatalf("opens %v, %v, want the flow that opens the connection now", result.opens, result.err)
			}
			nobody(t, results, 5*time.Millisecond)
		}
		pool.opened(first, nil)
		allIn(t, results, 90)
		if first.flows != 100 || !first.open || first.openers != 0 {
			t.Fatalf("%d flows, open %v, %d on their way", first.flows, first.open, first.openers)
		}
	}
}

// The connection does not come and does not fail: one more flow tries after a while, and one more, not all of them at once.
func TestAStuckConnectionDoesNotHoldTheOthers(t *testing.T) {
	pool := newTCPPool()
	pool.patience = 100 * time.Millisecond
	first, _, _ := pool.enter(context.Background())
	results := behind(pool, first, 100)
	for try := range 2 {
		started := time.Now()
		if result := next(t, results); result.err != nil || !result.opens {
			t.Fatalf("try %d: opens %v, %v", try, result.opens, result.err)
		}
		if took := time.Since(started); took < 50*time.Millisecond || took > time.Second {
			t.Fatalf("try %d after %v, want %v", try, took, pool.patience)
		}
	}
	nobody(t, results, 50*time.Millisecond)
	pool.opened(first, nil)
	allIn(t, results, 98)
	// The two that are stuck end badly later: the connection is there all the same.
	pool.opened(first, errors.New("timed out"))
	pool.opened(first, errors.New("timed out"))
	if _, opens, err := pool.enter(context.Background()); opens || err != nil {
		t.Fatalf("opens %v, %v, want a place in the open connection", opens, err)
	}
}

// The server cannot be reached: a few flows try one after another, then all who wait hear of it; the next flow tries again.
func TestAServerOutOfReachFailsAll(t *testing.T) {
	pool := newUDPPool("udp")
	first, _, _ := pool.enter(context.Background())
	results := behind(pool, first, 100)
	refused := errors.New("refused")
	for range failuresInARow - 1 {
		pool.opened(first, refused)
		if result := next(t, results); result.err != nil || !result.opens {
			t.Fatalf("opens %v, %v, want another try", result.opens, result.err)
		}
	}
	pool.opened(first, refused)
	for range 100 - (failuresInARow - 1) {
		if result := next(t, results); result.err != refused { //nolint:errorlint
			t.Fatalf("opens %v, %v, want %v", result.opens, result.err, refused)
		}
	}
	// Those that tried are still in it, they leave when their apps do.
	if first.flows != failuresInARow || first.openers != 0 {
		t.Fatalf("%d flows, %d on their way", first.flows, first.openers)
	}
	if _, opens, err := pool.enter(context.Background()); err != nil || !opens {
		t.Fatalf("opens %v, %v, want a new try", opens, err)
	}
}

// A connection that broke, or that nobody uses, is opened anew by one flow.
func TestAConnectionThatMayBeGoneIsOpenedAnew(t *testing.T) {
	pool := newUDPPool("udp")
	connection, _, _ := pool.enter(context.Background())
	pool.opened(connection, nil)
	_, _, _ = pool.enter(context.Background())
	pool.leave(connection, true)
	if _, opens, _ := pool.enter(context.Background()); !opens {
		t.Fatal("a flow broke off and the connection still counts as open")
	}
	pool.opened(connection, nil)
	pool.leave(connection, false)
	if _, opens, _ := pool.enter(context.Background()); opens {
		t.Fatal("a flow ended as it should and the connection is opened anew")
	}
	for connection.flows > 0 {
		pool.leave(connection, false)
	}
	if _, opens, _ := pool.enter(context.Background()); !opens {
		t.Fatal("nobody was there and the connection still counts as open")
	}
}

func TestAFlowGivenUpDoesNotWait(t *testing.T) {
	pool := newUDPPool("udp")
	connection, _, _ := pool.enter(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := pool.enter(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if connection.flows != 1 {
		t.Fatalf("%d flows, want the one that opens", connection.flows)
	}
}

// TCP is not turned away: beyond the last connection it goes where it is least crowded.
func TestTCPIsNeverTurnedAway(t *testing.T) {
	pool := newTCPPool()
	names := make(map[string]int)
	var last *poolConnection
	for i := range connectionsPerKind*flowsPerConnection + 100 {
		connection, opens, err := pool.enter(context.Background())
		if err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
		if opens {
			pool.opened(connection, nil)
		}
		names[connection.name]++
		last = connection
	}
	if names[""] != flowsPerConnection+25 || names["tcp-3"] != flowsPerConnection+25 {
		t.Fatalf("not spread evenly: %v", names)
	}
	pool.leave(last, false)
	if connection, _, err := pool.enter(context.Background()); err != nil || connection != last {
		t.Fatalf("%v, %v, want the least crowded", connection, err)
	}
}

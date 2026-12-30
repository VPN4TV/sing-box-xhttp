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
		connection, opening, err := pool.enter(context.Background())
		if err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
		if first := i%flowsPerConnection == 0; first != (opening != nil) {
			t.Fatalf("flow %d: opens %v", i, opening != nil)
		}
		if opening != nil {
			pool.opened(connection, opening, nil)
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
	if connection, opening, err := pool.enter(context.Background()); err != nil || connection.name != "udp-1" || opening != nil {
		t.Fatalf("%v, %v, %v, want the connection a flow has left, open", connection, opening, err)
	}
}

// A burst of flows opens one connection: the first flow, and the others wait for its answer.
func TestABurstOpensOneConnection(t *testing.T) {
	for _, fails := range []bool{false, true} {
		pool := newUDPPool("udp")
		first, opening, err := pool.enter(context.Background())
		if err != nil || opening == nil {
			t.Fatal(opening, err)
		}
		const others = 100
		results := make(chan error, others)
		for range others {
			go func() {
				connection, opening, err := pool.enter(context.Background())
				if err == nil && (connection != first || opening != nil) {
					err = errors.New("it opens a connection of its own")
				}
				results <- err
			}()
		}
		select {
		case err := <-results:
			t.Fatalf("a flow did not wait for the connection: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		var answer error
		if fails {
			answer = errors.New("no answer")
		}
		pool.opened(first, opening, answer)
		for range others {
			select {
			case err := <-results:
				if err != answer { //nolint:errorlint
					t.Fatalf("%v, want %v", err, answer)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a flow still waits")
			}
		}
		if fails {
			// Nobody of them is left in it, and the next flow tries again.
			if first.flows != 1 {
				t.Fatalf("%d flows in a connection that did not open", first.flows)
			}
			if _, opening, err := pool.enter(context.Background()); err != nil || opening == nil {
				t.Fatalf("%v, %v, want a new try", opening, err)
			}
		}
	}
}

// An app closes the flow that opens the connection before it is there: another flow opens it, and nobody else notices.
func TestTheNextFlowOpensWhatTheFirstGaveUp(t *testing.T) {
	for _, closed := range []error{net.ErrClosed, context.Canceled} {
		pool := newTCPPool()
		first, mine, _ := pool.enter(context.Background())
		type entered struct {
			opens *opening
			err   error
		}
		const others = 100
		results := make(chan entered, others)
		for range others {
			go func() {
				_, opens, err := pool.enter(context.Background())
				results <- entered{opens, err}
			}()
		}
		for {
			pool.access.Lock()
			waiting := first.flows
			pool.access.Unlock()
			if waiting == others+1 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		pool.leave(first, false)
		pool.opened(first, mine, closed)
		next := <-results
		if next.err != nil || next.opens == nil {
			t.Fatalf("%v, %v, want the flow that opens the connection now", next.opens, next.err)
		}
		select {
		case early := <-results:
			t.Fatalf("a second flow came through before the connection is there: %v, %v", early.opens, early.err)
		case <-time.After(100 * time.Millisecond):
		}
		pool.opened(first, next.opens, nil)
		for range others - 1 {
			if result := <-results; result.err != nil || result.opens != nil {
				t.Fatalf("%v, %v, want a place in the connection", result.opens, result.err)
			}
		}
		if first.flows != others || !first.open {
			t.Fatalf("%d flows, open %v", first.flows, first.open)
		}
	}
}

// A connection that broke, or that nobody uses, is opened anew by one flow.
func TestAConnectionThatMayBeGoneIsOpenedAnew(t *testing.T) {
	pool := newUDPPool("udp")
	connection, opening, _ := pool.enter(context.Background())
	pool.opened(connection, opening, nil)
	_, _, _ = pool.enter(context.Background())
	pool.leave(connection, true)
	if _, opening, _ := pool.enter(context.Background()); opening == nil {
		t.Fatal("a flow broke off and the connection still counts as open")
	} else {
		pool.opened(connection, opening, nil)
	}
	pool.leave(connection, false)
	if _, opening, _ := pool.enter(context.Background()); opening != nil {
		t.Fatal("a flow ended as it should and the connection is opened anew")
	}
	for connection.flows > 0 {
		pool.leave(connection, false)
	}
	if _, opening, _ := pool.enter(context.Background()); opening == nil {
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
		connection, opening, err := pool.enter(context.Background())
		if err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
		if opening != nil {
			pool.opened(connection, opening, nil)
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

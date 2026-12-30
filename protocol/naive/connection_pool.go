package naive

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// flowsPerConnection: a server written in Go (Caddy) takes 250 streams in one HTTP/2 connection, and Cronet keeps what comes
	// after them waiting until a stream ends: with 250 flows of UDP in the common connection no page opened any more.
	flowsPerConnection = 200
	// connectionsPerKind: beyond them UDP is refused, and TCP goes where it is least crowded.
	connectionsPerKind = 4
	// openingPatience: a connection that takes longer may be stuck for good, as when the first packets of its TLS are swallowed on
	// the way, while the next one goes through. So one more flow tries, and another after as long again.
	openingPatience = time.Second
	// failuresInARow: after so many tries that ended with an error the others give up too.
	failuresInARow = 3
	openingTimeout = 10 * time.Second
)

// VPN4TV: the connections a naive client has to its server, of one kind: TCP, QUIC, or the rest of UDP. Each kind is apart from
// the others, or a call waits for what a download has put before it: 642 ms instead of 64 on a line of 50 Mbit/s with one percent
// of loss (2026-12-30). A connection is opened when the first flow needs it.
//
// One flow opens a connection and the others wait until it is there. Cronet opens a connection for every stream until one is
// ready, and every opening holds its network thread for a trip to the server, so nothing else moves: 50 flows at once, as when
// a TV with its apps comes to a VPN just switched on, had their first answer after 3.2 s with the server 60 ms away, and 100 had
// none after 6 s. Now 200 have theirs within 0.35 s.
type connectionPool struct {
	access      sync.Mutex
	connections [connectionsPerKind]poolConnection
	turnsAway   bool
	patience    time.Duration
}

type poolConnection struct {
	name    string
	flows   int
	open    bool          // a flow of it has had its connection, and some flow has been there since
	openers int           // flows on their way to open it
	tried   time.Time     // when the last of them set off
	news    chan struct{} // closed when one of them is through or has failed
	failed  int           // how many have failed so far
	err     error         // what the last of these got
}

// newTCPPool: the first connection is the one a naive client without pools uses. TCP is never turned away.
func newTCPPool() *connectionPool {
	p := newConnectionPool("tcp")
	p.connections[0].name = ""
	return p
}

func newUDPPool(kind string) *connectionPool {
	p := newConnectionPool(kind)
	p.turnsAway = true
	return p
}

func newConnectionPool(kind string) *connectionPool {
	p := &connectionPool{patience: openingPatience}
	for i := range p.connections {
		p.connections[i].name = kind + "-" + strconv.Itoa(i)
		p.connections[i].news = make(chan struct{})
	}
	return p
}

// enter finds the connection for one more flow. When it says that the flow is one that opens the connection, opened has to be told
// how that went.
func (p *connectionPool) enter(ctx context.Context) (connection *poolConnection, opens bool, err error) {
	p.access.Lock()
	defer p.access.Unlock()
	connection = p.roomLocked()
	if connection == nil {
		return nil, false, E.New("too many UDP flows at once: ", connectionsPerKind*flowsPerConnection)
	}
	connection.flows++
	failed := connection.failed
	for deadline := time.Now().Add(openingTimeout); !connection.open; {
		patience := p.patience - time.Since(connection.tried)
		if connection.openers == 0 || patience <= 0 {
			connection.openers++
			connection.tried = time.Now()
			return connection, true, nil
		}
		news := connection.news
		p.access.Unlock()
		err = waitFor(ctx, news, min(patience, time.Until(deadline)))
		p.access.Lock()
		if err == nil && !connection.open {
			if connection.failed-failed >= failuresInARow {
				err = connection.err
			} else if time.Now().After(deadline) {
				err = E.New("no connection to the server after ", openingTimeout)
			}
		}
		if err != nil {
			connection.leave(false)
			return nil, false, err
		}
	}
	return connection, false, nil
}

func waitFor(ctx context.Context, news <-chan struct{}, atMost time.Duration) error {
	timer := time.NewTimer(atMost)
	defer timer.Stop()
	select {
	case <-news:
		return nil
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *connectionPool) roomLocked() *poolConnection {
	least := &p.connections[0]
	for i := range p.connections {
		connection := &p.connections[i]
		if connection.flows < flowsPerConnection {
			return connection
		}
		if connection.flows < least.flows {
			least = connection
		}
	}
	if p.turnsAway {
		return nil
	}
	return least
}

// opened is called once by each flow that opens a connection. When it has failed another one tries. That an app has closed the flow
// before there was a connection says nothing of the server and does not count.
func (p *connectionPool) opened(connection *poolConnection, err error) {
	p.access.Lock()
	defer p.access.Unlock()
	connection.openers--
	if err == nil {
		connection.open = connection.flows > 0
	} else if !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
		connection.failed++
		connection.err = err
	}
	close(connection.news)
	connection.news = make(chan struct{})
}

// leave gives a flow's room back.
func (p *connectionPool) leave(connection *poolConnection, broken bool) {
	p.access.Lock()
	defer p.access.Unlock()
	connection.leave(broken)
}

// leave: a connection nobody uses may be closed by the server, and one in which a flow broke off may be gone: the next flow opens it
// anew. When it is still there that costs nothing, the flow has it at once.
func (c *poolConnection) leave(broken bool) {
	c.flows--
	if broken || c.flows == 0 {
		c.open = false
	}
}

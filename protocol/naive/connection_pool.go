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
	openingTimeout     = 10 * time.Second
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
}

type poolConnection struct {
	name    string
	flows   int
	open    bool     // a flow of it has had its connection, and some flow has been there since
	opening *opening // the flow that opens it is on its way
}

type opening struct {
	done chan struct{}
	err  error
}

// newTCPPool: the first connection is the one a naive client without pools uses. TCP is never turned away.
func newTCPPool() *connectionPool {
	p := &connectionPool{}
	for i := 1; i < len(p.connections); i++ {
		p.connections[i].name = "tcp-" + strconv.Itoa(i)
	}
	return p
}

func newUDPPool(kind string) *connectionPool {
	p := &connectionPool{turnsAway: true}
	for i := range p.connections {
		p.connections[i].name = kind + "-" + strconv.Itoa(i)
	}
	return p
}

// enter finds the connection for one more flow. When it returns an opening the flow is the one that opens the connection, and
// has to tell opened how that went.
func (p *connectionPool) enter(ctx context.Context) (*poolConnection, *opening, error) {
	for {
		p.access.Lock()
		connection := p.roomLocked()
		if connection == nil {
			p.access.Unlock()
			return nil, nil, E.New("too many UDP flows at once: ", connectionsPerKind*flowsPerConnection)
		}
		connection.flows++
		if connection.open {
			p.access.Unlock()
			return connection, nil, nil
		}
		others := connection.opening
		if others == nil {
			mine := &opening{done: make(chan struct{})}
			connection.opening = mine
			p.access.Unlock()
			return connection, mine, nil
		}
		p.access.Unlock()
		select {
		case <-others.done:
			if others.err == nil {
				return connection, nil, nil
			}
			p.leave(connection, false)
			if !others.givenUp() {
				return nil, nil, others.err
			}
		case <-ctx.Done():
			p.leave(connection, false)
			return nil, nil, ctx.Err()
		}
	}
}

// givenUp: the app closed the flow that was opening the connection. That says nothing of the server, so one of those who wait
// opens it instead.
func (o *opening) givenUp() bool {
	return errors.Is(o.err, net.ErrClosed) || errors.Is(o.err, context.Canceled)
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

func (p *connectionPool) opened(connection *poolConnection, mine *opening, err error) {
	p.access.Lock()
	mine.err = err
	connection.opening = nil
	connection.open = err == nil && connection.flows > 0
	p.access.Unlock()
	close(mine.done)
}

// leave gives a flow's room back. A connection nobody uses may be closed by the server, and one in which a flow broke off may be
// gone: the next flow opens it anew. When it is still there that costs nothing, the flow has it at once.
func (p *connectionPool) leave(connection *poolConnection, broken bool) {
	p.access.Lock()
	connection.flows--
	if broken || connection.flows == 0 {
		connection.open = false
	}
	p.access.Unlock()
}

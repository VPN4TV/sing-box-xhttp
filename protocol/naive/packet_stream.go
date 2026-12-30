package naive

import (
	"bufio"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// packetStreamRead: what one read asks for. Two HTTP/2 frames of data, some 27 packets of QUIC.
	packetStreamRead = 32 * 1024
	// packetStreamPending: packets that wait for the write before them. When there is no more room the sender waits,
	// as it did for every packet before.
	packetStreamPending = 32 * 1024
	// packetStreamIdle: a flow silent for this long is closed, and an app that speaks again gets a new one. The core itself
	// ends what it knows sooner (DNS, STUN and NTP after 10 s, QUIC after 30) and keeps the rest for five minutes, each a
	// stream the server has to hold.
	packetStreamIdle = 2 * time.Minute

	// A server written in Go (Caddy) takes 250 streams in one HTTP/2 connection. What comes after them waits for a stream to
	// end, and in the connection of TCP that stopped the pages as well (vpn4tv-7f's stand, 2026-12-30).
	udpFlowsPerConnection = 200
	udpConnections        = 4
)

// VPN4TV: the connections to the server one kind of UDP has, apart from the one TCP uses. In a common connection a call waited
// for what a download had put before it: 391 ms instead of 65 at one percent of loss. For the same reason calls and games
// are apart from QUIC, which is a download itself. A connection is opened when the first flow needs it.
type udpPool struct {
	kind   string
	access sync.Mutex
	flows  [udpConnections]int
}

// take finds a connection with room for one more flow and names it; release gives the room back.
func (p *udpPool) take() (connection string, release func(), err error) {
	p.access.Lock()
	defer p.access.Unlock()
	for i := range p.flows {
		if p.flows[i] >= udpFlowsPerConnection {
			continue
		}
		p.flows[i]++
		var once sync.Once
		return p.kind + "-" + strconv.Itoa(i), func() {
			once.Do(func() {
				p.access.Lock()
				p.flows[i]--
				p.access.Unlock()
			})
		}, nil
	}
	return "", nil, E.New("too many UDP flows at once: ", udpConnections*udpFlowsPerConnection)
}

// VPN4TV: the connection under UDP over TCP. Every read and every write of a naive connection is a trip to Chromium's
// network thread and back, and UDP over TCP took five reads for one packet (family, address, port, length, data) and a write
// for each: about 0.8 ms a packet on a server's processor, 1200 packets a second whatever their size, 12 Mbit/s of QUIC
// where TCP through the same server gave 74 (vpn4tv-7f's stand, 2026-12-30).
//
// packetStream reads ahead as much as has come, and puts the packets that arrive while a write is under way into the
// next one. A packet alone goes at once: nothing waits for company.
type packetStream struct {
	net.Conn
	reader *bufio.Reader

	access  sync.Mutex
	room    sync.Cond
	pending []byte
	spare   []byte
	writing bool
	err     error

	onClose func()
	idle    time.Duration
	active  atomic.Int64 // when a packet last went either way, UnixNano
	timer   *time.Timer
}

func newPacketStream(conn net.Conn, idle time.Duration, onClose func()) *packetStream {
	s := &packetStream{Conn: conn, idle: idle, onClose: onClose}
	s.room.L = &s.access
	s.active.Store(time.Now().UnixNano())
	s.access.Lock()
	s.timer = time.AfterFunc(idle, s.closeIfIdle)
	s.access.Unlock()
	return s
}

func (s *packetStream) closeIfIdle() {
	left := s.idle - time.Since(time.Unix(0, s.active.Load()))
	if left <= 0 {
		s.Close()
		return
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.err == nil {
		s.timer.Reset(left)
	}
}

// Read is called by one goroutine at a time, as the packets are taken apart.
func (s *packetStream) Read(p []byte) (int, error) {
	if s.reader == nil {
		// Not before the first read: a flow that is never answered needs none.
		s.reader = bufio.NewReaderSize(s.Conn, packetStreamRead)
	}
	n, err := s.reader.Read(p)
	if n > 0 {
		s.active.Store(time.Now().UnixNano())
	}
	return n, err
}

// Write takes a whole packet and returns before it is sent; a failure to send comes with a later write or read.
func (s *packetStream) Write(p []byte) (int, error) {
	s.access.Lock()
	defer s.access.Unlock()
	for s.err == nil && len(s.pending) > 0 && len(s.pending)+len(p) > packetStreamPending {
		s.room.Wait()
	}
	if s.err != nil {
		return 0, s.err
	}
	s.active.Store(time.Now().UnixNano())
	s.pending = append(s.pending, p...)
	if !s.writing {
		s.writing = true
		go s.send()
	}
	return len(p), nil
}

// send writes what is pending until nothing is, so an idle flow keeps no goroutine.
func (s *packetStream) send() {
	s.access.Lock()
	defer s.access.Unlock()
	for len(s.pending) > 0 && s.err == nil {
		packets := s.pending
		s.pending = s.spare[:0]
		s.access.Unlock()
		_, err := s.Conn.Write(packets)
		s.access.Lock()
		s.spare = packets
		if err != nil && s.err == nil {
			s.err = err
		}
		s.room.Broadcast()
	}
	s.writing = false
}

func (s *packetStream) Close() error {
	s.access.Lock()
	if s.err == nil {
		s.err = net.ErrClosed
	}
	s.pending = nil
	s.timer.Stop()
	s.room.Broadcast()
	onClose := s.onClose
	s.onClose = nil
	s.access.Unlock()
	if onClose != nil {
		onClose()
	}
	return s.Conn.Close()
}

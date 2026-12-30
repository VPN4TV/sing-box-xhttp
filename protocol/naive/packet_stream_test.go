package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

// tripConn is a connection whose every read and write costs a trip to another thread, as Cronet's do.
type tripConn struct {
	net.Conn
	trip          time.Duration
	reads, writes atomic.Int64
	fail          atomic.Bool
}

func (c *tripConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	time.Sleep(c.trip)
	return c.Conn.Read(p)
}

func (c *tripConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	time.Sleep(c.trip)
	if c.fail.Load() {
		return 0, errors.New("the stream is gone")
	}
	return c.Conn.Write(p)
}

type tripDialer struct{ conn net.Conn }

func (d tripDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return newPacketStream(d.conn, time.Minute, nil), nil
}

func (d tripDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not here")
}

// tcpPair is a connection with buffers of its own: net.Pipe has none and would hide what is put together.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// Packets of UDP over TCP there and back through a connection with dear trips: all of them, whole and in order, for a fraction of the trips.
func TestPacketsShareTheTripsOfTheStream(t *testing.T) {
	const packets = 2000
	near, far := tcpPair(t)
	trips := &tripConn{Conn: near, trip: 500 * time.Microsecond}
	client := uot.Client{Dialer: tripDialer{trips}, Version: uot.Version}
	conn, err := client.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("192.0.2.1", 443))
	if err != nil {
		t.Fatal(err)
	}
	go func() { // the server's end: sends back what comes
		request, err := uot.ReadRequest(far)
		if err != nil {
			return
		}
		server := uot.NewConn(far, *request)
		for {
			packet := buf.NewPacket()
			destination, err := server.ReadPacket(packet)
			if err != nil || server.WritePacket(packet, destination) != nil {
				return
			}
		}
	}()
	packetConn := conn.(*uot.Conn)
	destination := M.ParseSocksaddrHostPort("192.0.2.1", 443)
	body := bytes.Repeat([]byte{7}, 1200)
	var sending sync.WaitGroup
	sending.Add(1)
	started := time.Now()
	go func() {
		defer sending.Done()
		for i := range packets {
			packet := buf.NewSize(2048)
			packet.Resize(64, 0)
			_, _ = packet.Write(binary.BigEndian.AppendUint32(nil, uint32(i)))
			_, _ = packet.Write(body[:100+i%1100])
			if err := packetConn.WritePacket(packet, destination); err != nil {
				t.Errorf("packet %d: %v", i, err)
				return
			}
		}
	}()
	_ = packetConn.SetReadDeadline(time.Now().Add(20 * time.Second))
	for i := range packets {
		packet := buf.NewPacket()
		from, err := packetConn.ReadPacket(packet)
		if err != nil {
			t.Fatalf("packet %d did not come back: %v", i, err)
		}
		if from != destination || packet.Len() != 4+100+i%1100 || binary.BigEndian.Uint32(packet.Bytes()) != uint32(i) || !bytes.Equal(packet.From(4), body[:100+i%1100]) {
			t.Fatalf("packet %d came back changed: %d bytes from %s", i, packet.Len(), from)
		}
		packet.Release()
	}
	sending.Wait()
	t.Logf("%d packets in %v: %d reads, %d writes", packets, time.Since(started).Round(time.Millisecond), trips.reads.Load(), trips.writes.Load())
	if reads := trips.reads.Load(); reads > packets/4 {
		t.Errorf("%d reads for %d packets", reads, packets)
	}
	if writes := trips.writes.Load(); writes > packets/4 {
		t.Errorf("%d writes for %d packets", writes, packets)
	}
}

// A packet alone waits for nobody.
func TestAPacketAloneGoesAtOnce(t *testing.T) {
	near, far := tcpPair(t)
	stream := newPacketStream(near, time.Minute, nil)
	for range 5 {
		started := time.Now()
		if _, err := stream.Write([]byte("alone")); err != nil {
			t.Fatal(err)
		}
		_ = far.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(far, make([]byte, 5)); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(started); took > 100*time.Millisecond {
			t.Fatalf("it took %v", took)
		}
	}
}

func TestAFailedWriteIsToldLater(t *testing.T) {
	near, _ := tcpPair(t)
	trips := &tripConn{Conn: near}
	trips.fail.Store(true)
	stream := newPacketStream(trips, time.Minute, nil)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if _, err := stream.Write([]byte("x")); err != nil {
			return
		}
	}
	t.Fatal("the stream is gone and nobody was told")
}

// blockedConn takes no data, as a stream whose server reads nothing.
type blockedConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *blockedConn) Write([]byte) (int, error) { <-c.closed; return 0, net.ErrClosed }
func (c *blockedConn) Close() error              { c.once.Do(func() { close(c.closed) }); return nil }

// What waits has a limit, and a sender that waits for room is let go when the flow is closed.
func TestASenderWithoutRoomWaitsAndIsLetGo(t *testing.T) {
	stream := newPacketStream(&blockedConn{closed: make(chan struct{})}, time.Minute, nil)
	var taken atomic.Int64
	done := make(chan error, 1)
	go func() {
		packet := make([]byte, 1200)
		for {
			if _, err := stream.Write(packet); err != nil {
				done <- err
				return
			}
			taken.Add(1)
		}
	}()
	time.Sleep(200 * time.Millisecond)
	if n := taken.Load() * 1200; n > 2*packetStreamPending {
		t.Fatalf("%d bytes wait for a stream that takes none", n)
	}
	stream.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sender still waits after the flow is closed")
	}
}

// A silent flow is closed and gives its place back; one that is spoken on, either way, lives on.
func TestASilentFlowIsClosed(t *testing.T) {
	near, far := tcpPair(t)
	var closed atomic.Int64
	stream := newPacketStream(near, 300*time.Millisecond, func() { closed.Add(1) })
	for range 8 {
		time.Sleep(100 * time.Millisecond)
		if _, err := stream.Write([]byte("here")); err != nil {
			t.Fatalf("closed while in use: %v", err)
		}
	}
	for range 8 {
		time.Sleep(100 * time.Millisecond)
		_, _ = far.Write([]byte("and here"))
		if _, err := stream.Read(make([]byte, 8)); err != nil {
			t.Fatalf("closed while being answered: %v", err)
		}
	}
	started := time.Now()
	if _, err := stream.Read(make([]byte, 8)); err == nil {
		t.Fatal("something was read of nothing")
	}
	if took := time.Since(started); took < 200*time.Millisecond || took > 3*time.Second {
		t.Fatalf("closed after %v of silence", took)
	}
	if _, err := stream.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a write into a closed flow: %v", err)
	}
	stream.Close()
	if n := closed.Load(); n != 1 {
		t.Fatalf("its place was given back %d times", n)
	}
}

func TestFlowsFillOneConnectionAfterAnother(t *testing.T) {
	pool := &udpPool{kind: "udp"}
	releases := make(map[string][]func())
	for i := range udpConnections * udpFlowsPerConnection {
		connection, release, err := pool.take()
		if err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
		releases[connection] = append(releases[connection], release)
	}
	if len(releases) != udpConnections || len(releases["udp-0"]) != udpFlowsPerConnection || len(releases["udp-3"]) != udpFlowsPerConnection {
		t.Fatalf("%d connections, %d flows in the first, %d in the last", len(releases), len(releases["udp-0"]), len(releases["udp-3"]))
	}
	if _, _, err := pool.take(); err == nil {
		t.Fatal("no end to the flows")
	}
	releases["udp-1"][0]()
	releases["udp-1"][0]() // twice is once
	if connection, _, err := pool.take(); err != nil || connection != "udp-1" {
		t.Fatalf("%q, %v, want the connection a flow has left", connection, err)
	}
	if _, _, err := pool.take(); err == nil {
		t.Fatal("one place was given back twice")
	}
}

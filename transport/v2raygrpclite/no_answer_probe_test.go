//go:build vpn4tv_probe

package v2raygrpclite

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type plainDialer struct{}

func (plainDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, destination.String())
}

func (plainDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

var _ N.Dialer = plainDialer{}

// A server that takes the connection and then says nothing, as a path that
// drops the data after the handshake looks from the client.
func silentServer(t *testing.T) M.Socksaddr {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	return M.SocksaddrFromNet(listener.Addr())
}

// The stage of the last report lands in lastStage.
var lastStage atomic.Int32

func withShortWait(t *testing.T) *atomic.Int32 {
	reports := new(atomic.Int32)
	savedAfter, savedReport := noAnswerAfter, reportNoAnswer
	noAnswerAfter = 150 * time.Millisecond
	lastStage.Store(-1)
	reportNoAnswer = func(_ context.Context, _ M.Socksaddr, _ time.Duration, stage int32) {
		lastStage.Store(stage)
		reports.Add(1)
	}
	t.Cleanup(func() { noAnswerAfter, reportNoAnswer = savedAfter, savedReport })
	return reports
}

// A dialer whose connection never comes: the TCP or TLS handshake that hangs.
type hangingDialer struct{}

func (hangingDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestSilentServerIsReportedOncePerStream(t *testing.T) {
	reports := withShortWait(t)
	server := silentServer(t)
	client := NewClient(context.Background(), plainDialer{}, server, option.V2RayGRPCOptions{ServiceName: "svc"}, nil)
	t.Cleanup(func() { client.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(600 * time.Millisecond)
	if got := reports.Load(); got != 1 {
		t.Fatalf("reports of a silent server: %d, want 1", got)
	}
	// The connection was made and the request written: the server is the one that is silent.
	if got := lastStage.Load(); got != stageAsked {
		t.Fatalf("stage of a silent server: %d, want %d (asked)", got, stageAsked)
	}
}

func TestHangingHandshakeIsReportedAsStillConnecting(t *testing.T) {
	reports := withShortWait(t)
	client := NewClient(context.Background(), hangingDialer{}, M.ParseSocksaddrHostPort("192.0.2.1", 8444), option.V2RayGRPCOptions{ServiceName: "svc"}, nil)
	t.Cleanup(func() { client.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(500 * time.Millisecond)
	if got := reports.Load(); got != 1 {
		t.Fatalf("reports of a hanging handshake: %d, want 1", got)
	}
	if got := lastStage.Load(); got != stageConnecting {
		t.Fatalf("stage of a hanging handshake: %d, want %d (connecting)", got, stageConnecting)
	}
	cancel()
}

func TestStreamGivenUpBeforeTheWaitIsNotReported(t *testing.T) {
	reports := withShortWait(t)
	server := silentServer(t)
	client := NewClient(context.Background(), plainDialer{}, server, option.V2RayGRPCOptions{ServiceName: "svc"}, nil)
	t.Cleanup(func() { client.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	time.Sleep(500 * time.Millisecond)
	if got := reports.Load(); got != 0 {
		t.Fatalf("reports after the stream was given up: %d, want 0", got)
	}
}

func TestAnswerEndsTheWait(t *testing.T) {
	reports := withShortWait(t)
	_, answered := watchAnswer(context.Background(), M.ParseSocksaddrHostPort("192.0.2.1", 8444))
	answered()
	time.Sleep(400 * time.Millisecond)
	if got := reports.Load(); got != 0 {
		t.Fatalf("reports after an answer: %d, want 0", got)
	}
}

package urltest

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// bodyDialer answers a GET with a body of size bytes, of which it sends only the first
// sent and then keeps the connection silent (a path that freezes) or closes it.
type bodyDialer struct {
	size, sent int
	closeAfter bool
	ranged     chan string
}

func (d *bodyDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		request, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		if d.ranged != nil {
			d.ranged <- request.Header.Get("Range") + "|" + request.Header.Get("Accept-Encoding")
		}
		_, _ = fmt.Fprintf(server, "HTTP/1.1 206 Partial Content\r\nContent-Length: %d\r\n\r\n", d.size)
		_, _ = server.Write([]byte(strings.Repeat("x", d.sent)))
		if !d.closeAfter {
			<-ctx.Done()
		}
	}()
	return client, nil
}

func (d *bodyDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestDataTestTakesTheWholeBody(t *testing.T) {
	dialer := &bodyDialer{size: 32768, sent: 32768, closeAfter: true, ranged: make(chan string, 1)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := DataTest(ctx, "http://data.test/file", 32768, dialer); err != nil {
		t.Fatal(err)
	}
	if got := <-dialer.ranged; got != "bytes=0-32767|identity" {
		t.Fatalf("asked with %q", got)
	}
}

// A longer body than asked for (a server that ignores the range) is as good.
func TestDataTestReadsNoMoreThanAsked(t *testing.T) {
	dialer := &bodyDialer{size: 87533, sent: 87533, closeAfter: true}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := DataTest(ctx, "http://data.test/file", 32768, dialer); err != nil {
		t.Fatal(err)
	}
}

// The frozen path: the first kilobytes arrive, then nothing. The test ends with its
// context and says how far it got.
func TestDataTestFailsOnAFrozenPath(t *testing.T) {
	dialer := &bodyDialer{size: 32768, sent: 10150}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := DataTest(ctx, "http://data.test/file", 32768, dialer)
	if err == nil {
		t.Fatal("a body that stopped at 10150 bytes passed")
	}
	if !strings.Contains(err.Error(), "10150 of 32768") {
		t.Fatalf("error does not say how far it got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("took %v, the context was 300 ms", elapsed)
	}
}

// A body that simply ends early fails as well.
func TestDataTestFailsOnAShortBody(t *testing.T) {
	dialer := &bodyDialer{size: 1000, sent: 1000, closeAfter: true}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := DataTest(ctx, "http://data.test/file", 32768, dialer); err == nil {
		t.Fatal("a body of 1000 bytes passed for 32768")
	}
}

package splithttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// A host nobody can parse (a space, a second port, IPv6 without its brackets) comes from the settings of a server. The
// request is not made then: the connection fails, and the program goes on (crash group 6f7fca9308 of the Android app).
func TestOpenStreamWithAnAddressThatIsNone(t *testing.T) {
	client := &DefaultDialerClient{transportConfig: &Config{}, client: &http.Client{}}
	for _, url := range []string{"https://exa mple.com/", "https://example.com:443:443/", "https://2001:db8::1/", "https://example.com\n/"} {
		for _, uploadOnly := range []bool{false, true} {
			reader, _, _, err := client.OpenStream(context.Background(), url, "id", strings.NewReader("body"), uploadOnly)
			if err == nil {
				t.Fatalf("%s: no error", url)
			}
			if reader != nil {
				t.Fatalf("%s: a reader beside the error", url)
			}
		}
	}
}

// Reading starts before the answer of the server is there: what Read finds has to be the whole reader or nothing
// (crash group 2df2c00179: the type of the reader was seen without its value). Run with -race.
func TestWaitReadCloserReadBesideSet(t *testing.T) {
	for i := 0; i < 2000; i++ {
		body := bytes.Repeat([]byte{1}, 8)
		wrc := newWaitReadCloser()
		var group sync.WaitGroup
		group.Add(2)
		go func() {
			defer group.Done()
			if i%2 == 0 {
				runtime.Gosched()
			}
			got, err := io.ReadAll(wrc)
			if err != nil || !bytes.Equal(got, body) {
				t.Errorf("read %d bytes, %v", len(got), err)
			}
		}()
		go func() {
			defer group.Done()
			wrc.Set(io.NopCloser(bytes.NewReader(body)))
		}()
		group.Wait()
	}
}

type countedCloser struct {
	io.Reader
	closed chan struct{}
}

func (c *countedCloser) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

// Closed before, beside or after the answer: a waiting Read ends, and the body of a late answer is let go of.
func TestWaitReadCloserCloseBesideSet(t *testing.T) {
	for i := 0; i < 2000; i++ {
		wrc := newWaitReadCloser()
		body := &countedCloser{Reader: strings.NewReader(""), closed: make(chan struct{})}
		read := make(chan struct{})
		go func() {
			defer close(read)
			_, _ = wrc.Read(make([]byte, 1))
		}()
		go wrc.Set(body)
		_ = wrc.Close()
		for name, done := range map[string]chan struct{}{"the read ends": read, "the body is closed": body.closed} {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("not so: ", name)
			}
		}
		if err := wrc.Close(); err != nil {
			t.Fatal("closed twice: ", err)
		}
	}
}

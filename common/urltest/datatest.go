package urltest

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

// DataTest fetches the first size bytes of link through detour, on a connection
// of its own, and fails unless every one of them arrives before ctx ends.
//
// VPN4TV: the delay probe (URLTest) is a HEAD request, so all it needs from the
// server is a handshake and a few headers. A path that lets the first kilobytes
// of a connection through and then silently drops everything the server sends
// (seen 2026-12-14: about 10 KB, then nothing; the app said «connected» and the
// server stood in the list with its delay) passes that probe and carries
// nothing else. A body larger than that threshold tells the two apart.
func DataTest(ctx context.Context, link string, size int64, detour N.Dialer) error {
	linkURL, err := url.Parse(link)
	if err != nil {
		return err
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return err
	}
	defer instance.Close()
	request, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		return err
	}
	// The first size bytes as they are stored: a server that ignores the range
	// sends the whole body, of which the same number is read.
	request.Header.Set("Range", "bytes=0-"+strconv.FormatInt(size-1, 10))
	request.Header.Set("Accept-Encoding", "identity")
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
			DisableCompression: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	response, err := client.Do(request.WithContext(ctx))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		return E.New("unexpected status: ", response.Status)
	}
	received, err := io.CopyN(io.Discard, response.Body, size)
	if received < size {
		if err == nil || err == io.EOF {
			return E.New("the answer ended after ", received, " of ", size, " bytes")
		}
		return E.Cause(err, "after ", received, " of ", size, " bytes")
	}
	return nil
}

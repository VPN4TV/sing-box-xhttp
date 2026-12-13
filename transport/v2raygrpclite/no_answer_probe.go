//go:build vpn4tv_probe

package v2raygrpclite

import (
	"context"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

// VPN4TV: for the console client of the monitor's probes (tag vpn4tv_probe).
//
// A path that lets the TLS handshake through and then drops the data leaves a
// gRPC stream open and silent: the core logged "outbound connection to ..." and
// nothing else, and the probe timed out without a reason (2026-12-13: port 8444
// of one hoster's addresses from one provider, for 1 h 40 min). Here that
// silence is said, once per stream, when the server has sent no response
// headers for noAnswerAfter, with how far the stream got: still connecting
// (TCP or the TLS handshake), connected with the request not yet out, or
// connected and asked with nothing back.
//
// The log line is all this does: nothing is closed, retried or timed out, so a
// stream that is quiet for a good reason (the far end has nothing to say yet)
// is only mentioned. That is also why the apps do not carry it for now.
var noAnswerAfter = 8 * time.Second

// How far a stream got before the wait ran out.
const (
	stageConnecting int32 = iota
	stageConnected
	stageAsked
)

var reportNoAnswer = func(ctx context.Context, server M.Socksaddr, after time.Duration, stage int32) {
	var state string
	switch stage {
	case stageAsked:
		state = "the connection is up (the handshake passed) and the request was sent, the server has sent nothing back: data may be dropped on the way"
	case stageConnected:
		state = "the connection is up (the handshake passed), the request is not out yet"
	default:
		state = "still connecting (TCP or the TLS handshake has not finished)"
	}
	log.WarnContext(ctx, "v2ray-grpc: no answer from ", server, " for ", after, ": ", state)
}

// watchAnswer starts the wait for the server's first answer to a new stream.
// The context it returns is the request's: it carries the trace that tells how
// far the stream got. The function it returns ends the wait.
func watchAnswer(ctx context.Context, server M.Socksaddr) (context.Context, func()) {
	var stage atomic.Int32
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			stage.CompareAndSwap(stageConnecting, stageConnected)
		},
		WroteHeaders: func() {
			stage.Store(stageAsked)
		},
	})
	after := noAnswerAfter
	timer := time.AfterFunc(after, func() {
		// A stream its own side has given up is no news.
		if ctx.Err() == nil {
			reportNoAnswer(ctx, server, after, stage.Load())
		}
	})
	return traced, func() { timer.Stop() }
}

package group

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	N "github.com/sagernet/sing/common/network"
)

// VPN4TV: the data check of the picked server.
//
// The delay probe needs a handshake and a few headers from the server. A path
// that passes the first kilobytes of a connection and then silently drops what
// the server sends (2026-12-14, four servers in one country for 10-18 % of the
// clients: about 10 KB went through and the connection hung, whatever the
// protocol) answers it every time: the group picked such a server by its delay,
// the app said «connected», and nothing loaded.
//
// So before the group moves to a server, and at every round for the server in
// use, the first dataCheckSize bytes of a file are fetched through it. A server
// that fails is left out for dataPenalty: it is not picked, its delay is taken
// off the list, and it is not probed again until the time is up. The group
// then tries the next best server, dataCheckAttempts at most in a round.
//
// Only the picked server is checked, not every server at every round: with 60
// servers in a key the delay probes take about 0.4 MB every ten minutes, and
// 32 KB more through each would be 2.3 MB, some 330 MB a day for one device.
// The price is that a server never picked keeps its delay in the list whether
// it carries data or not.
const (
	// A file of a public library on Google's hosting: 87 533 bytes, served with ranges and
	// a year's caching, meant to be fetched by everyone (checked 2026-12-14).
	dataCheckURL = "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"
	// Three times what the frozen paths let through, and more with the handshake.
	dataCheckSize     = 32 * 1024
	dataCheckTimeout  = 6 * time.Second
	dataCheckPenalty  = 30 * time.Minute
	dataCheckAttempts = 5
)

type dataFailure struct {
	at time.Time
	// The delay the server had: put back if the check itself turns out to be at fault.
	history *adapter.URLTestHistory
}

// EnableDataCheck turns the data check on with the file above.
func (g *URLTestGroup) EnableDataCheck() {
	g.dataTest = func(ctx context.Context, detour N.Dialer) error {
		return urltest.DataTest(ctx, dataCheckURL, dataCheckSize, detour)
	}
}

func (g *URLTestGroup) penalty() time.Duration {
	if g.dataPenalty > 0 {
		return g.dataPenalty
	}
	return dataCheckPenalty
}

// dataLeftOut tells whether the data check has left the server out and its time is not up.
func (g *URLTestGroup) dataLeftOut(tag string) bool {
	if g.dataTest == nil {
		return false
	}
	g.dataAccess.Lock()
	defer g.dataAccess.Unlock()
	failure, failed := g.dataFailed[tag]
	if !failed {
		return false
	}
	if time.Since(failure.at) < g.penalty() {
		return true
	}
	delete(g.dataFailed, tag)
	return false
}

// forgetDataChecks drops what the checks have found: the network has changed, and a path
// that froze on the old one says nothing about the new.
func (g *URLTestGroup) forgetDataChecks() {
	g.dataAccess.Lock()
	g.dataFailed = nil
	g.dataPassed = nil
	g.youtubeAnswers = nil
	g.youtubeRestsTill = time.Time{}
	g.dataAccess.Unlock()
}

func (g *URLTestGroup) dataPassedAt(tag string) (time.Time, bool) {
	g.dataAccess.Lock()
	defer g.dataAccess.Unlock()
	at, passed := g.dataPassed[tag]
	return at, passed
}

func (g *URLTestGroup) markDataPassed(tag string) {
	g.dataAccess.Lock()
	if g.dataPassed == nil {
		g.dataPassed = make(map[string]time.Time)
	}
	g.dataPassed[tag] = time.Now()
	g.dataAccess.Unlock()
}

func (g *URLTestGroup) markDataFailed(tag string) {
	history := g.history.LoadURLTestHistory(tag)
	g.dataAccess.Lock()
	if g.dataFailed == nil {
		g.dataFailed = make(map[string]dataFailure)
	}
	g.dataFailed[tag] = dataFailure{at: time.Now(), history: history}
	delete(g.dataPassed, tag)
	g.dataAccess.Unlock()
	g.history.DeleteURLTestHistory(tag)
}

func (g *URLTestGroup) runDataTest(detour adapter.Outbound) error {
	ctx, cancel := context.WithTimeout(g.ctx, dataCheckTimeout)
	defer cancel()
	return g.dataTest(ctx, detour)
}

// pickChecked ends a round: the server the round would pick is checked for carrying data
// before the group moves to it (or stays on it), and the next best is tried when it fails.
func (g *URLTestGroup) pickChecked() {
	if g.dataTest == nil {
		g.performUpdateCheck()
		return
	}
	var failed []string
	for attempt := 0; attempt < dataCheckAttempts; attempt++ {
		candidate, answered := g.Select(N.NetworkTCP)
		if candidate == nil || !answered {
			// No server has answered the delay probe: nothing to check.
			break
		}
		if !g.settleYouTube(candidate) {
			continue
		}
		tag := RealTag(candidate)
		passedAt, passedBefore := g.dataPassedAt(tag)
		if passedBefore && time.Since(passedAt) < g.interval/2 {
			break
		}
		detour, loaded := g.outbound.Outbound(tag)
		if !loaded {
			break
		}
		err := g.runDataTest(detour)
		if err != nil && passedBefore && candidate == g.loadSelectedTCP() {
			// The server in use, which carried data at the last look: once more, on a new
			// connection, before it is left for one failure.
			err = g.runDataTest(detour)
		}
		if err == nil {
			g.markDataPassed(tag)
			break
		}
		g.logger.Warn("outbound ", tag, " answers the delay probe and carries no data (", err, "): left out for ", g.penalty())
		g.markDataFailed(tag)
		failed = append(failed, tag)
	}
	if len(failed) == dataCheckAttempts {
		// Every server tried has failed. That many frozen paths at once are less likely than
		// a check that cannot work here (its file out of the servers' reach): the servers get
		// their delays back and the round ends as it would without the check.
		g.logger.Warn("the data check failed on ", len(failed), " servers in a row: the check is not trusted this round")
		g.dataAccess.Lock()
		for _, tag := range failed {
			if failure, exists := g.dataFailed[tag]; exists {
				if failure.history != nil {
					g.history.StoreURLTestHistory(tag, failure.history)
				}
				delete(g.dataFailed, tag)
			}
		}
		g.dataAccess.Unlock()
	}
	before := g.loadSelectedTCP()
	g.performUpdateCheck()
	if len(failed) > 0 || g.loadSelectedTCP() != before {
		// Those who show the group heard of the last delay while the group was still on another server: the checks take
		// seconds since. One more notice now that it has moved, or the screen names the old server until the next round
		// (seen in the desktop client 2026-12-14 and on a TV 2026-12-30).
		g.history.NotifyUpdated()
	}
}

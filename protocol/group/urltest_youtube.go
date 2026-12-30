package group

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// VPN4TV: a server that does not open YouTube is picked last.
//
// The delay probe asks Cloudflare and the data check a file on Google's hosting, and both answer
// behind a Russian provider as anywhere else. YouTube does not: measured on a Russian line on
// 2026-12-30, the two checks passed in 0.2 s and every name of YouTube stayed silent, at an address
// of Google's that answered other names as well. So a group with one Russian server among many
// (a key of 28 with two of them, the same day) sat on it for its short delay, the app said
// «connected», and YouTube did not open. The name of a server does not tell: some Russian ones
// carry no flag, and some with the flag go out abroad.
//
// Before the group moves to a server, YouTube is asked through it. When it does not answer, the
// others are asked too, the best first and several at once, until one opens it. A server that does
// not is not left out, as one that carries no data is: it keeps its delay and is probed as before,
// it only comes after those that are not known to fail. When none opens it (a key with Russian
// servers only, or YouTube itself is down) the delays alone decide, as without this check, and it
// rests for youtubeRest.
const (
	youtubeURL     = "https://www.youtube.com/generate_204"
	youtubeTimeout = 4 * time.Second
	// How long an answer stands, either way.
	youtubeHold = 30 * time.Minute
	// How long nobody is asked after none has opened it.
	youtubeRest = 10 * time.Minute
)

type youtubeAnswer struct {
	at    time.Time
	opens bool
}

// EnableYouTubeCheck turns the check on.
func (g *URLTestGroup) EnableYouTubeCheck() {
	g.youtubeTest = func(ctx context.Context, detour N.Dialer) error {
		_, err := urltest.URLTest(ctx, youtubeURL, detour)
		return err
	}
}

// youtubeKnown tells what stands for the server: whether it opens YouTube, if that is known.
func (g *URLTestGroup) youtubeKnown(tag string) (opens bool, known bool) {
	g.dataAccess.Lock()
	defer g.dataAccess.Unlock()
	answer, asked := g.youtubeAnswers[tag]
	return answer.opens, asked && time.Since(answer.at) < g.youtubeHolds()
}

func (g *URLTestGroup) youtubeHolds() time.Duration {
	if g.youtubeHoldFor > 0 {
		return g.youtubeHoldFor
	}
	return youtubeHold
}

// withoutYouTube tells whether the server is known not to open YouTube: Select takes it last.
func (g *URLTestGroup) withoutYouTube(tag string) bool {
	if g.youtubeTest == nil {
		return false
	}
	opens, known := g.youtubeKnown(tag)
	return known && !opens
}

// askYouTube asks YouTube through the server and keeps the answer.
func (g *URLTestGroup) askYouTube(tag string, twice bool) error {
	detour, loaded := g.outbound.Outbound(tag)
	if !loaded {
		return E.New("outbound not found")
	}
	ask := func() error {
		ctx, cancel := context.WithTimeout(g.ctx, youtubeTimeout)
		defer cancel()
		return g.youtubeTest(ctx, detour)
	}
	err := ask()
	if err != nil && twice {
		err = ask()
	}
	if g.ctx.Err() != nil {
		return g.ctx.Err()
	}
	g.dataAccess.Lock()
	if g.youtubeAnswers == nil {
		g.youtubeAnswers = make(map[string]youtubeAnswer)
	}
	g.youtubeAnswers[tag] = youtubeAnswer{at: time.Now(), opens: err == nil}
	g.dataAccess.Unlock()
	return err
}

// settleYouTube asks YouTube through the server the group is about to take, and through the others
// when it does not open there. It returns false when the choice is to be made anew.
func (g *URLTestGroup) settleYouTube(candidate adapter.Outbound) bool {
	if g.youtubeTest == nil || len(g.outbounds) < 2 {
		return true
	}
	tag := RealTag(candidate)
	g.dataAccess.Lock()
	previous, before := g.youtubeAnswers[tag]
	resting := time.Now().Before(g.youtubeRestsTill)
	g.dataAccess.Unlock()
	if resting || before && time.Since(previous.at) < g.youtubeHolds() {
		// Known to open it, or known not to and still the best: there is nobody better.
		return true
	}
	// The server in use, through which it opened at the last look: once more before it is left for one failure.
	err := g.askYouTube(tag, before && previous.opens && candidate == g.loadSelectedTCP())
	if err == nil || g.ctx.Err() != nil {
		return true
	}
	others := g.notAskedYet()
	for len(others) > 0 {
		together := others[:min(len(others), urlTestConcurrency())]
		others = others[len(together):]
		var wait sync.WaitGroup
		for _, other := range together {
			wait.Go(func() { _ = g.askYouTube(other, false) })
		}
		wait.Wait()
		if g.anyOpensYouTube() {
			break
		}
	}
	if !g.anyOpensYouTube() {
		g.dataAccess.Lock()
		g.youtubeAnswers = nil
		g.youtubeRestsTill = time.Now().Add(youtubeRest)
		g.dataAccess.Unlock()
		g.logger.Info("no server of the group opens YouTube (", tag, ": ", err, "): the delays alone decide")
		return true
	}
	g.logger.Warn("outbound ", tag, " does not open YouTube (", err, "): servers that do go first for ", g.youtubeHolds())
	return false
}

func (g *URLTestGroup) anyOpensYouTube() bool {
	g.dataAccess.Lock()
	defer g.dataAccess.Unlock()
	for _, answer := range g.youtubeAnswers {
		if answer.opens && time.Since(answer.at) < g.youtubeHolds() {
			return true
		}
	}
	return false
}

// notAskedYet lists the servers that answered the delay probe and of which nothing is known, the best first.
func (g *URLTestGroup) notAskedYet() []string {
	delays := make(map[string]uint16)
	var tags []string
	for _, detour := range g.outbounds {
		tag := RealTag(detour)
		if _, listed := delays[tag]; listed || g.dataLeftOut(tag) {
			continue
		}
		history := g.history.LoadURLTestHistory(tag)
		if history == nil {
			continue
		}
		if _, known := g.youtubeKnown(tag); known {
			continue
		}
		delays[tag] = history.Delay
		tags = append(tags, tag)
	}
	sort.SliceStable(tags, func(i, j int) bool { return delays[tags[i]] < delays[tags[j]] })
	return tags
}

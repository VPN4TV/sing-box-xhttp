package daemon

import (
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/log"
)

// VPN4TV: the newest warnings and errors of this service, and every line the
// platform writes itself, kept apart from the log. The log holds lines of
// every level (a platform writer gets them all and its reader cuts), so under
// traffic a warning leaves it within seconds. The Apple tunnel extension
// writes these to its storage now and then (RunJournal), so that "Send to
// support" after the extension ended still says how its session went: the
// extension's memory went with it. Case 4DRZGU of 2026-11-25 (Android: the
// app up for 0 minutes after a restart, no journal of the run before).

const (
	keptLinesMax  = 150
	keptLineBytes = 1000
)

type keptLines struct {
	access sync.Mutex
	lines  []string
}

func (k *keptLines) add(at time.Time, message string) {
	message = strings.TrimSpace(strings.ReplaceAll(message, "\n", " "))
	if message == "" {
		return
	}
	if len(message) > keptLineBytes {
		message = message[:keptLineBytes] + "…"
	}
	line := at.Format("15:04:05") + " " + message
	k.access.Lock()
	k.lines = append(k.lines, line)
	if len(k.lines) > keptLinesMax {
		k.lines = append(k.lines[:0], k.lines[len(k.lines)-keptLinesMax:]...)
	}
	k.access.Unlock()
}

func (k *keptLines) text() string {
	k.access.Lock()
	defer k.access.Unlock()
	if len(k.lines) == 0 {
		return ""
	}
	return strings.Join(k.lines, "\n") + "\n"
}

// keep: a line of the log, kept when it is a warning or worse.
func (k *keptLines) keep(level log.Level, message string) {
	if level <= log.LevelWarn {
		k.add(time.Now(), message)
	}
}

// KeepLine keeps a line the platform wrote at a level the kept lines leave
// out (its own notes: a key fetched, the memory figures).
func (s *StartedService) KeepLine(message string) {
	s.kept.add(time.Now(), message)
}

// KeptLines: the kept lines, oldest first, "15:04:05 <line>" each; empty when
// there are none.
func (s *StartedService) KeptLines() string {
	return s.kept.text()
}

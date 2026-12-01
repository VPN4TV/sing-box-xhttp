package daemon

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
)

func TestKeptLinesHoldWarningsAndTheNewestOnly(t *testing.T) {
	s := NewStartedService(ServiceOptions{Context: context.Background(), LogMaxLines: 10})
	s.WriteMessage(log.LevelDebug, "DEBUG a connection")
	s.WriteMessage(log.LevelInfo, "INFO outbound/vless[x]: hello")
	s.WriteMessage(log.LevelWarn, "WARN b")
	s.WriteMessage(log.LevelError, "ERROR[0015] dial tcp 127.0.0.1:42890: i/o timeout\nsecond line")
	s.KeepLine("INFO outline key from example.com (port 43890): fetched")
	text := s.KeptLines()
	if strings.Contains(text, "DEBUG") || strings.Contains(text, "hello") {
		t.Fatalf("lines below warn kept:\n%s", text)
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 lines, got %d:\n%s", len(lines), text)
	}
	if !strings.HasSuffix(lines[0], " WARN b") || !strings.HasSuffix(lines[1], "i/o timeout second line") || !strings.HasSuffix(lines[2], "fetched") {
		t.Fatalf("lines:\n%s", text)
	}
	if len(lines[0]) != len("15:04:05 WARN b") {
		t.Fatalf("no time in front: %q", lines[0])
	}
	for i := 0; i < keptLinesMax+20; i++ {
		s.WriteMessage(log.LevelError, fmt.Sprintf("ERROR line %d", i))
	}
	lines = strings.Split(strings.TrimSuffix(s.KeptLines(), "\n"), "\n")
	if len(lines) != keptLinesMax || !strings.HasSuffix(lines[0], "ERROR line 20") || !strings.HasSuffix(lines[len(lines)-1], fmt.Sprintf("ERROR line %d", keptLinesMax+19)) {
		t.Fatalf("ring: %d lines, first %q, last %q", len(lines), lines[0], lines[len(lines)-1])
	}
	// The log itself is untouched by the ring: it keeps LogMaxLines of every level.
	if n := len(s.SavedLog()); n != 10 {
		t.Fatalf("log kept %d lines", n)
	}
	long := strings.Repeat("x", keptLineBytes+50)
	s.WriteMessage(log.LevelWarn, long)
	last := strings.Split(strings.TrimSuffix(s.KeptLines(), "\n"), "\n")
	if got := last[len(last)-1]; !strings.HasSuffix(got, "…") || len(got) > len("15:04:05 ")+keptLineBytes+len("…") {
		t.Fatalf("long line not cut: %d bytes", len(got))
	}
	if NewStartedService(ServiceOptions{Context: context.Background()}).KeptLines() != "" {
		t.Fatal("a new service has kept lines")
	}
}

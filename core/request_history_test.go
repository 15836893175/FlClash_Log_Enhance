package core

import (
	"core/history"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

func TestHistoryWriterKeepsQueuedEventOnOverload(t *testing.T) {
	w := &historyWriter{events: make(chan historyEvent, 1)}
	w.enqueue(historyEvent{record: history.Record{ID: "first"}})
	w.enqueue(historyEvent{record: history.Record{ID: "second"}})
	if first := <-w.events; first.record.ID != "first" || w.dropped.Load() != 1 {
		t.Fatalf("queued %q, lost %d events", first.record.ID, w.dropped.Load())
	}
}

func TestHistoryUnavailableReportsStorageFailure(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "history"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := startRequestHistory(home); err == nil {
		t.Fatal("unexpectedly opened history in a regular file")
	}
	t.Cleanup(stopRequestHistory)
	_, err := withRequestHistory(func(s *history.Store) (history.Page, error) {
		return s.Query(history.Query{})
	})
	if err == nil {
		t.Fatal("query did not report the initialization error")
	}
}

func TestRequestHistoryRecordsShortAndFailedConnectionsWithoutFlutter(t *testing.T) {
	home := t.TempDir()
	if err := startRequestHistory(home); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopRequestHistory)
	tracker := newPipeTracker(t)
	if _, err := tracker.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Close(); err != nil {
		t.Fatal(err)
	}
	tunnel.DefaultDialFailureNotify(&C.Metadata{Host: "failed.test", NetWork: C.TCP, DstPort: 443},
		nil, &unwrappingProxy{name: "DIRECT"}, errors.New("dial failed"))
	read := func() history.Page {
		page, err := withRequestHistory(func(s *history.Store) (history.Page, error) {
			return s.Query(history.Query{})
		})
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	deadline := time.Now().Add(7 * time.Second)
	for {
		var foundShort, foundFailure bool
		for _, r := range read().Items {
			if r.ID == tracker.ID() {
				foundShort = r.Status == "closed" && r.Upload == 5 && r.End >= r.Start
			}
			if r.Host == "failed.test" {
				foundFailure = r.Status == "failed" && r.Failure == "dial failed" && r.DestinationPort == "443"
			}
		}
		if foundShort && foundFailure {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("short connection recorded: %t, failure recorded: %t", foundShort, foundFailure)
		}
		time.Sleep(50 * time.Millisecond)
	}
	active := newPipeTracker(t)
	stopRequestHistory()
	if err := startRequestHistory(home); err != nil {
		t.Fatal(err)
	}
	page := read()
	if len(page.Items) != 3 {
		t.Fatalf("reopened history contains %d records, want 3", len(page.Items))
	}
	for _, r := range page.Items {
		if r.ID == active.ID() && r.Status == "interrupted" && r.End == 0 {
			return
		}
	}
	t.Fatal("ongoing connection was not recorded as interrupted")
}

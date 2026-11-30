package core

import (
	"core/history"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

const (
	historyBatchSize = 128
	historyQueueSize = 1024
)

var requestHistory struct {
	sync.RWMutex
	writer  *historyWriter
	openErr error
}

type historyEvent struct {
	record history.Record
	info   *statistic.TrackerInfo
}

type trackedHistory struct {
	historyEvent
	fresh bool
}

type historyWriter struct {
	path    string
	store   *history.Store
	events  chan historyEvent
	done    chan struct{}
	dropped atomic.Uint64
}

func startRequestHistory(home string) error {
	requestHistory.Lock()
	defer requestHistory.Unlock()
	dir := filepath.Join(home, "history")
	path := filepath.Join(dir, "request_history.sqlite")
	if w := requestHistory.writer; w != nil {
		if w.path == path {
			return nil
		}
		w.stop()
		requestHistory.writer = nil
	}
	if home == "" {
		requestHistory.openErr = errors.New("missing request history directory")
		return requestHistory.openErr
	}
	store, err := openPrivateHistory(dir, path)
	requestHistory.openErr = err
	if err != nil {
		return err
	}
	w := &historyWriter{path: path, store: store, events: make(chan historyEvent, historyQueueSize), done: make(chan struct{})}
	requestHistory.writer = w
	go w.run()
	return nil
}

func openPrivateHistory(dir, path string) (*history.Store, error) {
	if err := checkHistoryOwner(filepath.Dir(dir), false); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("request history directory is not private: %s", dir)
	}
	if err := checkHistoryOwner(dir, true); err != nil {
		return nil, err
	}
	reclaimDirOwnership(dir)
	store, err := history.Open(path)
	reclaimOwnership(dir)
	return store, err
}

func stopRequestHistory() {
	requestHistory.Lock()
	defer requestHistory.Unlock()
	if w := requestHistory.writer; w != nil {
		w.stop()
		requestHistory.writer = nil
	}
	requestHistory.openErr = nil
}

func (w *historyWriter) stop() {
	close(w.events)
	<-w.done
	if err := w.store.Close(); err != nil {
		logError("[History] close: %v", err)
	}
	reclaimOwnership(filepath.Dir(w.path))
}

func withRequestHistory[T any](use func(*history.Store) (T, error)) (T, error) {
	requestHistory.RLock()
	defer requestHistory.RUnlock()
	if w := requestHistory.writer; w != nil {
		return use(w.store)
	}
	var zero T
	if err := requestHistory.openErr; err != nil {
		return zero, fmt.Errorf("open request history: %w", err)
	}
	return zero, errors.New("request history is not initialized")
}

func historyMetadata(metadata *C.Metadata) history.Record {
	if metadata == nil {
		return history.Record{}
	}
	r := history.Record{
		Host: metadata.Host, Network: metadata.NetWork.String(), Process: metadata.Process, ProcessPath: metadata.ProcessPath,
		DestinationPort: strconv.Itoa(int(metadata.DstPort)),
	}
	if r.Host == "" {
		r.Host = metadata.SniffHost
	}
	if metadata.DstIP.IsValid() {
		r.DestinationIP = metadata.DstIP.Unmap().String()
	}
	return r
}

func recordHistoryOpen(tracker statistic.Tracker) {
	requestHistory.RLock()
	defer requestHistory.RUnlock()
	if w := requestHistory.writer; w != nil {
		info := tracker.Info()
		r := historyMetadata(info.Metadata)
		r.ID, r.Start, r.Status = tracker.ID(), info.Start.UnixMilli(), "active"
		r.Rule, r.RulePayload, r.Chains = info.Rule, info.RulePayload, append([]string(nil), info.Chain...)
		r.Upload, r.Download = info.UploadTotal.Load(), info.DownloadTotal.Load()
		w.enqueue(historyEvent{record: r, info: info})
	}
}

func recordHistoryFailure(failure *FailedRequest) {
	requestHistory.RLock()
	defer requestHistory.RUnlock()
	if w := requestHistory.writer; w != nil {
		r := historyMetadata(failure.Metadata)
		r.ID, r.Start, r.End = failure.Id, failure.Start.UnixMilli(), failure.ClosedAt.UnixMilli()
		r.Status, r.Failure = "failed", failure.Failure.Message
		r.Rule, r.RulePayload, r.Chains = failure.Rule, failure.RulePayload, failure.Chains
		w.enqueue(historyEvent{record: r})
	}
}

func (w *historyWriter) enqueue(event historyEvent) {
	select {
	case w.events <- event:
		return
	default:
	}
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case w.events <- event:
	case <-timer.C:
		w.dropped.Add(1)
	}
}

func (w *historyWriter) run() {
	defer close(w.done)
	scanTimer := time.NewTicker(requestTrafficInterval)
	scanTimer.Stop()
	var scanDue <-chan time.Time
	flushTimer := time.NewTimer(250 * time.Millisecond)
	flushTimer.Stop()
	var flushDue <-chan time.Time
	defer flushTimer.Stop()
	defer scanTimer.Stop()
	active := make(map[string]*trackedHistory)
	batch := make([]history.Record, 0, historyBatchSize)
	var lastErrorReport time.Time
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := w.store.Write(batch); err != nil {
			time.Sleep(100 * time.Millisecond)
			if err = w.store.Write(batch); err != nil {
				w.dropped.Add(uint64(len(batch)))
				if time.Since(lastErrorReport) >= time.Minute {
					logError("[History] failed to save records: %v", err)
					lastErrorReport = time.Now()
				}
			}
		}
		clear(batch)
		batch = batch[:0]
		flushTimer.Stop()
		flushDue = nil
	}
	appendRecord := func(r history.Record) {
		batch = append(batch, r)
		if len(batch) == historyBatchSize {
			flush()
		} else if flushDue == nil {
			flushTimer.Reset(250 * time.Millisecond)
			flushDue = flushTimer.C
		}
	}
	lastProgress := time.Now()
	var lastLossReport time.Time
	reportLoss := func(final bool) {
		if !final && time.Since(lastLossReport) < time.Minute {
			return
		}
		if lost := w.dropped.Swap(0); lost != 0 {
			logError("[History] %d record updates lost while storage was unavailable or overloaded", lost)
			lastLossReport = time.Now()
		}
	}
	for {
		select {
		case event, ok := <-w.events:
			if !ok {
				scanHistory(active, time.Now(), true, true, appendRecord)
				flush()
				reportLoss(true)
				return
			}
			if event.info != nil {
				active[event.record.ID] = &trackedHistory{historyEvent: event, fresh: true}
				if scanDue == nil {
					scanTimer.Reset(requestTrafficInterval)
					scanDue = scanTimer.C
				}
			}
			appendRecord(event.record)
		case <-flushDue:
			flush()
			if len(active) == 0 {
				reportLoss(false)
			}
		case now := <-scanDue:
			progress := now.Sub(lastProgress) >= time.Minute
			scanHistory(active, now, progress, false, appendRecord)
			if progress {
				reportLoss(false)
				lastProgress = now
			}
			if len(active) == 0 {
				scanTimer.Stop()
				scanDue = nil
			}
		}
	}
}

func scanHistory(active map[string]*trackedHistory, now time.Time, progress, stopping bool, emit func(history.Record)) {
	for id, entry := range active {
		// Join calls the open hook before publishing the tracker in the manager.
		if entry.fresh && !stopping {
			entry.fresh = false
			continue
		}
		stillOpen := statistic.DefaultManager.Get(id) != nil
		if stillOpen && !progress && !stopping {
			continue
		}
		r := &entry.record
		upload, download := entry.info.UploadTotal.Load(), entry.info.DownloadTotal.Load()
		switch {
		case !stillOpen:
			r.Status, r.End = "closed", now.UnixMilli()
		case stopping:
			r.Status = "interrupted"
		case upload == r.Upload && download == r.Download:
			continue
		}
		r.Upload, r.Download = upload, download
		emit(*r)
		if !stillOpen || stopping {
			delete(active, id)
		}
	}
}

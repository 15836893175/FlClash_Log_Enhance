package history

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

func openStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func writeRows(t *testing.T, s *Store, rows ...Record) {
	t.Helper()
	if err := s.Write(rows); err != nil {
		t.Fatal(err)
	}
}

func pageOf(t *testing.T, s *Store, q Query) Page {
	t.Helper()
	p, err := s.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func awaitRowCount(t *testing.T, s *Store, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got int
		if err := s.db.QueryRow("SELECT count(*) FROM records").Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for cleanup: got %d rows, want %d", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHistoryRecoveryAndIdempotence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request history #1.sqlite")
	s := openStore(t, path)
	if settings, err := s.Settings(); err != nil || settings != (Settings{Days: 30}) {
		t.Fatalf("defaults: %+v, %v", settings, err)
	}
	now := time.Now().UnixMilli()
	active := Record{ID: "a", Start: now, Status: "active", Host: "example.org", DestinationIP: "192.0.2.1", DestinationPort: "443", Process: "App", Network: "tcp", Rule: "Domain", RulePayload: "example.org", Chains: []string{"Proxy", "Group"}}
	closed := active
	closed.End, closed.Status, closed.Upload, closed.Download = now+20, "closed", 5, 25
	other := active
	other.ID = "b"
	writeRows(t, s, active, closed, active, closed, other)
	progress := other
	progress.Upload, progress.Download = 10, 20
	writeRows(t, s, progress, other)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, path)
	p := pageOf(t, s, Query{Status: "closed"})
	if len(p.Items) != 1 || !reflect.DeepEqual(p.Items[0], closed) {
		t.Fatalf("persisted record: %+v", p)
	}
	p = pageOf(t, s, Query{Status: "interrupted"})
	if len(p.Items) != 1 || p.Items[0].ID != "b" || p.Items[0].End != 0 || p.Items[0].Upload != 10 || p.Items[0].Download != 20 {
		t.Fatalf("interrupted record: %+v", p)
	}
	for _, q := range []Query{{Host: "EXAMPLE.ORG"}, {Host: "192.0.2.1"}, {Process: "app"}, {From: now, To: now + 1}} {
		if p := pageOf(t, s, q); len(p.Items) != 2 {
			t.Fatalf("%+v: %+v", q, p)
		}
	}
	if p := pageOf(t, s, Query{To: now}); len(p.Items) != 0 {
		t.Fatalf("exclusive end: %+v", p)
	}
}

func TestHistoryCursorExcludesLaterInserts(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "log.sqlite"))
	now := time.Now().UnixMilli()
	for _, id := range []string{"a", "b", "c"} {
		writeRows(t, s, Record{ID: id, Start: now, Status: "closed"})
	}
	first := pageOf(t, s, Query{Limit: 1})
	if len(first.Items) != 1 || first.Items[0].ID != "c" || first.NextCursor == "" {
		t.Fatalf("first: %+v", first)
	}
	writeRows(t, s, Record{ID: "late", Start: now - 1, Status: "closed"})
	second := pageOf(t, s, Query{Cursor: first.NextCursor, Limit: 2})
	if len(second.Items) != 2 || second.Items[0].ID != "b" || second.Items[1].ID != "a" || second.NextCursor != "" {
		t.Fatalf("second: %+v", second)
	}
	for _, q := range []Query{{Cursor: "invalid"}, {Cursor: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, {Limit: 501}, {Limit: -1}, {Status: "bad"}, {From: 2, To: 1}} {
		if _, err := s.Query(q); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("%+v: %v", q, err)
		}
	}
}

func TestIPQueryMergesIndexesInOrder(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "history.sqlite"))
	now := time.Now().UnixMilli()
	ip := "2001:db8::1"
	writeRows(t, s, Record{ID: "destination", Start: now, Status: "closed", DestinationIP: ip},
		Record{ID: "host", Start: now + 1, Status: "closed", Host: ip},
		Record{ID: "both", Start: now + 2, Status: "closed", DestinationIP: ip, Host: ip})
	q := Query{Host: "2001:0db8:0000:0000:0000:0000:0000:0001", Status: "closed", From: now, Limit: 2}
	p := pageOf(t, s, q)
	if len(p.Items) != 2 || p.Items[0].ID != "both" || p.Items[1].ID != "host" || p.NextCursor == "" {
		t.Fatalf("first page: %+v", p)
	}
	q.Cursor = p.NextCursor
	p = pageOf(t, s, q)
	if len(p.Items) != 1 || p.Items[0].ID != "destination" || p.NextCursor != "" {
		t.Fatalf("second page: %+v", p)
	}
}

func TestHistoryRetentionAndSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.sqlite")
	s := openStore(t, path)
	now := time.Now().UnixMilli()
	var rows []Record
	for i := range 2100 {
		rows = append(rows, Record{ID: fmt.Sprint(i), Start: now - int64(50000-i), Status: "closed"})
	}
	writeRows(t, s, rows...)
	active := Record{ID: "active", Start: now - 31*86400000, Status: "active"}
	expired := Record{ID: "expired", Start: now - 31*86400000, Status: "failed"}
	writeRows(t, s, active, expired)
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if p := pageOf(t, s, Query{Host: "", Status: "failed"}); len(p.Items) != 0 {
		t.Fatalf("expired failed connection: %+v", p)
	}
	before := Settings{Days: 5, MaxRecords: 2}
	if err := s.SetSettings(before); err != nil {
		t.Fatal(err)
	}
	awaitRowCount(t, s, 3)
	p := pageOf(t, s, Query{})
	if len(p.Items) != 3 || p.Items[0].ID != "2099" || p.Items[1].ID != "2098" || p.Items[2].ID != "active" {
		t.Fatalf("capped: %+v", p)
	}
	writeRows(t, s, Record{ID: "new", Start: now, Status: "closed"})
	p = pageOf(t, s, Query{})
	if len(p.Items) != 3 || p.Items[0].ID != "new" || p.Items[1].ID != "2099" {
		t.Fatalf("rolling cap: %+v", p)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, path)
	if v, err := s.Settings(); err != nil || v != before {
		t.Fatalf("restored: %+v %v", v, err)
	}
	awaitRowCount(t, s, 2)
	if p := pageOf(t, s, Query{}); len(p.Items) != 2 {
		t.Fatalf("recovered old connection should expire: %+v", p)
	}
	for _, v := range []Settings{{Days: 0}, {Days: 40000}, {Days: 1, MaxRecords: -1}} {
		if err := s.SetSettings(v); err == nil {
			t.Fatalf("invalid settings: %+v", v)
		}
	}
}

func TestMaintenanceDoesNotBlockSettingChangesOrOpening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.sqlite")
	s := openStore(t, path)
	now := time.Now().UnixMilli()
	writeRows(t, s, Record{ID: "a", Start: now, Status: "closed"}, Record{ID: "b", Start: now + 1, Status: "closed"})
	if _, err := s.db.Exec("CREATE TRIGGER block_cleanup BEFORE DELETE ON records BEGIN SELECT RAISE(FAIL,'forced cleanup error'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSettings(Settings{Days: 30, MaxRecords: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, path)
	if v, err := s.Settings(); err != nil || v.MaxRecords != 1 {
		t.Fatalf("settings: %+v %v", v, err)
	}
	awaitRowCount(t, s, 2)
	if _, err := s.db.Exec("DROP TRIGGER block_cleanup"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSettings(Settings{Days: 30, MaxRecords: 1}); err != nil {
		t.Fatal(err)
	}
	awaitRowCount(t, s, 1)
}

func TestMaintenanceStopsBeforeFurtherDeletes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.sqlite")
	s := openStore(t, path)
	now := time.Now().UnixMilli()
	writeRows(t, s, Record{ID: "a", Start: now, Status: "closed"}, Record{ID: "b", Start: now + 1, Status: "closed"})
	s.writer.Lock()
	_, err := s.db.Exec("UPDATE settings SET max_records=1")
	if err != nil {
		s.writer.Unlock()
		t.Fatal(err)
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	stopped := make(chan error, 1)
	go func() { stopped <- s.Close() }()
	<-s.maintenance.Done()
	s.writer.Unlock()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow("SELECT count(*) FROM records").Scan(&count); err != nil || count != 2 {
		t.Fatalf("rows after stop: %d, %v", count, err)
	}
	s = openStore(t, path)
	awaitRowCount(t, s, 1)
}

func TestConcurrentHistoryWritersAndReaders(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "log.sqlite"))
	now := time.Now().UnixMilli()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 30 {
				start := Record{ID: fmt.Sprintf("%d/%d", i, j), Start: now, Status: "active"}
				end := start
				end.Status = "closed"
				if err := s.Write([]Record{start, end}); err != nil {
					t.Error(err)
					return
				}
				if _, err := s.Query(Query{Limit: 5}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := len(pageOf(t, s, Query{Limit: 500}).Items); got != 120 {
		t.Fatalf("count: %d", got)
	}
}

func TestFailedBatchRollsBack(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "log.sqlite"))
	good := Record{ID: "valid", Start: time.Now().UnixMilli(), Status: "closed"}
	bad := good
	bad.ID = "invalid"
	bad.Status = "unknown"
	if err := s.Write([]Record{good, bad}); err == nil {
		t.Fatal("batch with an invalid status succeeded")
	}
	if got := len(pageOf(t, s, Query{}).Items); got != 0 {
		t.Fatalf("partially written: %d", got)
	}
}

func TestOptionalTotalUsesWholeFilterAtPageWatermark(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "log.sqlite"))
	now := time.Now().UnixMilli()
	ip := "192.0.2.8"
	writeRows(t, s,
		Record{ID: "one", Host: ip, DestinationIP: ip, Process: "client", Status: "closed", Start: now},
		Record{ID: "two", DestinationIP: ip, Process: "client", Status: "closed", Start: now + 1},
		Record{ID: "three", Host: ip, Process: "client", Status: "closed", Start: now + 2},
		Record{ID: "different-process", Host: ip, Process: "other", Status: "closed", Start: now},
		Record{ID: "out-of-range", Host: ip, Process: "client", Status: "closed", Start: now + 3},
		Record{ID: "live", Host: ip, Process: "client", Status: "active", Start: now})
	if p := pageOf(t, s, Query{Limit: 1}); p.Total != nil {
		t.Fatal("ordinary query returned total")
	}
	if p := pageOf(t, s, Query{Limit: 1, IncludeTotal: true}); p.Total == nil || *p.Total != 6 {
		t.Fatalf("all records: %+v", p.Total)
	}
	f := Query{Host: ip, Process: "CLIENT", Status: "closed", From: now, To: now + 3, Limit: 1, IncludeTotal: true}
	first := pageOf(t, s, f)
	if first.Total == nil || *first.Total != 3 || first.NextCursor == "" {
		t.Fatalf("first: %+v", first)
	}
	writeRows(t, s, Record{ID: "new", Host: ip, Process: "client", Status: "closed", Start: now})
	f.Cursor = first.NextCursor
	next := pageOf(t, s, f)
	if next.Total == nil || *next.Total != 3 {
		t.Fatalf("later insert or cursor position changed total: %+v", next)
	}
	f.Cursor = ""
	f.Host = "no-matches.example"
	p := pageOf(t, s, f)
	if p.Total == nil || *p.Total != 0 {
		t.Fatalf("empty: %+v", p)
	}
}

func TestHistoryV1MigrationKeepsOldRecordsAndNewProcessPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.sqlite")
	s := openStore(t, path)
	now := time.Now().UnixMilli()
	writeRows(t, s, Record{ID: "legacy", Start: now, Status: "closed", Process: "app"})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("ALTER TABLE records DROP COLUMN process_path; PRAGMA user_version=1")
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	s = openStore(t, path)
	p := pageOf(t, s, Query{ProcessContains: "pP", IncludeTotal: true})
	if len(p.Items) != 1 || p.Items[0].ID != "legacy" || p.Items[0].ProcessPath != "" || p.Total == nil || *p.Total != 1 {
		t.Fatalf("legacy: %+v", p)
	}
	r := Record{ID: "new", Start: now + 1, Status: "active", Process: "app", ProcessPath: "/opt/app"}
	writeRows(t, s, r)
	r.Status, r.ProcessPath = "closed", ""
	writeRows(t, s, r)
	p = pageOf(t, s, Query{IncludeTotal: true})
	if p.Items[0].ProcessPath != "/opt/app" || *p.Total != 2 {
		t.Fatalf("new: %+v", p)
	}
}

func TestHistorySubstringSearchUsesLiteralFieldsAndStablePages(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "history.sqlite"))
	now := time.Now().UnixMilli()
	writeRows(t, s,
		Record{ID: "host", Host: "CoDe.example", Process: "App.exe", Status: "closed", Start: now},
		Record{ID: "process", Host: "unique.test", Process: "", ProcessPath: `C:\Tools\code.exe`, Status: "failed", Start: now + 1},
		Record{ID: "both", Host: "more.code.test", Process: "CODE.exe", Status: "closed", Start: now + 2},
		Record{ID: "ip", Host: "other.example", DestinationIP: "2001:db8::1", Process: "com.example.app", Status: "active", Start: now + 3},
		Record{ID: "literal", Host: "%_.*[x].example", Process: "/opt/MÜNCHEN-测试", Status: "closed", Start: now + 4})
	testCases := []struct {
		q   Query
		ids []string
	}{
		{Query{Q: "oDe"}, []string{"both", "process", "host"}},
		{Query{Q: "DB8:"}, []string{"ip"}},
		{Query{Q: "%_.*[x]"}, []string{"literal"}},
		{Query{ProcessContains: "ünchen-测"}, []string{"literal"}},
		{Query{HostContains: "CODE", ProcessContains: ".exe", Status: "closed"}, []string{"both", "host"}},
		{Query{HostContains: "DB8", ProcessContains: "EXAMPLE.APP"}, []string{"ip"}},
		{Query{Q: "tools"}, nil},
		{Query{Q: "opt"}, nil},
		{Query{Process: "CODE"}, nil},
		{Query{Host: "code"}, nil},
		{Query{Q: "Code", HostContains: "UNIQUE", ProcessContains: "e.e"}, []string{"process"}},
	}
	for _, tc := range testCases {
		got := pageOf(t, s, tc.q)
		var ids []string
		for _, r := range got.Items {
			ids = append(ids, r.ID)
		}
		if !reflect.DeepEqual(ids, tc.ids) {
			t.Fatalf("%+v: got %v, want %v", tc.q, ids, tc.ids)
		}
	}
	q := Query{Q: "cOdE", Limit: 1, IncludeTotal: true}
	first := pageOf(t, s, q)
	if first.Total == nil || *first.Total != 3 || first.Items[0].ID != "both" {
		t.Fatalf("first: %+v", first)
	}
	writeRows(t, s, Record{ID: "later", Host: "code.test", Status: "closed", Start: now})
	q.Cursor = first.NextCursor
	next := pageOf(t, s, q)
	if next.Total == nil || *next.Total != 3 || next.Items[0].ID != "process" {
		t.Fatalf("continuation: %+v", next)
	}
}

func TestHistoryRefusesUnrelatedDatabaseAndNonFileSidecar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.sqlite")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("CREATE TABLE profiles(id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("opened an unrelated SQLite database")
	}
	path = filepath.Join(t.TempDir(), "history.sqlite")
	if err := os.Mkdir(path+"-wal", 0700); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("opened database with a non-file WAL")
	}
}

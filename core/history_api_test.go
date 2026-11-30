package core

import (
	"core/history"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/metacubex/http/httptest"
)

func TestRequestHistoryHTTPAndRPCShareTheSamePages(t *testing.T) {
	if err := startRequestHistory(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopRequestHistory)
	at := time.Now().UTC().Truncate(time.Second)
	_, err := withRequestHistory(func(s *history.Store) (struct{}, error) {
		return struct{}{}, s.Write([]history.Record{
			{ID: "a", Host: "example.test", Process: "browser.exe", Start: at.UnixMilli(), Status: "failed"},
			{ID: "b", Host: "example.test", Process: "browser.exe", Start: at.UnixMilli(), Status: "failed"},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"limit": {"1"}, "from": {at.Format(time.RFC3339)}, "host": {"example.test"}, "includeTotal": {"true"}}
	read := func() history.Page {
		t.Helper()
		res := httptest.NewRecorder()
		serveRequestHistory(res, httptest.NewRequest("GET", "/history/connections?"+values.Encode(), nil))
		if res.Code != 200 || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("HTTP %d: %s", res.Code, res.Body)
		}
		var page history.Page
		if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	first := read()
	if len(first.Items) != 1 || first.Items[0].ID != "b" || first.NextCursor == "" || first.Total == nil || *first.Total != 2 {
		t.Fatalf("first page: %+v", first)
	}
	values.Set("q", "MPL")
	values.Set("hostContains", ".tEsT")
	values.Set("processContains", "owS")
	values.Set("cursor", first.NextCursor)
	values.Del("includeTotal")
	last := read()
	if len(last.Items) != 1 || last.Items[0].ID != "a" || last.NextCursor != "" || last.Total != nil {
		t.Fatalf("last page: %+v", last)
	}
	args, err := json.Marshal(history.Query{Cursor: first.NextCursor, Limit: 1, From: at.UnixMilli(), Host: "example.test", Q: "MPL", HostContains: ".tEsT", ProcessContains: "owS"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := methodHandlers[historyQueryMethod](&MethodCall{Method: historyQueryMethod, Arguments: args})
	if err != nil || resp.(history.Page).Items[0].ID != last.Items[0].ID {
		t.Fatalf("IPC continuation: %+v, %v", resp, err)
	}
	values.Set("q", "unmatched")
	if p := read(); len(p.Items) != 0 {
		t.Fatalf("HTTP ignored substring filter: %+v", p)
	}
	for _, query := range []string{"from=local", "to=0", "limit=501", "limit=1&limit=2", "cursor=broken", "status=typo", "includeTotal=invalid"} {
		res := httptest.NewRecorder()
		serveRequestHistory(res, httptest.NewRequest("GET", "/history/connections?"+query, nil))
		if res.Code != 400 {
			t.Errorf("query %q returned HTTP %d", query, res.Code)
		}
	}
}

package core

import (
	"core/history"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/hub/route"
)

func init() {
	route.Register(func(r chi.Router) {
		r.Get("/history/connections", serveRequestHistory)
	})
}

func queryRequestHistory(q history.Query) (history.Page, error) {
	return withRequestHistory(func(s *history.Store) (history.Page, error) {
		return s.Query(q)
	})
}

func getRequestHistorySettings() (history.Settings, error) {
	return withRequestHistory((*history.Store).Settings)
}

func setRequestHistorySettings(settings history.Settings) error {
	_, err := withRequestHistory(func(s *history.Store) (struct{}, error) {
		return struct{}{}, s.SetSettings(settings)
	})
	return err
}

func historyTimestamp(value string) (int64, error) {
	if ms, err := strconv.ParseInt(value, 10, 64); err == nil && ms >= 0 {
		return ms, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil && t.UnixMilli() >= 0 {
		return t.UnixMilli(), nil
	}
	return 0, fmt.Errorf("%w: expected RFC3339 or nonnegative Unix milliseconds", history.ErrInvalidQuery)
}

func parseHistoryQuery(raw string) (history.Query, error) {
	var q history.Query
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, fmt.Errorf("%w: malformed query string", history.ErrInvalidQuery)
	}
	for key, entries := range values {
		if len(entries) != 1 {
			return q, fmt.Errorf("%w: repeated parameter %s", history.ErrInvalidQuery, key)
		}
		value := entries[0]
		switch key {
		case "from":
			q.From, err = historyTimestamp(value)
		case "to":
			q.To, err = historyTimestamp(value)
			if err == nil && q.To == 0 {
				return q, fmt.Errorf("%w: to must be after the Unix epoch", history.ErrInvalidQuery)
			}
		case "host":
			q.Host = value
		case "process":
			q.Process = value
		case "q":
			q.Q = value
		case "hostContains":
			q.HostContains = value
		case "processContains":
			q.ProcessContains = value
		case "status":
			q.Status = value
		case "cursor":
			q.Cursor = value
		case "includeTotal":
			q.IncludeTotal, err = strconv.ParseBool(value)
			if err != nil {
				return q, fmt.Errorf("%w: includeTotal must be a boolean", history.ErrInvalidQuery)
			}
		case "limit":
			q.Limit, err = strconv.Atoi(value)
			if err != nil || q.Limit < 1 {
				return q, fmt.Errorf("%w: limit must be a positive integer", history.ErrInvalidQuery)
			}
		default:
			return q, fmt.Errorf("%w: unknown parameter %s", history.ErrInvalidQuery, key)
		}
		if err != nil {
			return q, err
		}
	}
	return q, nil
}

func serveRequestHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	q, err := parseHistoryQuery(r.URL.RawQuery)
	var page history.Page
	if err == nil {
		page, err = withRequestHistory(func(s *history.Store) (history.Page, error) {
			return s.QueryContext(r.Context(), q)
		})
	}
	enc := json.NewEncoder(w)
	if err == nil {
		_ = enc.Encode(page)
		return
	}
	if errors.Is(err, history.ErrInvalidQuery) {
		w.WriteHeader(http.StatusBadRequest)
		_ = enc.Encode(map[string]string{"message": err.Error()})
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = enc.Encode(map[string]string{"message": "Request history is unavailable"})
}

package history

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"

	"github.com/ncruces/go-sqlite3"
)

var ErrInvalidQuery = errors.New("invalid request history query")

func normalizedIP(s string) string {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return s
}

type Query struct {
	From            int64  `json:"from"`
	To              int64  `json:"to"`
	Host            string `json:"host"`
	Process         string `json:"process"`
	Q               string `json:"q,omitempty"`
	HostContains    string `json:"hostContains,omitempty"`
	ProcessContains string `json:"processContains,omitempty"`
	Status          string `json:"status"`
	Cursor          string `json:"cursor"`
	Limit           int    `json:"limit"`
	IncludeTotal    bool   `json:"includeTotal,omitempty"`
}

func foldText(text string) string {
	return strings.Map(func(r rune) rune {
		if r <= unicode.MaxASCII {
			return unicode.ToLower(r)
		}
		// Map every member of a Unicode simple-fold class to the same spelling.
		first := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			first = min(first, next)
		}
		return unicode.ToLower(first)
	}, text)
}

func historyFold(ctx sqlite3.Context, args ...sqlite3.Value) {
	text := args[0].Text()
	if args[1].Bool() {
		text = text[strings.LastIndexAny(text, "/\\")+1:]
	}
	ctx.ResultText(foldText(text))
}

func foldedColumn(column string) string {
	return "CASE WHEN octet_length(" + column + ")=length(" + column + ") THEN lower(" + column + ") ELSE history_fold(" + column + ",0) END"
}

type Page struct {
	Items      []Record `json:"items"`
	NextCursor string   `json:"nextCursor"`
	Total      *int64   `json:"total,omitempty"`
}

type position struct {
	watermark int64
	start     int64
	seq       int64
}

func (p position) encode() string {
	var data [24]byte
	binary.BigEndian.PutUint64(data[:8], uint64(p.watermark))
	binary.BigEndian.PutUint64(data[8:16], uint64(p.start))
	binary.BigEndian.PutUint64(data[16:], uint64(p.seq))
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func decode(cursor string) (position, error) {
	if len(cursor) != 32 {
		return position{}, fmt.Errorf("%w: malformed cursor", ErrInvalidQuery)
	}
	data, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return position{}, fmt.Errorf("%w: malformed cursor", ErrInvalidQuery)
	}
	p := position{int64(binary.BigEndian.Uint64(data[:8])), int64(binary.BigEndian.Uint64(data[8:16])), int64(binary.BigEndian.Uint64(data[16:]))}
	if p.start <= 0 || p.seq <= 0 || p.watermark < p.seq {
		return position{}, fmt.Errorf("%w: invalid cursor position", ErrInvalidQuery)
	}
	return p, nil
}

func (s *Store) Query(q Query) (Page, error) {
	return s.QueryContext(context.Background(), q)
}

func (s *Store) QueryContext(ctx context.Context, q Query) (Page, error) {
	if q.Limit < 0 || q.Limit > 500 {
		return Page{}, fmt.Errorf("%w: limit must be 1..500", ErrInvalidQuery)
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	if q.From < 0 || q.To < 0 || (q.To != 0 && q.From >= q.To) {
		return Page{}, fmt.Errorf("%w: invalid start time range", ErrInvalidQuery)
	}
	switch q.Status {
	case "", "active", "closed", "failed", "interrupted":
	default:
		return Page{}, fmt.Errorf("%w: unknown status", ErrInvalidQuery)
	}
	var p position
	var err error
	if q.Cursor != "" {
		p, err = decode(q.Cursor)
		if err != nil {
			return Page{}, err
		}
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Page{}, err
	}
	defer tx.Rollback()
	if q.Cursor == "" {
		if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(seq),0) FROM records").Scan(&p.watermark); err != nil {
			return Page{}, err
		}
	}
	stmt, args := q.selectRecords("seq,"+columns, p)
	rows, err := tx.QueryContext(ctx, stmt+" ORDER BY start DESC,seq DESC LIMIT ?", append(args, q.Limit+1)...)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	page := Page{Items: make([]Record, 0, min(q.Limit, 100))}
	for rows.Next() {
		if len(page.Items) == q.Limit {
			page.NextCursor = p.encode()
			break
		}
		var r Record
		var chains string
		if err := rows.Scan(&p.seq, &r.ID, &r.Host, &r.DestinationIP, &r.DestinationPort, &r.Process, &r.ProcessPath, &r.Network, &r.Rule, &r.RulePayload, &chains, &r.Start, &r.End, &r.Upload, &r.Download, &r.Status, &r.Failure); err != nil {
			return Page{}, err
		}
		if err := json.Unmarshal([]byte(chains), &r.Chains); err != nil {
			return Page{}, err
		}
		p.start = r.Start
		page.Items = append(page.Items, r)
	}
	if err := rows.Err(); err != nil {
		return Page{}, err
	}
	if err := rows.Close(); err != nil {
		return Page{}, err
	}
	if q.IncludeTotal {
		total := int64(len(page.Items))
		if q.Cursor != "" || page.NextCursor != "" {
			total, err = q.count(ctx, tx, p)
			if err != nil {
				return Page{}, err
			}
		}
		page.Total = &total
	}
	return page, nil
}

func (q Query) count(ctx context.Context, tx *sql.Tx, p position) (int64, error) {
	var total int64
	if q.Cursor == "" && q.From == 0 && q.To == 0 && q.Host == "" && q.Process == "" && q.Status == "" &&
		q.Q == "" && q.HostContains == "" && q.ProcessContains == "" {
		err := tx.QueryRowContext(ctx, "SELECT finished_count + (SELECT count(*) FROM records WHERE status='active') FROM settings WHERE singleton=1").Scan(&total)
		return total, err
	}
	q.Cursor = ""
	stmt, args := q.selectRecords("count(*) AS n", p)
	err := tx.QueryRowContext(ctx, "SELECT sum(n) FROM ("+stmt+")", args...).Scan(&total)
	return total, err
}

func (q Query) selectRecords(fields string, p position) (string, []any) {
	conditions := []string{"seq<=?"}
	args := []any{p.watermark}
	add := func(clause string, values ...any) {
		conditions = append(conditions, clause)
		args = append(args, values...)
	}
	if q.Cursor != "" {
		add("(start,seq)<(?,?)", p.start, p.seq)
	}
	if q.From != 0 {
		add("start>=?", q.From)
	}
	if q.To != 0 {
		add("start<?", q.To)
	}
	if q.Process != "" {
		add("process=?", q.Process)
	}
	if q.Status != "" {
		add("status=?", q.Status)
	}
	if q.Q != "" || q.HostContains != "" || q.ProcessContains != "" {
		contains := func(needle string, fields ...string) {
			if needle == "" {
				return
			}
			folded := foldText(needle)
			clauses := make([]string, 0, len(fields))
			for _, field := range fields {
				clauses = append(clauses, "instr("+field+",?)>0")
				args = append(args, folded)
			}
			conditions = append(conditions, "("+strings.Join(clauses, " OR ")+")")
		}
		host, ip := foldedColumn("host"), foldedColumn("destination_ip")
		name := `CASE WHEN process='' AND process_path<>'' THEN history_fold(process_path,1)
			WHEN instr(process,'/') OR instr(process,'\') THEN history_fold(process,1) ELSE ` + foldedColumn("process") + " END"
		contains(q.Q, host, ip, name)
		contains(q.HostContains, host, ip)
		contains(q.ProcessContains, name)
	}
	stmt := "SELECT " + fields + " FROM records WHERE " + strings.Join(conditions, " AND ")
	if ip, err := netip.ParseAddr(q.Host); err == nil {
		// Merge two ordered index scans so a popular IP needs only one page of rows.
		stmt += " AND host=? AND destination_ip<>? UNION ALL " + stmt + " AND destination_ip=?"
		baseArgs := args
		address := ip.Unmap().String()
		args = append(args, address, address)
		args = append(args, baseArgs...)
		args = append(args, address)
	} else if q.Host != "" {
		stmt += " AND host=?"
		args = append(args, q.Host)
	}
	return stmt, args
}

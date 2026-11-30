package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

type Record struct {
	ID              string   `json:"id"`
	Host            string   `json:"host"`
	DestinationIP   string   `json:"destinationIP"`
	DestinationPort string   `json:"destinationPort"`
	Process         string   `json:"process"`
	ProcessPath     string   `json:"processPath,omitempty"`
	Network         string   `json:"network"`
	Rule            string   `json:"rule"`
	RulePayload     string   `json:"rulePayload"`
	Chains          []string `json:"chains"`
	Start           int64    `json:"start"`
	End             int64    `json:"end"`
	Upload          int64    `json:"upload"`
	Download        int64    `json:"download"`
	Status          string   `json:"status"`
	Failure         string   `json:"failure"`
}

type Settings struct {
	Days       int   `json:"days"`
	MaxRecords int64 `json:"maxRecords"`
}

type Store struct {
	db          *sql.DB
	writer      sync.Mutex
	maintenance context.Context
	stop        context.CancelFunc
	wake        chan struct{}
	done        chan struct{}
}

const schema = `
CREATE TABLE IF NOT EXISTS records (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL, host TEXT NOT NULL COLLATE NOCASE,
  destination_ip TEXT NOT NULL COLLATE NOCASE, destination_port TEXT NOT NULL,
  process TEXT NOT NULL COLLATE NOCASE, process_path TEXT NOT NULL DEFAULT '', network TEXT NOT NULL,
  rule TEXT NOT NULL, rule_payload TEXT NOT NULL, chains TEXT NOT NULL,
  start INTEGER NOT NULL, end INTEGER NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','closed','failed','interrupted')), failure TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_time ON records(start,seq);
CREATE INDEX IF NOT EXISTS records_host ON records(host,start,seq);
CREATE INDEX IF NOT EXISTS records_ip ON records(destination_ip,start,seq);
CREATE INDEX IF NOT EXISTS records_process ON records(process,start,seq);
CREATE INDEX IF NOT EXISTS records_status ON records(status,start,seq);
CREATE INDEX IF NOT EXISTS records_finished ON records(start,seq) WHERE status <> 'active';

CREATE TABLE IF NOT EXISTS settings (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1), days INTEGER NOT NULL,
  max_records INTEGER NOT NULL, finished_count INTEGER NOT NULL
);
INSERT OR IGNORE INTO settings VALUES(1,30,0,0);
CREATE TRIGGER IF NOT EXISTS count_insert AFTER INSERT ON records WHEN new.status <> 'active'
BEGIN UPDATE settings SET finished_count=finished_count+1 WHERE singleton=1; END;
CREATE TRIGGER IF NOT EXISTS count_finish AFTER UPDATE OF status ON records
WHEN old.status='active' AND new.status<>'active'
BEGIN UPDATE settings SET finished_count=finished_count+1 WHERE singleton=1; END;
CREATE TRIGGER IF NOT EXISTS count_delete AFTER DELETE ON records WHEN old.status <> 'active'
BEGIN UPDATE settings SET finished_count=finished_count-1 WHERE singleton=1; END;
PRAGMA application_id=0x46434853;
PRAGMA user_version=2;`

func Open(path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := prepareFile(path); err != nil {
		return nil, err
	}
	db, err := driver.Open(path, func(c *sqlite3.Conn) error {
		if err := c.CreateFunction("history_fold", 2, sqlite3.DETERMINISTIC|sqlite3.INNOCUOUS, historyFold); err != nil {
			return err
		}
		return c.Exec("PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA synchronous=FULL")
	})
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	store := &Store{db: db}
	if err := store.initialize(); err != nil {
		db.Close()
		return nil, err
	}
	store.maintenance, store.stop = context.WithCancel(context.Background())
	store.wake = make(chan struct{}, 1)
	store.done = make(chan struct{})
	go store.maintain()
	return store, nil
}

func prepareFile(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("request history expects a regular file at %s", path+suffix)
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Close()
}

func (s *Store) initialize() error {
	var version, appID int
	if err := s.db.QueryRow("SELECT user_version, application_id FROM pragma_user_version, pragma_application_id").Scan(&version, &appID); err != nil {
		return err
	}
	if version != 0 || appID != 0 {
		if appID != 0x46434853 {
			return errors.New("file does not belong to request history")
		}
	} else {
		var occupied bool
		if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema)").Scan(&occupied); err != nil {
			return err
		}
		if occupied {
			return errors.New("refusing to use an existing unrelated database for history")
		}
	}
	if version > 2 {
		return fmt.Errorf("request history schema %d is newer than supported", version)
	}
	if _, err := s.db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		return err
	}
	var migration string
	switch version {
	case 0:
		migration = schema
	case 1:
		migration = "ALTER TABLE records ADD COLUMN process_path TEXT NOT NULL DEFAULT ''; PRAGMA user_version=2"
	}
	if migration != "" {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.Exec(migration); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec("UPDATE records SET status='interrupted' WHERE status='active'"); err != nil {
		return err
	}
	return nil
}

func (s *Store) Close() error {
	s.stop()
	<-s.done
	return s.db.Close()
}

const columns = `id,host,destination_ip,destination_port,process,process_path,network,rule,rule_payload,chains,start,end,upload,download,status,failure`

const upsert = `INSERT INTO records (` + columns + `) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  host=excluded.host,destination_ip=excluded.destination_ip,destination_port=excluded.destination_port,
  process=excluded.process,process_path=coalesce(nullif(excluded.process_path,''),records.process_path),
  network=excluded.network,rule=excluded.rule,rule_payload=excluded.rule_payload,
  chains=excluded.chains,end=excluded.end,
  upload=max(records.upload,excluded.upload),download=max(records.download,excluded.download),
  status=excluded.status,failure=excluded.failure
WHERE records.status='active' OR (records.status='interrupted' AND excluded.status<>'active')`

func (s *Store) Write(records []Record) error {
	if len(records) == 0 {
		return nil
	}
	s.writer.Lock()
	defer s.writer.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(upsert)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range records {
		if r.ID == "" || r.Start <= 0 {
			return errors.New("request history needs a connection ID and start time")
		}
		chains := r.Chains
		if chains == nil {
			chains = []string{}
		}
		data, err := json.Marshal(chains)
		if err != nil {
			return err
		}
		if _, err = stmt.Exec(r.ID, normalizedIP(r.Host), normalizedIP(r.DestinationIP), r.DestinationPort, r.Process, r.ProcessPath, r.Network, r.Rule, r.RulePayload, string(data), r.Start, r.End, r.Upload, r.Download, r.Status, r.Failure); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(trimCount, len(records)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Settings() (Settings, error) {
	var v Settings
	err := s.db.QueryRow("SELECT days,max_records FROM settings WHERE singleton=1").Scan(&v.Days, &v.MaxRecords)
	return v, err
}

func (s *Store) SetSettings(v Settings) error {
	if v.Days < 1 || v.Days > 36500 || v.MaxRecords < 0 {
		return errors.New("days must be 1..36500 and maxRecords must be nonnegative")
	}
	s.writer.Lock()
	_, err := s.db.Exec("UPDATE settings SET days=?,max_records=? WHERE singleton=1", v.Days, v.MaxRecords)
	s.writer.Unlock()
	if err != nil {
		return err
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func (s *Store) maintain() {
	defer close(s.done)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if err := s.Prune(); err != nil && s.maintenance.Err() == nil {
			log.Printf("request history cleanup: %v", err)
		}
		select {
		case <-s.maintenance.Done():
			return
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

const trimCount = `DELETE FROM records WHERE seq IN (
  SELECT seq FROM records WHERE status <> 'active' ORDER BY start,seq LIMIT (
    SELECT CASE WHEN max_records>0 THEN max(0,min(?,finished_count-max_records)) ELSE 0 END
    FROM settings WHERE singleton=1
  )
)`

const trimAge = `DELETE FROM records WHERE seq IN (
  SELECT seq FROM records WHERE status <> 'active'
  AND start < (SELECT ? - days*86400000 FROM settings WHERE singleton=1)
  ORDER BY start,seq LIMIT ?
)`

func (s *Store) Prune() error {
	const batchSize = 1024
	now := time.Now().UnixMilli()
	for _, q := range []struct {
		stmt string
		args []any
	}{{trimAge, []any{now, batchSize}}, {trimCount, []any{batchSize}}} {
		for {
			if err := s.maintenance.Err(); err != nil {
				return err
			}
			s.writer.Lock()
			result, err := s.db.ExecContext(s.maintenance, q.stmt, q.args...)
			s.writer.Unlock()
			if err != nil {
				return err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if n < batchSize {
				break
			}
		}
	}
	return nil
}

package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

func TestOpsRequireExistingDatabase(t *testing.T) {
	key := strings.Repeat("11", 32)
	for _, kind := range []string{"missing", "empty", "unrelated", "future", "incomplete"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input.db")
			switch kind {
			case "empty":
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "unrelated", "future", "incomplete":
				db, err := sqlite.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				query := map[string]string{"unrelated": "DROP TABLE schema_migrations", "future": "INSERT INTO schema_migrations VALUES(99,0)", "incomplete": "DROP TABLE events"}[kind]
				if _, err := db.Exec(query); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil && kind != "missing" {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"backup", "--out", path + ".backup"}, {"check-db"}, {"verify-keys", "--master-key", key}, {"keyrotate", "--old-key", key, "--new-key", key}} {
				cmd := append([]string{"powguard"}, args...)
				if handled, code := runOps(append(cmd, "--db", path)); !handled || code != 1 {
					t.Fatalf("%s: handled=%v code=%d", args[0], handled, code)
				}
			}
			after, err := os.ReadFile(path)
			if kind == "missing" && !os.IsNotExist(err) || kind != "missing" && (err != nil || !bytes.Equal(before, after)) {
				t.Errorf("source changed: %v", err)
			}
			if _, err := os.Stat(path + ".backup"); !os.IsNotExist(err) {
				t.Error("unexpected backup")
			}
		})
	}
	if handled, code := runOps([]string{"powguard", "bakcup"}); !handled || code != 2 {
		t.Error("unknown command must not start the server")
	}
}

func TestBackupPreservesV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	schema, err := os.ReadFile("../../internal/store/sqlite/migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at INTEGER NOT NULL); INSERT INTO schema_migrations VALUES(1,0);` + string(schema)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, code := runOps([]string{"powguard", "backup", "--db", path, "--out", path + ".backup"}); code != 0 {
		t.Fatal("backup failed")
	}
	for _, file := range []string{path, path + ".backup"} {
		if _, code := runOps([]string{"powguard", "check-db", "--db", file}); code != 0 {
			t.Fatal("check failed")
		}
		ro, err := sqlite.OpenExistingReadOnly(file)
		if err != nil {
			t.Fatal(err)
		}
		var version int
		if err := ro.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version); err != nil || version != 1 {
			t.Fatalf("version=%d err=%v", version, err)
		}
		if _, err := ro.Exec(`DELETE FROM sites`); err == nil {
			t.Error("write to read-only database succeeded")
		}
		ro.Close()
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("v1 database changed: %v", err)
	}
}

func TestOnlineBackupIncludesWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "live.db")
	db, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := sqlite.NewEventRepo(db).Insert(&model.Event{Type: "challenge"}); err != nil {
		t.Fatal(err)
	}
	if _, code := runOps([]string{"powguard", "backup", "--db", path, "--out", path + ".copy"}); code != 0 {
		t.Fatal("backup failed")
	}
	copyDB, err := sqlite.OpenExistingReadOnly(path + ".copy")
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	if n, err := sqlite.NewEventRepo(copyDB).Count(); err != nil || n != 1 {
		t.Fatalf("missing WAL event: n=%d err=%v", n, err)
	}
}

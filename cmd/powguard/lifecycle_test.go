package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sseaan/powguard/internal/store/sqlite"
)

func TestServerProcess(t *testing.T) {
	if os.Getenv("POWGUARD_TEST_CHILD") != "1" {
		return
	}
	os.Args = os.Args[:1]
	main()
}

// 用实际信号和独立测试进程覆盖 main 的启动、排空与退出路径。
func startServer(t *testing.T, dbPath string) (string, func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires SIGTERM")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServerProcess$")
	cmd.Env = []string{"POWGUARD_TEST_CHILD=1", "POWGUARD_ADDR=127.0.0.1:0", "POWGUARD_DB_PATH=" + dbPath,
		"POWGUARD_MASTER_KEY=" + strings.Repeat("11", 32), "POWGUARD_SITE_SECRET=test-only", "GORACE=atexit_sleep_ms=0"}
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	})
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		var entry struct{ Msg, Addr string }
		if json.Unmarshal(lines.Bytes(), &entry) == nil && entry.Msg == "powguard listening" {
			return "http://" + entry.Addr, func() {
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				var bye bool
				for lines.Scan() {
					bye = bye || strings.Contains(lines.Text(), `"msg":"bye"`)
				}
				if err := cmd.Wait(); err != nil || !bye {
					t.Fatalf("shutdown: %v, bye=%t, context=%v", err, bye, ctx.Err())
				}
			}
		}
		t.Log(lines.Text())
	}
	t.Fatalf("server failed to start: %v", lines.Err())
	return "", nil
}

func TestRestartAfterLastSiteDeleted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.db")
	_, stop := startServer(t, path)
	stop()
	db, err := sqlite.OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlite.NewSiteRepo(db).SoftDelete("twikoo"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		url, stop := startServer(t, path)
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(url + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !strings.Contains(string(body), "暂无可用站点") || strings.Contains(string(body), "<cap-widget") {
			t.Fatalf("demo after deletion: %s %v", resp.Status, err)
		}
		stop()
	}
	db, err = sqlite.OpenExistingReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sites := sqlite.NewSiteRepo(db)
	if n, err := sites.Count(); err != nil || n != 0 {
		t.Fatalf("unexpected site created: %d %v", n, err)
	}
	if m, err := sites.GetBySlugAny("twikoo"); err != nil || !m.Deleted {
		t.Fatalf("missing deletion record: %v", err)
	}
}

func TestStartupRejectsMismatchedMasterKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite3")
	_, stop := startServer(t, path)
	stop()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServerProcess$")
	cmd.Env = []string{"POWGUARD_TEST_CHILD=1", "POWGUARD_ADDR=127.0.0.1:0", "POWGUARD_DB_PATH=" + path, "POWGUARD_MASTER_KEY=" + strings.Repeat("22", 32)}
	out, err := cmd.CombinedOutput()
	if err == nil || ctx.Err() != nil || !strings.Contains(string(out), "verify stored keys failed") || strings.Contains(string(out), "powguard listening") {
		t.Fatalf("unexpected startup result: %v %s", err, out)
	}
}

func TestGracefulShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.db")
	url, stop := startServer(t, path)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Post(url+"/twikoo/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	stop()
	db, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if n, err := sqlite.NewEventRepo(db).Count(); err != nil || n != 1 {
		t.Fatalf("events after shutdown: %d, %v", n, err)
	}
}

package events

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

func newSinkWithDB(t *testing.T, buffer int) (*Sink, *sqlite.EventRepo, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "e.sqlite3")
	db, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := sqlite.NewEventRepo(db)
	return NewSink(repo, []byte("ip-digest-key-32-bytes_________"), buffer), repo, db
}

func newSink(t *testing.T) (*Sink, *sqlite.EventRepo) {
	sink, repo, _ := newSinkWithDB(t, 64)
	return sink, repo
}

func waitForStats(t *testing.T, sink *Sink, cond func(Stats) bool) Stats {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st := sink.Stats()
		if cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 stats 超时：%+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestIPDigest(t *testing.T) {
	sink, _ := newSink(t)
	d := sink.IPDigest("1.2.3.4")
	if len(d) != 16 {
		t.Fatalf("digest 长度：%d", len(d))
	}
	if d != sink.IPDigest("1.2.3.4") {
		t.Error("同 IP 摘要应稳定")
	}
	if d == sink.IPDigest("1.2.3.5") {
		t.Error("不同 IP 应不同")
	}
	if sink.IPDigest("") != "" {
		t.Error("空 IP 应返回空串")
	}
	// 不含明文 IP
	if strings.Contains(d, "1.2.3.4") {
		t.Error("digest 不应包含明文 IP")
	}
}

func TestEmitFlushes(t *testing.T) {
	sink, repo := newSink(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink.Start(ctx)

	for i := 0; i < 10; i++ {
		sink.Emit(&model.Event{SiteSlug: "twikoo", Type: "challenge", Outcome: "pass", Protocol: "format1"})
	}
	// flushEvery=200ms；等最多 2 秒
	deadline := time.Now().Add(2 * time.Second)
	for {
		list, _ := repo.List(sqlite.EventFilter{Limit: 100})
		if len(list) >= 10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("事件未落库：%d", len(list))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 落库事件含 IP 摘要吗？Emit 前调用方填 IPDigest（handler 负责）；sink 只透传
}

func TestEmitDropsWhenFull(t *testing.T) {
	sink := NewSink(nil, []byte("k"), 1) // 容量 1，不启动消费协程
	sink.Emit(&model.Event{Type: "a"})
	sink.Emit(&model.Event{Type: "b"}) // 缓冲满，非阻塞丢弃
	if sink.Dropped() == 0 {
		t.Error("缓冲满应计数丢弃")
	}
}

func TestCloseDrainsAndRejectsLateEvents(t *testing.T) {
	sink, repo := newSink(t)
	sink.Start(context.Background())
	sink.Emit(&model.Event{Type: "challenge"})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				sink.Emit(&model.Event{Type: "challenge"})
				_ = sink.Stats()
			}
			if err := sink.Close(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	sink.Emit(&model.Event{Type: "late"})
	n, err := repo.Count()
	if err != nil || n < 1 || n+sink.Dropped() != 82 || sink.Dropped() == 0 {
		t.Fatalf("written=%d dropped=%d err=%v", n, sink.Dropped(), err)
	}
	st := sink.Stats()
	if st.QueueDepth != 0 || st.Written != n || st.WriteFailed != 0 ||
		st.Dropped != sink.Dropped() || st.Written+st.Dropped != 82 {
		t.Fatalf("stats 不一致：%+v count=%d", st, n)
	}
}

func TestCloseRespectsDeadline(t *testing.T) {
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "blocked.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// 占用唯一连接，确保排空在等待数据库，不依赖 goroutine 调度时机。
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	repo := sqlite.NewEventRepo(db)
	sink := NewSink(repo, nil, 1)
	sink.Emit(&model.Event{Type: "challenge"})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := sink.Close(ctx); err != context.DeadlineExceeded {
		t.Fatalf("Close: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n, err := repo.Count(); err != nil || n != 1 {
		t.Fatalf("events after drain: %d, %v", n, err)
	}
}

func TestSinkFlushesAtBatchSize(t *testing.T) {
	sink, repo, db := newSinkWithDB(t, 256)
	sink.flushEvery = time.Hour // 证明由 64 条阈值触发，而非定时器。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink.Start(ctx)
	for i := 0; i < 64; i++ {
		sink.Emit(&model.Event{Ts: 1234, SiteSlug: "s", Type: "challenge",
			Outcome: "pass", Reason: fmt.Sprintf("e%02d", i), Protocol: "format1"})
	}
	st := waitForStats(t, sink, func(st Stats) bool { return st.Written >= 64 })
	if st.WriteFailed != 0 || st.LastWriteFailureMs != 0 || st.QueueDepth != 0 {
		t.Fatalf("batch64 stats 异常：%+v", st)
	}
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT reason FROM events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		var reason string
		if err := rows.Scan(&reason); err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("e%02d", i); reason != want {
			t.Fatalf("第 %d 条顺序错误：%q want=%q", i, reason, want)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n, err := repo.Count(); err != nil || n != 64 {
		t.Fatalf("count=%d err=%v", n, err)
	}
}

func TestSinkStatsQueueAndDrops(t *testing.T) {
	sink, repo, _ := newSinkWithDB(t, 2)
	for i := 0; i < 2; i++ {
		sink.Emit(&model.Event{Ts: int64(100 + i), Type: "challenge"})
	}
	st := sink.Stats()
	if st.QueueDepth != 2 || st.Dropped != 0 || st.Written != 0 {
		t.Fatalf("队列统计异常：%+v", st)
	}
	sink.Emit(&model.Event{Ts: 102, Type: "challenge"})
	st = sink.Stats()
	if st.QueueDepth != 2 || st.Dropped != 1 {
		t.Fatalf("满队列应丢弃并计数：%+v", st)
	}
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	st = sink.Stats()
	if st.QueueDepth != 0 || st.Written != 2 || st.Dropped != 1 ||
		st.WriteFailed != 0 || st.LastWriteFailureMs != 0 {
		t.Fatalf("关闭排空后 stats 异常：%+v", st)
	}
	if n, err := repo.Count(); err != nil || n != 2 {
		t.Fatalf("count=%d err=%v", n, err)
	}
}

func TestSinkWriteFailureStatsAndRecovery(t *testing.T) {
	sink, repo, db := newSinkWithDB(t, 256)
	if _, err := db.Exec(`CREATE TRIGGER fail_event BEFORE INSERT ON events
		WHEN NEW.reason = 'inject' BEGIN SELECT RAISE(ABORT, 'injected sink failure'); END`); err != nil {
		t.Fatal(err)
	}
	sink.flushEvery = time.Hour
	sink.Start(context.Background())
	const badCount = 64
	for i := 0; i < badCount; i++ {
		reason := "ok"
		if i == 40 {
			reason = "inject"
		}
		sink.Emit(&model.Event{Ts: 1000 + int64(i), SiteSlug: "s", Type: "challenge",
			Outcome: "fail", Reason: reason, Protocol: "format1",
			Meta: `{"noise":"does-not-appear-in-stats"}`})
	}
	st := waitForStats(t, sink, func(st Stats) bool { return st.WriteFailed >= badCount })
	if st.Written != 0 || st.LastWriteFailureMs <= 0 || st.LastBatchUs < 0 ||
		st.QueueDepth != 0 || st.Dropped != 0 {
		t.Fatalf("失败批次 stats 异常：%+v", st)
	}
	if n, err := repo.Count(); err != nil || n != 0 {
		t.Fatalf("失败批次应整体回滚：count=%d err=%v", n, err)
	}
	if _, err := db.Exec(`DROP TRIGGER fail_event`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		sink.Emit(&model.Event{Ts: 2000 + int64(i), Type: "challenge", Outcome: "pass", Protocol: "format1"})
	}
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	st = sink.Stats()
	if st.Written != 3 || st.WriteFailed != badCount || st.Dropped != 0 || st.QueueDepth != 0 {
		t.Fatalf("恢复后 stats 异常：%+v", st)
	}
	if n, err := repo.Count(); err != nil || n != 3 {
		t.Fatalf("恢复后 count=%d err=%v", n, err)
	}
}

func TestSinkStatsConcurrent(t *testing.T) {
	sink, repo, _ := newSinkWithDB(t, 256)
	sink.Start(context.Background())
	const total = 200
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range total / 4 {
				sink.Emit(&model.Event{Type: "challenge"})
				_ = sink.Stats()
			}
		})
	}
	wg.Wait()
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := sink.Stats()
	if st.Written != total || st.Dropped != 0 || st.WriteFailed != 0 ||
		st.QueueDepth != 0 || st.LastWriteFailureMs != 0 {
		t.Fatalf("并发 stats 异常：%+v", st)
	}
	if n, err := repo.Count(); err != nil || n != total {
		t.Fatalf("count=%d err=%v", n, err)
	}
}

func TestBuildMeta(t *testing.T) {
	if BuildMeta(nil) != "{}" {
		t.Error("空 map 应输出 {}")
	}
	if BuildMeta(map[string]string{"ua": "chrome"}) != `{"ua":"chrome"}` {
		t.Error("白名单序列化错误")
	}
}

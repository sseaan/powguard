package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sseaan/powguard/internal/store/model"
)

func openEventBatchDB(tb testing.TB) (*EventRepo, *sql.DB) {
	tb.Helper()
	db, err := Open(filepath.Join(tb.TempDir(), "events-batch.sqlite3"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	return NewEventRepo(db), db
}

func TestInsertBatchOrderAndIDs(t *testing.T) {
	repo, db := openEventBatchDB(t)
	base := int64(1_700_000_000_000)
	dur := int64(17)
	batch := make([]*model.Event, 0, 5)
	for i := 0; i < 5; i++ {
		e := &model.Event{
			Ts:       base,
			SiteSlug: "twikoo",
			Type:     "challenge",
			Outcome:  "pass",
			Reason:   fmt.Sprintf("r%d", i),
			Protocol: "format1",
			IPDigest: "digest",
			TokenID:  fmt.Sprintf("t%d", i),
			Meta:     fmt.Sprintf(`{"i":%d}`, i),
		}
		if i == 2 {
			e.DurMs = &dur
		}
		batch = append(batch, e)
	}
	if err := repo.InsertBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	for i, e := range batch {
		if e.ID <= 0 {
			t.Fatalf("batch[%d] ID 未回填：%d", i, e.ID)
		}
		if i > 0 && e.ID <= batch[i-1].ID {
			t.Fatalf("ID 未按插入顺序递增：%d <= %d", e.ID, batch[i-1].ID)
		}
	}

	rows, err := db.Query(`SELECT id, reason FROM events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		var id int64
		var reason string
		if err := rows.Scan(&id, &reason); err != nil {
			t.Fatal(err)
		}
		if i >= len(batch) {
			t.Fatalf("多出行：%d", i)
		}
		wantReason := fmt.Sprintf("r%d", i)
		if reason != wantReason || id != batch[i].ID {
			t.Fatalf("第 %d 行顺序/ID 不一致：id=%d reason=%q want=%d/%q",
				i, id, reason, batch[i].ID, wantReason)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	list, err := repo.List(EventFilter{Limit: 10})
	if err != nil || len(list) != len(batch) {
		t.Fatalf("List：%d err=%v", len(list), err)
	}
	// 相同 ts 按 id 倒序返回，应正好是插入顺序的逆序。
	for i, e := range list {
		want := fmt.Sprintf("r%d", len(batch)-1-i)
		if e.Reason != want {
			t.Fatalf("List[%d]=%q want=%q", i, e.Reason, want)
		}
		if e.Reason == "r2" && (e.DurMs == nil || *e.DurMs != dur || e.Meta != `{"i":2}`) {
			t.Fatalf("字段读回不一致：%+v", e)
		}
	}
}

func TestInsertBatchEmpty(t *testing.T) {
	repo, _ := openEventBatchDB(t)
	if err := repo.InsertBatch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertBatch(context.Background(), []*model.Event{}); err != nil {
		t.Fatal(err)
	}
	if err := (&EventRepo{}).InsertBatch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if n, err := repo.Count(); err != nil || n != 0 {
		t.Fatalf("空批后事件数：%d err=%v", n, err)
	}
}

func TestInsertBatchFailureRollsBackAndHidesContent(t *testing.T) {
	repo, db := openEventBatchDB(t)
	if _, err := db.Exec(`CREATE TRIGGER fail_batch BEFORE INSERT ON events
		WHEN NEW.type = 'boom' BEGIN SELECT RAISE(ABORT, 'injected batch failure'); END`); err != nil {
		t.Fatal(err)
	}
	batch := []*model.Event{
		{Ts: 1000, SiteSlug: "sentinel-site-value", Type: "challenge", Outcome: "pass",
			Reason: "ok-0", Protocol: "format1", IPDigest: "sentinel-digest-value",
			TokenID: "sentinel-token-value", Meta: `{"secret":"sentinel-meta-value"}`},
		{Ts: 2000, SiteSlug: "sentinel-site-value", Type: "boom", Outcome: "fail",
			Reason: "injected", Protocol: "format1", IPDigest: "sentinel-digest-value",
			TokenID: "sentinel-token-value", Meta: `{"secret":"sentinel-meta-value"}`},
		{Ts: 3000, SiteSlug: "sentinel-site-value", Type: "challenge", Outcome: "pass",
			Reason: "ok-1", Protocol: "format1"},
	}
	for i := range batch {
		batch[i].ID = int64(900 + i)
	}
	err := repo.InsertBatch(context.Background(), batch)
	if err == nil {
		t.Fatal("注入失败应返回错误")
	}
	if !strings.Contains(err.Error(), "injected batch failure") {
		t.Fatalf("错误应含 SQLite 失败原因：%v", err)
	}
	for _, secret := range []string{
		"sentinel-site-value", "sentinel-digest-value",
		"sentinel-token-value", "sentinel-meta-value",
	} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("失败摘要泄露事件内容 %q：%v", secret, err)
		}
	}
	for i, e := range batch {
		if e.ID != int64(900+i) {
			t.Fatalf("失败批次不应修改 batch[%d].ID：%d", i, e.ID)
		}
	}
	if n, err := repo.Count(); err != nil || n != 0 {
		t.Fatalf("失败批次应整体回滚：count=%d err=%v", n, err)
	}

	if _, err := db.Exec(`DROP TRIGGER fail_batch`); err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertBatch(context.Background(), batch); err != nil {
		t.Fatalf("移除故障后重试：%v", err)
	}
	for i, e := range batch {
		if e.ID <= 0 || e.ID == int64(900+i) {
			t.Fatalf("提交成功后应回填新 ID：batch[%d]=%d", i, e.ID)
		}
	}
	if n, err := repo.Count(); err != nil || n != int64(len(batch)) {
		t.Fatalf("重试后事件数：%d err=%v", n, err)
	}
}

func TestInsertBatchRejectsNilEvent(t *testing.T) {
	repo, _ := openEventBatchDB(t)
	err := repo.InsertBatch(context.Background(), []*model.Event{
		{Type: "challenge"},
		nil,
	})
	if err == nil || !strings.Contains(err.Error(), "nil event") {
		t.Fatalf("nil 事件应失败：%v", err)
	}
	if n, err := repo.Count(); err != nil || n != 0 {
		t.Fatalf("含 nil 的批次应整体失败：count=%d err=%v", n, err)
	}
}

func TestInsertBatchContextCanceled(t *testing.T) {
	repo, _ := openEventBatchDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := &model.Event{Type: "challenge"}
	err := repo.InsertBatch(ctx, []*model.Event{e})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回 context.Canceled：%v", err)
	}
	if e.ID != 0 {
		t.Fatalf("取消批次不应回填 ID：%d", e.ID)
	}
	if n, err := repo.Count(); err != nil || n != 0 {
		t.Fatalf("取消批次不应写入：count=%d err=%v", n, err)
	}
}

const benchBatchSize = 64

func benchEvent(i int) *model.Event {
	return &model.Event{
		Ts:       1_700_000_000_000 + int64(i),
		SiteSlug: "bench",
		Type:     "challenge",
		Outcome:  "pass",
		Protocol: "format1",
		IPDigest: "digest",
		TokenID:  fmt.Sprintf("t%d", i),
		Meta:     `{"k":"v"}`,
	}
}

func clearBenchEvents(b *testing.B, db *sql.DB) {
	b.Helper()
	if _, err := db.Exec(`DELETE FROM events`); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkEventInsertSingle(b *testing.B) {
	repo, db := openEventBatchDB(b)
	ev := benchEvent(0)
	const resetEvery = 2048
	b.ReportAllocs()
	b.ResetTimer()
	inserted := 0
	for i := 0; i < b.N; i++ {
		if err := repo.Insert(ev); err != nil {
			b.Fatal(err)
		}
		inserted++
		if inserted >= resetEvery {
			b.StopTimer()
			clearBenchEvents(b, db)
			inserted = 0
			b.StartTimer()
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N), "ns/event")
}

func BenchmarkEventInsertBatch64(b *testing.B) {
	repo, db := openEventBatchDB(b)
	batch := make([]*model.Event, benchBatchSize)
	for i := range batch {
		batch[i] = benchEvent(i)
	}
	ctx := context.Background()
	const resetEvery = 4096
	b.ReportAllocs()
	b.ResetTimer()
	inserted := 0
	for i := 0; i < b.N; i++ {
		if err := repo.InsertBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
		inserted += len(batch)
		if inserted >= resetEvery {
			b.StopTimer()
			clearBenchEvents(b, db)
			inserted = 0
			b.StartTimer()
		}
	}
	b.StopTimer()
	elapsed := b.Elapsed().Nanoseconds()
	b.ReportMetric(float64(elapsed)/float64(b.N*len(batch)), "ns/event")
	b.ReportMetric(float64(len(batch)), "events/op")
}

func BenchmarkEventMixedReadWrite(b *testing.B) {
	repo, db := openEventBatchDB(b)
	batch := make([]*model.Event, benchBatchSize)
	for i := range batch {
		batch[i] = benchEvent(i)
	}
	ctx := context.Background()
	const resetEvery = 4096
	b.ReportAllocs()
	b.ResetTimer()
	inserted := 0
	for i := 0; i < b.N; i++ {
		if err := repo.InsertBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
		inserted += len(batch)
		if _, err := repo.List(EventFilter{Limit: 50}); err != nil {
			b.Fatal(err)
		}
		if inserted >= resetEvery {
			b.StopTimer()
			clearBenchEvents(b, db)
			inserted = 0
			b.StartTimer()
		}
	}
	b.StopTimer()
	elapsed := b.Elapsed().Nanoseconds()
	b.ReportMetric(float64(elapsed)/float64(b.N*len(batch)), "ns/event")
	b.ReportMetric(float64(len(batch)), "events/op")
}

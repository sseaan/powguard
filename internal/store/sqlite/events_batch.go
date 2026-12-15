package sqlite

import (
	"context"
	"errors"
	"fmt"
	"time"

	modernsqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/sseaan/powguard/internal/store/model"
)

const insertEventSQL = `INSERT INTO events (ts, site_slug, type, outcome, reason, protocol,
	ip_digest, token_id, dur_ms, meta) VALUES (?,?,?,?,?,?,?,?,?,?)`

const (
	insertBatchMaxAttempts = 3
	insertBatchRetryBase   = 5 * time.Millisecond
)

// InsertBatch 在单个事务中用预编译语句按顺序写入一批事件。
// 任意一条失败都会回滚整个批次；只有提交成功后才回填各事件的 ID。
func (r *EventRepo) InsertBatch(ctx context.Context, batch []*model.Event) error {
	if len(batch) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for i, e := range batch {
		if e == nil {
			return fmt.Errorf("sqlite: insert event batch: nil event at index %d", i)
		}
	}
	for _, e := range batch {
		if e.Ts == 0 {
			e.Ts = model.NowMs()
		}
	}

	var lastErr error
	for attempt := 0; attempt < insertBatchMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
		}
		err := r.insertBatchTx(ctx, batch)
		if err == nil {
			return nil
		}
		lastErr = err
		if attempt == insertBatchMaxAttempts-1 || !isRetryableSQLiteBusy(err) {
			break
		}
		timer := time.NewTimer(time.Duration(attempt+1) * insertBatchRetryBase)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), ctx.Err())
		case <-timer.C:
		}
	}
	return lastErr
}

func (r *EventRepo) insertBatchTx(ctx context.Context, batch []*model.Event) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, insertEventSQL)
	if err != nil {
		return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
	}
	ids := make([]int64, len(batch))
	for i, e := range batch {
		res, err := stmt.ExecContext(ctx, e.Ts, e.SiteSlug, e.Type, e.Outcome, e.Reason,
			e.Protocol, e.IPDigest, e.TokenID, e.DurMs, e.Meta)
		if err != nil {
			stmt.Close()
			return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			stmt.Close()
			return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
		}
		ids[i] = id
	}
	if err := stmt.Close(); err != nil {
		return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: insert event batch (%d events): %w", len(batch), err)
	}
	for i, e := range batch {
		e.ID = ids[i]
	}
	return nil
}

func isRetryableSQLiteBusy(err error) bool {
	var sqliteErr *modernsqlite.Error
	if !errors.As(err, &sqliteErr) {
		return false
	}
	return sqliteErr.Code()&0xff == sqlite3.SQLITE_BUSY
}

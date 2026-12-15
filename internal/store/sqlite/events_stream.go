package sqlite

import (
	"context"

	"github.com/sseaan/powguard/internal/store/model"
)

// LatestID 返回当前最大事件 ID，空表返回 0。
func (r *EventRepo) LatestID(ctx context.Context) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM events`).Scan(&id)
	return id, err
}

// ListAfter 返回游标之后的事件，按提交 ID 升序分页。
func (r *EventRepo) ListAfter(ctx context.Context, afterID int64, f EventFilter) ([]*model.Event, error) {
	return r.list(ctx, f, &afterID)
}

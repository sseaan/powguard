package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

const (
	sseBatchSize         = 200
	ssePollInterval      = 2 * time.Second
	sseHeartbeatInterval = 20 * time.Second
	sseWriteTimeout      = 30 * time.Second
)

var errInvalidCursor = errors.New("invalid cursor")

// handleEventStream 是 SSE 实时事件推送：首次从当前最大 ID 起（或显式游标），
// 先按 200 条一批补齐增量，之后每 2s 轮询，20s 发注释心跳保活。
func (h *Handler) handleEventStream(w http.ResponseWriter, r *http.Request, _ string) {
	if !supportsFlush(w) {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	cursor, explicit, err := resolveSSECursor(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	ctx := r.Context()
	if !explicit {
		// 首次订阅从当前最大 ID 起，不重放历史；历史由 /admin/events 提供。
		cursor, err = h.Events.LatestID(ctx)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to query events")
			return
		}
	}

	q := r.URL.Query()
	site := q.Get("site") // 空串表示全部；不再把 "all" 当作特殊站点
	typ := q.Get("type")

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // Caddy/Nginx 不缓冲

	stream := newSSEStream(w)
	if err := stream.write(helloFrame(site, cursor, h.now())); err != nil {
		return
	}

	if !h.pumpEvents(ctx, stream, site, typ, &cursor) {
		return
	}

	ticker := time.NewTicker(ssePollInterval)
	defer ticker.Stop()
	heartbeat := time.NewTicker(sseHeartbeatInterval)
	defer heartbeat.Stop()

	for {
		select {
		case <-h.Shutdown:
			return
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			if err := stream.write(": keepalive\n\n"); err != nil {
				return
			}
		case <-ticker.C:
			if !h.pumpEvents(ctx, stream, site, typ, &cursor) {
				return
			}
		}
	}
}

// pumpEvents 按 200 条一批拉取并发送游标之后的增量，直到追平、取消或写失败。
// 返回 false 表示流应立即退出（取消/停机/写失败）。
func (h *Handler) pumpEvents(ctx context.Context, stream *sseStream, site, typ string, cursor *int64) bool {
	// 固定本轮上界，即使筛选没有匹配项，也不重复扫描旧数据。
	latest, err := h.Events.LatestID(ctx)
	if err != nil {
		return false
	}
	for *cursor < latest {
		if streamDone(ctx, h.Shutdown) {
			return false
		}
		list, err := h.Events.ListAfter(ctx, *cursor, sqlite.EventFilter{
			Site: site, Type: typ, Limit: sseBatchSize, ThroughID: &latest,
		})
		if err != nil {
			if streamDone(ctx, h.Shutdown) {
				return false
			}
			if err := stream.write("event: error\ndata: {\"error\":\"query failed\"}\n\n"); err != nil {
				return false
			}
			return true
		}
		if len(list) == 0 {
			break
		}
		for _, e := range list {
			if streamDone(ctx, h.Shutdown) {
				return false
			}
			frame, err := eventFrame(e)
			if err != nil {
				return false
			}
			if err := stream.write(frame); err != nil {
				return false
			}
			*cursor = e.ID
		}
		if len(list) < sseBatchSize {
			break
		}
	}
	*cursor = max(*cursor, latest)
	return true
}

func streamDone(ctx context.Context, shutdown <-chan struct{}) bool {
	if ctx.Err() != nil {
		return true
	}
	select {
	case <-shutdown:
		return true
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// resolveSSECursor 解析初始游标：Last-Event-ID 优先于 ?after_id。
// explicit=false 表示未提供游标，由调用方从 LatestID 起订阅。
func resolveSSECursor(r *http.Request) (cursor int64, explicit bool, err error) {
	if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		v, ok := parseEventCursor(raw)
		if !ok {
			return 0, false, errInvalidCursor
		}
		return v, true, nil
	}
	q := r.URL.Query()
	if q.Has("after_id") {
		v, ok := parseEventCursor(q.Get("after_id"))
		if !ok {
			return 0, false, errInvalidCursor
		}
		return v, true, nil
	}
	return 0, false, nil
}

func parseEventCursor(raw string) (int64, bool) {
	if raw == "" {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func helloFrame(site string, cursor, now int64) string {
	// 保持 since 的毫秒语义。首帧也带 ID，使首次事件前掉线能续传。
	data, _ := json.Marshal(map[string]any{"site": site, "since": now, "cursor": cursor})
	return fmt.Sprintf("id: %d\nevent: hello\ndata: %s\n\n", cursor, data)
}

func eventFrame(e *model.Event) (string, error) {
	payload, err := json.Marshal(map[string]any{
		"id": e.ID, "ts": e.Ts, "site": e.SiteSlug, "type": e.Type,
		"outcome": e.Outcome, "reason": e.Reason,
		"protocol": e.Protocol, "dur_ms": e.DurMs,
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("id: %d\nevent: event\ndata: %s\n\n", e.ID, payload), nil
}

type sseStream struct {
	w             http.ResponseWriter
	rc            *http.ResponseController
	writeDeadline time.Duration
}

func newSSEStream(w http.ResponseWriter) *sseStream {
	return &sseStream{w: w, rc: http.NewResponseController(w), writeDeadline: sseWriteTimeout}
}

// write 在每次写入前单独刷新写期限（覆盖 server 全局 30s WriteTimeout），
// 并同时检查写入与 Flush 错误。
func (s *sseStream) write(frame string) error {
	if err := s.rc.SetWriteDeadline(time.Now().Add(s.writeDeadline)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if _, err := io.WriteString(s.w, frame); err != nil {
		return err
	}
	return s.rc.Flush()
}

func supportsFlush(w http.ResponseWriter) bool {
	for {
		switch t := w.(type) {
		case interface{ FlushError() error }, http.Flusher:
			return true
		case interface{ Unwrap() http.ResponseWriter }:
			w = t.Unwrap()
			if w == nil {
				return false
			}
		default:
			return false
		}
	}
}

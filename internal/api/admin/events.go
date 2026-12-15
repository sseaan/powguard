package admin

import (
	"net/http"
	"strconv"

	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	f := sqlite.EventFilter{Site: q.Get("site"), Type: q.Get("type"), Limit: limit, Since: since}
	var list []*model.Event
	var cursor int64
	var err error
	if q.Has("after_id") {
		var ok bool
		cursor, ok = parseEventCursor(q.Get("after_id"))
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid cursor")
			return
		}
		list, err = h.Events.ListAfter(r.Context(), cursor, f)
		if len(list) > 0 {
			cursor = list[len(list)-1].ID
		}
	} else {
		// 先确定历史上界，之后提交的事件由实时流或轮询补齐。
		cursor, err = h.Events.LatestID(r.Context())
		if err == nil {
			f.ThroughID = &cursor
			list, err = h.Events.List(f)
		}
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to query events")
		return
	}
	out := []map[string]any{}
	for _, e := range list {
		out = append(out, map[string]any{
			"id": e.ID, "ts": e.Ts, "site": e.SiteSlug, "type": e.Type,
			"outcome": e.Outcome, "reason": e.Reason, "protocol": e.Protocol,
			"ip_digest": e.IPDigest, "token_id": e.TokenID, "dur_ms": e.DurMs,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out, "cursor": cursor})
}

func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	if days <= 0 || days > 90 {
		days = 7
	}
	typ := q.Get("type")
	now := h.now()
	daily, err := h.Events.DailyStats(now, days, typ)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to aggregate stats")
		return
	}
	reasons, err := h.Events.TopReasons(typ, now, days, 10)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to aggregate reasons")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"days":    days,
		"type":    typ,
		"daily":   daily,
		"reasons": reasons,
	})
}

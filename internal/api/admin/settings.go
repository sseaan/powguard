package admin

import "net/http"

// 仅向已登录的管理端返回运行参数与计数，不暴露密钥或其他环境变量。
func (h *Handler) handleSettings(w http.ResponseWriter, r *http.Request, _ string) {
	if h.Settings == nil || h.Sink == nil || h.Events == nil {
		writeErr(w, http.StatusServiceUnavailable, "Settings unavailable")
		return
	}
	retention, err := h.Settings.EventRetentionDays()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to read retention")
		return
	}
	count, err := h.Events.Count()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to count events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_url":           h.PublicURL,
		"cookie_secure":        h.CookieSecure,
		"event_retention_days": retention,
		"event_count":          count,
		"sink":                 h.Sink.Stats(),
	})
}

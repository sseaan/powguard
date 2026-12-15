package public

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/sseaan/powguard/internal/policy"
)

// ---------------------------------------------------------------- 响应辅助

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeRedeemError 是 redeem 失败响应（{success:false, error}）。
func writeRedeemError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"success": false, "error": msg})
}

func writeSiteVerifyError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"success": false, "error": msg})
}

// bodyTooLarge 把 http.MaxBytesError 映射为 413（capd 语义）。
func bodyTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// resolveSite 解析路径站点；失败时已写出 404 并返回 nil。
func (h *Handler) resolveSite(w http.ResponseWriter, r *http.Request) (*policy.Site, bool) {
	slug := r.PathValue("site")
	if !policy.ValidSlug(slug) {
		writeError(w, http.StatusNotFound, "Invalid site key or secret")
		return nil, false
	}
	site, ok := h.Sites.Resolve(slug)
	if !ok || !site.Enabled {
		writeError(w, http.StatusNotFound, "Invalid site key or secret")
		return nil, false
	}
	return site, true
}

// applyCORS 设置站点级 CORS 响应头（capd app.js onRequest 语义）。
func (h *Handler) applyCORS(w http.ResponseWriter, r *http.Request, site *policy.Site) {
	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	if origin == "" || !site.CORSAllowed(origin) {
		return
	}
	if site.CORSAllowAll {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

// rateLimited 执行 challenge/redeem 的每 IP 每站点限流（typ 用于审计）。
func (h *Handler) rateLimited(w http.ResponseWriter, r *http.Request, site *policy.Site, typ string) bool {
	ip := h.clientIP(r)
	key := site.Slug + "|" + ip
	if !h.Limiter.Allow(key, site.RateLimitPerWindow, site.RateLimitWindowMs, h.now()) {
		w.Header().Set("Retry-After", strconv.FormatInt(site.RateLimitWindowMs/1000+1, 10))
		writeError(w, http.StatusTooManyRequests, "Too many requests")
		h.logger().Warn("rate_limited", "site", site.Slug, "ip_digest", h.ipDigestOrEmpty(r))
		h.emit(r, site.Slug, typ, "limit", "rate_limited", site.Protocol, "", -1)
		return true
	}
	return false
}

func (h *Handler) ipDigestOrEmpty(r *http.Request) string {
	if h.Events == nil {
		return ""
	}
	return h.Events.IPDigest(h.clientIP(r))
}

// applyCORSNoSite：全局端点无法提前按站点取策略，放行但保持 Vary 语义。
func (h *Handler) applyCORSNoSite(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Origin")
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

// ---------------------------------------------------------------- 预检

func (h *Handler) handlePreflight(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("site")
	w.Header().Add("Vary", "Origin")
	if site, ok := h.Sites.Resolve(slug); ok && site.Enabled {
		h.applyCORS(w, r, site)
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
	if asked := r.Header.Get("Access-Control-Request-Headers"); asked != "" {
		w.Header().Set("Access-Control-Allow-Headers", asked)
	}
	w.Header().Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

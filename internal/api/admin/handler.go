// Package admin 是管理面板 JSON API（M2 骨干，M4 WebUI 消费同一批端点）。
//
// 认证：POWGUARD_ADMIN_KEY 登录 → 不透明 session token（HttpOnly/SameSite=Lax
// cookie）→ 修改操作带 X-CSRF-Token（HMAC 绑定会话哈希）。
// 高危操作（reveal/rotate）要求 body 再次携带 admin key。
package admin

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/sseaan/powguard/internal/api/middleware"
	"github.com/sseaan/powguard/internal/events"
	"github.com/sseaan/powguard/internal/security/session"
	"github.com/sseaan/powguard/internal/store/memory"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

// CookieName 是管理会话 cookie 名。
const CookieName = "powguard_admin"

// loginLimit 是登录尝试限流：每 IP 每 60 秒 5 次。
var loginLimits = struct {
	max      int
	windowMs int64
}{5, 60 * 1000}

// Handler 是管理 API。
type Handler struct {
	AdminKey []byte // nil = 管理面板禁用
	Sessions *session.Manager
	Box      interface {
		DeriveCSRFKey() []byte
		Seal([]byte, string, string) (string, error)
		Open(blob, siteSlug, field string) ([]byte, error)
	}
	Sites     *sqlite.SiteRepo
	Secrets   *sqlite.SecretRepo
	Events    *sqlite.EventRepo
	Sink      *events.Sink
	Settings  *sqlite.SettingsRepo
	PublicURL string
	Shutdown  <-chan struct{} // 停机时结束 SSE，普通请求继续处理
	Resolver  interface {
		Invalidate(slug string)
		InvalidateAll()
	}
	Limiter *memory.RateLimiter
	Clock   func() int64
	Logger  *slog.Logger
	// CookieSecure 在 HTTPS 反代后设 true。
	CookieSecure bool
	// IPs 为 nil 时用直连 RemoteAddr；配置可信网段后读 XFF（与公开 API 一致）。
	IPs *middleware.IPExtractor
}

// clientIP 取客户端 IP（直连或可信反代模式）。
func (h *Handler) clientIP(r *http.Request) string {
	if h.IPs != nil {
		return h.IPs.Client(r)
	}
	return middleware.ClientIP(r)
}

func (h *Handler) now() int64 {
	if h.Clock != nil {
		return h.Clock()
	}
	return time.Now().UnixMilli()
}

func (h *Handler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}

// Register 挂载路由；AdminKey 为空时不注册（管理面板整体禁用）。
func (h *Handler) Register(mux *http.ServeMux) error {
	if len(h.AdminKey) == 0 {
		return nil // 管理面板禁用
	}
	mux.HandleFunc("POST /admin/api/login", h.handleLogin)
	mux.Handle("POST /admin/api/logout", h.requireSession(h.handleLogout))
	mux.HandleFunc("GET /admin/api/session", h.handleWhoami)
	mux.Handle("GET /admin/api/sites", h.requireSession(h.handleSiteList))
	mux.Handle("POST /admin/api/sites", h.requireSession(h.handleSiteCreate))
	mux.Handle("GET /admin/api/sites/{slug}", h.requireSession(h.handleSiteGet))
	mux.Handle("POST /admin/api/sites/{slug}", h.requireSession(h.handleSiteUpdate))
	mux.Handle("DELETE /admin/api/sites/{slug}", h.requireSession(h.handleSiteDelete))
	mux.Handle("POST /admin/api/sites/{slug}/reveal", h.requireSession(h.handleSiteReveal))
	mux.Handle("POST /admin/api/sites/{slug}/rotate", h.requireSession(h.handleSiteRotate))
	mux.Handle("GET /admin/api/events", h.requireSession(h.handleEvents))
	mux.Handle("GET /admin/api/settings", h.requireSession(h.handleSettings))
	mux.Handle("GET /admin/api/stats", h.requireSession(h.handleStats))
	mux.Handle("GET /admin/api/events/stream", h.requireSession(h.handleEventStream))
	return nil
}

// ---------------------------------------------------------------- 辅助

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

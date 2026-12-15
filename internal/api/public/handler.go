// Package public 实现 Cap 公开线协议端点：
//
//	POST /{site}/challenge      签发 format-1 挑战
//	POST /{site}/redeem         校验解并签发一次性通行 token
//	POST /{site}/siteverify     通行 token 消费（Twikoo 服务端调用）
//	POST /siteverify            全局 siteverify（通行 token 必须为三段式）
//
// 错误响应形状对齐 capd 4.0.15（docs/protocol-notes.md §5）。
package public

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/sseaan/powguard/internal/api/middleware"
	"github.com/sseaan/powguard/internal/events"
	"github.com/sseaan/powguard/internal/policy"
	"github.com/sseaan/powguard/internal/store/memory"
	"github.com/sseaan/powguard/internal/store/model"
)

// 挑战/兑换请求体上限（capd redeem 语义：256 KiB）。
const maxBodyBytes = 256 * 1024

// Handler 是公开 API 的处理器。
type Handler struct {
	Sites      policy.SiteResolver
	Challenges *memory.ChallengeStore
	Tokens     *memory.TokenStore
	// Nonces 是 format-2 的一次性占位（JWT 签名 hex → 过期毫秒）。
	Nonces  *memory.TokenStore
	Limiter *memory.RateLimiter
	// Clock 返回当前 Unix 毫秒；测试可注入。
	Clock  func() int64
	Logger *slog.Logger
	// Events 非 nil 时异步审计；IP 取摘要不落明文。
	Events *events.Sink
	// IPs 为 nil 时用直连 RemoteAddr；配置可信网段后读 XFF。
	IPs *middleware.IPExtractor
}

// clientIP 取客户端 IP（直连或可信反代模式）。
func (h *Handler) clientIP(r *http.Request) string {
	if h.IPs != nil {
		return h.IPs.Client(r)
	}
	return middleware.ClientIP(r)
}

// emit 非阻塞投递审计事件；Events 未配置时为空操作。
func (h *Handler) emit(r *http.Request, siteSlug, typ, outcome, reason, protocol, tokenID string, durMs int64) {
	if h.Events == nil {
		return
	}
	e := &model.Event{
		SiteSlug: siteSlug,
		Type:     typ,
		Outcome:  outcome,
		Reason:   reason,
		Protocol: protocol,
		TokenID:  tokenID,
	}
	if durMs >= 0 {
		e.DurMs = &durMs
	}
	if h.Events != nil {
		e.IPDigest = h.Events.IPDigest(h.clientIP(r))
	}
	h.Events.Emit(e)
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

// Register 把路由挂到 mux（含预检与中间件）。
func (h *Handler) Register(mux *http.ServeMux) {
	wrap := func(fn http.HandlerFunc) http.Handler {
		return middleware.MaxBytes(maxBodyBytes)(http.HandlerFunc(fn))
	}
	mux.Handle("POST /{site}/challenge", wrap(h.handleChallenge))
	mux.Handle("POST /{site}/redeem", wrap(h.handleRedeem))
	mux.Handle("POST /{site}/siteverify", wrap(h.handleSiteVerify))
	mux.Handle("POST /siteverify", wrap(h.handleGlobalSiteVerify))
	// CORS 预检：widget 只会预检 challenge/redeem；siteverify 由服务端调用。
	mux.HandleFunc("OPTIONS /{site}/challenge", h.handlePreflight)
	mux.HandleFunc("OPTIONS /{site}/redeem", h.handlePreflight)
	mux.HandleFunc("OPTIONS /{site}/siteverify", h.handlePreflight)
	mux.HandleFunc("OPTIONS /siteverify", h.handlePreflight)
}

package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"

	"github.com/sseaan/powguard/internal/security/csrf"
	"github.com/sseaan/powguard/internal/security/session"
)

// adminKeyMatch 常数时间比较 admin key。
func (h *Handler) adminKeyMatch(presented string) bool {
	if len(h.AdminKey) == 0 || presented == "" {
		return false
	}
	want := sha256.Sum256(h.AdminKey)
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func (h *Handler) sessionCookie(token string, expiresAt int64) *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((expiresAt - h.now()) / 1000),
	}
}

func readSessionCookie(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// requireSession 要求有效会话；修改方法还要求 CSRF。
func (h *Handler) requireSession(next func(w http.ResponseWriter, r *http.Request, tokenHash string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := readSessionCookie(r)
		ok, _, err := h.Sessions.Valid(token, h.now())
		if err != nil || !ok {
			writeErr(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		tokenHash := session.Hash(token)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !csrf.Verify(h.Box.DeriveCSRFKey(), tokenHash, r.Header.Get("X-CSRF-Token")) {
				writeErr(w, http.StatusForbidden, "CSRF token invalid")
				return
			}
		}
		next(w, r, tokenHash)
	})
}

func (h *Handler) rateLimited(w http.ResponseWriter, r *http.Request, key string, max int) bool {
	if !h.Limiter.Allow(key+"|"+h.clientIP(r), max, loginLimits.windowMs, h.now()) {
		writeErr(w, http.StatusTooManyRequests, "Too many requests")
		return true
	}
	return false
}

// ---------------------------------------------------------------- 登录

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if h.rateLimited(w, r, "login", loginLimits.max) {
		return
	}
	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	if !h.adminKeyMatch(body.Key) {
		h.logger().Warn("admin_login_fail", "ip", h.clientIP(r))
		writeErr(w, http.StatusUnauthorized, "Invalid admin key")
		return
	}
	token, expiresAt, err := h.Sessions.Create(h.now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to create session")
		return
	}
	http.SetCookie(w, h.sessionCookie(token, expiresAt))
	h.logger().Info("admin_login_ok")
	writeJSON(w, http.StatusOK, map[string]any{
		"csrf":    csrf.Token(h.Box.DeriveCSRFKey(), session.Hash(token)),
		"expires": expiresAt,
	})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request, _ string) {
	if err := h.Sessions.Revoke(readSessionCookie(r)); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to revoke")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) handleWhoami(w http.ResponseWriter, r *http.Request) {
	token := readSessionCookie(r)
	ok, expiresAt, err := h.Sessions.Valid(token, h.now())
	if err != nil || !ok {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	// 同时下发 CSRF token：新标签页（sessionStorage 为空）可据此恢复写能力。
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"expires":       expiresAt,
		"csrf":          csrf.Token(h.Box.DeriveCSRFKey(), session.Hash(token)),
	})
}

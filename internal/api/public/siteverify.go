package public

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/sseaan/powguard/internal/policy"
	"github.com/sseaan/powguard/internal/protocol/format1"
	"github.com/sseaan/powguard/internal/store/memory"
)

// ---------------------------------------------------------------- siteverify

type siteVerifyBody struct {
	Secret   string `json:"secret"`
	Response string `json:"response"`
}

// verifyAgainstSite 执行 secret 与通行 token 的一次性校验（capd siteverify 语义）。
func (h *Handler) verifyAgainstSite(w http.ResponseWriter, r *http.Request, site *policy.Site, body siteVerifyBody, start int64) {
	// 常数时间比较：比较 sha256 摘要，避免长度/早退泄露。
	want := sha256.Sum256([]byte(site.Secret))
	got := sha256.Sum256([]byte(body.Secret))
	if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		h.logger().Info("siteverify_fail", "site", site.Slug, "reason", "invalid_secret")
		h.emit(r, site.Slug, "siteverify", "fail", "invalid_secret", "", tokenID(body.Response), h.now()-start)
		writeSiteVerifyError(w, http.StatusForbidden, "Invalid site key or secret")
		return
	}

	key, err := format1.SplitVerificationToken(body.Response, site.Slug)
	if err != nil {
		// capd：parts 数量/空段非法 → 400；site 段与路径不匹配 → 404
		if strings.Count(body.Response, ":") == 2 && site.Slug != "" {
			h.emit(r, site.Slug, "siteverify", "fail", "site_mismatch", "", tokenID(body.Response), h.now()-start)
			writeSiteVerifyError(w, http.StatusNotFound, "Invalid site key or secret")
			return
		}
		h.emit(r, site.Slug, "siteverify", "fail", "malformed_token", "", "", h.now()-start)
		writeSiteVerifyError(w, http.StatusBadRequest, "Missing required parameters")
		return
	}

	switch h.Tokens.Consume(key, h.now()) {
	case memory.TokenConsumed:
		h.logger().Info("siteverify_pass", "site", site.Slug)
		h.emit(r, site.Slug, "siteverify", "pass", "", "", tokenID(body.Response), h.now()-start)
		writeJSON(w, http.StatusOK, map[string]any{"success": true})
	case memory.TokenExpired:
		h.logger().Info("siteverify_fail", "site", site.Slug, "reason", "token_expired")
		h.emit(r, site.Slug, "siteverify", "fail", "token_expired", "", tokenID(body.Response), h.now()-start)
		writeSiteVerifyError(w, http.StatusForbidden, "Token expired")
	default: // TokenMissing：从未签发或已消费（重放）
		h.logger().Info("siteverify_fail", "site", site.Slug, "reason", "token_not_found")
		h.emit(r, site.Slug, "siteverify", "fail", "token_not_found", "", tokenID(body.Response), h.now()-start)
		writeSiteVerifyError(w, http.StatusNotFound, "Token not found")
	}
}

// tokenID 提取 "site:id:ver" / "id:ver" 形式的 id 段（审计不落完整 token）。
func tokenID(token string) string {
	parts := strings.Split(token, ":")
	if len(parts) >= 2 {
		return parts[len(parts)-2]
	}
	return ""
}

func (h *Handler) handleSiteVerify(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	site, ok := h.resolveSite(w, r)
	if !ok {
		return
	}
	h.applyCORS(w, r, site)

	var body siteVerifyBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeSiteVerifyError(w, http.StatusBadRequest, "Missing required parameters")
		return
	}
	if body.Secret == "" || body.Response == "" {
		writeSiteVerifyError(w, http.StatusBadRequest, "Missing required parameters")
		return
	}
	h.verifyAgainstSite(w, r, site, body, start)
}

// handleGlobalSiteVerify 是无路径站点版：通行 token 必须为三段式，
// 站点从 token 第一段恢复（capd POST /siteverify 语义）。
func (h *Handler) handleGlobalSiteVerify(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	h.applyCORSNoSite(w, r)

	var body siteVerifyBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeSiteVerifyError(w, http.StatusBadRequest, "Missing required parameters")
		return
	}
	if body.Secret == "" || body.Response == "" {
		writeSiteVerifyError(w, http.StatusBadRequest, "Missing required parameters")
		return
	}
	parts := strings.Split(body.Response, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		writeSiteVerifyError(w, http.StatusBadRequest, "Missing required parameters")
		return
	}
	if !policy.ValidSlug(parts[0]) {
		writeSiteVerifyError(w, http.StatusNotFound, "Invalid site key or secret")
		return
	}
	site, ok := h.Sites.Resolve(parts[0])
	if !ok || !site.Enabled {
		writeSiteVerifyError(w, http.StatusNotFound, "Invalid site key or secret")
		return
	}
	h.verifyAgainstSite(w, r, site, body, start)
}

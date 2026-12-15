package public

import (
	"net/http"

	"github.com/sseaan/powguard/internal/policy"
	"github.com/sseaan/powguard/internal/protocol/format1"
	"github.com/sseaan/powguard/internal/protocol/format2"
)

// ---------------------------------------------------------------- challenge

func (h *Handler) handleChallenge(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	site, ok := h.resolveSite(w, r)
	if !ok {
		return
	}
	h.applyCORS(w, r, site)
	if h.rateLimited(w, r, site, "challenge") {
		return
	}
	// widget 在 WASM 不可用时携带 ?wasm=0（sha256-pow 场景下容忍并忽略）。
	// 其余未知 query 参数同样忽略。

	if site.Protocol == policy.ProtocolFormat2 {
		h.handleChallengeV2(w, r, site, start)
		return
	}
	token, err := format1.NewChallengeToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate challenge")
		return
	}
	now := h.now()
	expires := now + site.ChallengeTTL
	h.Challenges.Put(token, format1.ChallengeData{Config: site.Challenge, Expires: expires})

	h.logger().Info("challenge_issued", "site", site.Slug, "protocol", site.Protocol)
	h.emit(r, site.Slug, "challenge", "pass", "", site.Protocol, "", h.now()-start)
	writeJSON(w, http.StatusOK, format1.ChallengeResponse{
		Challenge: site.Challenge,
		Token:     token,
		Expires:   expires,
	})
}

// handleChallengeV2 签发 format-2 envelope（protocols=[sha256-pow]，scope=slug）。
func (h *Handler) handleChallengeV2(w http.ResponseWriter, r *http.Request, site *policy.Site, start int64) {
	if site.SigningKey == "" {
		// capd 语义：未配置 JWT 密钥的站点不能走 format-2
		h.logger().Error("format2_no_signing_key", "site", site.Slug)
		writeError(w, http.StatusInternalServerError, "Site key is not configured for JWT challenges")
		return
	}
	resp, err := format2.Generate(format2.GenerateOptions{
		Secret:     []byte(site.SigningKey),
		Protocols:  []string{"sha256-pow"},
		Count:      site.Challenge.Count,
		Size:       site.Challenge.Size,
		Difficulty: site.Challenge.Difficulty,
		ExpiresMs:  site.ChallengeTTL,
		Scope:      site.Slug,
		NowMs:      h.now(),
	})
	if err != nil {
		h.logger().Error("format2_generate_failed", "site", site.Slug, "err", err)
		writeError(w, http.StatusInternalServerError, "Failed to generate challenge")
		return
	}
	h.logger().Info("challenge_issued", "site", site.Slug, "protocol", "format2")
	h.emit(r, site.Slug, "challenge", "pass", "", "format2", "", h.now()-start)
	writeJSON(w, http.StatusOK, resp)
}

package public

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/sseaan/powguard/internal/policy"
	"github.com/sseaan/powguard/internal/protocol/format1"
	"github.com/sseaan/powguard/internal/protocol/format2"
)

// ---------------------------------------------------------------- redeem

// redeemBody 是 POST /redeem 请求体（solutions 保留原始 JSON 以严格校验整数）。
type redeemBody struct {
	Token     string            `json:"token"`
	Solutions []json.RawMessage `json:"solutions"`
}

// integerSolutions 把 solutions 规范化为十进制整数字符串。
// 已知偏差：官方接受任意 JS number（含浮点/指数）；powguard 拒绝非整数语法
// （docs/protocol-notes.md §9.1）。
func integerSolutions(raw []json.RawMessage) ([]string, bool) {
	out := make([]string, len(raw))
	for i, s := range raw {
		t := strings.TrimSpace(string(s))
		if t == "" {
			return nil, false
		}
		if _, err := strconv.ParseInt(t, 10, 64); err != nil {
			// 超出 int64 的纯十进制整数仍然接受（与 JS 大整数行为对齐）
			if !isDecimalInteger(t) {
				return nil, false
			}
		}
		out[i] = t
	}
	return out, true
}

func isDecimalInteger(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (h *Handler) handleRedeem(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	site, ok := h.resolveSite(w, r)
	if !ok {
		return
	}
	h.applyCORS(w, r, site)
	if h.rateLimited(w, r, site, "redeem") {
		return
	}

	var body redeemBody
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		if bodyTooLarge(err) {
			writeRedeemError(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		writeRedeemError(w, http.StatusBadRequest, "Missing required fields")
		return
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			writeRedeemError(w, http.StatusBadRequest, "Missing required fields")
			return
		}
	}
	if body.Token == "" || body.Solutions == nil {
		writeRedeemError(w, http.StatusBadRequest, "Missing required fields")
		return
	}

	// format-2：JWT token（含点号）走无状态校验 + nonce 一次性占位。
	// 解形状由 format2.Validate 自行校验（对象 + nonce 字段）。
	if strings.Contains(body.Token, ".") {
		h.handleRedeemV2(w, r, site, body, start)
		return
	}

	// format-1：解必须是十进制整数数组。
	solutions, ok2 := integerSolutions(body.Solutions)
	if !ok2 {
		writeRedeemError(w, http.StatusBadRequest, "Invalid solutions")
		return
	}

	now := h.now()
	// 官方语义：读取即删除（失败的 redeem 也烧掉挑战）。
	data, found := h.Challenges.Consume(body.Token)
	if !found || data.Expires < now {
		h.logger().Info("redeem_fail", "site", site.Slug, "reason", "challenge_invalid_or_expired")
		h.emit(r, site.Slug, "redeem", "fail", "challenge_invalid_or_expired", "format1", tokenID(body.Token), h.now()-start)
		writeRedeemError(w, http.StatusForbidden, "Challenge invalid or expired")
		return
	}
	if len(solutions) != data.Config.Count {
		h.logger().Info("redeem_fail", "site", site.Slug, "reason", "invalid_solution")
		h.emit(r, site.Slug, "redeem", "fail", "invalid_solution_count", "format1", tokenID(body.Token), h.now()-start)
		writeRedeemError(w, http.StatusForbidden, "Invalid solution")
		return
	}
	if err := format1.VerifySolutions(body.Token, data, solutions); err != nil {
		h.logger().Info("redeem_fail", "site", site.Slug, "reason", "invalid_solution")
		h.emit(r, site.Slug, "redeem", "fail", "invalid_solution", "format1", tokenID(body.Token), h.now()-start)
		writeRedeemError(w, http.StatusForbidden, "Invalid solution")
		return
	}

	// 签发 capd 风格三段式通行 token："site:id:vertoken"（兼容 capd 生态的
	// 全局 /siteverify；legacy 两段式由 SplitVerificationToken 同样支持）。
	vt, err := format1.NewVerificationToken(now, site.TokenTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to issue token")
		return
	}
	h.Tokens.Put(vt.Key, vt.Expires)

	h.logger().Info("redeem_pass", "site", site.Slug)
	h.emit(r, site.Slug, "redeem", "pass", "", "format1", tokenID(site.Slug+":"+vt.Token), h.now()-start)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"token":   site.Slug + ":" + vt.Token,
		"expires": vt.Expires,
	})
}

// format2Denial 是 reason → (状态码, 错误文案) 的 capd 语义映射。
var format2Denial = map[string]struct {
	status int
	msg    string
}{
	format2.ReasonInvalidBody:     {http.StatusBadRequest, "Invalid solutions"},
	format2.ReasonMissingToken:    {http.StatusBadRequest, "Missing required fields"},
	format2.ReasonMissingSolution: {http.StatusBadRequest, "Invalid solutions"},
	format2.ReasonBadSolutions:    {http.StatusBadRequest, "Invalid solutions"},
	format2.ReasonExpired:         {http.StatusForbidden, "Challenge expired"},
	format2.ReasonScopeMismatch:   {http.StatusForbidden, "Challenge token does not match site key"},
	format2.ReasonInvalidToken:    {http.StatusForbidden, "Invalid challenge token"},
	format2.ReasonAlreadyRedeemed: {http.StatusForbidden, "Challenge already redeemed"},
	format2.ReasonBadSolution:     {http.StatusForbidden, "Invalid solution"},
}

// handleRedeemV2 校验 format-2 redeem 并签发通行 token。
func (h *Handler) handleRedeemV2(w http.ResponseWriter, r *http.Request, site *policy.Site, body redeemBody, start int64) {
	if site.SigningKey == "" {
		writeRedeemError(w, http.StatusForbidden, "Invalid challenge token")
		return
	}
	now := h.now()
	res := format2.Validate(
		format2.RedeemBody{Token: body.Token, Solutions: body.Solutions},
		format2.ValidateOptions{
			Secret:     []byte(site.SigningKey),
			Scope:      site.Slug, // scope 必须 == 路径站点：跨站点 token 拒绝
			TokenTtlMs: site.TokenTTL,
			NowMs:      now,
			ConsumeNonce: func(sigHex string, ttlMs int64) bool {
				if h.Nonces == nil {
					return true // 测试环境未接 nonce 存储：退化为可重放（仅限内存测试）
				}
				return h.Nonces.TryClaim("nonce:"+sigHex, now, now+ttlMs)
			},
		},
	)
	if !res.Success {
		if d, ok := format2Denial[res.Reason]; ok {
			h.logger().Info("redeem_fail", "site", site.Slug, "protocol", "format2", "reason", res.Reason)
			h.emit(r, site.Slug, "redeem", "fail", res.Reason, "format2", tokenID(body.Token), h.now()-start)
			writeRedeemError(w, d.status, d.msg)
			return
		}
		writeRedeemError(w, http.StatusForbidden, "Validation failed")
		return
	}

	h.Tokens.Put(res.TokenKey, res.Expires)
	h.logger().Info("redeem_pass", "site", site.Slug, "protocol", "format2")
	h.emit(r, site.Slug, "redeem", "pass", "", "format2", tokenID(site.Slug+":"+res.Token), h.now()-start)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"token":   site.Slug + ":" + res.Token,
		"expires": res.Expires,
	})
}

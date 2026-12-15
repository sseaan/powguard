package admin

import (
	"encoding/json"
	"net/http"

	"github.com/sseaan/powguard/internal/protocol/format1"
	"github.com/sseaan/powguard/internal/store/model"
)

// reAuthPayload 是高危操作的二次认证。
type reAuthPayload struct {
	Key string `json:"key"`
}

func (h *Handler) reAuthOK(w http.ResponseWriter, r *http.Request) bool {
	if h.rateLimited(w, r, "reveal-rotate", 10) {
		return false
	}
	var p reAuthPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return false
	}
	if !h.adminKeyMatch(p.Key) {
		h.logger().Warn("admin_reauth_fail", "path", r.URL.Path)
		writeErr(w, http.StatusUnauthorized, "Invalid admin key")
		return false
	}
	return true
}

func (h *Handler) handleSiteReveal(w http.ResponseWriter, r *http.Request, _ string) {
	if !h.reAuthOK(w, r) {
		return
	}
	slug := r.PathValue("slug")
	m, err := h.Sites.GetBySlug(slug)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Site not found")
		return
	}
	sec, err := h.Secrets.Get(m.ID, model.FieldSiteVerify)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Secret not found")
		return
	}
	plaintext, err := h.Box.Open(sec.Ciphertext, m.Slug, model.FieldSiteVerify)
	if err != nil {
		h.logger().Error("secret_decrypt_fail", "slug", slug)
		writeErr(w, http.StatusInternalServerError, "Secret decrypt failed（master key 不匹配？）")
		return
	}
	h.logger().Info("secret_revealed", "slug", slug)
	writeJSON(w, http.StatusOK, map[string]string{"secret": string(plaintext)})
}

func (h *Handler) handleSiteRotate(w http.ResponseWriter, r *http.Request, _ string) {
	if !h.reAuthOK(w, r) {
		return
	}
	slug := r.PathValue("slug")
	m, err := h.Sites.GetBySlug(slug)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Site not found")
		return
	}
	secretPlain, err := format1.RandomHex(24)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to generate secret")
		return
	}
	ciphertext, err := h.Box.Seal([]byte(secretPlain), m.Slug, model.FieldSiteVerify)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to encrypt secret")
		return
	}
	if err := h.Secrets.Put(&model.SiteSecret{
		SiteID: m.ID, Field: model.FieldSiteVerify,
		Ciphertext: ciphertext, SchemaVersion: 1,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to store secret")
		return
	}
	h.Resolver.Invalidate(slug)
	h.logger().Info("secret_rotated", "slug", slug)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": secretPlain,
		"hint":   "旧 secret 立即失效；请同步更新 Twikoo CAP_SECRET_KEY",
	})
}

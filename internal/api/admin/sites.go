package admin

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/sseaan/powguard/internal/site"
	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

type sitePayload struct {
	Slug                string   `json:"slug"`
	Name                *string  `json:"name"`
	Protocol            *string  `json:"protocol"` // format1 | format2
	Enabled             *bool    `json:"enabled"`
	ChallengeCount      *int     `json:"challenge_count"`
	ChallengeSize       *int     `json:"challenge_size"`
	ChallengeDifficulty *int     `json:"challenge_difficulty"`
	ChallengeTTL        *int64   `json:"challenge_ttl_ms"`
	TokenTTL            *int64   `json:"token_ttl_ms"`
	CORSAllowAll        *bool    `json:"cors_allow_all"`
	CORSOrigins         []string `json:"cors_origins"`
	RateLimitPerWindow  *int     `json:"rate_limit_per_window"`
	RateLimitWindowMs   *int64   `json:"rate_limit_window_ms"`
}

func siteToJSON(m *model.Site) map[string]any {
	return map[string]any{
		"slug":                  m.Slug,
		"protocol":              model.ProtocolOrDefault(m.Protocol),
		"name":                  m.Name,
		"enabled":               m.Enabled,
		"challenge_count":       m.ChallengeCount,
		"challenge_size":        m.ChallengeSize,
		"challenge_difficulty":  m.ChallengeDifficulty,
		"challenge_ttl_ms":      m.ChallengeTTL,
		"token_ttl_ms":          m.TokenTTL,
		"cors_allow_all":        m.CORSAllowAll,
		"cors_origins":          m.CORSOrigins,
		"rate_limit_per_window": m.RateLimitPerWindow,
		"rate_limit_window_ms":  m.RateLimitWindowMs,
		"created_at":            m.CreatedAt,
		"updated_at":            m.UpdatedAt,
	}
}

func applyPayload(m *model.Site, p sitePayload) {
	if p.Name != nil {
		m.Name = *p.Name
	}
	if p.Protocol != nil {
		m.Protocol = *p.Protocol
	}
	if p.Enabled != nil {
		m.Enabled = *p.Enabled
	}
	if p.ChallengeCount != nil {
		m.ChallengeCount = *p.ChallengeCount
	}
	if p.ChallengeSize != nil {
		m.ChallengeSize = *p.ChallengeSize
	}
	if p.ChallengeDifficulty != nil {
		m.ChallengeDifficulty = *p.ChallengeDifficulty
	}
	if p.ChallengeTTL != nil {
		m.ChallengeTTL = *p.ChallengeTTL
	}
	if p.TokenTTL != nil {
		m.TokenTTL = *p.TokenTTL
	}
	if p.CORSAllowAll != nil {
		m.CORSAllowAll = *p.CORSAllowAll
	}
	if p.CORSOrigins != nil {
		m.CORSOrigins = p.CORSOrigins
	}
	if p.RateLimitPerWindow != nil {
		m.RateLimitPerWindow = *p.RateLimitPerWindow
	}
	if p.RateLimitWindowMs != nil {
		m.RateLimitWindowMs = *p.RateLimitWindowMs
	}
}

func (h *Handler) handleSiteList(w http.ResponseWriter, r *http.Request, _ string) {
	sites, err := h.Sites.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to list sites")
		return
	}
	out := []map[string]any{}
	for _, m := range sites {
		out = append(out, siteToJSON(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": out})
}

func (h *Handler) handleSiteGet(w http.ResponseWriter, r *http.Request, _ string) {
	m, err := h.Sites.GetBySlug(r.PathValue("slug"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "Site not found")
		return
	}
	writeJSON(w, http.StatusOK, siteToJSON(m))
}

func (h *Handler) handleSiteCreate(w http.ResponseWriter, r *http.Request, _ string) {
	if h.rateLimited(w, r, "site-create", 10) {
		return
	}
	var p sitePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	m := site.Defaults(p.Slug, "")
	applyPayload(m, p)
	secretPlain, err := site.Create(h.Sites, h.Box, m, "")
	if err != nil {
		var invalid site.ValidationError
		switch {
		case errors.As(err, &invalid):
			writeErr(w, http.StatusBadRequest, invalid.Error())
		case errors.Is(err, sqlite.ErrSlugExists):
			writeErr(w, http.StatusConflict, "Slug already exists（含软删除，请使用其他 slug）")
		default:
			writeErr(w, http.StatusInternalServerError, "Failed to create site")
		}
		return
	}

	h.Resolver.Invalidate(m.Slug)
	h.logger().Info("site_created", "slug", m.Slug, "protocol", m.Protocol)
	writeJSON(w, http.StatusCreated, map[string]any{
		"site":   siteToJSON(m),
		"secret": secretPlain,
		"hint":   "secret 只显示一次，请立即配置到 Twikoo CAP_SECRET_KEY",
	})
}

func (h *Handler) handleSiteUpdate(w http.ResponseWriter, r *http.Request, _ string) {
	m, err := h.Sites.GetBySlug(r.PathValue("slug"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "Site not found")
		return
	}
	var p sitePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	if p.Slug != "" && p.Slug != m.Slug {
		writeErr(w, http.StatusBadRequest, "slug 不可修改")
		return
	}
	applyPayload(m, p)
	if err := site.Validate(m); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.Sites.Update(m); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to update site")
		return
	}
	h.Resolver.Invalidate(m.Slug)
	h.logger().Info("site_updated", "slug", m.Slug)
	writeJSON(w, http.StatusOK, siteToJSON(m))
}

func (h *Handler) handleSiteDelete(w http.ResponseWriter, r *http.Request, _ string) {
	slug := r.PathValue("slug")
	if err := h.Sites.SoftDelete(slug); err != nil {
		writeErr(w, http.StatusNotFound, "Site not found")
		return
	}
	h.Resolver.Invalidate(slug)
	h.logger().Info("site_deleted", "slug", slug)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

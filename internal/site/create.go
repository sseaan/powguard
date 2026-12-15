// Package site 统一启动引导和管理面板的建站流程。
package site

import (
	"github.com/sseaan/powguard/internal/policy"
	"github.com/sseaan/powguard/internal/protocol/format1"
	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

// Defaults 返回可由调用方按需覆盖的持久化配置。
func Defaults(slug, name string) *model.Site {
	return &model.Site{
		Slug: slug, Name: name, Protocol: policy.ProtocolFormat1, Enabled: true,
		ChallengeCount:      format1.DefaultChallengeCount,
		ChallengeSize:       format1.DefaultChallengeSize,
		ChallengeDifficulty: format1.DefaultChallengeDifficulty,
		ChallengeTTL:        format1.DefaultChallengeTTL,
		TokenTTL:            format1.DefaultTokenTTL,
		CORSAllowAll:        true,
		RateLimitPerWindow:  30,
		RateLimitWindowMs:   5000,
	}
}

// ValidationError 只包含可以返回给管理端的配置错误。
type ValidationError string

func (e ValidationError) Error() string { return string(e) }

func Validate(m *model.Site) error {
	if !policy.ValidSlug(m.Slug) {
		return ValidationError("Invalid slug")
	}
	if !policy.ValidProtocol(m.Protocol) {
		return ValidationError("protocol 仅支持 format1 / format2")
	}
	cfg := format1.ChallengeConfig{Count: m.ChallengeCount, Size: m.ChallengeSize, Difficulty: m.ChallengeDifficulty}
	if err := cfg.Validate(); err != nil {
		return ValidationError(err.Error())
	}
	if m.ChallengeTTL <= 0 || m.ChallengeTTL > 24*60*60*1000 {
		return ValidationError("challenge_ttl_ms 超出范围")
	}
	if m.TokenTTL <= 0 || m.TokenTTL > 24*60*60*1000 {
		return ValidationError("token_ttl_ms 超出范围")
	}
	if m.RateLimitPerWindow < 1 || m.RateLimitPerWindow > 10000 {
		return ValidationError("rate_limit_per_window 超出范围")
	}
	if m.RateLimitWindowMs < 1000 || m.RateLimitWindowMs > 3600*1000 {
		return ValidationError("rate_limit_window_ms 超出范围")
	}
	return nil
}

type sealer interface {
	Seal([]byte, string, string) (string, error)
}

// Create 在事务开始前准备全部密文。secret 为空时自动生成，仅成功时返回站点 secret。
func Create(sites *sqlite.SiteRepo, box sealer, m *model.Site, secret string) (string, error) {
	if err := Validate(m); err != nil {
		return "", err
	}
	if secret == "" {
		generated, err := format1.RandomHex(24)
		if err != nil {
			return "", err
		}
		secret = generated
	}
	verify, err := box.Seal([]byte(secret), m.Slug, model.FieldSiteVerify)
	if err != nil {
		return "", err
	}
	key, err := format1.RandomHex(32)
	if err != nil {
		return "", err
	}
	signing, err := box.Seal([]byte(key), m.Slug, model.FieldSigning)
	if err != nil {
		return "", err
	}
	if err := sites.CreateWithSecrets(m, verify, signing); err != nil {
		return "", err
	}
	return secret, nil
}

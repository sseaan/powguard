package site

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/sseaan/powguard/internal/security/secretbox"
	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

func TestCreateRollbackAndRetry(t *testing.T) {
	for name, target := range map[string]string{
		"site":    "sites",
		"verify":  "site_secrets WHEN NEW.field='siteverify'",
		"signing": "site_secrets WHEN NEW.field='signing'",
	} {
		t.Run(name, func(t *testing.T) {
			db, err := sqlite.Open(filepath.Join(t.TempDir(), "create.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			sites := sqlite.NewSiteRepo(db)
			box, err := secretbox.New(bytes.Repeat([]byte{1}, 32))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`CREATE TRIGGER fail_write BEFORE INSERT ON ` + target + ` BEGIN SELECT RAISE(ABORT,'simulated write failure'); END`); err != nil {
				t.Fatal(err)
			}
			m := Defaults("blog", "Blog")
			if secret, err := Create(sites, box, m, ""); err == nil || secret != "" || m.ID != 0 {
				t.Fatalf("failure published result: id=%d, err=%v", m.ID, err)
			}
			if has, err := sites.HasAnySites(); err != nil || has {
				t.Fatalf("partial site: %v %v", has, err)
			}
			if fields, err := sqlite.NewSecretRepo(db).All(); err != nil || len(fields) != 0 {
				t.Fatalf("partial fields: %d %v", len(fields), err)
			}
			if _, err := db.Exec("DROP TRIGGER fail_write"); err != nil {
				t.Fatal(err)
			}
			if secret, err := Create(sites, box, m, "supplied"); err != nil || secret != "supplied" || m.ID == 0 {
				t.Fatalf("retry: %v", err)
			}
			fields, err := sqlite.NewSecretRepo(db).All()
			if err != nil || len(fields) != 2 {
				t.Fatalf("fields: %d %v", len(fields), err)
			}
			for _, field := range fields {
				plain, err := box.Open(field.Ciphertext, m.Slug, field.Field)
				if err != nil || field.SiteID != m.ID || (field.Field == model.FieldSiteVerify && string(plain) != "supplied") {
					t.Fatalf("invalid %s: %v", field.Field, err)
				}
			}
			if _, err := Create(sites, box, Defaults("blog", ""), ""); !errors.Is(err, sqlite.ErrSlugExists) {
				t.Fatalf("duplicate: %v", err)
			}
		})
	}
}

func TestValidateConfiguration(t *testing.T) {
	for _, change := range []func(*model.Site){
		func(m *model.Site) { m.Slug = "Invalid" }, func(m *model.Site) { m.Protocol = "unsupported" },
		func(m *model.Site) { m.ChallengeSize = 0 }, func(m *model.Site) { m.ChallengeTTL = 0 },
		func(m *model.Site) { m.TokenTTL = -1 }, func(m *model.Site) { m.RateLimitPerWindow = 0 },
		func(m *model.Site) { m.RateLimitWindowMs = 0 },
	} {
		m := Defaults("demo", "demo")
		change(m)
		var invalid ValidationError
		if err := Validate(m); !errors.As(err, &invalid) {
			t.Fatalf("expected validation error, got %v", err)
		}
	}
}

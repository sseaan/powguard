package admin

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sseaan/powguard/internal/events"
	"github.com/sseaan/powguard/internal/store/model"
)

func TestIntegrationEventPipeline(t *testing.T) {
	e := newEnv(t, func(h *Handler) {
		h.PublicURL = "https://public.example.org/"
		h.Sink = events.NewSink(h.Events, []byte("test"), 128)
	})
	atomic.StoreInt64(&e.now, time.Now().UnixMilli())
	e.pub.Events = e.h.Sink
	e.h.Sink.Start(t.Context())
	t.Cleanup(func() { _ = e.h.Sink.Close(context.Background()) })
	if err := e.h.Settings.Put(model.SettingEventRetentionDays, "45"); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.do(t, "GET", "/admin/api/settings", nil, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatal(resp.StatusCode)
	}
	csrf, cookie := e.login(t)
	headers := e.auth(csrf, cookie)
	resp, _ := e.do(t, "POST", "/admin/api/sites", map[string]any{"slug": "pipeline", "name": "test", "challenge_ttl_ms": 90001, "token_ttl_ms": 33}, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatal(resp.StatusCode)
	}
	resp, site := e.do(t, "POST", "/admin/api/sites/pipeline", map[string]string{"name": ""}, headers)
	if resp.StatusCode != 200 || site["name"] != "" || site["challenge_ttl_ms"] != float64(90001) || site["token_ttl_ms"] != float64(33) {
		t.Fatalf("partial update: %v", site)
	}
	_, before := e.do(t, "GET", "/admin/api/events", nil, headers)
	if before["cursor"] != float64(0) {
		t.Fatalf("empty snapshot: %v", before)
	}
	for range 3 {
		if resp, _ := e.post("/pipeline/challenge", nil); resp == nil || resp.StatusCode != 200 {
			t.Fatal("challenge failed")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := e.h.Sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
	_, data := e.do(t, "GET", "/admin/api/events?site=pipeline&type=challenge&after_id=0&limit=2", nil, headers)
	list, _ := data["events"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["id"] != float64(1) || data["cursor"] != float64(2) {
		t.Fatalf("incremental page: %v", data)
	}
	s := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?site=pipeline&type=challenge&after_id=2", nil)
	if f := s.nextEvent(t, 2*time.Second); f.Event != "hello" || f.ID != "2" {
		t.Fatalf("hello: %+v", f)
	}
	if f := s.nextEvent(t, 2*time.Second); f.Event != "event" || f.ID != "3" {
		t.Fatalf("catch-up: %+v", f)
	}
	resp, settings := e.do(t, "GET", "/admin/api/settings", nil, headers)
	if resp.StatusCode != 200 || settings["public_url"] != e.h.PublicURL || settings["event_retention_days"] != float64(45) || settings["event_count"] != float64(3) {
		t.Fatalf("settings: %v", settings)
	}
	stats := settings["sink"].(map[string]any)
	if stats["written"] != float64(3) || stats["queue_depth"] != float64(0) || stats["write_failed"] != float64(0) || stats["dropped"] != float64(0) {
		t.Fatalf("sink: %v", stats)
	}
}

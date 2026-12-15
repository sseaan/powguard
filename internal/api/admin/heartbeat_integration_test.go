//go:build integration

package admin

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sseaan/powguard/internal/api/middleware"
	"github.com/sseaan/powguard/internal/store/model"
)

// 用实际 HTTP 连接跨过全局写期限，在两次心跳后继续推送。
func TestIntegrationStreamHeartbeat(t *testing.T) {
	stop := make(chan struct{})
	e := newEnv(t, func(h *Handler) { h.Shutdown = stop })
	_, cookie := e.login(t)
	srv := httptest.NewUnstartedServer(middleware.RequestLogger(nil)(e.srv.Config.Handler))
	srv.Config.WriteTimeout = 30 * time.Second
	srv.Start()
	t.Cleanup(srv.Close)
	s := openSSE(t, srv.URL, cookie, "/admin/api/events/stream", nil)
	if f := s.next(t, 3*time.Second); f.Event != "hello" || f.ID != "0" {
		t.Fatalf("hello: %+v", f)
	}
	for range 2 {
		if f := s.next(t, 25*time.Second); f.Comment != "keepalive" {
			t.Fatalf("heartbeat: %+v", f)
		}
	}
	if err := e.h.Events.Insert(&model.Event{Type: "challenge", Outcome: "pass"}); err != nil {
		t.Fatal(err)
	}
	if f := s.nextEvent(t, 5*time.Second); f.ID != "1" {
		t.Fatalf("event: %+v", f)
	}
	close(stop)
	s.waitClosed(t, 2*time.Second)
}

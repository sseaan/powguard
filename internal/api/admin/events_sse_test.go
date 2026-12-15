package admin

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sseaan/powguard/internal/store/model"
)

type sseTestFrame struct {
	ID      string
	Event   string
	Data    string
	Comment string
}

type sseTestStream struct {
	resp   *http.Response
	cancel context.CancelFunc
	frames chan sseTestFrame
	done   chan struct{}
}

func openSSE(t *testing.T, baseURL, cookie, path string, headers map[string]string) *sseTestStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	req.Header.Set("Cookie", cookie)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("SSE 连接失败：%v", err)
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		resp.Body.Close()
		t.Fatalf("SSE 状态 = %d，期望 200", resp.StatusCode)
	}

	s := &sseTestStream{
		resp:   resp,
		cancel: cancel,
		frames: make(chan sseTestFrame, 2048),
		done:   make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		defer close(s.frames)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 4096), 1024*1024)
		var f sseTestFrame
		emit := func() bool {
			if f.ID == "" && f.Event == "" && f.Data == "" && f.Comment == "" {
				return true
			}
			select {
			case s.frames <- f:
				f = sseTestFrame{}
				return true
			case <-ctx.Done():
				return false
			}
		}
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if !emit() {
					return
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				f.Comment = strings.TrimSpace(strings.TrimPrefix(line, ":"))
				continue
			}
			field, val, ok := strings.Cut(line, ":")
			if ok {
				val = strings.TrimPrefix(val, " ")
			} else {
				field, val = line, ""
			}
			switch field {
			case "id":
				f.ID = val
			case "event":
				f.Event = val
			case "data":
				f.Data = val
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		resp.Body.Close()
		select {
		case <-s.done:
		case <-time.After(2 * time.Second):
		}
	})
	return s
}

func (s *sseTestStream) next(t *testing.T, timeout time.Duration) sseTestFrame {
	t.Helper()
	select {
	case f, ok := <-s.frames:
		if !ok {
			t.Fatal("SSE 流已提前结束")
		}
		return f
	case <-time.After(timeout):
		t.Fatal("等待 SSE 帧超时")
		return sseTestFrame{}
	}
}

func (s *sseTestStream) nextEvent(t *testing.T, timeout time.Duration) sseTestFrame {
	t.Helper()
	for {
		f := s.next(t, timeout)
		if f.Event == "" && f.Data == "" && f.ID == "" && f.Comment != "" {
			continue // 心跳注释
		}
		return f
	}
}

func (s *sseTestStream) expectNoFrame(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case f, ok := <-s.frames:
		if !ok {
			t.Fatal("流不应结束")
		}
		t.Fatalf("不应收到帧：%+v", f)
	case <-time.After(wait):
	}
}

func (s *sseTestStream) waitClosed(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case _, ok := <-s.frames:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("SSE 流未在期限内关闭")
		}
	}
}

func decodeSSEData(t *testing.T, f sseTestFrame) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(f.Data), &m); err != nil {
		t.Fatalf("SSE data 非合法 JSON：%q err=%v", f.Data, err)
	}
	return m
}

func TestEventStreamCatchUpOrderAndPayload(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)
	base := int64(1_700_000_000_000)
	dur := int64(17)

	// 乱序 ts + 同时间；SSE 必须按 ID 升序补齐，且保持原 JSON 字段。
	specs := []struct {
		ts     int64
		reason string
	}{
		{base + 3000, "first"},
		{base + 1000, "second"},
		{base + 1000, "third"},
	}
	for _, sp := range specs {
		if err := e.h.Events.Insert(&model.Event{
			Ts: sp.ts, SiteSlug: "s1", Type: "redeem", Outcome: "pass",
			Reason: sp.reason, Protocol: "format1", DurMs: &dur, Meta: `{"k":"v"}`,
		}); err != nil {
			t.Fatal(err)
		}
	}

	r := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=0", nil)
	hello := r.nextEvent(t, 2*time.Second)
	if hello.Event != "hello" {
		t.Fatalf("首帧事件应为 hello：%+v", hello)
	}
	hm := decodeSSEData(t, hello)
	if hm["site"] != "" || hm["cursor"] != float64(0) || hm["since"] != float64(e.now) || hello.ID != "0" {
		t.Errorf("hello 兼容字段异常：%v", hm)
	}

	wantReason := []string{"first", "second", "third"}
	wantTs := []int64{base + 3000, base + 1000, base + 1000}
	wantKeys := map[string]bool{
		"id": true, "ts": true, "site": true, "type": true,
		"outcome": true, "reason": true, "protocol": true, "dur_ms": true,
	}
	for i := 0; i < 3; i++ {
		f := r.nextEvent(t, 2*time.Second)
		if f.Event != "event" || f.ID != strconv.Itoa(i+1) {
			t.Fatalf("第 %d 帧格式异常：%+v", i, f)
		}
		m := decodeSSEData(t, f)
		if len(m) != len(wantKeys) {
			t.Errorf("事件 JSON 字段集合变化：%v", m)
		}
		for k := range wantKeys {
			if _, ok := m[k]; !ok {
				t.Errorf("事件 JSON 缺字段 %q：%v", k, m)
			}
		}
		if m["id"] != float64(i+1) || m["ts"] != float64(wantTs[i]) ||
			m["site"] != "s1" || m["type"] != "redeem" ||
			m["outcome"] != "pass" || m["reason"] != wantReason[i] ||
			m["protocol"] != "format1" || m["dur_ms"] != float64(dur) {
			t.Errorf("事件 JSON 内容异常：%v", m)
		}
	}
}

func TestEventStreamCursorReconnectAndPriority(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)
	base := int64(1_700_000_000_000)
	for i := 0; i < 3; i++ {
		if err := e.h.Events.Insert(&model.Event{
			Ts: base + int64(i), SiteSlug: "s", Type: "challenge", Outcome: "pass",
			Reason: "e" + strconv.Itoa(i+1),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// ?after_id 断线续接：只推游标之后。
	r := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=1", nil)
	hello := r.nextEvent(t, 2*time.Second)
	if hello.Event != "hello" {
		t.Fatalf("首帧应为 hello：%+v", hello)
	}
	if hm := decodeSSEData(t, hello); hm["cursor"] != float64(1) || hm["site"] != "" {
		t.Errorf("hello cursor/site 异常：%v", hm)
	}
	for _, wantID := range []string{"2", "3"} {
		f := r.nextEvent(t, 2*time.Second)
		if f.ID != wantID || f.Event != "event" {
			t.Fatalf("续接帧异常：期望 id=%s 得到 %+v", wantID, f)
		}
	}

	// Last-Event-ID 优先于 ?after_id。
	r2 := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=0", map[string]string{
		"Last-Event-ID": "2",
	})
	if hm := decodeSSEData(t, r2.nextEvent(t, 2*time.Second)); hm["cursor"] != float64(2) {
		t.Errorf("Last-Event-ID 未优先：%v", hm)
	}
	if f := r2.nextEvent(t, 2*time.Second); f.ID != "3" || f.Event != "event" {
		t.Fatalf("Last-Event-ID 续接结果异常：%+v", f)
	}

	// Last-Event-ID 有效时忽略非法 query 游标（头优先）。
	r3 := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=not-a-number", map[string]string{
		"Last-Event-ID": "1",
	})
	if hm := decodeSSEData(t, r3.nextEvent(t, 2*time.Second)); hm["cursor"] != float64(1) {
		t.Errorf("Last-Event-ID 优先解析异常：%v", hm)
	}
	for _, wantID := range []string{"2", "3"} {
		if f := r3.nextEvent(t, 2*time.Second); f.ID != wantID {
			t.Fatalf("头优先续接帧异常：%+v", f)
		}
	}
}

func TestEventStreamSiteTypeFiltersAndAllLiteral(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)

	rows := []model.Event{
		{Ts: 1, SiteSlug: "all", Type: "redeem", Outcome: "pass", Reason: "match1"},
		{Ts: 2, SiteSlug: "all", Type: "challenge", Outcome: "pass", Reason: "wrong-type"},
		{Ts: 3, SiteSlug: "other", Type: "redeem", Outcome: "pass", Reason: "wrong-site"},
		{Ts: 4, SiteSlug: "all", Type: "redeem", Outcome: "pass", Reason: "match2"},
	}
	for i := range rows {
		if err := e.h.Events.Insert(&rows[i]); err != nil {
			t.Fatal(err)
		}
	}

	// site=all 是真实站点 slug，不是通配；同时支持 type 过滤。
	r := openSSE(t, e.srv.URL, cookie,
		"/admin/api/events/stream?after_id=0&site=all&type=redeem", nil)
	hm := decodeSSEData(t, r.nextEvent(t, 2*time.Second))
	if hm["site"] != "all" || hm["cursor"] != float64(0) {
		t.Errorf("筛选 hello 异常：%v", hm)
	}
	for _, c := range []struct{ id, reason string }{{"1", "match1"}, {"4", "match2"}} {
		f := r.nextEvent(t, 2*time.Second)
		if f.ID != c.id || f.Event != "event" {
			t.Fatalf("筛选帧异常：%+v", f)
		}
		if m := decodeSSEData(t, f); m["reason"] != c.reason || m["site"] != "all" || m["type"] != "redeem" {
			t.Errorf("筛选内容异常：%v", m)
		}
	}
	r.expectNoFrame(t, 100*time.Millisecond)

	// 空 site 即全部（hello site 为空串）。
	r2 := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=0", nil)
	if hm := decodeSSEData(t, r2.nextEvent(t, 2*time.Second)); hm["site"] != "" {
		t.Errorf("空 site 应为全部：%v", hm)
	}
	for i := 1; i <= 4; i++ {
		if f := r2.nextEvent(t, 2*time.Second); f.ID != strconv.Itoa(i) {
			t.Fatalf("无筛选应返回全部且按 ID 升序：%+v", f)
		}
	}
}

func TestEventStreamCatchUp201Plus(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)
	const total = 205
	base := int64(1_700_000_000_000)
	for i := 0; i < total; i++ {
		if err := e.h.Events.Insert(&model.Event{
			Ts: base + int64(total-i), SiteSlug: "bulk", Type: "challenge",
			Outcome: "pass", Reason: strconv.Itoa(i + 1),
		}); err != nil {
			t.Fatal(err)
		}
	}

	r := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=0", nil)
	if hm := decodeSSEData(t, r.nextEvent(t, 2*time.Second)); hm["cursor"] != float64(0) {
		t.Errorf("hello cursor 异常：%v", hm)
	}
	for i := 1; i <= total; i++ {
		timeout := 2 * time.Second
		if i == 201 {
			// 超过 200 条应紧接着下一批立即补齐，而不是等待 2s 轮询。
			timeout = time.Second
		}
		f := r.nextEvent(t, timeout)
		if f.Event != "event" || f.ID != strconv.Itoa(i) {
			t.Fatalf("第 %d 条补齐异常：%+v", i, f)
		}
		if m := decodeSSEData(t, f); m["id"] != float64(i) || m["reason"] != strconv.Itoa(i) {
			t.Fatalf("第 %d 条数据异常：%v", i, m)
		}
	}
}

func TestEventStreamNoHistoryAndLivePoll(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)

	// 已有历史：无显式游标时从当前最大 ID 起，不重放旧事件。
	if err := e.h.Events.Insert(&model.Event{
		Ts: 1000, SiteSlug: "s", Type: "challenge", Outcome: "pass", Reason: "old",
	}); err != nil {
		t.Fatal(err)
	}
	r := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream", nil)
	hm := decodeSSEData(t, r.nextEvent(t, 2*time.Second))
	if hm["site"] != "" || hm["cursor"] != float64(1) {
		t.Errorf("无游标应从最大 ID 起：%v", hm)
	}
	r.expectNoFrame(t, 150*time.Millisecond)

	// 新写入事件在 2s 轮询后推送。
	if err := e.h.Events.Insert(&model.Event{
		Ts: 2000, SiteSlug: "s", Type: "challenge", Outcome: "pass", Reason: "new",
	}); err != nil {
		t.Fatal(err)
	}
	f := r.nextEvent(t, 4*time.Second)
	if f.ID != "2" || f.Event != "event" {
		t.Fatalf("轮询推送帧异常：%+v", f)
	}
	if m := decodeSSEData(t, f); m["reason"] != "new" {
		t.Errorf("轮询推送内容异常：%v", m)
	}
}

func TestEventStreamEmptyDB(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)
	r := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream", nil)
	hm := decodeSSEData(t, r.nextEvent(t, 2*time.Second))
	if hm["cursor"] != float64(0) || hm["site"] != "" {
		t.Errorf("空库应从 0 起：%v", hm)
	}
	r.expectNoFrame(t, 150*time.Millisecond)
}

func TestEventStreamInvalidCursor(t *testing.T) {
	e := newEnv(t, nil)
	_, cookie := e.login(t)
	long := "99999999999999999999999999999999999"
	cases := []struct {
		name    string
		path    string
		headers map[string]string
	}{
		{"负数 after_id", "/admin/api/events/stream?after_id=-1", nil},
		{"空 after_id", "/admin/api/events/stream?after_id=", nil},
		{"非数字 after_id", "/admin/api/events/stream?after_id=abc", nil},
		{"小数 after_id", "/admin/api/events/stream?after_id=1.5", nil},
		{"带符号 after_id", "/admin/api/events/stream?after_id=+1", nil},
		{"溢出 after_id", "/admin/api/events/stream?after_id=" + long, nil},
		{"负数 Last-Event-ID", "/admin/api/events/stream?after_id=0", map[string]string{"Last-Event-ID": "-2"}},
		{"非数字 Last-Event-ID", "/admin/api/events/stream?after_id=0", map[string]string{"Last-Event-ID": "nope"}},
	}
	for _, c := range cases {
		hdr := map[string]string{"Cookie": cookie}
		for k, v := range c.headers {
			hdr[k] = v
		}
		resp, m := e.do(t, http.MethodGet, c.path, nil, hdr)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("[%s] 状态 = %d，期望 400", c.name, resp.StatusCode)
		}
		if m["error"] != "invalid cursor" {
			t.Errorf("[%s] 错误响应异常：%v", c.name, m)
		}
		if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/event-stream") {
			t.Errorf("[%s] 非法游标不应建立 SSE：%q", c.name, ct)
		}
	}
}

func TestEventStreamShutdownStopsCatchUp(t *testing.T) {
	stop := make(chan struct{})
	e := newEnv(t, func(h *Handler) { h.Shutdown = stop })
	_, cookie := e.login(t)
	for i := 0; i < 205; i++ {
		if err := e.h.Events.Insert(&model.Event{
			Ts: int64(1000 + i), SiteSlug: "s", Type: "challenge", Outcome: "pass",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// 停机信号已触发：发送 hello 后应立即结束，不继续追赶历史。
	close(stop)
	r := openSSE(t, e.srv.URL, cookie, "/admin/api/events/stream?after_id=0", nil)
	if f := r.nextEvent(t, 2*time.Second); f.Event != "hello" {
		t.Fatalf("停机场景首帧应为 hello：%+v", f)
	}
	r.waitClosed(t, time.Second)
}

type failingSSEWriter struct {
	header        http.Header
	failWrite     bool
	failFlush     bool
	deadlineCalls int
}

func (w *failingSSEWriter) Header() http.Header { return w.header }
func (w *failingSSEWriter) WriteHeader(int)     {}
func (w *failingSSEWriter) Write(p []byte) (int, error) {
	if w.failWrite {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}
func (w *failingSSEWriter) Flush() {}
func (w *failingSSEWriter) FlushError() error {
	if w.failFlush {
		return errors.New("flush failed")
	}
	return nil
}
func (w *failingSSEWriter) SetWriteDeadline(time.Time) error {
	w.deadlineCalls++
	return nil
}

func TestEventStreamExitsOnWriteOrFlushError(t *testing.T) {
	e := newEnv(t, nil)
	cases := []struct {
		name      string
		failWrite bool
		failFlush bool
	}{
		{"写错误退出", true, false},
		{"Flush 错误退出", false, true},
	}
	for _, c := range cases {
		w := &failingSSEWriter{
			header: make(http.Header), failWrite: c.failWrite, failFlush: c.failFlush,
		}
		req := httptest.NewRequest(http.MethodGet, "/admin/api/events/stream?after_id=0", nil)
		done := make(chan struct{})
		go func() {
			e.h.handleEventStream(w, req, "")
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("[%s] handler 未退出", c.name)
		}
		if w.deadlineCalls == 0 {
			t.Errorf("[%s] 写入前应刷新写期限", c.name)
		}
	}
}

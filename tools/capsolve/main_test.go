package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExpectedRejection(t *testing.T) {
	const rejected = `{"success":false,"error":"Token not found"}`
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{404, rejected, true}, {429, rejected, false}, {500, rejected, false},
		{503, rejected, false}, {200, rejected, false}, {404, `{}`, false},
		{404, `{"error":"Token not found"}`, false},
		{404, `{"success":true,"error":"Token not found"}`, false},
		{404, `{"success":false,"error":"Site not found"}`, false},
	} {
		var response siteverifyResp
		if err := json.Unmarshal([]byte(tc.body), &response); err != nil {
			t.Fatal(err)
		}
		if got := expectedRejection(tc.status, response); got != tc.want {
			t.Errorf("%d %s: got %v", tc.status, tc.body, got)
		}
	}
}

func TestRunSuccess(t *testing.T) {
	var calls []string
	verified := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		switch r.URL.Path {
		case "/ui/challenge":
			fmt.Fprint(w, `{"token":"test-token","format":1,"expires":4102444800000,"challenge":{"c":2,"s":4,"d":1}}`)
		case "/ui/redeem":
			var body struct {
				Token     string  `json:"token"`
				Solutions []int64 `json:"solutions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Token != "test-token" || len(body.Solutions) != 2 {
				http.Error(w, "bad redeem", 400)
				return
			}
			fmt.Fprint(w, `{"success":true,"token":"test-token:r:1","expires":4102444800000}`)
		case "/ui/siteverify":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["secret"] != "test-secret" || body["response"] != "test-token:r:1" {
				http.Error(w, "bad request", 400)
				return
			}
			if r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "bad content type", 400)
				return
			}
			verified++
			if verified == 1 {
				fmt.Fprint(w, `{"success":true}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"success":false,"error":"Token not found"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var out bytes.Buffer
	if err := runWithClient(srv.URL+"/ui/", "test-secret", 2, &out, srv.Client()); err != nil {
		t.Fatalf("run failed: %v\n%s", err, out.String())
	}
	if len(calls) != 4 || !strings.Contains(out.String(), "OK:") || !strings.Contains(out.String(), "status=404") {
		t.Fatalf("calls=%v output=%q", calls, out.String())
	}
}

func TestRunReplayFailureIsRejected(t *testing.T) {
	for _, status := range []int{400, 401, 403, 405, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			verified := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/challenge":
					fmt.Fprint(w, `{"token":"t","format":1,"challenge":{"c":1,"s":4,"d":1}}`)
				case "/redeem":
					fmt.Fprint(w, `{"success":true,"token":"t:r:1"}`)
				case "/siteverify":
					verified++
					if verified == 1 {
						fmt.Fprint(w, `{"success":true}`)
						return
					}
					w.WriteHeader(status)
					fmt.Fprint(w, `{"success":false,"error":"Token not found"}`)
				}
			}))
			defer srv.Close()
			var out bytes.Buffer
			err := runWithClient(srv.URL+"/", "secret", 1, &out, srv.Client())
			if err == nil || !strings.Contains(err.Error(), "重放验收未得到预期拒绝") || strings.Contains(out.String(), "OK:") {
				t.Fatalf("status=%d err=%v output=%q", status, err, out.String())
			}
		})
	}
}

func TestRunRejectsInvalidWorkers(t *testing.T) {
	for _, workers := range []int{0, -1, 1001} {
		if err := run("http://127.0.0.1:1/", "", workers, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "workers") {
			t.Errorf("workers=%d err=%v", workers, err)
		}
	}
}

func TestRunRejectsMalformedChallenge(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"token":"t","format":1,"challenge":{"c":0}}`, "challenge 参数无效"},
		{`{"token":"t","format":2,"challenges":[{"protocol":"hashwx"}]}`, "不支持的协议"},
		{`{"token":"t","format":9}`, "challenge 失败"},
	} {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			fmt.Fprint(w, tc.body)
		}))
		err := runWithClient(srv.URL+"/", "", 1, &bytes.Buffer{}, srv.Client())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) || calls != 1 {
			t.Errorf("body=%s err=%v calls=%d", tc.body, err, calls)
		}
	}
}

func TestRunRequestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(200 * time.Millisecond):
		}
	}))
	defer srv.Close()
	if err := runWithClient(srv.URL+"/", "", 1, &bytes.Buffer{}, &http.Client{Timeout: 20 * time.Millisecond}); err == nil || !strings.Contains(err.Error(), "challenge 请求失败") {
		t.Fatalf("timeout err=%v", err)
	}
}

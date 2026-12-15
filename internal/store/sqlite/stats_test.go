package sqlite

import (
	"maps"
	"testing"
	"time"

	"github.com/sseaan/powguard/internal/store/model"
)

func TestStatsUTCBoundary(t *testing.T) {
	_, _, _, repo, _, _ := openTestDB(t)
	midnight := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC).UnixMilli()
	now := midnight + 10*3600000
	for _, e := range []*model.Event{
		{Ts: midnight - 1, Type: "redeem", Outcome: "fail", Reason: "yesterday"},
		{Ts: midnight, Type: "redeem", Outcome: "fail", Reason: "invalid"},
		{Ts: now, Type: "challenge", Outcome: "limit", Reason: "limited"},
		{Ts: now, Type: "redeem", Outcome: "blocked", Reason: "invalid"},
		{Ts: now + 1, Type: "challenge", Outcome: "fail", Reason: "future"},
	} {
		if err := repo.Insert(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		typ     string
		day     DailyStat
		reasons map[string]int64
	}{
		{"", DailyStat{Count: 3, Fail: 1, LimitHit: 1, Blocked: 1}, map[string]int64{"invalid": 2, "limited": 1}},
		{"challenge", DailyStat{Count: 1, LimitHit: 1}, map[string]int64{"limited": 1}},
		{"siteverify", DailyStat{}, map[string]int64{}},
	} {
		daily, err := repo.DailyStats(now, 1, tc.typ)
		tc.day.Day = "2026-01-02"
		if err != nil || len(daily) != 1 || daily[0] != tc.day {
			t.Errorf("type=%q daily=%+v err=%v", tc.typ, daily, err)
		}
		reasons, err := repo.TopReasons(tc.typ, now, 1, 10)
		if err != nil || !maps.Equal(reasons, tc.reasons) {
			t.Errorf("type=%q reasons=%v err=%v", tc.typ, reasons, err)
		}
	}
	daily, err := repo.DailyStats(now, 3, "")
	if err != nil || len(daily) != 3 || daily[0] != (DailyStat{Day: "2025-12-31"}) || daily[1].Fail != 1 || daily[2].Count != 3 {
		t.Fatalf("daily=%+v err=%v", daily, err)
	}
}

package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/sseaan/powguard/internal/store/model"
)

func TestLatestID(t *testing.T) {
	_, _, _, events, _, _ := openTestDB(t)
	ctx := context.Background()

	id, err := events.LatestID(ctx)
	if err != nil || id != 0 {
		t.Fatalf("空库 LatestID = %d, err=%v，期望 0", id, err)
	}

	for i := 0; i < 3; i++ {
		if err := events.Insert(&model.Event{
			Ts: int64(1000 + i), SiteSlug: "s", Type: "challenge", Outcome: "pass",
		}); err != nil {
			t.Fatal(err)
		}
	}
	id, err = events.LatestID(ctx)
	if err != nil || id != 3 {
		t.Fatalf("LatestID = %d, err=%v，期望 3", id, err)
	}
	// 删除不影响已用最大 ID 语义（MAX(id) 仍返回现存最大 id；此处仅验证空表与含数据）。
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := events.LatestID(canceled); err == nil {
		t.Error("已取消 context 应返回错误")
	}
}

func TestListAfterOrderingSameTimestampAndOutOfOrderTime(t *testing.T) {
	_, _, _, events, _, _ := openTestDB(t)
	ctx := context.Background()
	base := int64(1_700_000_000_000)

	// 插入顺序 = ID 顺序；ts 故意同时间且乱序。
	specs := []struct {
		ts   int64
		site string
		typ  string
	}{
		{base + 3000, "s1", "redeem"},
		{base + 1000, "s2", "challenge"},
		{base + 2000, "s1", "challenge"},
		{base + 2000, "s1", "redeem"},
	}
	for _, sp := range specs {
		if err := events.Insert(&model.Event{
			Ts: sp.ts, SiteSlug: sp.site, Type: sp.typ, Outcome: "pass",
		}); err != nil {
			t.Fatal(err)
		}
	}

	got, err := events.ListAfter(ctx, 0, EventFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("ListAfter 数量 = %d，期望 4", len(got))
	}
	for i, e := range got {
		if e.ID != int64(i+1) {
			t.Errorf("位置 %d ID=%d，期望按 id 升序 %d", i, e.ID, i+1)
		}
	}
	if got[0].Ts != base+3000 || got[1].Ts != base+1000 || got[2].Ts != base+2000 || got[3].Ts != base+2000 {
		t.Errorf("事件顺序不应按 ts 重排：%v", []int64{got[0].Ts, got[1].Ts, got[2].Ts, got[3].Ts})
	}

	got, err = events.ListAfter(ctx, 2, EventFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != 3 || got[1].ID != 4 {
		t.Fatalf("afterID=2 结果异常：%+v", got)
	}

	// 历史 List 行为保持：仍按 ts DESC, id DESC。
	list, err := events.List(EventFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 || list[0].ID != 1 || list[1].ID != 4 || list[2].ID != 3 || list[3].ID != 2 {
		t.Errorf("历史 List 排序被改变：%v", []int64{list[0].ID, list[1].ID, list[2].ID, list[3].ID})
	}
}

func TestListAfterPagination201Plus(t *testing.T) {
	_, _, _, events, _, _ := openTestDB(t)
	ctx := context.Background()

	const total = 205
	for i := 0; i < total; i++ {
		if err := events.Insert(&model.Event{
			Ts: int64(1000 + i), SiteSlug: "p", Type: "challenge", Outcome: "pass",
		}); err != nil {
			t.Fatal(err)
		}
	}

	first, err := events.ListAfter(ctx, 0, EventFilter{Limit: 200})
	if err != nil || len(first) != 200 {
		t.Fatalf("首批 = %d, err=%v，期望 200", len(first), err)
	}
	if first[0].ID != 1 || first[199].ID != 200 {
		t.Errorf("首批 ID 范围异常：%d..%d", first[0].ID, first[199].ID)
	}
	second, err := events.ListAfter(ctx, first[199].ID, EventFilter{Limit: 200})
	if err != nil || len(second) != total-200 {
		t.Fatalf("次批 = %d, err=%v，期望 %d", len(second), err, total-200)
	}
	if second[0].ID != 201 || second[len(second)-1].ID != total {
		t.Errorf("次批 ID 范围异常：%d..%d", second[0].ID, second[len(second)-1].ID)
	}
	empty, err := events.ListAfter(ctx, second[len(second)-1].ID, EventFilter{Limit: 200})
	if err != nil || len(empty) != 0 {
		t.Fatalf("追平后应为空：%d err=%v", len(empty), err)
	}

	// 未指定 Limit 时沿用与 List 相同的默认 100。
	def, err := events.ListAfter(ctx, 0, EventFilter{})
	if err != nil || len(def) != 100 {
		t.Fatalf("默认 Limit = %d, err=%v，期望 100", len(def), err)
	}
}

func TestListAfterSiteAndTypeFilters(t *testing.T) {
	_, _, _, events, _, _ := openTestDB(t)
	ctx := context.Background()

	rows := []model.Event{
		{Ts: 1, SiteSlug: "all", Type: "redeem", Outcome: "pass"},
		{Ts: 2, SiteSlug: "other", Type: "redeem", Outcome: "pass"},
		{Ts: 3, SiteSlug: "all", Type: "challenge", Outcome: "pass"},
		{Ts: 4, SiteSlug: "other", Type: "challenge", Outcome: "pass"},
	}
	for i := range rows {
		if err := events.Insert(&rows[i]); err != nil {
			t.Fatal(err)
		}
	}

	ids := func(list []*model.Event) string {
		out := ""
		for _, e := range list {
			if out != "" {
				out += ","
			}
			out += fmt.Sprint(e.ID)
		}
		return out
	}

	cases := []struct {
		name  string
		after int64
		f     EventFilter
		want  string
	}{
		{"site=all 为真实站点而非通配", 0, EventFilter{Site: "all", Limit: 100}, "1,3"},
		{"site=all 且 type=redeem", 0, EventFilter{Site: "all", Type: "redeem", Limit: 100}, "1"},
		{"type=redeem", 0, EventFilter{Type: "redeem", Limit: 100}, "1,2"},
		{"site+type+afterID", 2, EventFilter{Site: "other", Type: "challenge", Limit: 100}, "4"},
		{"空筛选返回全部", 0, EventFilter{Limit: 100}, "1,2,3,4"},
	}
	for _, c := range cases {
		got, err := events.ListAfter(ctx, c.after, c.f)
		if err != nil {
			t.Fatalf("[%s] err=%v", c.name, err)
		}
		if ids(got) != c.want {
			t.Errorf("[%s] IDs=%s，期望 %s", c.name, ids(got), c.want)
		}
	}
}

package memory

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sseaan/powguard/internal/protocol/format1"
)

func TestDataChallengeOneShot(t *testing.T) {
	s := NewChallengeStore()
	s.Put("tok", format1.ChallengeData{Expires: 100})
	if _, ok := s.Consume("tok"); !ok {
		t.Fatal("首次消费应成功")
	}
	if _, ok := s.Consume("tok"); ok {
		t.Fatal("二次消费应失败")
	}
	if s.Len() != 0 {
		t.Errorf("存储未清空：%d", s.Len())
	}
}

func TestChallengeConcurrentConsume(t *testing.T) {
	s := NewChallengeStore()
	s.Put("tok", format1.ChallengeData{Expires: 1 << 60})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := s.Consume("tok"); ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if w := wins.Load(); w != 1 {
		t.Fatalf("并发消费应恰好一次成功，实际 %d 次", w)
	}
}

func TestChallengeDeleteExpired(t *testing.T) {
	s := NewChallengeStore()
	s.Put("a", format1.ChallengeData{Expires: 50})
	s.Put("b", format1.ChallengeData{Expires: 150})
	if n := s.DeleteExpired(100); n != 1 {
		t.Errorf("应清理 1 条，实际 %d", n)
	}
	if s.Len() != 1 {
		t.Errorf("清理后应剩 1 条：%d", s.Len())
	}
}

func TestTokenConsumeStatuses(t *testing.T) {
	s := NewTokenStore()
	s.Put("k1", 200)
	s.Put("k2", 50) // 已过期（相对 now=100）
	if got := s.Consume("k1", 100); got != TokenConsumed {
		t.Errorf("k1 应 TokenConsumed，得到 %d", got)
	}
	if got := s.Consume("k1", 100); got != TokenMissing {
		t.Errorf("k1 二次应 TokenMissing，得到 %d", got)
	}
	if got := s.Consume("k2", 100); got != TokenExpired {
		t.Errorf("k2 应 TokenExpired，得到 %d", got)
	}
	if got := s.Consume("k2", 100); got != TokenMissing {
		t.Errorf("k2 过期清理后应 TokenMissing，得到 %d", got)
	}
	if got := s.Consume("never", 100); got != TokenMissing {
		t.Errorf("不存在的 key 应 TokenMissing，得到 %d", got)
	}
}

func TestTokenConcurrentConsume(t *testing.T) {
	s := NewTokenStore()
	s.Put("k", 1<<60)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume("k", 100) == TokenConsumed {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if w := wins.Load(); w != 1 {
		t.Fatalf("并发消费应恰好一次成功，实际 %d 次", w)
	}
}

func TestRateLimiterWindow(t *testing.T) {
	l := NewRateLimiter()
	for i := 0; i < 3; i++ {
		if !l.Allow("ip", 3, 5000, 1000) {
			t.Fatalf("第 %d 次应放行", i+1)
		}
	}
	if l.Allow("ip", 3, 5000, 1000) {
		t.Fatal("超限应拒绝")
	}
	// 窗口翻页后重置
	if !l.Allow("ip", 3, 5000, 6000) {
		t.Fatal("翻页后应放行")
	}
	// 其他 key 互不影响
	if !l.Allow("ip2", 3, 5000, 1000) {
		t.Fatal("其他 key 应独立计数")
	}
	if l.Cleanup(15000, 5000) < 1 {
		t.Error("惰性清理应有产出")
	}
}

func TestRateLimiterCleanupExpiredDifferentWindows(t *testing.T) {
	l := NewRateLimiter()
	l.Allow("short", 3, 1000, 100)
	l.Allow("long", 3, 5000, 100)

	// 短窗口到期前不应清理任何条目。
	if n := l.CleanupExpired(1099); n != 0 {
		t.Fatalf("未到期不应清理，实际 %d", n)
	}
	// 恰好到达短窗口到期时间，只清理短窗口记录。
	if n := l.CleanupExpired(1100); n != 1 {
		t.Fatalf("应只清理 1 条短窗口记录，实际 %d", n)
	}
	if l.Len() != 1 {
		t.Fatalf("长窗口记录应保留，剩余 %d", l.Len())
	}
	// 长窗口仍活跃且计数未受影响。
	if !l.Allow("long", 3, 5000, 2000) {
		t.Fatal("活跃长窗口记录应继续放行")
	}
	if n := l.CleanupExpired(5100); n != 1 {
		t.Fatalf("长窗口到期后应清理 1 条，实际 %d", n)
	}
	if l.Len() != 0 {
		t.Fatalf("全部到期后应为空，剩余 %d", l.Len())
	}
}

func TestRateLimiterCleanupExpiredIdle(t *testing.T) {
	l := NewRateLimiter()
	if n := l.CleanupExpired(100); n != 0 {
		t.Fatalf("空限流器清理应为 0，实际 %d", n)
	}
	l.Allow("a", 2, 1000, 100)
	l.Allow("b", 2, 2000, 100)
	if n := l.CleanupExpired(100000); n != 2 {
		t.Fatalf("空闲后应清理 2 条，实际 %d", n)
	}
	if l.Len() != 0 {
		t.Fatalf("空闲清理后应为空，剩余 %d", l.Len())
	}
	if n := l.CleanupExpired(100000); n != 0 {
		t.Fatalf("重复清理应为 0，实际 %d", n)
	}
}

func TestRateLimiterCleanupExpiredKeepsActive(t *testing.T) {
	l := NewRateLimiter()
	if !l.Allow("ip", 2, 5000, 1000) || !l.Allow("ip", 2, 5000, 1000) {
		t.Fatal("前两次应放行")
	}
	if n := l.CleanupExpired(5999); n != 0 {
		t.Fatalf("活跃条目不应被清理，实际 %d", n)
	}
	if l.Allow("ip", 2, 5000, 5999) {
		t.Fatal("清理活跃条目不应重置计数")
	}
	if n := l.CleanupExpired(6000); n != 1 {
		t.Fatalf("到期条目应清理 1 条，实际 %d", n)
	}
	if !l.Allow("ip", 2, 5000, 6000) {
		t.Fatal("窗口翻页后应重新放行")
	}
}

func TestRateLimiterCleanupExpiredConcurrent(t *testing.T) {
	l := NewRateLimiter()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := int64(0); j < 100; j++ {
				l.Allow("ip", 10, 100, j)
				l.CleanupExpired(j)
			}
		}()
	}
	wg.Wait()
}

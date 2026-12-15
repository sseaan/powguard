// Package events 提供审计事件的异步落库：公共请求路径永不因审计写入阻塞。
//
// IP 以 keyed digest 存储（HMAC-SHA256(master 派生 key)），
// 事件 metadata 为白名单字段，永不写入请求体/密钥/明文 IP。
package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sseaan/powguard/internal/store/model"
	"github.com/sseaan/powguard/internal/store/sqlite"
)

var errNilEventRepo = errors.New("events: nil event repository")

// Stats 是事件 sink 的线程安全观测快照。
type Stats struct {
	QueueDepth         int64 `json:"queue_depth"`
	Dropped            int64 `json:"dropped"`
	WriteFailed        int64 `json:"write_failed"`
	LastWriteFailureMs int64 `json:"last_write_failure_ms"`
	LastBatchUs        int64 `json:"last_batch_us"`
	Written            int64 `json:"written"`
}

// Sink 缓冲异步事件写入器。
type Sink struct {
	repo               *sqlite.EventRepo
	ipKey              []byte
	ch                 chan *model.Event
	mu                 sync.RWMutex // 序列化关闭通道与非阻塞投递
	closed             bool
	start              sync.Once
	done               chan struct{}
	queueDepth         atomic.Int64
	dropped            atomic.Int64
	writeFailed        atomic.Int64
	lastWriteFailureMs atomic.Int64
	lastBatchUs        atomic.Int64
	written            atomic.Int64

	// batch/flush 参数
	batchSize  int
	flushEvery time.Duration
}

// NewSink 构造（buffer = 通道容量；ipKey 由 secretbox.DeriveIPDigestKey 派生）。
func NewSink(repo *sqlite.EventRepo, ipKey []byte, buffer int) *Sink {
	if buffer <= 0 {
		buffer = 1024
	}
	return &Sink{
		repo:       repo,
		ipKey:      ipKey,
		ch:         make(chan *model.Event, buffer),
		done:       make(chan struct{}),
		batchSize:  64,
		flushEvery: 200 * time.Millisecond,
	}
}

// IPDigest 返回 IP 的 keyed digest（hex 前 16 位），不存明文 IP。
func (s *Sink) IPDigest(ip string) string {
	if ip == "" {
		return ""
	}
	m := hmac.New(sha256.New, s.ipKey)
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// BuildMeta 序列化白名单 metadata（调用方只放行过白名单键）。
func BuildMeta(kv map[string]string) string {
	if len(kv) == 0 {
		return "{}"
	}
	b, err := json.Marshal(kv)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Emit 非阻塞投递一条事件；缓冲满则丢弃并计数（保护请求路径）。
func (s *Sink) Emit(e *model.Event) {
	if e.Ts == 0 {
		e.Ts = time.Now().UnixMilli()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		s.dropped.Add(1)
		return
	}
	s.queueDepth.Add(1)
	select {
	case s.ch <- e:
	default:
		s.queueDepth.Add(-1)
		s.dropped.Add(1)
	}
}

// Dropped 返回累计丢弃数（监控）。
func (s *Sink) Dropped() int64 { return s.dropped.Load() }

// Stats 返回线程安全的 sink 观测快照。
func (s *Sink) Stats() Stats {
	return Stats{
		QueueDepth:         s.queueDepth.Load(),
		Dropped:            s.dropped.Load(),
		WriteFailed:        s.writeFailed.Load(),
		LastWriteFailureMs: s.lastWriteFailureMs.Load(),
		LastBatchUs:        s.lastBatchUs.Load(),
		Written:            s.written.Load(),
	}
}

// Start 启动后台批量写入协程。
func (s *Sink) Start(ctx context.Context) {
	s.start.Do(func() {
		stop := context.AfterFunc(ctx, s.stop)
		go func() {
			defer close(s.done)
			defer stop()
			s.run()
		}()
	})
}

func (s *Sink) run() {
	batch := make([]*model.Event, 0, s.batchSize)
	ticker := time.NewTicker(s.flushEvery)
	defer ticker.Stop()
	for {
		select {
		case e, ok := <-s.ch:
			if !ok {
				s.flush(batch)
				return
			}
			batch = append(batch, e)
			if len(batch) < s.batchSize {
				continue
			}
		case <-ticker.C:
			if len(batch) == 0 {
				continue
			}
		}
		s.flush(batch)
		batch = batch[:0]
	}
}

func (s *Sink) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

func (s *Sink) flush(batch []*model.Event) {
	if len(batch) == 0 {
		return
	}
	start := time.Now()
	var err error
	if s.repo != nil {
		err = s.repo.InsertBatch(context.Background(), batch)
	} else {
		err = errNilEventRepo
	}
	elapsedUs := time.Since(start).Microseconds()
	s.lastBatchUs.Store(elapsedUs)
	s.queueDepth.Add(-int64(len(batch)))
	if err != nil {
		s.writeFailed.Add(int64(len(batch)))
		s.lastWriteFailureMs.Store(time.Now().UnixMilli())
		return
	}
	s.written.Add(int64(len(batch)))
}

// Close 停止接收新事件并等待排空。超时后仍可再次调用以等待完成。
func (s *Sink) Close(ctx context.Context) error {
	s.stop()
	s.Start(context.Background()) // 也处理 Start 前已入队的事件
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

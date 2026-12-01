package main

import (
	"sync"
	"testing"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/bans"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/runtime"
)

// TestBanLedgerQueueRunConsumes 校验独立 worker 把入队的确认按序交给写库回调。
func TestBanLedgerQueueRunConsumes(t *testing.T) {
	var mu sync.Mutex
	var got []string
	done := make(chan struct{})
	q := newBanLedgerQueue(nil, func(info bans.BanInfo, isNew bool) {
		mu.Lock()
		got = append(got, info.IP)
		mu.Unlock()
		if len(got) == 2 {
			close(done)
		}
	})

	stop := runtime.NewShutdown()
	finished := make(chan struct{})
	go func() {
		q.Run(stop)
		close(finished)
	}()

	q.Enqueue(bans.BanInfo{IP: "192.0.2.1"}, true)
	q.Enqueue(bans.BanInfo{IP: "192.0.2.2"}, false)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker 未在 2 秒内消费完入队的确认")
	}

	stop.Request()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("stop 后 worker 未退出")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("写库次数 = %d，期望 2", len(got))
	}
}

// TestBanLedgerQueueDropsWhenFull 校验队列满时 Enqueue 立即返回并计数。
func TestBanLedgerQueueDropsWhenFull(t *testing.T) {
	block := make(chan struct{})
	q := newBanLedgerQueue(nil, func(bans.BanInfo, bool) { <-block })

	stop := runtime.NewShutdown()
	go q.Run(stop)
	defer func() {
		close(block)
		stop.Request()
	}()

	// 队列容量 + 一个正在执行的条目全部占满后，再入队必然走丢弃分支。
	for i := 0; i < banLedgerQueueSize+1; i++ {
		q.Enqueue(bans.BanInfo{IP: "192.0.2.1"}, true)
	}
	// 阻塞的写库回调保证队列此刻一定满：若 Enqueue 是阻塞实现，这行就会死锁。
	q.Enqueue(bans.BanInfo{IP: "192.0.2.2"}, true)
	if q.dropped.Load() == 0 {
		t.Fatalf("队列满时 dropped 计数仍为 0")
	}
}

// TestBanLedgerQueueDrainsOnStop 校验关停时先补写已入队条目再退出。
func TestBanLedgerQueueDrainsOnStop(t *testing.T) {
	var mu sync.Mutex
	count := 0
	q := newBanLedgerQueue(nil, func(bans.BanInfo, bool) {
		mu.Lock()
		count++
		mu.Unlock()
	})

	for i := 0; i < 8; i++ {
		q.Enqueue(bans.BanInfo{IP: "192.0.2.1"}, true)
	}

	stop := runtime.NewShutdown()
	stop.Request() // 先停再跑：Run 进入 select 即看到关停并排空
	q.Run(stop)

	mu.Lock()
	defer mu.Unlock()
	if count != 8 {
		t.Fatalf("关停补写 %d 条，期望 8", count)
	}
}

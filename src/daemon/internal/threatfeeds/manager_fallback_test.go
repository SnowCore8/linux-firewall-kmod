package threatfeeds

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// newFallbackSource 构造一个按行解析 IP 的测试源，用于磁盘回退用例。
// URL 取白名单域名：即使请求由假 Transport 应答，Fetch 也会先过一遍运行期校验。
func newFallbackSource(name string, parseFn func([]byte) ([]FeedEntry, error)) *mockSource {
	return &mockSource{name: name, url: "https://lists.blocklist.de/lists/" + name, parseFn: parseFn}
}

func parseIPLines(data []byte) ([]FeedEntry, error) {
	var out []FeedEntry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		addr, err := netip.ParseAddr(line)
		if err != nil {
			return nil, err
		}
		out = append(out, FeedEntry{
			IP:         netip.PrefixFrom(addr, addr.BitLen()),
			Source:     "ipsum",
			Confidence: 0.9,
			ExpiresAt:  time.Now().Add(time.Hour),
		})
	}
	return out, nil
}

func clientWithBody(t *testing.T, body string) *HTTPClient {
	t.Helper()
	return &HTTPClient{client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}}
}

func clientWithError(t *testing.T) *HTTPClient {
	t.Helper()
	return &HTTPClient{client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("network down")
	})}}
}

// TestRefreshOneFallsBackToDiskCache 核对：拉取成功后原文落盘；下次拉取失败时
// 用缓存重新解析出条目，同时保留拉取错误供失败计数与告警使用。
func TestRefreshOneFallsBackToDiskCache(t *testing.T) {
	src := newFallbackSource("ipsum", parseIPLines)
	mgr := newTestManager(t, 3, time.Hour, src)
	defer mgr.Stop()
	mgr.disk = newDiskCache(t.TempDir())

	mgr.http = clientWithBody(t, "1.2.3.4\n5.6.7.8\n")
	res := mgr.refreshOne(context.Background(), src)
	if res.Err != nil {
		t.Fatalf("首次刷新错误 = %v", res.Err)
	}
	if res.FromCache || len(res.Entries) != 2 {
		t.Fatalf("首次刷新 FromCache=%v entries=%d，期望 false/2", res.FromCache, len(res.Entries))
	}
	if _, err := mgr.disk.load("ipsum"); err != nil {
		t.Fatalf("拉取成功后应写入缓存: %v", err)
	}

	mgr.http = clientWithError(t)
	res = mgr.refreshOne(context.Background(), src)
	if res.Err == nil {
		t.Fatal("回退结果仍应保留拉取错误")
	}
	if !res.FromCache {
		t.Fatal("FromCache 应为 true")
	}
	if len(res.Entries) != 2 {
		t.Fatalf("回退条目数 = %d，期望 2", len(res.Entries))
	}
}

// TestRefreshOneNoCacheKeepsError 核对没有缓存时按原错误上报，不伪造条目。
func TestRefreshOneNoCacheKeepsError(t *testing.T) {
	src := newFallbackSource("ipsum", parseIPLines)
	mgr := newTestManager(t, 3, time.Hour, src)
	defer mgr.Stop()
	mgr.disk = newDiskCache(t.TempDir())

	mgr.http = clientWithError(t)
	res := mgr.refreshOne(context.Background(), src)
	if res.Err == nil {
		t.Fatal("无缓存时应返回拉取错误")
	}
	if res.FromCache || len(res.Entries) != 0 {
		t.Fatalf("无缓存时不应有回退条目: FromCache=%v entries=%d", res.FromCache, len(res.Entries))
	}
}

// TestRefreshAllMergesCacheFallback 核对聚合层：拉取失败但命中缓存时，条目仍并入
// 缓存并触发前置下发；同时失败计数照常累加、管理器 lastUpdate 不刷新，面板不会
// 把这次回退当成刷新成功。
func TestRefreshAllMergesCacheFallback(t *testing.T) {
	src := newFallbackSource("ipsum", parseIPLines)
	mgr := newTestManager(t, 3, time.Hour, src)
	defer mgr.Stop()
	mgr.disk = newDiskCache(t.TempDir())

	// 预置缓存，等价于上一次成功拉取留下的原文。
	if err := mgr.disk.save("ipsum", []byte("1.2.3.4\n")); err != nil {
		t.Fatalf("预置缓存错误 = %v", err)
	}

	var preloaded []FeedEntry
	mgr.SetPreloadHook(func(entries []FeedEntry) { preloaded = entries })

	mgr.http = clientWithError(t)
	if err := mgr.RefreshAll(context.Background()); err == nil {
		t.Fatal("拉取失败时 RefreshAll 仍应返回错误")
	}

	if entry, ok := mgr.Lookup(netip.MustParseAddr("1.2.3.4")); !ok || entry == nil {
		t.Fatal("缓存回退的条目应能命中")
	}
	if len(preloaded) != 1 {
		t.Fatalf("前置下发收到 %d 条，期望 1", len(preloaded))
	}
	if !mgr.LastUpdate().IsZero() {
		t.Fatalf("纯缓存回退不应刷新 lastUpdate，得到 %v", mgr.LastUpdate())
	}

	mgr.mu.RLock()
	stats := mgr.stats["ipsum"]
	failures, statsErr, entries := stats.ConsecutiveFailures, stats.Error, stats.EntryCount
	mgr.mu.RUnlock()
	if failures != 1 || statsErr == nil {
		t.Fatalf("连续失败 = %d, Error = %v，期望 1 与非空", failures, statsErr)
	}
	// 回退条目在生效，读数必须跟着：entry_count=0 会让面板把「有名单」显示成空名单。
	if entries != 1 {
		t.Fatalf("回退后 entry_count = %d，期望 1", entries)
	}
}

// TestRefreshOneCorruptCacheFallsThrough 核对缓存无法解析时退回原错误，
// 不把脏缓存当成可用数据。
func TestRefreshOneCorruptCacheFallsThrough(t *testing.T) {
	src := newFallbackSource("ipsum", parseIPLines)
	mgr := newTestManager(t, 3, time.Hour, src)
	defer mgr.Stop()
	mgr.disk = newDiskCache(t.TempDir())

	if err := mgr.disk.save("ipsum", []byte("not-an-ip\n")); err != nil {
		t.Fatalf("预置缓存错误 = %v", err)
	}
	mgr.http = clientWithError(t)
	res := mgr.refreshOne(context.Background(), src)
	if res.Err == nil {
		t.Fatal("缓存不可解析时应返回拉取错误")
	}
	if res.FromCache || len(res.Entries) != 0 {
		t.Fatalf("缓存不可解析时不应回退: FromCache=%v entries=%d", res.FromCache, len(res.Entries))
	}
}

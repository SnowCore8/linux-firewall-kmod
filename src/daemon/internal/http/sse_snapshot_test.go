package http

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 新连接在 connected 之后必须立即收到各域当前载荷：否则重连后前端要等下一次变更
// 才能纠正旧值（rates 这类瞬态域可能很久没有新帧）。
func TestSSEBrokerSnapshotFrames(t *testing.T) {
	broker := NewSSEBroker("events", 2, 3600, discardLogger())
	defer broker.Stop()
	broker.SetSnapshotProvider(func() map[string]any {
		return map[string]any{"stats": map[string]any{"uptime_seconds": 7}}
	})

	srv := httptest.NewServer(broker)
	defer srv.Close()

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("连接 SSE 失败: %v", err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	sawConnected, sawStats := false, false
	for !sawConnected || !sawStats {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("读取 SSE 帧失败（connected=%v stats=%v）: %v", sawConnected, sawStats, err)
		}
		if strings.HasPrefix(line, "event: connected") {
			sawConnected = true
		}
		if strings.HasPrefix(line, "event: stats") {
			sawStats = true
		}
	}
}

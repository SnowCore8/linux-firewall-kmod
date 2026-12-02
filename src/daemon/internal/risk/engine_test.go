package risk

import (
	"fmt"
	"testing"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/decision"
)

func TestEngine_RecordEvent(t *testing.T) {
	engine := NewEngine(DefaultDimensionWeights())

	vec := engine.RecordEvent("192.168.1.1", EventFailure, 5.0)
	if vec.Failure != 5.0 {
		t.Errorf("RecordEvent() Failure = %v, want 5.0", vec.Failure)
	}

	vec = engine.RecordEvent("192.168.1.1", EventScan, 3.0)
	if vec.Failure != 5.0 {
		t.Errorf("RecordEvent() Failure after second event = %v, want 5.0", vec.Failure)
	}
	if vec.Scan != 3.0 {
		t.Errorf("RecordEvent() Scan = %v, want 3.0", vec.Scan)
	}
}

func TestEngine_GetVector(t *testing.T) {
	engine := NewEngine(DefaultDimensionWeights())

	_, ok := engine.GetVector("192.168.1.1")
	if ok {
		t.Error("GetVector() should return false for non-existent IP")
	}

	engine.RecordEvent("192.168.1.1", EventFailure, 10.0)

	vec, ok := engine.GetVector("192.168.1.1")
	if !ok {
		t.Error("GetVector() should return true after RecordEvent")
	}
	if vec.Failure < 9.0 || vec.Failure > 10.0 {
		t.Errorf("GetVector() Failure = %v, want ~10.0", vec.Failure)
	}
}

func TestEngine_ShouldBan(t *testing.T) {
	engine := NewEngine(DefaultDimensionWeights())

	engine.RecordEvent("192.168.1.1", EventFailure, 10.0)

	if !engine.ShouldBan("192.168.1.1", 5, false, false, 100) {
		t.Error("ShouldBan() should return true when vector >= threshold")
	}

	if engine.ShouldBan("192.168.1.1", 15, false, false, 100) {
		t.Error("ShouldBan() should return false when vector < threshold")
	}

	if engine.ShouldBan("192.168.1.2", 5, false, false, 100) {
		t.Error("ShouldBan() should return false for non-existent IP")
	}
}

func TestSetVector_TriggerEviction(t *testing.T) {
	engine := NewEngine(DefaultDimensionWeights())
	engine.maxSize = 20

	// Insert 25 unique IPs, exceeding maxSize.
	for i := 0; i < 25; i++ {
		engine.SetVector(fmt.Sprintf("10.0.0.%d", i), RiskVector{Failure: 1.0}, time.Now().Unix())
	}

	// After eviction, cache size must not exceed maxSize.
	if engine.Size() > engine.maxSize {
		t.Errorf("SetVector: cache size %d exceeds maxSize %d after eviction", engine.Size(), engine.maxSize)
	}
}

func TestSetVector_OverwriteNoEviction(t *testing.T) {
	engine := NewEngine(DefaultDimensionWeights())
	engine.maxSize = 10

	// Fill cache to capacity.
	for i := 0; i < 10; i++ {
		engine.SetVector(fmt.Sprintf("10.0.0.%d", i), RiskVector{Failure: 1.0}, time.Now().Unix())
	}
	if engine.Size() != 10 {
		t.Fatalf("setup: expected 10 entries, got %d", engine.Size())
	}

	// Overwrite an existing IP; this must NOT trigger eviction.
	engine.SetVector("10.0.0.5", RiskVector{Failure: 99.0}, time.Now().Unix())

	if engine.Size() != 10 {
		t.Errorf("SetVector overwrite: cache size changed to %d, want 10 (no eviction expected)", engine.Size())
	}

	// Verify the value was actually overwritten.
	vec, ok := engine.GetVector("10.0.0.5")
	if !ok {
		t.Fatal("SetVector overwrite: IP not found after overwrite")
	}
	if vec.Failure != 99.0 {
		t.Errorf("SetVector overwrite: Failure = %v, want 99.0", vec.Failure)
	}
}

func TestEvictLocked_RemovesOldest(t *testing.T) {
	engine := NewEngine(DefaultDimensionWeights())
	engine.maxSize = 10

	now := time.Now()
	// Insert 10 entries with staggered expiresAt (earliest = index 0).
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i)
		engine.vectors[ip] = &cachedVector{
			vector:    RiskVector{Failure: float64(i)},
			lastEvent: now.Unix(),
			expiresAt: now.Add(time.Duration(i) * time.Minute),
		}
	}
	// Insert one more to trigger eviction (11 > maxSize=10).
	// target = maxSize/10 = 1, so the single oldest entry should be evicted.
	engine.SetVector("10.0.0.99", RiskVector{Failure: 100.0}, now.Unix())

	// "10.0.0.0" had the earliest expiresAt (now+0), so it should be the eviction target.
	if _, ok := engine.vectors["10.0.0.0"]; ok {
		t.Error("evictLocked: expected 10.0.0.0 (oldest expiresAt) to be evicted, but it is still present")
	}

	// "10.0.0.99" (the newly inserted IP) must survive.
	if _, ok := engine.vectors["10.0.0.99"]; !ok {
		t.Error("evictLocked: newly inserted IP 10.0.0.99 was unexpectedly evicted")
	}

	// Total entries: 10 original - 1 evicted + 1 new = 10.
	if engine.Size() != 10 {
		t.Errorf("evictLocked: cache size = %d, want 10", engine.Size())
	}
}

func BenchmarkEngine_RecordEvent(b *testing.B) {
	engine := NewEngine(DefaultDimensionWeights())
	for i := 0; i < b.N; i++ {
		engine.RecordEvent("192.168.1.1", EventFailure, 1.0)
	}
}

// 阈值计算是 decision 的纯函数，基准留在本包只为观察 risk 依赖它的调用开销。
func BenchmarkDecisionEffectiveThreshold(b *testing.B) {
	for i := 0; i < b.N; i++ {
		decision.EffectiveThreshold(5, true, true, 50)
	}
}

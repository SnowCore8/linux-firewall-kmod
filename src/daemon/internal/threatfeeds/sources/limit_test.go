package sources

import "testing"

func TestEntrySinkStopsAtLimit(t *testing.T) {
	sink := newEntrySink("test")
	for i := 0; i < MaxEntriesPerSource+10; i++ {
		if sink.full() {
			break
		}
		sink.add(FeedEntry{})
	}
	if got := len(sink.finish()); got != MaxEntriesPerSource {
		t.Errorf("收集条目 = %d，期望上限 %d", got, MaxEntriesPerSource)
	}
	if !sink.truncated {
		t.Error("超过上限后 truncated 未置位")
	}
}

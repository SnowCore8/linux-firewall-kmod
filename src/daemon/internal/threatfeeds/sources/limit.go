package sources

import "log/slog"

// MaxEntriesPerSource 是单个源一次解析最多产出的条目数，与缓存上限同量级。
//
// HTTP 响应体上限（100 MiB）只约束字节数：一行一个 IP（8 字节）可以塞进上千万条，
// 等到 FeedCache.Merge 再截断时，解析阶段的切片早已把内存撑爆。解析期就停在上限，
// 超出的行直接丢弃并告警。
const MaxEntriesPerSource = 1_000_000

// entrySink 收集解析结果并在达到上限后停止追加。
type entrySink struct {
	source    string
	entries   []FeedEntry
	truncated bool
}

func newEntrySink(source string) *entrySink { return &entrySink{source: source} }

// full 报告是否已到上限；到达后后续条目只记截断标志，不再解析或追加。
func (s *entrySink) full() bool {
	if len(s.entries) >= MaxEntriesPerSource {
		s.truncated = true
		return true
	}
	return false
}

func (s *entrySink) add(e FeedEntry) { s.entries = append(s.entries, e) }

// finish 返回收集到的条目；发生截断时打一条告警，避免静默少数据。
func (s *entrySink) finish() []FeedEntry {
	if s.truncated {
		slog.Warn("情报源条目数达到解析上限，超出部分已丢弃",
			"source", s.source, "limit", MaxEntriesPerSource)
	}
	return s.entries
}

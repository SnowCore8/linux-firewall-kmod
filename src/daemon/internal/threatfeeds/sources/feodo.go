package sources

import (
	"encoding/csv"
	"strings"
	"time"
)

// parseCSV 解析 CSV 格式，用于 Feodo Tracker 等。
// Feodo 格式：First seen,IP address,Port,Domain,Malware,Status
//
// 真实文件是带引号的 CSV（`"162.243.103.246"`，CRLF），不能按逗号硬切：引号会留在
// 字段里，netip 解析必然失败，整源被当成坏数据熔断。逐行交给 encoding/csv 解引号；
// LazyQuotes 容忍个别畸形行，FieldsPerRecord=-1 不要求各行列数一致。
func parseCSV(data []byte, source, category string, confidence float64, expiresAt time.Time) ([]FeedEntry, error) {
	sink := newEntrySink(source)
	rejected := 0
	err := forEachLine(data, func(raw string) {
		if sink.full() {
			return
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}

		// 跳过表头
		if strings.HasPrefix(strings.ToLower(line), "first_seen") || strings.HasPrefix(strings.ToLower(line), "# first") {
			return
		}

		reader := csv.NewReader(strings.NewReader(line))
		reader.FieldsPerRecord = -1
		reader.LazyQuotes = true
		fields, err := reader.Read()
		if err != nil || len(fields) < 2 {
			return
		}

		// Feodo 格式：IP 在第二列（索引 1）
		ipStr := strings.TrimSpace(fields[1])
		if ipStr == "" {
			return
		}

		entry, ok, bad := parseFeedEntry(ipStr, source, category, confidence, expiresAt)
		if bad {
			rejected++
		}
		if ok {
			sink.add(entry)
		}
	})
	if err != nil {
		return nil, err
	}
	logRejectedPrefixes(source, rejected)
	return sink.finish(), nil
}

// FeodoSource 是 Feodo Tracker 情报源适配器。
type FeodoSource struct {
	url        string
	category   string
	confidence float64
}

// NewFeodoSource 创建 Feodo Tracker 源适配器。
func NewFeodoSource(url, category string, confidence float64) *FeodoSource {
	return &FeodoSource{url: url, category: category, confidence: confidence}
}

// Name 返回源名称。
func (s *FeodoSource) Name() string { return "feodo" }

// URL 返回拉取地址。
func (s *FeodoSource) URL() string { return s.url }

// Parse 解析 Feodo Tracker 数据。
func (s *FeodoSource) Parse(data []byte) ([]FeedEntry, error) {
	expiresAt := time.Now().Add(25 * time.Hour)
	return parseCSV(data, s.Name(), s.category, s.confidence, expiresAt)
}

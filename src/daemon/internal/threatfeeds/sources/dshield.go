package sources

import (
	"strconv"
	"strings"
	"time"
)

// parseTSV 解析 TSV 格式（Tab 分隔），用于 DShield 等。
//
// DShield block.txt 的列是 `start\tend\tprefixlen\t…`：只取第一列会把 /24 退化成
// 单个 /32，条目覆盖面缩小 256 倍。第三列是合法前缀长度时按网段建条目，否则退回
// 单地址（格式变化时宁可按原样解析，也不整源丢弃）。
func parseTSV(data []byte, source, category string, confidence float64, expiresAt time.Time) ([]FeedEntry, error) {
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

		fields := strings.Split(line, "\t")
		if len(fields) < 1 {
			return
		}

		ipStr := strings.TrimSpace(fields[0])
		if ipStr == "" {
			return
		}
		if len(fields) >= 3 {
			if bits, err := strconv.Atoi(strings.TrimSpace(fields[2])); err == nil && bits >= 0 && bits <= 32 {
				ipStr = ipStr + "/" + strconv.Itoa(bits)
			}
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

// DShieldSource 是 DShield 情报源适配器。
type DShieldSource struct {
	url        string
	category   string
	confidence float64
}

// NewDShieldSource 创建 DShield 源适配器。
func NewDShieldSource(url, category string, confidence float64) *DShieldSource {
	return &DShieldSource{url: url, category: category, confidence: confidence}
}

// Name 返回源名称。
func (s *DShieldSource) Name() string { return "dshield" }

// URL 返回拉取地址。
func (s *DShieldSource) URL() string { return s.url }

// Parse 解析 DShield 数据。
func (s *DShieldSource) Parse(data []byte) ([]FeedEntry, error) {
	expiresAt := time.Now().Add(25 * time.Hour)
	return parseTSV(data, s.Name(), s.category, s.confidence, expiresAt)
}

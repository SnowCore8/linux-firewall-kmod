package sources

import (
	"log/slog"
	"strings"
	"time"
)

// lineExtractor 把一行原文（已去掉行尾换行、已排除空行与整行注释）转换成待录入的
// 地址文本。ok=false 表示这行不含可录入地址，例如 CSV 表头或畸形行；conf 大于 0 时
// 覆盖调用方的配置基数，用于 IPsum 按 COUNT 派生置信度。
type lineExtractor func(line string) (text string, conf float64, ok bool)

// parseFeedLines 是各源解析器共用的行骨架：容量截断、空行与整行注释跳过、条目归一、
// 被拒条目计数与汇总上报。各源只提供 lineExtractor 说明地址落在哪一列。
//
// 骨架集中在此，是因为「新增一个源」只该写列规则：上限检查、拒绝计数与汇总告警
// 漏掉任何一项都不会在测试里暴露——漏上限会让一次解析撑爆内存，漏计数会让坏数据
// 静默消失。
func parseFeedLines(data []byte, source, category string, confidence float64, expiresAt time.Time, extract lineExtractor) ([]FeedEntry, error) {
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
		text, conf, ok := extract(line)
		if !ok || text == "" {
			return
		}
		if conf <= 0 {
			conf = confidence
		}
		entry, accepted, bad := parseFeedEntry(text, source, category, conf, expiresAt)
		if bad {
			rejected++
		}
		if accepted {
			sink.add(entry)
		}
	})
	if err != nil {
		return nil, err
	}
	logRejectedPrefixes(source, rejected)
	return sink.finish(), nil
}

// logRejectedPrefixes 在本次解析有被前缀规则拒绝的条目时上报一次，避免逐行刷屏。
func logRejectedPrefixes(source string, rejected int) {
	if rejected == 0 {
		return
	}
	slog.Warn("情报源条目被前缀下限或未指定网段规则拒绝",
		"source", source,
		"count", rejected,
		"min_ipv4_bits", minIPv4PrefixBits,
		"min_ipv6_bits", minIPv6PrefixBits)
}

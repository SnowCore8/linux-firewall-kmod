// Package sources 实现各威胁情报源的适配器。
package sources

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/netguard"
)

// FeedEntry 是一条情报记录。
type FeedEntry struct {
	IP         netip.Prefix
	Source     string
	Category   string
	Confidence float64
	ExpiresAt  time.Time
}

// FeedSource 定义情报源接口。
type FeedSource interface {
	Name() string
	URL() string
	Parse(data []byte) ([]FeedEntry, error)
}

// maxFeedLineBytes 是单行长度上限。超长行（连同剩余部分）丢弃后继续，单行坏数据
// 不该让整个源失效；真正的读错误仍然返回。
const maxFeedLineBytes = 1 << 20

// forEachLine 逐行回调，回调收到的行已去掉行尾换行符。
func forEachLine(data []byte, fn func(string)) error {
	reader := bufio.NewReaderSize(bytes.NewReader(data), maxFeedLineBytes)
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// 丢弃超长行的剩余部分，直到换行或读完。
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = reader.ReadSlice('\n')
			}
			if err == nil || errors.Is(err, io.EOF) {
				continue
			}
			return err
		}
		if len(line) > 0 {
			fn(strings.TrimRight(string(line), "\r\n"))
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
}

// 情报条目的前缀长度下限：IPv4 /8、IPv6 /16。
//
// 缓存按网段匹配（cache.go 的 Lookup 用前缀长度分桶），一条 /0 能命中任意源 IP；
// 而置信度 ≥ 0.8 的源命中即直封（runtime/pipeline.go 的 feedBanConfidence），
// 一条超宽网段会把受监视日志里首次出现的任意源 IP 全部封掉。
const (
	minIPv4PrefixBits = 8
	minIPv6PrefixBits = 16
)

// 网段表、IPv4-mapped 归一与「是否公网」判定统一由 internal/netguard 提供：
// 情报过滤、SSRF 目标校验、出口探测三处共用一份表，避免只收紧一处。

// IsUsablePrefix 报告前缀是否符合情报条目规则：归一成 IPv4 后至少 /8、IPv6 至少
// /16，且掩码后不是未指定/保留网段。
//
// 缓存入口（threatfeeds/cache.go 的 Merge）也调用它做第二道防线，避免绕过适配器
// 直接写入的坏网段进入索引。
func IsUsablePrefix(prefix netip.Prefix) bool {
	return isUsablePrefix(prefix)
}

// isUsablePrefix 判断前缀是否足够窄、且不与内网段重叠。
//
// 聚合型源（FireHOL Level 1、IPsum）会带 RFC1918、回环、链路本地等噪声；这些前缀
// 一旦进缓存，受监视日志里的内网来源（LAN SSH、反代）会被当作已知恶意源直封，本地
// 判定链的内网阈值与失败窗口全被绕过。未指定网段与 IPv4-mapped 归一并交给
// netguard.IsGlobalPrefix，避免这份判定与 SSRF/出口校验各走一套。
func isUsablePrefix(prefix netip.Prefix) bool {
	prefix, ok := netguard.NormalizePrefix(prefix)
	if !ok {
		return false
	}
	if !netguard.IsGlobalPrefix(prefix) {
		return false
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() >= minIPv4PrefixBits
	}
	return prefix.Bits() >= minIPv6PrefixBits
}

// parseFeedEntry 把一行文本解析为情报条目，是所有源适配器共用的唯一入口。
//
// ok=false 表示文本不是合法 IP/CIDR；rejected=true 表示语法合法但被前缀长度下限
// 或未指定网段规则拒绝，调用方据此计数上报，不静默丢弃。
func parseFeedEntry(text, source, category string, confidence float64, expiresAt time.Time) (FeedEntry, bool, bool) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		addr, addrErr := netip.ParseAddr(text)
		if addrErr != nil {
			return FeedEntry{}, false, false
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		prefix = netip.PrefixFrom(addr, bits)
	}
	if !isUsablePrefix(prefix) {
		return FeedEntry{}, false, true
	}
	// 映射写法在入口就归一成 v4 形态，条目与缓存键、Lookup 的地址族保持一致。
	// isUsablePrefix 已确认可归一，这里的 ok 必为 true。
	normalized, _ := netguard.NormalizePrefix(prefix)
	return FeedEntry{
		IP:         normalized,
		Source:     source,
		Category:   category,
		Confidence: confidence,
		ExpiresAt:  expiresAt,
	}, true, false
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

// parseIPList 解析纯 IP 列表（每行一个 IP 或 CIDR）。
func parseIPList(data []byte, source, category string, confidence float64, expiresAt time.Time) ([]FeedEntry, error) {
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

		// 移除行内注释
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			return
		}

		entry, ok, bad := parseFeedEntry(line, source, category, confidence, expiresAt)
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

// ipsumConfidenceCountStep 是每个额外命中源带来的置信度增量。
//
// IPsum 每行是「IP\tCOUNT」，COUNT 为同时列出该地址的源数量（1–30+）。配置里的
// confidence 是基数（默认 0.8，恰好是判定链路的直封线），再按 COUNT 加贡献：被更多
// 源列出的地址更可信，前置名单在预算截断时据此保住质量最高的条目。上限 1.0，且不
// 低于基数——判定链路只做「≥ 0.8」的布尔判断，派生不改变是否直封的结论。
const ipsumConfidenceCountStep = 0.01

func ipsumConfidence(base float64, count int) float64 {
	if count <= 0 {
		return base
	}
	if c := base + float64(count)*ipsumConfidenceCountStep; c < 1 {
		return c
	}
	return 1
}

// IpsumSource 是 IPsum 情报源适配器。
type IpsumSource struct {
	url        string
	category   string
	confidence float64
}

// NewIpsumSource 创建 IPsum 源适配器。
func NewIpsumSource(url, category string, confidence float64) *IpsumSource {
	return &IpsumSource{url: url, category: category, confidence: confidence}
}

// Name 返回源名称。
func (s *IpsumSource) Name() string { return "ipsum" }

// URL 返回拉取地址。
func (s *IpsumSource) URL() string { return s.url }

// Parse 解析 IPsum 数据。
// ipsum 格式为 `IP\tCOUNT`（如 `45.148.10.151\t10`），需先按 Tab 分割取 IP 部分。
func (s *IpsumSource) Parse(data []byte) ([]FeedEntry, error) {
	expiresAt := time.Now().Add(25 * time.Hour)
	sink := newEntrySink(s.Name())
	rejected := 0
	err := forEachLine(data, func(raw string) {
		if sink.full() {
			return
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		// ipsum 格式：IP\tCOUNT。COUNT 派生的置信度让预算按质量截断；
		// 无 COUNT（纯 IP 行）时保持配置基数。
		count := 0
		if idx := strings.IndexByte(line, '\t'); idx >= 0 {
			rest := strings.TrimSpace(line[idx+1:])
			line = strings.TrimSpace(line[:idx])
			if n, err := strconv.Atoi(rest); err == nil && n > 0 {
				count = n
			}
		}
		if line == "" {
			return
		}
		entry, ok, bad := parseFeedEntry(line, s.Name(), s.category, ipsumConfidence(s.confidence, count), expiresAt)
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
	logRejectedPrefixes(s.Name(), rejected)
	return sink.finish(), nil
}

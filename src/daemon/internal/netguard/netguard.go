// Package netguard 集中判定地址与前缀是否属于公网可路由范围。
//
// 守护进程有三处需要这类判定，严格度并不相同；历史上三处各维护一份网段表，
// 于是同一概念有三分实现，收紧一处不会传导到另一处：
//
//   - 情报源拉取的 SSRF 目标校验（internal/threatfeeds）：只拒真正会打到内网
//     的网段。文档段（192.0.2.0/24 等）不可路由、连不上，不构成 SSRF 目标；
//   - GeoIP 出口探测响应校验（internal/geoip）：除内网外还要拒文档/测试段，
//     否则被伪造的响应能把定位数据污染到不存在的网段；
//   - 情报条目前的过滤（internal/threatfeeds/sources）：只拒内网段。文档段
//     出现在名单里封掉也无副作用，但内网段一旦进缓存，会把 LAN 来源直接封禁
//     并绕过本地阈值。
//
// 三处共用同一份基础表，严格度差异用显式档位函数表达，不再复制网段表本身。
package netguard

import "net/netip"

// baseReservedPrefixes 是任何「公网」判定都要拒绝的保留网段。
//
// 标准库的 IsPrivate 只覆盖 RFC1918 与 fc00::/7，0.0.0.0/8、100.64.0.0/10、
// 224.0.0.0/4、240.0.0.0/4 等要靠这张表补上。0.0.0.0/8 尤其不能漏：Linux 把它
// 当「本网络」，连 0.x.x.x 会落到本机协议栈。
var baseReservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // 本网络
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
	netip.MustParsePrefix("100.64.0.0/10"),  // 运营商级 NAT
	netip.MustParsePrefix("127.0.0.0/8"),    // 环回
	netip.MustParsePrefix("169.254.0.0/16"), // 链路本地（含云 metadata）
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
	netip.MustParsePrefix("224.0.0.0/4"),    // 组播
	netip.MustParsePrefix("240.0.0.0/4"),    // 保留（含有限广播 255.255.255.255）
	netip.MustParsePrefix("::/128"),         // 未指定
	netip.MustParsePrefix("::1/128"),        // 环回
	netip.MustParsePrefix("fc00::/7"),       // 唯一本地
	netip.MustParsePrefix("fe80::/10"),      // 链路本地
	netip.MustParsePrefix("ff00::/8"),       // 组播
}

// protocolReservedPrefixes 是 IETF 协议分配与基准测试段。
//
// 它们不可路由到内网，拨号只会失败，因此 SSRF 判定不单独拒绝；但它们同样不是
// 可用的公网单播地址，任何「这是不是公网地址」的判断都必须排除。
var protocolReservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
}

// testingPrefixes 是文档示例与特殊用途段：只有出口探测结果需要拒绝。
//
// 192.0.2.0/24（TEST-NET-1）、198.51.100.0/24（TEST-NET-2）、203.0.113.0/24
// （TEST-NET-3）、2001:db8::/32 是文档段；100::/64 是丢弃前缀；2001:2::/48 是
// 基准测试段；192.88.99.0/24 是已废弃的 6to4 中继任播。探测服务返回这些地址只
// 可能是响应被伪造或来自内网，拿它定位会把地理数据污染成服务器自己所在的网段。
var testingPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// contains 报告 addr 是否落在 prefixes 的任一段内。
func contains(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IsGlobalAddr 报告 addr 是否为可寻址的公网单播地址。
//
// 拒绝标准库分类（环回、私有、链路本地、组播、未指定）、基础保留表与协议分配表。
// 文档/测试段**放行**：它们不可路由，作为拨号目标只会连接失败，不构成 SSRF 风险，
// 而测试夹具普遍拿它们冒充公网地址。需要排除文档段时用 IsGlobalAddrOutsideTesting。
func IsGlobalAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// ::ffff:10.0.0.1 这类 IPv4-mapped 地址按 IPv4 判定，否则内网 IPv4 会绕过检查。
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return false
	}
	return !contains(addr, baseReservedPrefixes) && !contains(addr, protocolReservedPrefixes)
}

// IsGlobalAddrOutsideTesting 在 IsGlobalAddr 之上再排除文档/测试段。
//
// 用于「这个地址必须代表真实公网对端」的场景，例如 GeoIP 出口探测的响应解析：
// 文档段只可能来自伪造响应或内网劫持，采信它会把地理数据写成服务器自己所在的网段。
func IsGlobalAddrOutsideTesting(addr netip.Addr) bool {
	if !IsGlobalAddr(addr) {
		return false
	}
	return !contains(addr.Unmap(), testingPrefixes)
}

// NormalizePrefix 把 IPv4-mapped IPv6 前缀归一成 IPv4 前缀。
//
// 归一必须发生在长度与未指定判断之前：`::ffff:0.0.0.0/96` 的地址本身不是未指定
// 地址，但去掉映射前缀后就是 0.0.0.0/0；若不先 Unmap，它能以 /96 通过 IPv6 长度
// 下限，缓存再把它归一成 0.0.0.0/0 命中任意 IPv4。
//
// ok=false 表示前缀无效，或映射长度不足 /96（无法对应任何 IPv4 网段）。
func NormalizePrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	if !prefix.Addr().Is4In6() {
		return prefix, true
	}
	bits := prefix.Bits() - 96
	if bits < 0 {
		return netip.Prefix{}, false
	}
	out := netip.PrefixFrom(prefix.Addr().Unmap(), bits)
	if !out.IsValid() {
		return netip.Prefix{}, false
	}
	return out, true
}

// IsGlobalPrefix 报告归一并掩码后的前缀是否完全落在基础保留表之外。
//
// 只做「不碰内网」判定，不含情报条目自己的长度下限（那是调用方的业务规则）：
// 文档/测试段在这里放行，与 IsGlobalAddr 的档位一致。同族比较，跨族前缀与保留段
// 不重叠——Overlaps 对跨族返回 false 正是这里要的语义。
func IsGlobalPrefix(prefix netip.Prefix) bool {
	normalized, ok := NormalizePrefix(prefix)
	if !ok {
		return false
	}
	masked := normalized.Masked()
	if !masked.IsValid() || masked.Addr().IsUnspecified() {
		return false
	}
	for _, reserved := range baseReservedPrefixes {
		if masked.Overlaps(reserved) {
			return false
		}
	}
	return true
}

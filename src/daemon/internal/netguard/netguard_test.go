package netguard

import (
	"net/netip"
	"testing"
)

// TestIsGlobalAddrReservedPrefixes 覆盖标准库分类漏掉的保留/特殊用途网段边界。
//
// 100.64/10 运营商级 NAT、192.0.0.0/24 协议分配、198.18/15 基准测试、240/4 保留段
// 都不是可路由的公网单播地址；文档/测试段在这一档放行（见 IsGlobalAddr 注释）。
func TestIsGlobalAddrReservedPrefixes(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"100.63.255.255", true},
		{"100.64.0.0", false},
		{"100.127.255.255", false},
		{"100.128.0.0", true},
		{"192.0.0.255", false},
		{"192.0.1.0", true},
		{"198.17.255.255", true},
		{"198.18.0.0", false},
		{"198.19.255.255", false},
		{"198.20.0.0", true},
		{"223.255.255.255", true},
		{"224.0.0.1", false},
		{"240.0.0.0", false},
		{"255.255.255.255", false},
		// 0.0.0.0/8 在 Linux 上是「本网络」，连过去落到本机协议栈，必须拒绝。
		{"0.1.2.3", false},
		{"8.8.8.8", true},
		{"::ffff:100.64.0.1", false},
		{"::ffff:192.0.0.1", false},
		// 文档段按档位设计放行。
		{"192.0.2.1", true},
		{"2001:db8::1", true},
	}
	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.addr)
		if got := IsGlobalAddr(addr); got != tt.want {
			t.Errorf("IsGlobalAddr(%s) = %v，想要 %v", tt.addr, got, tt.want)
		}
	}
}

// TestIsGlobalAddrOutsideTesting 钉住出口探测档位：文档/测试段必须拒绝。
func TestIsGlobalAddrOutsideTesting(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"100.64.0.0", false},
		{"100.128.0.0", true},
		{"192.0.0.255", false},
		{"192.0.1.0", true},
		{"192.0.2.0", false},
		{"192.0.2.255", false},
		{"192.0.3.0", true},
		{"192.88.99.0", false},
		{"198.18.0.0", false},
		{"198.51.100.0", false},
		{"198.51.101.0", true},
		{"203.0.113.0", false},
		{"203.0.114.0", true},
		{"223.255.255.255", true},
		{"239.255.255.255", false},
		{"240.0.0.0", false},
		{"255.255.255.255", false},
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"2001:db8::1", false},
		{"2001:db9::1", true},
		{"100::1", false},
		{"2001:2::1", false},
		{"::ffff:100.64.0.1", false},
		{"::ffff:192.0.0.1", false},
	}
	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.addr)
		if got := IsGlobalAddrOutsideTesting(addr); got != tt.want {
			t.Errorf("IsGlobalAddrOutsideTesting(%s) = %v，想要 %v", tt.addr, got, tt.want)
		}
	}
}

// TestNormalizePrefix 覆盖 IPv4-mapped 归一的边界：映射长度不足 /96 无法对应 IPv4。
func TestNormalizePrefix(t *testing.T) {
	tests := []struct {
		prefix string
		want   string
		ok     bool
	}{
		{"::ffff:198.51.100.7/128", "198.51.100.7/32", true},
		{"::ffff:10.0.0.0/104", "10.0.0.0/8", true},
		{"::ffff:0.0.0.0/96", "0.0.0.0/0", true},
		{"::ffff:10.0.0.0/95", "", false},
		{"10.0.0.0/8", "10.0.0.0/8", true},
		{"2001:db8::/32", "2001:db8::/32", true},
	}
	for _, tt := range tests {
		prefix := netip.MustParsePrefix(tt.prefix)
		got, ok := NormalizePrefix(prefix)
		if ok != tt.ok {
			t.Errorf("NormalizePrefix(%s) ok = %v，想要 %v", tt.prefix, ok, tt.ok)
			continue
		}
		if ok && got.String() != tt.want {
			t.Errorf("NormalizePrefix(%s) = %s，想要 %s", tt.prefix, got, tt.want)
		}
	}
}

// TestIsGlobalPrefix 钉住情报条目档位：与内网段重叠即拒，文档段放行。
func TestIsGlobalPrefix(t *testing.T) {
	tests := []struct {
		prefix string
		want   bool
	}{
		{"10.0.0.0/8", false},
		{"10.1.2.3/32", false},
		{"192.168.1.0/24", false},
		{"169.254.169.254/32", false},
		{"100.64.0.0/10", false},
		{"224.0.0.0/4", false},
		{"0.0.0.0/8", false},
		{"::/0", false},
		{"::1/128", false},
		{"fc00::/7", false},
		{"fe80::/10", false},
		// 文档段：只有长度规则由调用方把关，这里放行。
		{"198.51.100.0/24", true},
		{"2001:db8::/48", true},
		{"8.8.8.8/32", true},
		{"2606:4700::/32", true},
		// IPv4-mapped 前缀先归一：::ffff:10.0.0.0/104 就是 10.0.0.0/8。
		{"::ffff:10.0.0.0/104", false},
		{"::ffff:198.51.100.0/120", true},
	}
	for _, tt := range tests {
		prefix := netip.MustParsePrefix(tt.prefix)
		if got := IsGlobalPrefix(prefix); got != tt.want {
			t.Errorf("IsGlobalPrefix(%s) = %v，想要 %v", tt.prefix, got, tt.want)
		}
	}
}

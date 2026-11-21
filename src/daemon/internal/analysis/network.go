package analysis

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/persist"
)

// NetworkDistribution 是网段维度的攻击分布统计：CIDR 前缀、封禁次数、占比。
type NetworkDistribution struct {
	Subnet           string   `json:"subnet"`
	UniqueIPs        int      `json:"unique_ips"`
	TotalBans        int      `json:"total_bans"`
	LastBannedAt     int64    `json:"last_banned_at"`
	RepresentativeIP string   `json:"representative_ip"`
	IPs              []string `json:"ips"`
}

// AnalyzeNetworkDistribution 分析指定天数内的网段攻击分布，返回 Top N 网段。
func AnalyzeNetworkDistribution(db *persist.DB, days int, limit int) ([]NetworkDistribution, error) {
	if days <= 0 {
		days = 7
	}
	if limit <= 0 {
		limit = 50
	}

	aggregates, err := db.BanAggregatesByIPSince(time.Now().AddDate(0, 0, -days).Unix())
	if err != nil {
		return nil, err
	}

	subnetData := make(map[string]*struct {
		ips        map[string]int
		lastBanned int64
	})

	for _, a := range aggregates {
		subnet, err := getSubnet(a.IP)
		if err != nil {
			continue
		}

		if subnetData[subnet] == nil {
			subnetData[subnet] = &struct {
				ips        map[string]int
				lastBanned int64
			}{
				ips: make(map[string]int),
			}
		}

		data := subnetData[subnet]
		data.ips[a.IP] += a.Bans
		if a.LastBannedAt > data.lastBanned {
			data.lastBanned = a.LastBannedAt
		}
	}

	var distributions []NetworkDistribution
	for subnet, data := range subnetData {
		var totalBans int
		var representativeIP string
		var maxCount int
		var ips []string

		for ip, count := range data.ips {
			totalBans += count
			ips = append(ips, ip)
			// 同封禁数时取地址文本较小者：map 的遍历顺序是随机的，不写这条 tie-break
			// 每次刷新都可能换一个「代表 IP」，面板上那一栏就会无故跳字。
			if count > maxCount || (count == maxCount && (representativeIP == "" || ip < representativeIP)) {
				maxCount = count
				representativeIP = ip
			}
		}

		sort.Strings(ips)

		distributions = append(distributions, NetworkDistribution{
			Subnet:           subnet,
			UniqueIPs:        len(data.ips),
			TotalBans:        totalBans,
			LastBannedAt:     data.lastBanned,
			RepresentativeIP: representativeIP,
			IPs:              ips,
		})
	}

	sort.Slice(distributions, func(i, j int) bool {
		if distributions[i].TotalBans != distributions[j].TotalBans {
			return distributions[i].TotalBans > distributions[j].TotalBans
		}
		return distributions[i].Subnet < distributions[j].Subnet
	})

	if len(distributions) > limit {
		distributions = distributions[:limit]
	}

	return distributions, nil
}

func getSubnet(ipStr string) (string, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", fmt.Errorf("invalid IP: %s", ipStr)
	}

	if ip4 := ip.To4(); ip4 != nil {
		// Use ip4.String() to handle IPv4-mapped IPv6 addresses correctly
		parts := strings.Split(ip4.String(), ".")
		if len(parts) != 4 {
			return "", fmt.Errorf("invalid IPv4: %s", ipStr)
		}
		return fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2]), nil
	}

	return fmt.Sprintf("%s/48", ip.Mask(net.CIDRMask(48, 128)).String()), nil
}

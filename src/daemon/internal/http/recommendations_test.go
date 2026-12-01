// 白名单推荐的双筛口径（契约 WhitelistRecommendation）：
//   - 地址级：ban_count ≥ min_bans 的行才进入聚合——「20 台各封 4 次」是攻击流量的
//     形状，不该被推荐为误伤网段；
//   - 网段级：聚合后的合计再判一次 min_bans。
package http

import (
	"testing"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/httpcontract"
)

// TestWhitelistRecommendationsRequirePerIPEvidence 钉住地址级筛子：
// 同一 /24 里每个地址都不达阈值时，整段不出现；有地址达标时按网段合计出读数。
func TestWhitelistRecommendationsRequirePerIPEvidence(t *testing.T) {
	db := newAnalysisDB(t, "recommend-aggregate.db")
	record := func(ip string, n int) {
		for i := 0; i < n; i++ {
			if _, err := db.RecordBanHistory(ip, false); err != nil {
				t.Fatalf("写封禁历史失败: %v", err)
			}
		}
	}
	// 同一 /24 里 4 个地址各 2 次：段合计 8 ≥ 5，但每个地址都 < 5，契约要求整段不推荐。
	record("198.51.100.11", 2)
	record("198.51.100.12", 2)
	record("198.51.100.13", 2)
	record("198.51.100.14", 2)
	// 另一个 /24 里两个地址 6 次与 5 次：都过地址级阈值，段合计 11。
	record("203.0.130.21", 6)
	record("203.0.130.22", 5)

	s, _ := newTestServer(t, func(cfg *APIConfig) { cfg.DB = db })

	recs := get[[]WhitelistRecommendation](t,
		s, analysisPath(httpcontract.RouteGetApiV2WhitelistRecommendations))
	if len(recs) != 1 {
		t.Fatalf("推荐 %d 条，期望只剩单地址达标的 /24: %+v", len(recs), recs)
	}
	if recs[0].CIDR != "203.0.130.0/24" || recs[0].TotalBans != 11 || recs[0].AffectedIPs != 2 {
		t.Errorf("推荐 = %+v，期望 203.0.130.0/24 / 11 次 / 2 个地址", recs[0])
	}

	// min_bans=6：地址级只留下 6 次的那一台，段合计随之变成 6。
	strict := get[[]WhitelistRecommendation](t,
		s, analysisPath(httpcontract.RouteGetApiV2WhitelistRecommendations)+"?min_bans=6")
	if len(strict) != 1 || strict[0].TotalBans != 6 || strict[0].AffectedIPs != 1 {
		t.Errorf("min_bans=6 的推荐 = %+v，期望只剩 6 次 / 1 个地址", strict)
	}
}

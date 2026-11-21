package risk

import "strings"

// 风险向量增量阈值。
const (
	// 扫描判定阈值。
	scanPortThreshold      = 100   // 端口数超过此值视为端口扫描
	scanDefaultIncrement   = 3.0   // 默认扫描增量
	scanPortIncrement      = 10.0  // 端口扫描增量
	scanTraversalIncrement = 5.0   // 目录遍历增量

	// 爆破判定阈值。
	bruteforceRateThreshold    = 100.0 // 每分钟请求数超过此值视为高频爆破
	bruteforceDefaultIncrement = 5.0   // 默认爆破增量
	bruteforceHighIncrement    = 10.0  // 高频爆破增量

	// DDoS 判定阈值。
	ddosPPSThreshold     = 10000 // 每秒包数超过此值视为流量型攻击
	ddosDefaultIncrement = 10.0  // 默认 DDoS 增量
	ddosHighIncrement    = 20.0  // 流量型攻击增量

	// 地理位置判定阈值。
	geoDefaultIncrement  = 2.0 // 默认地理位置增量
	geoForeignIncrement  = 3.0 // 境外 IP 增量

	// 集群判定阈值。
	clusterDefaultIncrement = 3.0 // 默认集群增量
	clusterMaliciousIncrement = 5.0 // 恶意集群增量

	// 封禁判定阈值。
	banDefaultIncrement   = 5.0  // 默认封禁增量
	banPermanentIncrement = 10.0 // 永久封禁增量

	// 失败事件判定阈值。
	failureCountThreshold     = 10   // 失败次数超过此值视为高频
	failureDefaultIncrement   = 1.0  // 默认失败增量
	failureHighIncrement      = 5.0  // 高频失败增量
)


// toFloat64 把 payload 里的数值统一成 float64。
//
// JSON 反序列化后数字默认类型是 float64，但调用方也可能直接传 int 或 uint。
// 全部支持，避免类型断言失败导致分类逻辑永远走默认分支。
func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint8:
		return float64(n), true
	default:
		return 0, false
	}
}

// ClassifyFailure 根据事件类型和负载分类攻击事件，返回事件类型和向量增量。
//
// 纯函数，不依赖任何状态，便于测试。
//
// eventType 是日志解析后的事件类型（如 "ssh_failure"、"http_401"）。
// payload 是附加信息（如端口号、路径等），可用于细分事件。
//
// 返回值：
//   - EventType：分类后的事件类型（EventFailure、EventScan 等）
//   - float64：该事件对应的向量增量（典型值 1.0-10.0）
func ClassifyFailure(eventType string, payload map[string]any) (EventType, float64) {
	lower := strings.ToLower(eventType)

	switch {
	case strings.Contains(lower, "scan"):
		return EventScan, classifyScanIncrement(payload)
	case strings.Contains(lower, "brute") || strings.Contains(lower, "bruteforce"):
		return EventBruteforce, classifyBruteforceIncrement(payload)
	case strings.Contains(lower, "ddos") || strings.Contains(lower, "flood"):
		return EventDDoS, classifyDDoSIncrement(payload)
	case strings.Contains(lower, "geo") || strings.Contains(lower, "region"):
		return EventGeo, classifyGeoIncrement(payload)
	case strings.Contains(lower, "cluster") || strings.Contains(lower, "关联"):
		return EventCluster, classifyClusterIncrement(payload)
	case strings.Contains(lower, "ban"):
		return EventBan, classifyBanIncrement(payload)
	default:
		return EventFailure, classifyFailureIncrement(payload)
	}
}

// classifyFailureIncrement 根据负载判定认证失败的向量增量。
//
// 默认增量 1.0；高频失败（payload["count"] > 10）增量 5.0。
func classifyFailureIncrement(payload map[string]any) float64 {
	if payload == nil {
		return failureDefaultIncrement
	}
	if count, ok := payload["count"]; ok {
		if c, ok := toFloat64(count); ok && c > failureCountThreshold {
			return failureHighIncrement
		}
	}
	return failureDefaultIncrement
}

// classifyScanIncrement 根据负载判定扫描行为的向量增量。
//
// 端口扫描（payload["ports"] > 100）增量 10.0；目录遍历增量 5.0；默认 3.0。
func classifyScanIncrement(payload map[string]any) float64 {
	if payload == nil {
		return scanDefaultIncrement
	}
	if ports, ok := payload["ports"]; ok {
		if p, ok := toFloat64(ports); ok && p > scanPortThreshold {
			return scanPortIncrement
		}
	}
	if path, ok := payload["path"]; ok {
		if p, ok := path.(string); ok && (strings.Contains(p, "..") || strings.Contains(strings.ToLower(p), "%2e")) {
			return scanTraversalIncrement
		}
	}
	return scanDefaultIncrement
}

// classifyBruteforceIncrement 根据负载判定爆破行为的向量增量。
//
// 高频爆破（payload["rate"] > 100/min）增量 10.0；默认 5.0。
func classifyBruteforceIncrement(payload map[string]any) float64 {
	if payload == nil {
		return bruteforceDefaultIncrement
	}
	if rate, ok := payload["rate"]; ok {
		if r, ok := toFloat64(rate); ok && r > bruteforceRateThreshold {
			return bruteforceHighIncrement
		}
	}
	return bruteforceDefaultIncrement
}

// classifyDDoSIncrement 根据负载判定 DDoS 行为的向量增量。
//
// 流量型攻击（payload["pps"] > 10000）增量 20.0；默认 10.0。
func classifyDDoSIncrement(payload map[string]any) float64 {
	if payload == nil {
		return ddosDefaultIncrement
	}
	if pps, ok := payload["pps"]; ok {
		if p, ok := toFloat64(pps); ok && p > ddosPPSThreshold {
			return ddosHighIncrement
		}
	}
	return ddosDefaultIncrement
}

// classifyGeoIncrement 根据负载判定异常地域的向量增量。
//
// 境外访问增量 3.0；默认 2.0。
func classifyGeoIncrement(payload map[string]any) float64 {
	if payload == nil {
		return geoDefaultIncrement
	}
	if foreign, ok := payload["foreign"]; ok {
		if f, ok := foreign.(bool); ok && f {
			return geoForeignIncrement
		}
	}
	return geoDefaultIncrement
}

// classifyClusterIncrement 根据负载判定关联集群的向量增量。
//
// 与已知恶意 IP 关联增量 5.0；默认 3.0。
func classifyClusterIncrement(payload map[string]any) float64 {
	if payload == nil {
		return clusterDefaultIncrement
	}
	if malicious, ok := payload["malicious"]; ok {
		if m, ok := malicious.(bool); ok && m {
			return clusterMaliciousIncrement
		}
	}
	return clusterDefaultIncrement
}

// classifyBanIncrement 根据负载判定封禁历史的向量增量。
//
// 永久封禁增量 10.0；临时封禁增量 5.0。
func classifyBanIncrement(payload map[string]any) float64 {
	if payload == nil {
		return banDefaultIncrement
	}
	if permanent, ok := payload["permanent"]; ok {
		if p, ok := permanent.(bool); ok && p {
			return banPermanentIncrement
		}
	}
	return banDefaultIncrement
}

// Package config 承载守护进程的配置模型、YAML 解析与默认值。
//
// 覆盖默认值、字段合并规则（同名 jail 后到优先、只覆盖显式
// 给出的字段）、严格模式（未知 key 直接报错）等语义。
package config

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
)

// FamilyOf 返回地址族的判定码，与 netlink 契约的 `fw_addr_family` 取值一致。
//
// 判定发生在 netip.Addr 层面，避免上层为「用 /32 还是 /128」自己维护一份映射：
// 集群检测与 CIDR 归一化都依赖同一份地址族知识。
//
// 先 Unmap：`::ffff:1.2.3.4` 在 netip 里 Is4() 为假，按字面判成 IPv6 会让集群聚合
// 取到 /48 前缀，从而把不同 /24 的映射地址并进同一个 `::/48` 键。
func FamilyOf(addr netip.Addr) uint8 {
	if addr.Unmap().Is4() {
		return 2
	}
	return 10
}

// Jail 相关上限，与内核契约一致。
const (
	// MaxFailedTimestamps 是单个 IP 保留的失败时间戳上限（超出时 FIFO 移出最旧）。
	MaxFailedTimestamps = 100
	// MaxLogFiles 是单个 jail 可配置的日志文件数上限。
	MaxLogFiles = 10
	// MaxRegexPatterns 是单个 jail 可配置的正则表达式数上限。
	MaxRegexPatterns = 10
	// MaxRegexNameLen 是正则名称字符串的字节上限。
	MaxRegexNameLen = 64
	// MaxJails 是全局可同时活跃的 jail 数上限。
	MaxJails = 32
)

// ClusterConfig 是 jail 的集群扫描检测参数。
//
// 整段缺省时保持零值之外的默认值（关闭检测）；段内只覆盖显式给出的字段。
type ClusterConfig struct {
	Enabled   bool
	AuditOnly bool
	PrefixV4  uint8
	PrefixV6  uint8
	Window    uint32
	MinIPs    uint32
	MaxPerIP  uint32
	BanTime   uint32
}

// 集群聚合前缀长度默认值。
const (
	DefaultClusterPrefixV4 uint8 = 24
	DefaultClusterPrefixV6 uint8 = 48
)

// DefaultClusterConfig 返回集群检测的默认配置（默认关闭）。
func DefaultClusterConfig() ClusterConfig {
	return ClusterConfig{
		Enabled:   false,
		AuditOnly: true,
		PrefixV4:  DefaultClusterPrefixV4,
		PrefixV6:  DefaultClusterPrefixV6,
		Window:    60,
		MinIPs:    5,
		MaxPerIP:  3,
		BanTime:   3600,
	}
}

// PrefixFor 返回该地址族应使用的聚合前缀长度。
func (c ClusterConfig) PrefixFor(af uint8) uint8 {
	if af == 10 {
		return c.PrefixV6
	}
	return c.PrefixV4
}

// RegexInfo 是一条命名正则：原始模式串 + 编译结果。
//
// Compiled 在编译阶段填充；为 nil 时匹配热路径跳过该条。
type RegexInfo struct {
	Name     string
	Pattern  string
	Compiled *regexp.Regexp
}

// Jail 是单个服务的配置与运行期状态。
type Jail struct {
	Name     string
	Enabled  bool
	LogFiles []string
	Regexes  []RegexInfo

	MaxRetries uint32
	FindTime   uint32
	// BanTime 为 -1 表示永久封禁。
	BanTime int32
	Cluster ClusterConfig

	// *_Set 区分「用户显式配置」与「智能默认推断」，避免被默认值覆盖。
	MaxRetriesSet bool
	FindTimeSet   bool
	BanTimeSet    bool
}

// DdosConfig 是 DDoS 防护配置。
type DdosConfig struct {
	Enabled              bool
	GlobalConnRate       uint32
	AutoBanDuration      uint32
	AutoBanThreshold     uint32
	CheckInterval        uint32
	BaselineWarmupSample uint32

	MaxSynPerSecond  uint32
	MaxUDPPerSecond  uint32
	MaxICMPPerSecond uint32
	MaxACKPerSecond  uint32
	MaxRSTPerSecond  uint32
	MaxFINPerSecond  uint32

	StaticThreshold  bool
	DynamicThreshold bool
	DdosDetection    bool

	// DynamicThresholdRatioX100 是动态阈值倍数（×100），仅在 DynamicThreshold
	// 开启且下发内核时使用。默认 300 与内核 DEFAULT_DYNAMIC_THRESHOLD_RATIO_X100 一致。
	DynamicThresholdRatioX100 uint32

	MaxBansPerSecond uint32
	MaxRateEntries   uint32

	// ProtectOpenPorts 把本机对外监听端口自动纳入速率判定。关闭后下发全零位图，
	// 与「从未下发」（内核按全端口受保护处理）语义不同。
	ProtectOpenPorts bool
}

// DefaultDdosConfig 返回 DDoS 配置默认值。
func DefaultDdosConfig() DdosConfig {
	return DdosConfig{
		Enabled:                   true,
		GlobalConnRate:            100000,
		AutoBanDuration:           3600,
		AutoBanThreshold:          3,
		CheckInterval:             5,
		BaselineWarmupSample:      50,
		MaxSynPerSecond:           2000,
		MaxUDPPerSecond:           10000,
		MaxICMPPerSecond:          500,
		MaxACKPerSecond:           20000,
		MaxRSTPerSecond:           2000,
		MaxFINPerSecond:           2000,
		StaticThreshold:           true,
		DynamicThreshold:          false,
		DdosDetection:             true,
		DynamicThresholdRatioX100: 300,
		MaxBansPerSecond:          200,
		MaxRateEntries:            65536,
		ProtectOpenPorts:          true,
	}
}

// WebuiConfig 是 Web UI 的推送与告警阈值配置。
type WebuiConfig struct {
	SSEPushInterval uint32
	RateWarningPPS  uint64
	RateCriticalPPS uint64
	RateWarningSYN  uint64
	RateCriticalSYN uint64

	MaxSynPerSecond  uint32
	MaxUDPPerSecond  uint32
	MaxICMPPerSecond uint32
	MaxACKPerSecond  uint32
	MaxRSTPerSecond  uint32
	MaxFINPerSecond  uint32

	StaticThreshold  bool
	DynamicThreshold bool
	DdosDetection    bool

	MaxBanEntries       uint32
	MaxWhitelistEntries uint32
	MaxRateEntries      uint32
	MaxLocalIPCache     uint32

	// ClearLogsAt 是前端「清空」后设置的时间戳（过滤早于此时间的日志行）。
	ClearLogsAt string
}

// DefaultWebuiConfig 返回 Web UI 配置默认值。
func DefaultWebuiConfig() WebuiConfig {
	return WebuiConfig{
		SSEPushInterval:     1,
		RateWarningPPS:      50000,
		RateCriticalPPS:     200000,
		RateWarningSYN:      1000,
		RateCriticalSYN:     5000,
		MaxSynPerSecond:     2000,
		MaxUDPPerSecond:     10000,
		MaxICMPPerSecond:    500,
		MaxACKPerSecond:     20000,
		MaxRSTPerSecond:     2000,
		MaxFINPerSecond:     2000,
		StaticThreshold:     true,
		DynamicThreshold:    false,
		DdosDetection:       true,
		MaxBanEntries:       65535,
		MaxWhitelistEntries: 65535,
		MaxRateEntries:      65535,
		MaxLocalIPCache:     65535,
	}
}

// CapacityConfig 是用户自定义的各项上限。
type CapacityConfig struct {
	MaxBanEntries       uint32
	MaxWhitelistEntries uint32
	MaxRateEntries      uint32
	MaxLocalIPCache     uint32
}

// DefaultCapacityConfig 返回容量配置默认值。
func DefaultCapacityConfig() CapacityConfig {
	return CapacityConfig{
		MaxBanEntries:       65535,
		MaxWhitelistEntries: 65535,
		MaxRateEntries:      65535,
		MaxLocalIPCache:     65535,
	}
}

// RiskEngineConfig 是多维风险向量引擎配置（feature flag）。
//
// Enabled 控制是否记录多维风险向量并开放分析 API；阈值计算始终使用加法模型。
type RiskEngineConfig struct {
	Enabled bool
	// HalfLifeDays 是向量衰减的半衰期（天），默认 7 天。
	HalfLifeDays float64
	// Weights 是各维度权重配置（可选，零值使用默认权重 1.0）。
	Weights map[string]float64
}

// DefaultRiskEngineConfig 返回风险引擎默认配置（默认开启）。
func DefaultRiskEngineConfig() RiskEngineConfig {
	return RiskEngineConfig{
		Enabled:      true,
		HalfLifeDays: 7.0,
		Weights:      nil,
	}
}

// ThreatFeedsConfig 是威胁情报源配置。
//
// 控制情报系统的启用状态、刷新间隔、HTTP 超时等全局参数，以及每个情报源的独立配置。
type ThreatFeedsConfig struct {
	// Enabled 是总开关，false 时整个情报系统不启动。
	Enabled bool
	// RefreshInterval 是自动刷新间隔（秒），默认 86400（24 小时）。
	RefreshInterval uint32
	// HTTPTimeout 是单次拉取的 HTTP 超时（秒），默认 30。
	HTTPTimeout uint32
	// MaxRetries 是拉取失败后的重试次数，默认 3。
	MaxRetries int
	// FailureThreshold 是触发熔断的连续失败次数，默认 3。
	FailureThreshold int
	// CooldownDuration 是熔断冷却时长（秒），默认 3600（1 小时）。
	CooldownDuration uint32
	// CacheDir 是情报源原文的磁盘缓存目录：拉取失败时用上次成功保存的原文重新
	// 解析，避免外网不可达时名单完全缺失。空字符串关闭缓存。
	CacheDir string
	// Sources 是配置的情报源列表。
	Sources []ThreatFeedSourceConfig
	// Preload 是情报名单前置拦截配置：把缓存里的名单下发到内核封禁表，命中流量在
	// 连接阶段即被丢弃，而不是等日志行出现后才判。默认关闭。
	Preload ThreatFeedsPreloadConfig
}

// ThreatFeedsPreloadConfig 是情报名单前置拦截配置。
type ThreatFeedsPreloadConfig struct {
	// Enabled 控制是否把名单下发到内核封禁表。
	Enabled bool
	// MaxEntries 是常驻内核的条目上限，默认 20000。内核封禁表默认容量 65535 条，
	// 名单与真实封禁共用这张表，必须留出余量。
	MaxEntries int
	// MinConfidence 是允许下发的置信度下限，默认 0.8。
	MinConfidence float64
	// Sources 是允许下发的源名；为空表示所有启用源。
	Sources []string
	// DurationSecs 是下发时长；0 表示永久，名单移除时由同步器撤销。
	DurationSecs uint32
	// RatePerSec 是每秒下发条数，默认 100。内核已对 reason 以 "intel:" 开头的条目
	// 跳过泛洪闸门，全量名单重建时可调到 20 万（配置上限）；它只决定发送节奏。
	RatePerSec int
}

// ThreatFeedSourceConfig 是单个情报源的配置。
type ThreatFeedSourceConfig struct {
	// Name 是源的唯一标识（如 "ipsum", "firehol"）。
	Name string
	// URL 是拉取地址。
	URL string
	// Enabled 控制该源是否启用。
	Enabled bool
	// Category 是默认分类（可被解析器覆盖）。
	Category string
	// Confidence 是默认置信度（可被解析器覆盖）。
	Confidence float64
}

// DefaultThreatFeedsConfig 返回威胁情报源默认配置。
//
// 默认启用全部内置源：IPsum、FireHOL Level 1、DShield、Blocklist.de、Feodo Tracker。
func DefaultThreatFeedsConfig() ThreatFeedsConfig {
	return ThreatFeedsConfig{
		Enabled:          true,
		RefreshInterval:  86400, // 24 小时
		HTTPTimeout:      30,
		MaxRetries:       3,
		FailureThreshold: 3,
		CooldownDuration: 3600, // 1 小时
		CacheDir:         "/var/lib/firewall/threat-cache",
		Preload: ThreatFeedsPreloadConfig{
			Enabled:       false, // 直接改现网封禁行为，需显式开启
			MaxEntries:    20000,
			MinConfidence: 0.8,
			RatePerSec:    100,
		},
		Sources: []ThreatFeedSourceConfig{
			{
				Name:       "ipsum",
				URL:        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
				Enabled:    true,
				Category:   "abuse",
				Confidence: 0.8,
			},
			{
				Name:       "firehol_level1",
				URL:        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
				Enabled:    true,
				Category:   "abuse",
				Confidence: 0.85,
			},
			{
				Name:       "dshield",
				URL:        "https://isc.sans.edu/block.txt",
				Enabled:    true,
				Category:   "scanner",
				Confidence: 0.7,
			},
			{
				Name:       "blocklist_de",
				URL:        "https://lists.blocklist.de/lists/all.txt",
				Enabled:    true,
				Category:   "abuse",
				Confidence: 0.75,
			},
			{
				Name:       "feodo",
				URL:        "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
				Enabled:    true,
				Category:   "botnet",
				Confidence: 0.9,
			},
		},
	}
}

// 日志目的地与格式取值。
const (
	LogDestinationSyslog  uint8 = 0
	LogDestinationFile    uint8 = 1
	LogDestinationBoth    uint8 = 2
	LogDestinationJournal uint8 = 3

	LogFormatPlain uint8 = 0
	LogFormatJSON  uint8 = 1

	// LogLevelNone 至 LogLevelDebug 对应 0..=4。
	LogLevelNone  uint8 = 0
	LogLevelErr   uint8 = 1
	LogLevelWarn  uint8 = 2
	LogLevelInfo  uint8 = 3
	LogLevelDebug uint8 = 4
)

// Config 是 CLI / YAML / 默认值三路合并后的最终配置。
type Config struct {
	DefaultMaxRetries uint32
	DefaultFindTime   uint32
	DefaultBanTime    int32

	Daemon   bool
	Interval uint32

	MetricsPort        uint16
	MetricsBindAddress string
	MetricsUsername    string
	MetricsPassword    string

	ConfigFile string
	ConfigDir  string

	LogFile        string
	LogLevel       uint8
	LogDestination uint8
	LogFormat      uint8
	LogMaxSizeMB   uint32
	LogMaxFiles    uint32

	StrictMode bool

	Jails      []Jail
	Ddos       DdosConfig
	Webui      WebuiConfig
	TrustedIPs []string
	Capacity   CapacityConfig

	// RiskEngine 是多维风险向量引擎配置（feature flag）。
	// Enabled 控制风险向量记录与分析 API，不影响阈值计算。
	RiskEngine RiskEngineConfig

	// ThreatFeeds 是威胁情报源配置。
	// Enabled 为 false 时整个情报系统不启动。
	ThreatFeeds ThreatFeedsConfig

	GeoipDBPath         string
	ServerLatitude      float64
	ServerLongitude     float64
	ServerCoordsSet     bool
	GeoipDetectEgress   bool
	GeoipEgressProbeURL string

	// ServerCoordsSource 是本机坐标的来源（"config" / "detected" / "none"）。
	// 不是 YAML 键：由组合根在启动时按 ServerCoordsSet 与出口探测结果填写，
	// 供 /api/v2/stats/attack-geo 如实标注坐标从哪来。
	ServerCoordsSource string

	// HTTP 面的监听地址不是独立配置项，而是由 metrics_bind_address + metrics_port
	// 现场合成，见 ListenAddress。
	MaxSSEConnections    int
	HistoryDBPath        string
	HistoryRetentionDays int
}

// Default 返回配置的默认值。
//
// 字段改动必须验证集成测试仍通过，以保证行为等价。
func Default() Config {
	return Config{
		DefaultMaxRetries:  3,
		DefaultFindTime:    600,
		DefaultBanTime:     600,
		Daemon:             false,
		Interval:           1,
		MetricsPort:        9119,
		MetricsBindAddress: "127.0.0.1",
		LogLevel:           LogLevelInfo,
		LogDestination:     LogDestinationBoth,
		// 默认 JSON Lines：写进 log_file 的每行都要能被采集端直接解析（集成规格
		// test_15.4 与 docs/zh/operations/monitoring.md 说的都是这件事）。plain 仍是
		// log_format 的可选取值，给人读的开发机用。
		LogFormat:            LogFormatJSON,
		LogMaxSizeMB:         10,
		LogMaxFiles:          10,
		StrictMode:           true,
		Ddos:                 DefaultDdosConfig(),
		Webui:                DefaultWebuiConfig(),
		Capacity:             DefaultCapacityConfig(),
		RiskEngine:           DefaultRiskEngineConfig(),
		ThreatFeeds:          DefaultThreatFeedsConfig(),
		MaxSSEConnections:    32,
		HistoryDBPath:        "",
		HistoryRetentionDays: 7,
	}
}

// ListenAddress 是 HTTP 面（面板、/api/v2、/metrics 共用同一端口）的监听地址，
// 由 metrics_bind_address 与 metrics_port 现场合成。
//
// 这两个键此前没有消费者：监听地址取自一个写死 127.0.0.1:9119 的字段，改
// metrics_port 不生效，`config/default.yaml` 声明的 0.0.0.0（局域网访问面板）
// 也被静默降级成只听回环。改成方法后不存在「缓存值与配置不一致」这种状态，
// PUT /config 与热重载落盘之后再读就是新值。
//
// metrics_port = 0 表示关闭 HTTP 面（口径见 jail.Validate 的注释），返回空串，
// 由组合根按「缺席」处理。
func (c *Config) ListenAddress() string {
	if c.MetricsPort == 0 {
		return ""
	}
	// 绑定地址为空时按回环处理：宁可只听本地，也不让一个空值把面板开放到所有网卡。
	host := c.MetricsBindAddress
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(int(c.MetricsPort)))
}

// NewJail 创建新 jail：数值字段为 0，运行期容器按上限预分配。
func NewJail(name string) Jail {
	return Jail{
		Name:     name,
		Enabled:  true,
		LogFiles: make([]string, 0, MaxLogFiles),
		Regexes:  make([]RegexInfo, 0, MaxRegexPatterns),
		Cluster:  DefaultClusterConfig(),
	}
}

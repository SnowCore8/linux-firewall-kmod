package config

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/detect"
	"gopkg.in/yaml.v3"
)

// yamlConfig 是顶层 YAML 结构：defaults + jails + 各功能段。
//
// 严格模式：未知顶层字段直接报错（deny_unknown_fields 语义）。
type yamlConfig struct {
	Defaults            *yamlDefaults       `yaml:"defaults"`
	Jails               map[string]yamlJail `yaml:"jails"`
	Ddos                *yamlDdos           `yaml:"ddos"`
	Webui               *yamlWebui          `yaml:"webui"`
	TrustedIPs          []string            `yaml:"trusted_ips"`
	Capacity            *yamlCapacity       `yaml:"capacity"`
	ThreatFeeds         *yamlThreatFeeds    `yaml:"threat_feeds"`
	RiskEngine          *yamlRiskEngine     `yaml:"risk_engine"`
	GeoipDBPath         *string             `yaml:"geoip_db_path"`
	ServerLatitude      yaml.Node           `yaml:"server_latitude"`
	ServerLongitude     yaml.Node           `yaml:"server_longitude"`
	GeoipDetectEgress   *bool               `yaml:"geoip_detect_egress"`
	GeoipEgressProbeURL *string             `yaml:"geoip_egress_probe_url"`
}

// yamlDefaults 是全局默认字段集合；缺省表示「使用 Config 默认值」。
type yamlDefaults struct {
	MaxRetries      *uint32 `yaml:"max_retries"`
	FindTime        *uint32 `yaml:"findtime"`
	BanTime         *int32  `yaml:"ban_time"`
	Interval        *uint32 `yaml:"interval"`
	MetricsPort     *uint16 `yaml:"metrics_port"`
	MetricsBindAddr *string `yaml:"metrics_bind_address"`
	MetricsUsername *string `yaml:"metrics_username"`
	MetricsPassword *string `yaml:"metrics_password"`
	LogFile         *string `yaml:"log_file"`
	LogLevel        *uint8  `yaml:"log_level"`
	LogDestination  *string `yaml:"log_destination"`
	LogFormat       *string `yaml:"log_format"`
	LogMaxSizeMB    *uint32 `yaml:"log_max_size_mb"`
	LogMaxFiles     *uint32 `yaml:"log_max_files"`
	// 历史库：路径为空 = 不启用（面板的分析页全部回 503「依赖未就绪」）。
	HistoryDBPath        *string `yaml:"history_db_path"`
	HistoryRetentionDays *uint32 `yaml:"history_retention_days"`
}

// yamlJail 是单个 jail 的 YAML 表示：支持 `regex` 单条 + `regexes` 嵌套映射两种写法。
type yamlJail struct {
	Enabled    *bool                     `yaml:"enabled"`
	LogFiles   *[]string                 `yaml:"log_files"`
	MaxRetries *uint32                   `yaml:"max_retries"`
	FindTime   *uint32                   `yaml:"findtime"`
	BanTime    *int32                    `yaml:"ban_time"`
	Regex      *string                   `yaml:"regex"`
	RegexName  *string                   `yaml:"regex_name"`
	Regexes    map[string]yamlRegexEntry `yaml:"regexes"`
	Cluster    *yamlCluster              `yaml:"cluster"`
}

// yamlCluster 是 jail 的集群扫描检测段；只覆盖显式给出的字段。
type yamlCluster struct {
	Enabled   *bool   `yaml:"enabled"`
	AuditOnly *bool   `yaml:"audit_only"`
	PrefixV4  *uint8  `yaml:"prefix_v4"`
	PrefixV6  *uint8  `yaml:"prefix_v6"`
	Window    *uint32 `yaml:"window"`
	MinIPs    *uint32 `yaml:"min_ips"`
	MaxPerIP  *uint32 `yaml:"max_per_ip"`
	BanTime   *uint32 `yaml:"ban_time"`
}

// yamlRegexEntry 是嵌套 regexes 映射的 value。
type yamlRegexEntry struct {
	Pattern string `yaml:"pattern"`
}

// yamlDdos 是 DDoS 防护配置的 YAML 表示。
type yamlDdos struct {
	Enabled               *bool   `yaml:"enabled"`
	GlobalConnRate        *uint32 `yaml:"global_conn_rate"`
	AutoBanDuration       *uint32 `yaml:"auto_ban_duration"`
	AutoBanThreshold      *uint32 `yaml:"auto_ban_threshold"`
	CheckInterval         *uint32 `yaml:"check_interval"`
	BaselineWarmupSample  *uint32 `yaml:"baseline_warmup_samples"`
	MaxSynPerSecond       *uint32 `yaml:"max_syn_per_second"`
	MaxUDPPerSecond       *uint32 `yaml:"max_udp_per_second"`
	MaxICMPPerSecond      *uint32 `yaml:"max_icmp_per_second"`
	MaxACKPerSecond       *uint32 `yaml:"max_ack_per_second"`
	MaxRSTPerSecond       *uint32 `yaml:"max_rst_per_second"`
	MaxFINPerSecond       *uint32 `yaml:"max_fin_per_second"`
	StaticThreshold       *bool   `yaml:"static_threshold"`
	DynamicThreshold      *bool   `yaml:"dynamic_threshold"`
	DdosDetection         *bool   `yaml:"ddos_detection"`
	DynamicThresholdRatio *uint32 `yaml:"dynamic_threshold_ratio_x100"`
	MaxBansPerSecond      *uint32 `yaml:"max_bans_per_second"`
	MaxRateEntries        *uint32 `yaml:"max_rate_entries"`
	ProtectOpenPorts      *bool   `yaml:"protect_open_ports"`
}

// yamlWebui 是 Web UI 配置的 YAML 表示。
type yamlWebui struct {
	SSEPushInterval     *uint32 `yaml:"sse_push_interval"`
	RateWarningPPS      *uint64 `yaml:"rate_warning_pps"`
	RateCriticalPPS     *uint64 `yaml:"rate_critical_pps"`
	RateWarningSYN      *uint64 `yaml:"rate_warning_syn"`
	RateCriticalSYN     *uint64 `yaml:"rate_critical_syn"`
	MaxSynPerSecond     *uint32 `yaml:"max_syn_per_second"`
	MaxUDPPerSecond     *uint32 `yaml:"max_udp_per_second"`
	MaxICMPPerSecond    *uint32 `yaml:"max_icmp_per_second"`
	MaxACKPerSecond     *uint32 `yaml:"max_ack_per_second"`
	MaxRSTPerSecond     *uint32 `yaml:"max_rst_per_second"`
	MaxFINPerSecond     *uint32 `yaml:"max_fin_per_second"`
	StaticThreshold     *bool   `yaml:"static_threshold"`
	DynamicThreshold    *bool   `yaml:"dynamic_threshold"`
	DdosDetection       *bool   `yaml:"ddos_detection"`
	MaxBanEntries       *uint32 `yaml:"max_ban_entries"`
	MaxWhitelistEntries *uint32 `yaml:"max_whitelist_entries"`
	MaxRateEntries      *uint32 `yaml:"max_rate_entries"`
	MaxLocalIPCache     *uint32 `yaml:"max_local_ip_cache"`
	// clear_logs_at 是日志页的过滤起点（ISO 时间戳字符串，空串 = 不过滤）。它随 webui 段
	// 落盘，因此热重载与重启都会保留——前端 Logs/Settings 页的「持久化」文案即以此为准。
	ClearLogsAt *string `yaml:"clear_logs_at"`
}

// yamlCapacity 是容量配置的 YAML 表示。
type yamlCapacity struct {
	MaxBanEntries       *uint32 `yaml:"max_ban_entries"`
	MaxWhitelistEntries *uint32 `yaml:"max_whitelist_entries"`
	MaxRateEntries      *uint32 `yaml:"max_rate_entries"`
	MaxLocalIPCache     *uint32 `yaml:"max_local_ip_cache"`
}

// yamlThreatFeeds 是威胁情报源配置的 YAML 表示。
type yamlThreatFeeds struct {
	Enabled          *bool                   `yaml:"enabled"`
	RefreshInterval  *uint32                 `yaml:"refresh_interval"`
	HTTPTimeout      *uint32                 `yaml:"http_timeout"`
	MaxRetries       *int                    `yaml:"max_retries"`
	FailureThreshold *int                    `yaml:"failure_threshold"`
	CooldownDuration *uint32                 `yaml:"cooldown_duration"`
	CacheDir         *string                 `yaml:"cache_dir"`
	Sources          []yamlThreatFeedSource  `yaml:"sources"`
	Preload          *yamlThreatFeedsPreload `yaml:"preload"`
}

// yamlThreatFeedsPreload 是情报名单前置拦截的 YAML 表示。
type yamlThreatFeedsPreload struct {
	Enabled       *bool    `yaml:"enabled"`
	MaxEntries    *int     `yaml:"max_entries"`
	MinConfidence *float64 `yaml:"min_confidence"`
	Sources       []string `yaml:"sources"`
	DurationSecs  *uint32  `yaml:"duration_secs"`
	RatePerSec    *int     `yaml:"rate_per_sec"`
}

// yamlThreatFeedSource 是单个情报源的 YAML 表示。
type yamlThreatFeedSource struct {
	Name       string   `yaml:"name"`
	URL        string   `yaml:"url"`
	Enabled    *bool    `yaml:"enabled"`
	Category   string   `yaml:"category"`
	Confidence *float64 `yaml:"confidence"`
}

// yamlRiskEngine 是多维风险引擎配置的 YAML 表示。
type yamlRiskEngine struct {
	Enabled      *bool              `yaml:"enabled"`
	HalfLifeDays *float64           `yaml:"half_life_days"`
	Weights      map[string]float64 `yaml:"weights"`
}

// ParseConfig 把 YAML 内容解析进 cfg。
//
// 失败时不修改 cfg（原子性）：所有字段在局部结构上校验通过后，才一次性写入。
// 唯一的例外后置步骤是认证凭据的环境变量覆盖（见 credentials_env.go），它只在成功后执行。
func ParseConfig(content string, cfg *Config) error {
	return parseConfigFrom(content, cfg, false, true)
}

// ParseConfigWithStrict 与 ParseConfig 相同，但 strict 由调用方给。
//
// 目录模式下面板写回的覆盖文件也要按守护进程实际的严格度复核：
// `--no-strict` 部署下用 ParseConfig（写死 strict）会把一份重载本来能接受
// 的覆盖文件判成非法，面板因此无法保存。
func ParseConfigWithStrict(content string, cfg *Config, strict bool) error {
	return parseConfigFrom(content, cfg, false, strict)
}

// parseConfigFrom 是文件与目录两条加载路径的共同实现。
//
// runtimeOverride 声明内容来自守护进程自动管理的运行期覆盖文件：这类文件只携带运行期
// 状态（当前是 jail 的 enabled），因此 jail 处理多一条规则——未定义的 jail 名忽略并
// 告警，自动写回的文件不能凭空造出一个缺 log_files 的 jail。
//
// strict 对应 `--no-strict`：为 false 时忽略未知 YAML 键。它必须从加载入口一路传进来，
// 不能在解码处写死——否则「启动宽松、重载严格」这类偏差会让同一个文件的行为取决于谁读它。

// checkYAMLAliasBomb 检测 YAML 别名展开炸弹（billion laughs 攻击）。
// 统计锚点 (&name) 与别名 (*name) 数量，别名引用总数超过 1000 或别名数远超锚点数时拒绝。
func checkYAMLAliasBomb(content string) error {
	const maxAliasRefs = 1000
	anchors := 0
	aliases := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '&' && i+1 < len(content) && isIdentStart(content[i+1]) {
			anchors++
		} else if content[i] == '*' && i+1 < len(content) && isIdentStart(content[i+1]) {
			aliases++
		}
	}
	if aliases > maxAliasRefs {
		return fmt.Errorf("YAML 别名引用数 %d 超过上限 %d,可能是别名炸弹", aliases, maxAliasRefs)
	}
	if anchors > 0 && aliases > anchors*10 {
		return fmt.Errorf("YAML 别名数 %d 远超锚点数 %d,可能是别名炸弹", aliases, anchors)
	}
	return nil
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func parseConfigFrom(content string, cfg *Config, runtimeOverride, strict bool) error {
	// 防止 YAML 别名展开炸弹（billion laughs 攻击）：统计锚点与别名数量，
	// 别名数超过锚点数 10 倍或总引用超过 1000 时拒绝。
	if err := checkYAMLAliasBomb(content); err != nil {
		return err
	}

	var yc yamlConfig
	dec := yaml.NewDecoder(bytes.NewReader([]byte(content)))
	dec.KnownFields(strict)
	if err := dec.Decode(&yc); err != nil {
		return fmt.Errorf("解析 YAML 配置失败: %w", err)
	}

	// 1. defaults
	if err := applyDefaults(&yc, cfg); err != nil {
		return err
	}
	// 2. jails（同名后到优先，按键排序保证顺序确定）
	if err := applyJails(&yc, cfg, runtimeOverride); err != nil {
		return err
	}
	// 3. ddos
	if err := applyDdos(&yc, cfg); err != nil {
		return err
	}
	// 4. webui
	if err := applyWebui(&yc, cfg); err != nil {
		return err
	}
	// 5. trusted_ips
	if err := applyTrustedIPs(&yc, cfg); err != nil {
		return err
	}
	// 6. capacity
	if err := applyCapacity(&yc, cfg); err != nil {
		return err
	}
	// 7. threat_feeds
	if err := applyThreatFeeds(&yc, cfg); err != nil {
		return err
	}
	// 8. risk_engine
	if err := applyRiskEngine(&yc, cfg); err != nil {
		return err
	}
	// 9~11. geoip / 本机坐标 / 探测地址
	if err := applyGeoip(&yc, cfg); err != nil {
		return err
	}
	// 11. 认证凭据的环境变量覆盖（见 credentials_env.go）：放在 YAML 全部应用之后，
	// 于是优先级是「环境变量 > YAML > Default()」，且失败路径仍然不碰 cfg。
	applyEnvCredentials(cfg)
	return nil
}

// applyDefaults 把 defaults 段应用到 cfg。
func applyDefaults(yc *yamlConfig, cfg *Config) error {
	d := yc.Defaults
	if d == nil {
		return nil
	}
	if d.MaxRetries != nil {
		// 全局默认也走同一上限：jail 未显式写 max_retries 时取的就是这个值，
		// 放行一个不可能触发的默认值会让整份配置的 jail 一起静默不封禁。
		if err := checkMaxRetriesCeiling(*d.MaxRetries, "defaults.max_retries"); err != nil {
			return err
		}
		cfg.DefaultMaxRetries = *d.MaxRetries
	}
	if d.FindTime != nil {
		cfg.DefaultFindTime = *d.FindTime
	}
	if d.BanTime != nil {
		cfg.DefaultBanTime = *d.BanTime
	}
	if d.Interval != nil {
		cfg.Interval = *d.Interval
	}
	if d.MetricsPort != nil {
		cfg.MetricsPort = *d.MetricsPort
	}
	if d.MetricsBindAddr != nil {
		cfg.MetricsBindAddress = *d.MetricsBindAddr
	}
	if d.MetricsUsername != nil {
		cfg.MetricsUsername = *d.MetricsUsername
	}
	if d.MetricsPassword != nil {
		cfg.MetricsPassword = *d.MetricsPassword
	}
	if d.LogFile != nil {
		cfg.LogFile = *d.LogFile
	}
	if d.LogLevel != nil {
		cfg.LogLevel = *d.LogLevel
	}
	if d.LogDestination != nil {
		v, ok := map[string]uint8{"syslog": LogDestinationSyslog, "file": LogDestinationFile, "both": LogDestinationBoth, "journal": LogDestinationJournal}[*d.LogDestination]
		if !ok {
			return fmt.Errorf("log_destination 取值非法: %s", *d.LogDestination)
		}
		cfg.LogDestination = v
	}
	if d.LogFormat != nil {
		v, ok := map[string]uint8{"plain": LogFormatPlain, "json": LogFormatJSON}[*d.LogFormat]
		if !ok {
			return fmt.Errorf("log_format 取值非法: %s", *d.LogFormat)
		}
		cfg.LogFormat = v
	}
	if d.LogMaxSizeMB != nil {
		if *d.LogMaxSizeMB > 100000 {
			return fmt.Errorf("log_max_size_mb 不能超过 100000 (100GB)")
		}
		cfg.LogMaxSizeMB = *d.LogMaxSizeMB
	}
	if d.LogMaxFiles != nil {
		if *d.LogMaxFiles > 1000 {
			return fmt.Errorf("log_max_files 不能超过 1000")
		}
		cfg.LogMaxFiles = *d.LogMaxFiles
	}
	// 历史库：路径是总开关——空串时 persist 根本不建，面板的分析面（复发/分级成效/时长
	// 直方图/三类推荐）全部回 503。这两个键此前只存在于 Config 结构里、YAML 无法写，
	// 于是整片分析面在真实部署里点不亮（E2E 的控制台洁净度断言就是这么撞开的）。
	if d.HistoryDBPath != nil {
		cfg.HistoryDBPath = *d.HistoryDBPath
	}
	if d.HistoryRetentionDays != nil {
		if *d.HistoryRetentionDays == 0 || *d.HistoryRetentionDays > 3650 {
			return fmt.Errorf("history_retention_days=%d 超出合理范围 (1-3650)", *d.HistoryRetentionDays)
		}
		cfg.HistoryRetentionDays = int(*d.HistoryRetentionDays)
	}
	return nil
}

// applyJails 应用 jails 段：同名 jail 后到优先，只覆盖显式给出的字段。
//
// Go map 迭代顺序随机，故先按键排序，保证同一份配置总是产生同一顺序的 jail 列表。
func applyJails(yc *yamlConfig, cfg *Config, runtimeOverride bool) error {
	if len(yc.Jails) == 0 {
		return nil
	}
	names := make([]string, 0, len(yc.Jails))
	for name := range yc.Jails {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		yj := yc.Jails[name]
		if err := applyJailDefinition(cfg, name, &yj, runtimeOverride); err != nil {
			return err
		}
	}

	if len(cfg.Jails) > MaxJails {
		return fmt.Errorf("jail 数量 %d 超过上限 %d", len(cfg.Jails), MaxJails)
	}
	return nil
}

// applyJailDefinition 应用单个 jail 的定义。
func applyJailDefinition(cfg *Config, name string, yj *yamlJail, runtimeOverride bool) error {
	// jail 名校验：防止空串、路径分隔符、控制字符、过长名称
	if err := validateJailName(name); err != nil {
		return err
	}
	// 运行期覆盖文件里出现未定义的 jail 名时忽略并告警，不凭空创建。
	if runtimeOverride {
		if findJail(cfg, name) == nil {
			logWarnf("运行期覆盖配置引用了未定义的 jail %q，忽略", name)
			return nil
		}
	}

	needsDefault := false
	j := findJail(cfg, name)
	if j == nil {
		nj := NewJail(name)
		nj.LogFiles = nil
		nj.Regexes = nil
		cfg.Jails = append(cfg.Jails, nj)
		j = &cfg.Jails[len(cfg.Jails)-1]
		needsDefault = true
	}

	if yj.Enabled != nil {
		j.Enabled = *yj.Enabled
	}
	if yj.LogFiles != nil {
		if err := validateLogFiles(j, *yj.LogFiles); err != nil {
			return err
		}
	}
	if yj.MaxRetries != nil {
		v, err := validateMaxRetries(cfg, *yj.MaxRetries)
		if err != nil {
			return fmt.Errorf("jail %q: %w", name, err)
		}
		j.MaxRetries = v
		j.MaxRetriesSet = true
	}
	if yj.FindTime != nil {
		j.FindTime = validateFindtime(cfg, *yj.FindTime)
		j.FindTimeSet = true
	}
	if yj.BanTime != nil {
		j.BanTime = validateBantime(cfg, *yj.BanTime)
		j.BanTimeSet = true
	}
	if yj.Regex != nil {
		if len(j.Regexes) >= MaxRegexPatterns {
			return fmt.Errorf("jail %q 的正则数量超过上限 %d", name, MaxRegexPatterns)
		}
		rn := "custom"
		if yj.RegexName != nil {
			rn = *yj.RegexName
		}
		j.Regexes = append(j.Regexes, RegexInfo{Name: rn, Pattern: *yj.Regex})
	}
	if yj.Regexes != nil {
		rnames := make([]string, 0, len(yj.Regexes))
		for rn := range yj.Regexes {
			rnames = append(rnames, rn)
		}
		sort.Strings(rnames)
		for _, rn := range rnames {
			if len(j.Regexes) >= MaxRegexPatterns {
				return fmt.Errorf("jail %q 的正则数量超过上限 %d", name, MaxRegexPatterns)
			}
			j.Regexes = append(j.Regexes, RegexInfo{Name: rn, Pattern: yj.Regexes[rn].Pattern})
		}
	}
	applyCluster(j, yj.Cluster)

	// 只有真正新建的 jail 才应用智能默认，避免用户显式值被覆盖。
	if needsDefault {
		applySmartDefaults(j, yj.MaxRetries != nil, yj.FindTime != nil, yj.BanTime != nil)
	}
	return nil
}

// applyCluster 只覆盖 cluster 段里显式给出的字段。
func applyCluster(j *Jail, yc *yamlCluster) {
	if yc == nil {
		return
	}
	if yc.Enabled != nil {
		j.Cluster.Enabled = *yc.Enabled
	}
	if yc.AuditOnly != nil {
		j.Cluster.AuditOnly = *yc.AuditOnly
	}
	if yc.PrefixV4 != nil {
		j.Cluster.PrefixV4 = *yc.PrefixV4
	}
	if yc.PrefixV6 != nil {
		j.Cluster.PrefixV6 = *yc.PrefixV6
	}
	if yc.Window != nil {
		j.Cluster.Window = *yc.Window
	}
	if yc.MinIPs != nil {
		j.Cluster.MinIPs = *yc.MinIPs
	}
	if yc.MaxPerIP != nil {
		j.Cluster.MaxPerIP = *yc.MaxPerIP
	}
	if yc.BanTime != nil {
		j.Cluster.BanTime = *yc.BanTime
	}
}

// findJail 按名查找 jail，返回指向 cfg.Jails 元素的指针。
func findJail(cfg *Config, name string) *Jail {
	for i := range cfg.Jails {
		if cfg.Jails[i].Name == name {
			return &cfg.Jails[i]
		}
	}
	return nil
}

// FindJail 按名查找 jail，返回指向 cfg.Jails 元素的指针（供包外使用）。
func (c *Config) FindJail(name string) *Jail { return findJail(c, name) }

// validateJailName 校验 jail 名：非空、长度上限、禁止路径分隔符和控制字符。
// jail 名用于日志、指标标签、运行期覆盖文件名，非法字符可能导致路径穿越或指标注入。
func validateJailName(name string) error {
	const maxJailNameLen = 64
	if name == "" {
		return fmt.Errorf("jail 名不能为空")
	}
	if len(name) > maxJailNameLen {
		return fmt.Errorf("jail 名 %q 长度 %d 超过上限 %d", name, len(name), maxJailNameLen)
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r == '\x00' || r < ' ' {
			return fmt.Errorf("jail 名 %q 包含非法字符 %q", name, r)
		}
	}
	return nil
}

func validateLogFiles(j *Jail, files []string) error {
	if len(files) > MaxLogFiles {
		return fmt.Errorf("jail %q 的 log_files 数量 %d 超过上限 %d", j.Name, len(files), MaxLogFiles)
	}
	for _, p := range files {
		if err := ValidateAndNormalizePath(p); err != nil {
			return fmt.Errorf("jail %q 的 log_file %q 不合法: %w", j.Name, p, err)
		}
	}
	j.LogFiles = append(j.LogFiles[:0], files...)
	return nil
}

// 判定层的阈值加数：高峰期 +2、内网 +3（decision/policy.go 的 PeakHoursAddend /
// InternalSourceAddend）。这里镜像一份而不是 import：decision 反向依赖本包，
// config 引它会成环。镜像的漂移由 internal/config 的边界用例对着 decision 的常量核出来。
const (
	peakHoursAddend      = 2
	internalSourceAddend = 3
)

// maxRetriesCeiling 是 max_retries（含 defaults.max_retries）的可配置上限。
//
// 单个 IP 的失败时间戳只保留 detect.MaxTimestampsPerIP 条，窗口计数按这个条数截断；
// 有效阈值又要再叠加高峰期与内网两个加数（decision.EffectiveThreshold）。于是阈值
// 一旦大于「保留条数 - 两个加数」，内网地址在高峰期的窗口计数永远到不了阈值，
// ReachedCap 恒为 false——jail 看似配置成功，实际一条都不封。
const maxRetriesCeiling = uint32(detect.MaxTimestampsPerIP) - peakHoursAddend - internalSourceAddend

// checkMaxRetriesCeiling 拒绝永远不可能触发的阈值。
//
// 不静默钳到上限：面板与配置文件显示的值会和实际生效值分叉，运维无从得知自己写的数
// 没被采纳。这里直接拒绝启动/重载，并写明上限与算法的由来。
func checkMaxRetriesCeiling(v uint32, key string) error {
	if v <= maxRetriesCeiling {
		return nil
	}
	return fmt.Errorf("%s=%d 超过上限 %d: 每个 IP 最多保留 %d 个失败时间戳; 阈值还需加上峰值 +%d 和内部来源 +%d; 更大的阈值对这些来源不可达",
		key, v, maxRetriesCeiling, detect.MaxTimestampsPerIP, peakHoursAddend, internalSourceAddend)
}

func validateMaxRetries(cfg *Config, v uint32) (uint32, error) {
	// 0 仍表示「取全局默认」；默认值本身在 applyDefaults 里已按同一上限校验过，
	// 这里对解析后的值再校一次，保证任何一条加载路径取值都不会越界。
	if v == 0 {
		v = retriesOr(cfg.DefaultMaxRetries, 3)
	}
	if err := checkMaxRetriesCeiling(v, "max_retries"); err != nil {
		return 0, err
	}
	return v, nil
}

func validateFindtime(cfg *Config, v uint32) uint32 {
	if v == 0 {
		return findtimeOr(cfg.DefaultFindTime, 600)
	}
	if v < 10 {
		return 10
	}
	return v
}

func validateBantime(cfg *Config, v int32) int32 {
	if v == 0 {
		return bantimeOr(cfg.DefaultBanTime, 600)
	}
	return v
}

func findtimeOr(v, fallback uint32) uint32 {
	if v >= 60 {
		return v
	}
	return fallback
}

func retriesOr(v, fallback uint32) uint32 {
	if v >= 1 {
		return v
	}
	return fallback
}

func bantimeOr(v, fallback int32) int32 {
	if v != 0 {
		return v
	}
	return fallback
}

// applyTrustedIPs 校验并应用 trusted_ips：每条必须是合法 IP 或 CIDR。
// 无效条目会让启动期显式报错，而不是静默带着无意义的值运行。
func applyTrustedIPs(yc *yamlConfig, cfg *Config) error {
	if yc.TrustedIPs == nil {
		return nil
	}
	out := make([]string, 0, len(yc.TrustedIPs))
	for i, raw := range yc.TrustedIPs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return fmt.Errorf("trusted_ips[%d] 为空", i)
		}
		if _, err := netip.ParsePrefix(entry); err != nil {
			if _, aerr := netip.ParseAddr(entry); aerr != nil {
				return fmt.Errorf("trusted_ips[%d] 不是合法 IP 或 CIDR: %q", i, raw)
			}
		}
		out = append(out, entry)
	}
	cfg.TrustedIPs = out
	return nil
}

// applySmartDefaults 为只写了 log_files / regex 的极简 jail 推断合理默认：
// 未显式给出的字段才填，已显式给出的保持不动。
//
//   - findtime：默认 10m，若 ban_time 明显更长则放宽到 1h
//   - ban_time：默认 1h
//   - max_retries：默认 3，若 findtime 较短则收紧到 2
func applySmartDefaults(j *Jail, hasRetries, hasFindtime, hasBantime bool) {
	if !hasFindtime {
		j.FindTime = 600
	}
	if !hasBantime {
		if j.FindTime > 0 && j.FindTime > 3600*2 {
			j.BanTime = 86400
		} else {
			j.BanTime = 3600
		}
	}
	if !hasRetries {
		if j.FindTime < 300 {
			j.MaxRetries = 2
		} else {
			j.MaxRetries = 3
		}
	}
}

func applyDdos(yc *yamlConfig, cfg *Config) error {
	d := yc.Ddos
	if d == nil {
		return nil
	}
	setBool(&cfg.Ddos.Enabled, d.Enabled)
	if err := setU32Bounded(&cfg.Ddos.GlobalConnRate, d.GlobalConnRate, 1, 10000000, "ddos.global_conn_rate"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.AutoBanDuration, d.AutoBanDuration, 1, 86400, "ddos.auto_ban_duration"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.AutoBanThreshold, d.AutoBanThreshold, 1, 1000000, "ddos.auto_ban_threshold"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.CheckInterval, d.CheckInterval, 1, 3600, "ddos.check_interval"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.BaselineWarmupSample, d.BaselineWarmupSample, 1, 100000, "ddos.baseline_warmup_sample"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxSynPerSecond, d.MaxSynPerSecond, 1, 10000000, "ddos.max_syn_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxUDPPerSecond, d.MaxUDPPerSecond, 1, 10000000, "ddos.max_udp_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxICMPPerSecond, d.MaxICMPPerSecond, 1, 10000000, "ddos.max_icmp_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxACKPerSecond, d.MaxACKPerSecond, 1, 10000000, "ddos.max_ack_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxRSTPerSecond, d.MaxRSTPerSecond, 1, 10000000, "ddos.max_rst_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxFINPerSecond, d.MaxFINPerSecond, 1, 10000000, "ddos.max_fin_per_second"); err != nil {
		return err
	}
	setBool(&cfg.Ddos.StaticThreshold, d.StaticThreshold)
	setBool(&cfg.Ddos.DynamicThreshold, d.DynamicThreshold)
	setBool(&cfg.Ddos.DdosDetection, d.DdosDetection)
	if err := setU32Bounded(&cfg.Ddos.DynamicThresholdRatioX100, d.DynamicThresholdRatio, 100, 1000, "ddos.dynamic_threshold_ratio_x100"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxBansPerSecond, d.MaxBansPerSecond, 1, 10000, "ddos.max_bans_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Ddos.MaxRateEntries, d.MaxRateEntries, 1, 10000000, "ddos.max_rate_entries"); err != nil {
		return err
	}
	setBool(&cfg.Ddos.ProtectOpenPorts, d.ProtectOpenPorts)
	return nil
}

func applyWebui(yc *yamlConfig, cfg *Config) error {
	w := yc.Webui
	if w == nil {
		return nil
	}
	if err := setU32Bounded(&cfg.Webui.SSEPushInterval, w.SSEPushInterval, 1, 60, "webui.sse_push_interval"); err != nil {
		return err
	}
	setU64(&cfg.Webui.RateWarningPPS, w.RateWarningPPS)
	setU64(&cfg.Webui.RateCriticalPPS, w.RateCriticalPPS)
	setU64(&cfg.Webui.RateWarningSYN, w.RateWarningSYN)
	setU64(&cfg.Webui.RateCriticalSYN, w.RateCriticalSYN)
	if cfg.Webui.RateWarningPPS >= cfg.Webui.RateCriticalPPS {
		return fmt.Errorf("webui.rate_warning_pps(%d) must be less than rate_critical_pps(%d)", cfg.Webui.RateWarningPPS, cfg.Webui.RateCriticalPPS)
	}
	if cfg.Webui.RateWarningSYN >= cfg.Webui.RateCriticalSYN {
		return fmt.Errorf("webui.rate_warning_syn(%d) must be less than rate_critical_syn(%d)", cfg.Webui.RateWarningSYN, cfg.Webui.RateCriticalSYN)
	}
	if err := setU32Bounded(&cfg.Webui.MaxSynPerSecond, w.MaxSynPerSecond, 1, 10_000_000, "webui.max_syn_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxUDPPerSecond, w.MaxUDPPerSecond, 1, 10_000_000, "webui.max_udp_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxICMPPerSecond, w.MaxICMPPerSecond, 1, 10_000_000, "webui.max_icmp_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxACKPerSecond, w.MaxACKPerSecond, 1, 10_000_000, "webui.max_ack_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxRSTPerSecond, w.MaxRSTPerSecond, 1, 10_000_000, "webui.max_rst_per_second"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxFINPerSecond, w.MaxFINPerSecond, 1, 10_000_000, "webui.max_fin_per_second"); err != nil {
		return err
	}
	setBool(&cfg.Webui.StaticThreshold, w.StaticThreshold)
	setBool(&cfg.Webui.DynamicThreshold, w.DynamicThreshold)
	setBool(&cfg.Webui.DdosDetection, w.DdosDetection)
	// webui.* 是面板表单的持久化位置，ddos.* 是内核下发读取的单一来源。
	// YAML 两段都写时以显式给出的 webui 键为准（PUT /config 只改这一处）。
	if w.StaticThreshold != nil {
		cfg.Ddos.StaticThreshold = *w.StaticThreshold
	}
	if w.DynamicThreshold != nil {
		cfg.Ddos.DynamicThreshold = *w.DynamicThreshold
	}
	if w.DdosDetection != nil {
		cfg.Ddos.DdosDetection = *w.DdosDetection
	}
	if err := setU32Bounded(&cfg.Webui.MaxBanEntries, w.MaxBanEntries, 1, 10_000_000, "webui.max_ban_entries"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxWhitelistEntries, w.MaxWhitelistEntries, 1, 1_000_000, "webui.max_whitelist_entries"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxRateEntries, w.MaxRateEntries, 1, 10_000_000, "webui.max_rate_entries"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Webui.MaxLocalIPCache, w.MaxLocalIPCache, 1, 1_000_000, "webui.max_local_ip_cache"); err != nil {
		return err
	}
	setString(&cfg.Webui.ClearLogsAt, w.ClearLogsAt)
	return nil
}

func applyCapacity(yc *yamlConfig, cfg *Config) error {
	c := yc.Capacity
	if c == nil {
		return nil
	}
	if err := setU32Bounded(&cfg.Capacity.MaxBanEntries, c.MaxBanEntries, 1, 10_000_000, "capacity.max_ban_entries"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Capacity.MaxWhitelistEntries, c.MaxWhitelistEntries, 1, 1_000_000, "capacity.max_whitelist_entries"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Capacity.MaxRateEntries, c.MaxRateEntries, 1, 10_000_000, "capacity.max_rate_entries"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.Capacity.MaxLocalIPCache, c.MaxLocalIPCache, 1, 1_000_000, "capacity.max_local_ip_cache"); err != nil {
		return err
	}
	return nil
}

// applyThreatFeeds 应用威胁情报源配置。
func applyThreatFeeds(yc *yamlConfig, cfg *Config) error {
	tf := yc.ThreatFeeds
	if tf == nil {
		return nil
	}
	setBool(&cfg.ThreatFeeds.Enabled, tf.Enabled)
	if err := setU32Bounded(&cfg.ThreatFeeds.RefreshInterval, tf.RefreshInterval, 60, 86400, "threat_feeds.refresh_interval"); err != nil {
		return err
	}
	if err := setU32Bounded(&cfg.ThreatFeeds.HTTPTimeout, tf.HTTPTimeout, 5, 300, "threat_feeds.http_timeout"); err != nil {
		return err
	}
	if err := setIntBounded(&cfg.ThreatFeeds.MaxRetries, tf.MaxRetries, 0, 10, "threat_feeds.max_retries"); err != nil {
		return err
	}
	if err := setIntBounded(&cfg.ThreatFeeds.FailureThreshold, tf.FailureThreshold, 1, 100, "threat_feeds.failure_threshold"); err != nil {
		return err
	}
	// 上限按「一天」封顶：把毫秒误填成秒（3600000）会让熔断源停摆 41 天，
	// 面板上只剩一个长期冷却的徽标，没有任何配置错误提示。0 保留既有语义
	// （manager 按默认 1 小时处理），不在这里判非法。
	if err := setU32Bounded(&cfg.ThreatFeeds.CooldownDuration, tf.CooldownDuration, 0, 86400, "threat_feeds.cooldown_duration"); err != nil {
		return err
	}
	if tf.CacheDir != nil {
		cfg.ThreatFeeds.CacheDir = strings.TrimSpace(*tf.CacheDir)
	}
	// 情报源列表：YAML 给出完整列表时替换默认值
	if len(tf.Sources) > 0 {
		cfg.ThreatFeeds.Sources = make([]ThreatFeedSourceConfig, 0, len(tf.Sources))
		for _, src := range tf.Sources {
			// 校验 URL 是否会被拉取期接受，防止危险协议或不被白名单放行的目标
			if err := ValidateThreatFeedURL(src.URL); err != nil {
				return fmt.Errorf("threat_feeds.sources[%s].url: %w", src.Name, err)
			}
			sc := ThreatFeedSourceConfig{
				Name:     src.Name,
				URL:      src.URL,
				Category: src.Category,
			}
			if src.Enabled != nil {
				sc.Enabled = *src.Enabled
			}
			// 置信度是 [0,1] 的比例；>0.8 的源命中即直封，2.0 会让任意源都变成直封。
			if err := setFloatBounded(&sc.Confidence, src.Confidence, 0, 1, "threat_feeds.sources["+src.Name+"].confidence", false); err != nil {
				return err
			}
			cfg.ThreatFeeds.Sources = append(cfg.ThreatFeeds.Sources, sc)
		}
	}
	if tf.Preload != nil {
		p := tf.Preload
		setBool(&cfg.ThreatFeeds.Preload.Enabled, p.Enabled)
		// 上限不按内核表容量硬限：运维可能已调大 fw_max_ban_entries。这里只做
		// 防呆，实际的表满防护在内核（ban_table_full_rejects）。
		if err := setIntBounded(&cfg.ThreatFeeds.Preload.MaxEntries, p.MaxEntries, 1, 200000, "threat_feeds.preload.max_entries"); err != nil {
			return err
		}
		if err := setFloatBounded(&cfg.ThreatFeeds.Preload.MinConfidence, p.MinConfidence, 0, 1, "threat_feeds.preload.min_confidence", true); err != nil {
			return err
		}
		// 上限 365 天：与内核 FW_BAN_TIME_MAX 一致，超过的时长在状态文件恢复时会被丢弃。
		if err := setU32Bounded(&cfg.ThreatFeeds.Preload.DurationSecs, p.DurationSecs, 0, 31536000, "threat_feeds.preload.duration_secs"); err != nil {
			return err
		}
		// 内核已对 reason 以 "intel:" 开头的条目跳过泛洪闸门，名单下发不再
		// 受 fw_max_bans_per_second 约束；这里只是 daemon 自身的节流上限。
		if err := setIntBounded(&cfg.ThreatFeeds.Preload.RatePerSec, p.RatePerSec, 1, 200000, "threat_feeds.preload.rate_per_sec"); err != nil {
			return err
		}
		if len(p.Sources) > 0 {
			names := make([]string, 0, len(p.Sources))
			for _, name := range p.Sources {
				name = strings.TrimSpace(name)
				if name == "" {
					return fmt.Errorf("threat_feeds.preload.sources 不能包含空名称")
				}
				names = append(names, name)
			}
			cfg.ThreatFeeds.Preload.Sources = names
		}
	}
	return nil
}

// allowedThreatFeedHosts 是运行期唯一接受的情报源域名。
//
// 拉取侧的 SSRF 防护（internal/threatfeeds）复用这份集合，配置解析期先拒掉运行期
// 必然被拒的 URL：否则一份「配置成功、却从未同步」的源只会被误读成远端故障。
var allowedThreatFeedHosts = map[string]bool{
	"raw.githubusercontent.com": true, // IPsum, FireHOL
	"isc.sans.edu":              true, // DShield block.txt 的现行入口（SANS ISC）
	"www.dshield.org":           true, // 旧入口，现返回 Cloudflare 403；保留以兼容既有配置
	"lists.blocklist.de":        true, // Blocklist.de
	"feodotracker.abuse.ch":     true, // Feodo Tracker
}

// AllowedThreatFeedHost 报告 host（不含端口）是否在情报源域名白名单内。
func AllowedThreatFeedHost(host string) bool {
	return allowedThreatFeedHosts[strings.ToLower(host)]
}

// ValidateThreatFeedURL 校验情报源 URL 是否会被运行期接受。
//
// 只允许 https 且主机在白名单内：拉取期按同一判据拒绝一切其它目标（含 http、file://、
// ftp:// 以及任意域名），配置期放行只会在同步时才暴露。
func ValidateThreatFeedURL(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("URL 不能为空")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("URL 解析失败: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("不支持的协议 %q, 只允许 https", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("URL 缺少主机名")
	}
	if !AllowedThreatFeedHost(u.Hostname()) {
		return fmt.Errorf("域名不在情报源白名单中: %s", u.Hostname())
	}
	return nil
}

// applyRiskEngine 应用 risk_engine 段。
//
// half_life_days 必须 > 0：半衰期为零或负数会让衰减函数失去意义（所有历史事件瞬间归零
// 或计算出发散值），风险引擎的判定结果将不可预测。
func applyRiskEngine(yc *yamlConfig, cfg *Config) error {
	re := yc.RiskEngine
	if re == nil {
		return nil
	}
	setBool(&cfg.RiskEngine.Enabled, re.Enabled)
	// 半衰期上限一年：再长等于风险永不衰变，向量会长期留在缓存与库表里。
	if err := setFloatBounded(&cfg.RiskEngine.HalfLifeDays, re.HalfLifeDays, 0, 365, "risk_engine.half_life_days", true); err != nil {
		return err
	}
	if len(re.Weights) > 0 {
		if cfg.RiskEngine.Weights == nil {
			cfg.RiskEngine.Weights = make(map[string]float64, len(re.Weights))
		}
		for k, v := range re.Weights {
			// NaN 与任何数比较都为 false，单靠范围判断会让它穿过去：权重成 NaN 后
			// 向量加权和恒为 NaN，ShouldBan 恒为 false，风险引擎静默失去拦截能力。
			if math.IsNaN(v) || v < 0 || v > 100 {
				return fmt.Errorf("risk_engine.weights[%s] 必须在 [0, 100] 范围内，实际是 %v", k, v)
			}
			cfg.RiskEngine.Weights[k] = v
		}
	}
	return nil
}

// applyGeoip 应用 geoip 段与本机坐标 / 探测地址。
//
// 经纬度必须成对给出：只写一个是配置错误（半份坐标会把标记画到错误位置），拒绝加载。
func applyGeoip(yc *yamlConfig, cfg *Config) error {
	if yc.GeoipDBPath != nil {
		cfg.GeoipDBPath = *yc.GeoipDBPath
	}

	lat, latSet, err := parseCoordField(yc.ServerLatitude, "server_latitude")
	if err != nil {
		return err
	}
	lon, lonSet, err := parseCoordField(yc.ServerLongitude, "server_longitude")
	if err != nil {
		return err
	}
	if latSet != lonSet {
		return fmt.Errorf("server_latitude and server_longitude must be provided together")
	}
	if latSet {
		// NaN 与任何数比较都为 false，范围判断拦不住它：parseCoord 用的
		// strconv.ParseFloat 接受 "NaN"/"Inf" 字面量，YAML 也认 `.nan`。
		if math.IsNaN(lat) || lat < -90 || lat > 90 {
			return fmt.Errorf("server_latitude 必须在 [-90, 90]，实际 %v", lat)
		}
		if math.IsNaN(lon) || lon < -180 || lon > 180 {
			return fmt.Errorf("server_longitude 必须在 [-180, 180]，实际 %v", lon)
		}
		cfg.ServerLatitude = lat
		cfg.ServerLongitude = lon
		cfg.ServerCoordsSet = true
	}

	if yc.GeoipDetectEgress != nil {
		cfg.GeoipDetectEgress = *yc.GeoipDetectEgress
	}
	if yc.GeoipEgressProbeURL != nil {
		u, err := normalizeProbeURL(*yc.GeoipEgressProbeURL)
		if err != nil {
			return err
		}
		cfg.GeoipEgressProbeURL = u
	}
	return nil
}

// parseCoordField 解析一个坐标字段；节点缺省或空串表示未给出（set=false）。
func parseCoordField(n yaml.Node, field string) (float64, bool, error) {
	if n.Kind == 0 {
		return 0, false, nil
	}
	v, set, err := parseCoord(&n)
	if err != nil {
		return 0, false, fmt.Errorf("%s 解析失败: %w", field, err)
	}
	return v, set, nil
}

// parseCoord 解析 YAML 坐标：接受数值，或字符串（空串表示未设置）。
func parseCoord(n *yaml.Node) (float64, bool, error) {
	switch n.Tag {
	case "!!int", "!!float":
		v, err := strconv.ParseFloat(strings.TrimSpace(n.Value), 64)
		return v, err == nil, err
	case "!!str":
		s := strings.TrimSpace(n.Value)
		if s == "" {
			return 0, false, nil
		}
		v, err := strconv.ParseFloat(s, 64)
		return v, err == nil, err
	default:
		return 0, false, fmt.Errorf("坐标必须是数值或字符串（可为空），实际标签 %s", n.Tag)
	}
}

// MaxProbeURLLen 是出口 IP 探测地址的长度上限。
const MaxProbeURLLen = 2048

// normalizeProbeURL 校验出口 IP 探测地址。
//
// 严格校验而非「非法就退回默认」：这是守护进程唯一会主动发出去的请求目标，静默改
// 地址等于把用户意图换成了别的。空串表示未设置（走内置默认地址）。路径允许存在，
// 只要求协议为 http(s) 且主机名非空。
func normalizeProbeURL(raw string) (string, error) {
	url := strings.TrimSpace(raw)
	if url == "" {
		return "", nil
	}
	if len(url) > MaxProbeURLLen {
		return "", fmt.Errorf("geoip_egress_probe_url 过长（上限 %d）: %s", MaxProbeURLLen, url)
	}
	for _, r := range url {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("geoip_egress_probe_url 含空白或控制字符: %q", url)
		}
	}
	lower := strings.ToLower(url)
	var schemeLen int
	switch {
	case strings.HasPrefix(lower, "https://"):
		schemeLen = len("https://")
	case strings.HasPrefix(lower, "http://"):
		schemeLen = len("http://")
	default:
		return "", fmt.Errorf("geoip_egress_probe_url must start with http:// or https://: %q", url)
	}
	host := url[schemeLen:]
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return "", fmt.Errorf("geoip_egress_probe_url 缺少主机名: %q", url)
	}
	return url, nil
}

func setBool(dst *bool, v *bool) {
	if v != nil {
		*dst = *v
	}
}

func setU32(dst *uint32, v *uint32) {
	if v != nil {
		*dst = *v
	}
}

func setU32Bounded(dst *uint32, v *uint32, min, max uint32, name string) error {
	if v != nil {
		if *v < min || *v > max {
			return fmt.Errorf("%s 必须在 %d-%d 范围内，实际是 %d", name, min, max, *v)
		}
		*dst = *v
	}
	return nil
}

// setIntBounded 校验并写入整数配置项。
//
// 情报源段的几个字段用 int 承载而不是 uint32：越界的负值要原样出现在报错里，先转成
// uint32 会在报错前回绕成一个很大的正数，运维按错误信息改反而改错方向。
func setIntBounded(dst *int, v *int, min, max int, name string) error {
	if v == nil {
		return nil
	}
	if *v < min || *v > max {
		return fmt.Errorf("%s 必须在 %d-%d 范围内，实际是 %d", name, min, max, *v)
	}
	*dst = *v
	return nil
}

// setFloatBounded 校验并写入浮点配置项，minExclusive 表示「必须严格大于下限」。
//
// NaN 必须显式拦：它与任何数比较都为 false，`*v < min || *v > max` 对 NaN 恒不成立。
// 漏查会让 NaN 写进配置——置信度成 NaN 后所有 `confidence >= 阈值` 判断都为假，直封
// 源会静默失效且不报错。合在一个入口里，新加的浮点校验项就不会漏这一步。
func setFloatBounded(dst *float64, v *float64, min, max float64, name string, minExclusive bool) error {
	if v == nil {
		return nil
	}
	bad := math.IsNaN(*v) || *v > max
	if minExclusive {
		bad = bad || *v <= min
	} else {
		bad = bad || *v < min
	}
	if bad {
		return fmt.Errorf("%s 必须在 %v-%v 范围内，实际是 %v", name, min, max, *v)
	}
	*dst = *v
	return nil
}

func setU64(dst *uint64, v *uint64) {
	if v != nil {
		*dst = *v
	}
}

func setString(dst *string, v *string) {
	if v != nil {
		*dst = *v
	}
}

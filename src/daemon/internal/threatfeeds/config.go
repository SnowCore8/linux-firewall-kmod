package threatfeeds

import "time"

// SourceConfig 是单个情报源的配置。
type SourceConfig struct {
	// Name 是源的唯一标识（如 "ipsum", "firehol"）。
	Name string `yaml:"name"`
	// URL 是拉取地址。
	URL string `yaml:"url"`
	// Enabled 控制该源是否启用。
	Enabled bool `yaml:"enabled"`
	// Category 是默认分类（可被解析器覆盖）。
	Category string `yaml:"category"`
	// Confidence 是默认置信度（可被解析器覆盖）。
	Confidence float64 `yaml:"confidence"`
}

// Config 是威胁情报系统的完整配置。
type Config struct {
	// Enabled 是总开关，false 时 NewFeedManager 返回 nil（整个情报系统不装配）。
	Enabled bool `yaml:"enabled"`
	// LiveEnabled 是运行期总开关的活取值（每轮刷新、每次命中查询调用）。
	//
	// 非 nil 时优先于构造期的 Enabled：PUT /config 关闭情报后，调度器不再拉取、
	// 判定层不再命中缓存；重新打开后无需重启即可恢复。构造期 Enabled 仍必须是
	// true，否则管理器根本不存在，运行期开关没有可作用的对象。
	LiveEnabled func() bool `yaml:"-"`
	// RefreshInterval 是自动刷新间隔，默认 24 小时。
	RefreshInterval time.Duration `yaml:"refresh_interval"`
	// HTTPTimeout 是单次拉取的 HTTP 超时，默认 30 秒。
	HTTPTimeout time.Duration `yaml:"http_timeout"`
	// MaxRetries 是拉取失败后的重试次数，默认 3。
	MaxRetries int `yaml:"max_retries"`
	// FailureThreshold 是触发熔断的连续失败次数，默认 3。
	FailureThreshold int `yaml:"failure_threshold"`
	// CooldownDuration 是熔断冷却时长，默认 1 小时。
	CooldownDuration time.Duration `yaml:"cooldown_duration"`
	// CacheDir 是情报源原文的磁盘缓存目录：拉取失败时回退解析上次成功保存的
	// 原文，避免外网不可达时名单完全缺失。空字符串关闭磁盘缓存。
	CacheDir string `yaml:"cache_dir"`
	// Sources 是配置的情报源列表。
	Sources []SourceConfig `yaml:"sources"`
}

// 本包只声明传播路径上的类型，不提供默认值：内置源清单（URL、分类、置信度）与
// 各时段默认值只由 config 包的 DefaultThreatFeedsConfig 定义，组合根从这里取一份
// 配置折算成 Config 后交给 NewFeedManager。此处再抄一份默认值会让改配置的人漏改
// 另一份，两处不一致时线上行为取决于哪一份先被读到。

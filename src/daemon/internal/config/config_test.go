package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// findUp 从测试文件所在目录逐级向上查找相对路径，避免硬编码绝对路径。
func findUp(t *testing.T, rel string) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller 失败")
	}
	dir := filepath.Dir(thisFile)
	for {
		cand := filepath.Join(dir, rel)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("向上查找未找到 %s", rel)
		}
		dir = parent
	}
}

func readFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(findUp(t, rel))
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", rel, err)
	}
	return string(raw)
}

func TestDefaultConfigValues(t *testing.T) {
	c := Default()
	checks := []struct {
		name string
		got  any
		want any
	}{
		{"DefaultMaxRetries", c.DefaultMaxRetries, uint32(3)},
		{"DefaultFindTime", c.DefaultFindTime, uint32(600)},
		{"DefaultBanTime", c.DefaultBanTime, int32(600)},
		{"Interval", c.Interval, uint32(1)},
		{"MetricsPort", c.MetricsPort, uint16(9119)},
		{"MetricsBindAddress", c.MetricsBindAddress, "127.0.0.1"},
		{"LogLevel", c.LogLevel, uint8(LogLevelInfo)},
		{"LogDestination", c.LogDestination, uint8(LogDestinationBoth)},
		{"LogFormat", c.LogFormat, uint8(LogFormatJSON)},
		{"LogMaxSizeMB", c.LogMaxSizeMB, uint32(10)},
		{"LogMaxFiles", c.LogMaxFiles, uint32(10)},
		{"StrictMode", c.StrictMode, true},
		{"Ddos.Enabled", c.Ddos.Enabled, true},
		{"Ddos.MaxSynPerSecond", c.Ddos.MaxSynPerSecond, uint32(2000)},
		{"Ddos.ProtectOpenPorts", c.Ddos.ProtectOpenPorts, true},
		{"Webui.SSEPushInterval", c.Webui.SSEPushInterval, uint32(1)},
		{"Webui.RateWarningPPS", c.Webui.RateWarningPPS, uint64(50000)},
		{"Capacity.MaxBanEntries", c.Capacity.MaxBanEntries, uint32(65535)},
	}
	for _, ck := range checks {
		if ck.got != ck.want {
			t.Errorf("%s = %v，期望 %v", ck.name, ck.got, ck.want)
		}
	}
	if len(c.Jails) != 0 {
		t.Errorf("默认配置不应有 jail，实际 %d 个", len(c.Jails))
	}
	if c.ServerCoordsSet {
		t.Error("默认配置不应设置本机坐标")
	}
}

func TestParseDefaultYaml(t *testing.T) {
	cfg := Default()
	if err := ParseConfig(readFile(t, filepath.Join("config", "default.yaml")), &cfg); err != nil {
		t.Fatalf("解析 default.yaml 失败: %v", err)
	}

	if cfg.DefaultMaxRetries != 3 || cfg.DefaultFindTime != 600 || cfg.DefaultBanTime != 900 {
		t.Errorf("defaults 未生效: %+v", cfg)
	}
	if cfg.Interval != 1 || cfg.MetricsPort != 9119 || cfg.MetricsBindAddress != "0.0.0.0" {
		t.Errorf("defaults 网络项未生效: %+v", cfg)
	}
	// 出厂配置必须**带着**凭据：`metrics_bind_address` 是 0.0.0.0，而契约里两项都空即
	// 「未配置认证并放行」，那等于把面板开给整个局域网。断言只问「有没有配」，不比对
	// 具体值——把部署用的凭据写进源码既多余（值本身就在那份 YAML 里），又会让每次改密
	// 都要跟着改测试。
	if cfg.MetricsUsername == "" || cfg.MetricsPassword == "" {
		t.Errorf("default.yaml 绑定 0.0.0.0 却缺凭据（username 空=%v password 空=%v）：契约按「两项都空」放行整个面板",
			cfg.MetricsUsername == "", cfg.MetricsPassword == "")
	}
	if cfg.LogFile != "/var/log/firewall.log" || cfg.LogLevel != LogLevelInfo {
		t.Errorf("日志项未生效: %q/%d", cfg.LogFile, cfg.LogLevel)
	}
	if cfg.Ddos.GlobalConnRate != 100000 || cfg.Ddos.MaxRateEntries != 65536 {
		t.Errorf("ddos 未生效: %+v", cfg.Ddos)
	}

	sshd := cfg.FindJail("sshd")
	if sshd == nil {
		t.Fatal("未解析出 sshd jail")
	}
	if !sshd.Enabled {
		t.Error("sshd 应启用")
	}
	if len(sshd.LogFiles) != 2 || sshd.LogFiles[0] != "/var/log/auth.log" {
		t.Errorf("sshd log_files 不符: %v", sshd.LogFiles)
	}
	if sshd.MaxRetries != 2 || sshd.FindTime != 600 || sshd.BanTime != -1 {
		t.Errorf("sshd 数值不符: retries=%d findtime=%d bantime=%d", sshd.MaxRetries, sshd.FindTime, sshd.BanTime)
	}
	if !sshd.MaxRetriesSet || !sshd.FindTimeSet || !sshd.BanTimeSet {
		t.Error("sshd 的显式赋值标记应为 true")
	}
	if len(sshd.Regexes) != 3 {
		t.Fatalf("sshd 正则数 %d，期望 3", len(sshd.Regexes))
	}
	// 排序后顺序确定：connection_closed / failed_password / invalid_user
	if sshd.Regexes[0].Name != "connection_closed" || sshd.Regexes[2].Name != "invalid_user" {
		t.Errorf("正则顺序不确定: %v", sshd.Regexes)
	}
	for _, r := range sshd.Regexes {
		if !strings.Contains(r.Pattern, "([0-9]{1,3}") {
			t.Errorf("正则 %s 的捕获组丢失: %s", r.Name, r.Pattern)
		}
	}
}

func TestStrictModeRejectsUnknownField(t *testing.T) {
	cfg := Default()
	if err := ParseConfig("defaults:\n  max_retries: 3\nunknown_section: 1\n", &cfg); err == nil {
		t.Fatal("顶层未知字段应被拒绝")
	}
	cfg2 := Default()
	if err := ParseConfig("defaults:\n  unknown_key: 3\n", &cfg2); err == nil {
		t.Fatal("defaults 内未知字段应被拒绝")
	}
	cfg3 := Default()
	if err := ParseConfig("jails:\n  sshd:\n    log_files: [/var/log/auth.log]\n    unknown: 1\n", &cfg3); err == nil {
		t.Fatal("jail 内未知字段应被拒绝")
	}
}

func TestJailMergeLastWins(t *testing.T) {
	// 同一份 YAML 里同名 key 由解析器决定后到优先；这里验证合并只覆盖显式字段。
	cfg := Default()
	yml := `
defaults:
  findtime: 1200
jails:
  sshd:
    log_files: [/var/log/auth.log]
    max_retries: 5
`
	if err := ParseConfig(yml, &cfg); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	j := cfg.FindJail("sshd")
	if j == nil {
		t.Fatal("未解析出 sshd")
	}
	if j.MaxRetries != 5 {
		t.Errorf("max_retries 应为 5，实际 %d", j.MaxRetries)
	}
	// findtime 未显式给出：走 smart default 600（而非 defaults 段的 1200）。
	if j.FindTime != 600 {
		t.Errorf("未显式 findtime 应为 smart default 600，实际 %d", j.FindTime)
	}
	if j.BanTime != 3600 {
		t.Errorf("未显式 ban_time 应为 smart default 3600，实际 %d", j.BanTime)
	}
}

func TestJailLimits(t *testing.T) {
	cfg := Default()
	var b strings.Builder
	b.WriteString("jails:\n  sshd:\n    log_files: [/a]\n    regexes:\n")
	for i := 0; i < MaxRegexPatterns+1; i++ {
		b.WriteString("      r")
		b.WriteString(string(rune('a' + i)))
		b.WriteString(":\n        pattern: \"x\"\n")
	}
	if err := ParseConfig(b.String(), &cfg); err == nil {
		t.Fatalf("正则数超过 %d 应被拒绝", MaxRegexPatterns)
	}
}

func TestCoordPairingAndRange(t *testing.T) {
	cases := []struct {
		name    string
		yml     string
		wantErr bool
	}{
		{"成对数值", "server_latitude: 39.9\nserver_longitude: 116.4\n", false},
		{"成对字符串", "server_latitude: \"39.9\"\nserver_longitude: \"116.4\"\n", false},
		{"都空串", "server_latitude: \"\"\nserver_longitude: \"\"\n", false},
		{"只给纬度", "server_latitude: 39.9\n", true},
		{"只给经度", "server_longitude: 116.4\n", true},
		{"纬度越界", "server_latitude: 91\nserver_longitude: 0\n", true},
		{"经度越界", "server_latitude: 0\nserver_longitude: 181\n", true},
		{"非数值", "server_latitude: \"abc\"\nserver_longitude: 0\n", true},
		// NaN 与任何数比较均为 false，能绕过 `lat < -90 || lat > 90`：
		// parseCoord 走 !!str 分支时 strconv.ParseFloat 接受 "NaN"。
		{"纬度 NaN", "server_latitude: \"NaN\"\nserver_longitude: 0\n", true},
		{"经度 NaN", "server_latitude: 0\nserver_longitude: \"NaN\"\n", true},
		{"纬度 +Inf", "server_latitude: \"+Inf\"\nserver_longitude: 0\n", true},
	}
	for _, tc := range cases {
		cfg := Default()
		err := ParseConfig(tc.yml, &cfg)
		if tc.wantErr && err == nil {
			t.Errorf("%s：应报错但通过了", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s：不应报错，实际 %v", tc.name, err)
		}
	}
}

func TestProbeURLNormalization(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"   ", "", false},
		{"https://api.ip.sb/geoip", "https://api.ip.sb/geoip", false},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", false},
		{"http://host/a/b", "http://host/a/b", false},
		{"http://host?x=1", "http://host?x=1", false},
		{"http://host/../etc", "http://host/../etc", false},
		{"api.ip.sb/geoip", "", true},
		{"ftp://host", "", true},
		{"http://host with space", "", true},
		{"https://", "", true},
		{"https://" + strings.Repeat("a", MaxProbeURLLen), "", true},
	}
	for _, tc := range cases {
		got, err := normalizeProbeURL(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q 应报错", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q 不应报错: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%q 归一化为 %q，期望 %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateAndNormalizePath(t *testing.T) {
	bad := []string{
		"/var/log/../../etc/shadow",
		"/var/log/%2e%2e/etc/shadow",
		"/var/log/secure;rm -rf /",
		"/var/log/$(whoami)",
		"/var/log/`id`",
		"/var/log/a|b",
		"/var/log/a&b",
	}
	for _, p := range bad {
		if err := ValidateAndNormalizePath(p); err == nil {
			t.Errorf("%q 应被拒绝", p)
		}
	}
	tooLong := "/var/log/" + strings.Repeat("a", MaxPathLen)
	if err := ValidateAndNormalizePath(tooLong); err == nil {
		t.Error("超长路径应被拒绝")
	}
	good := []string{"/var/log/auth.log", "relative/auth.log", "/var/log/secure-2026"}
	for _, p := range good {
		if err := ValidateAndNormalizePath(p); err != nil {
			t.Errorf("%q 不应被拒绝: %v", p, err)
		}
	}
}

func TestNewJailDefaults(t *testing.T) {
	j := NewJail("sshd")
	if !j.Enabled || j.Name != "sshd" {
		t.Fatalf("NewJail 基础字段不符: %+v", j)
	}
	if j.Cluster.Enabled || j.Cluster.PrefixV4 != 24 || j.Cluster.PrefixV6 != 48 {
		t.Errorf("NewJail 集群默认不符: %+v", j.Cluster)
	}
	if j.Cluster.PrefixFor(10) != 48 || j.Cluster.PrefixFor(2) != 24 {
		t.Error("PrefixFor 未按地址族选择")
	}
}

// ListenAddress 曾是写死的 127.0.0.1:9119，defaults.metrics_port 与
// metrics_bind_address 因此没有消费者：集成测试自起 daemon 时取空闲端口写进配置，
// daemon 却仍只听 9119，于是「端口未在 8s 内就绪」。这里钉住合成规则本身。
func TestListenAddressFollowsMetricsKnobs(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"默认", "", "127.0.0.1:9119"},
		{"只改端口", "defaults:\n  metrics_port: 49729\n", "127.0.0.1:49729"},
		{"端口与绑定", "defaults:\n  metrics_port: 49729\n  metrics_bind_address: \"0.0.0.0\"\n", "0.0.0.0:49729"},
		{"绑定值为空退回回环", "defaults:\n  metrics_bind_address: \"\"\n", "127.0.0.1:9119"},
		{"端口 0 表示关闭", "defaults:\n  metrics_port: 0\n", ""},
	}
	for _, c := range cases {
		cfg := Default()
		if c.yaml != "" {
			if err := ParseConfig(c.yaml, &cfg); err != nil {
				t.Fatalf("%s: 解析失败: %v", c.name, err)
			}
		}
		if got := cfg.ListenAddress(); got != c.want {
			t.Errorf("%s: ListenAddress() = %q，期望 %q", c.name, got, c.want)
		}
	}
}

// IPv6 绑定地址必须带方括号，否则 net.SplitHostPort 在监听侧就报错。
func TestListenAddressBracketsIPv6(t *testing.T) {
	cfg := Default()
	if err := ParseConfig("defaults:\n  metrics_bind_address: \"::\"\n", &cfg); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if got := cfg.ListenAddress(); got != "[::]:9119" {
		t.Errorf("IPv6 绑定合成结果 = %q，期望 \"[::]:9119\"", got)
	}
}

// TestMetricsCredentialsParseFromYaml 用夹具值盯住「这两项真的读得进配置」。
//
// 之前这件事是靠比对出厂 `config/default.yaml` 里的真实凭据来断言的——那份文件是部署用的，
// 值不该复制进源码，也不该在测试失败时被 `%q` 打到输出里（CI 日志会原样收下）。
// 读取语义本身仍在：两项都空即「未配置认证」，只填一项由认证中间件判为非法并一律拒绝，
// 配置层不做任何回落。
func TestMetricsCredentialsParseFromYaml(t *testing.T) {
	cases := []struct {
		name     string
		yaml     string
		wantUser string
		wantPass string
	}{
		{"两项都写", "defaults:\n  metrics_username: fixture-user\n  metrics_password: fixture-pass\n", "fixture-user", "fixture-pass"},
		{"两项留空", "defaults:\n  metrics_username: \"\"\n  metrics_password: \"\"\n", "", ""},
		{"只写用户名", "defaults:\n  metrics_username: fixture-user\n", "fixture-user", ""},
		{"没写这两项保持出厂空值", "", "", ""},
	}
	for _, c := range cases {
		cfg := Default()
		if c.yaml != "" {
			if err := ParseConfig(c.yaml, &cfg); err != nil {
				t.Fatalf("%s: 解析失败: %v", c.name, err)
			}
		}
		if cfg.MetricsUsername != c.wantUser || cfg.MetricsPassword != c.wantPass {
			t.Errorf("%s: 用户名/口令读取不符（用户名相符=%v 口令相符=%v）",
				c.name, cfg.MetricsUsername == c.wantUser, cfg.MetricsPassword == c.wantPass)
		}
	}
}

// 历史库的两个键此前只能待在 Config 结构里：YAML 没有对应键，persist 就永远不建，
// 面板的分析面（复发、分级成效、时长直方图、三类推荐）在真实部署里一律 503。
// 用例钉住「写得进、并且默认是关」这两条——默认不开库是有意的：不配路径就不该在
// /var/lib 下凭空造一个文件。
func TestHistoryDatabaseIsConfigurable(t *testing.T) {
	if got := Default().HistoryDBPath; got != "" {
		t.Errorf("默认不应开历史库，实际 HistoryDBPath = %q", got)
	}

	cfg := Default()
	if err := ParseConfig("defaults:\n  history_db_path: /var/lib/firewall/history.db\n  history_retention_days: 30\n", &cfg); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.HistoryDBPath != "/var/lib/firewall/history.db" {
		t.Errorf("history_db_path 未落到配置: %q", cfg.HistoryDBPath)
	}
	if cfg.HistoryRetentionDays != 30 {
		t.Errorf("history_retention_days = %d，期望 30", cfg.HistoryRetentionDays)
	}

	// 显式写空串必须能关掉它：只判断「键存在与否」的话，一份想关库的配置会被忽略。
	cfg = Default()
	cfg.HistoryDBPath = "/tmp/pre-set.db"
	if err := ParseConfig("defaults:\n  history_db_path: \"\"\n", &cfg); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.HistoryDBPath != "" {
		t.Errorf("显式空串应关库，实际 %q", cfg.HistoryDBPath)
	}
}

// IPv4-mapped 地址（`::ffff:a.b.c.d`）就是一个 IPv4 地址：按字面判成 IPv6 会让集群
// 聚合取到 /48 前缀，把不同 /24 的映射地址并进同一个 `::/48` 键。
func TestFamilyOfUnmapsIPv4Mapped(t *testing.T) {
	cases := map[string]uint8{
		"1.2.3.4":        2,
		"::ffff:1.2.3.4": 2,
		"2001:db8::1":    10,
		"::1":            10,
	}
	for text, want := range cases {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			t.Fatalf("测试地址 %q 非法: %v", text, err)
		}
		if got := FamilyOf(addr); got != want {
			t.Errorf("FamilyOf(%q)=%d, want %d", text, got, want)
		}
	}
}

// TestGetJailStatsReturnsSnapshot 核对 GetJailStats 返回的是值拷贝。
//
// 返回内部指针时，调用方在锁外读字段会与 UpdateJailStats 的写锁内 += 竞争（-race 可
// 复现，32 位 uint64 还能撕裂）。改副本不得影响缓存，并发读也不得与写竞争。
func TestGetJailStatsReturnsSnapshot(t *testing.T) {
	const name = "__jail_stats_snapshot_test__"
	UpdateJailStats(name, 1, 2, 3, 4, 5)

	stats, ok := GetJailStats(name)
	if !ok {
		t.Fatal("刚写入的 jail 计数器读不到")
	}
	if stats.LinesParsed != 1 || stats.RegexMatches != 2 || stats.IPsExtracted != 3 ||
		stats.FailedAttempts != 4 || stats.BansTriggered != 5 {
		t.Fatalf("计数器 = %+v，期望各为写入值", stats)
	}

	stats.LinesParsed = 999
	if again, _ := GetJailStats(name); again.LinesParsed != 1 {
		t.Errorf("改返回值影响了缓存：lines_parsed = %d，期望 1", again.LinesParsed)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			UpdateJailStats(name, 1, 1, 1, 1, 1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			s, _ := GetJailStats(name)
			_ = s.BansTriggered
		}
	}()
	wg.Wait()
}

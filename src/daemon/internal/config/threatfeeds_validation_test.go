package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestApplyThreatFeedsCacheDir 核对 cache_dir 的三个语义：缺省保留默认目录、
// 显式路径覆盖默认、空串关闭磁盘缓存。空串必须能写进来，否则「关闭」无从配置。
func TestApplyThreatFeedsCacheDir(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "缺省保留默认目录",
			yaml: "threat_feeds:\n  cooldown_duration: 3600",
			want: DefaultThreatFeedsConfig().CacheDir,
		},
		{
			name: "显式路径覆盖默认",
			yaml: "threat_feeds:\n  cache_dir: /srv/fw-cache",
			want: "/srv/fw-cache",
		},
		{
			name: "空串关闭磁盘缓存",
			yaml: `threat_feeds:
  cache_dir: ""`,
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			if err := ParseConfig(tt.yaml, &cfg); err != nil {
				t.Fatalf("配置被拒绝: %v", err)
			}
			if cfg.ThreatFeeds.CacheDir != tt.want {
				t.Fatalf("CacheDir = %q，期望 %q", cfg.ThreatFeeds.CacheDir, tt.want)
			}
		})
	}
}

// TestShippedDefaultConfigParses 校验随仓库分发的 config/default.yaml 能被同一套
// 解析器严格加载：随包配置里出现解析器不认的键或越界值时，装上去就起不来。
func TestShippedDefaultConfigParses(t *testing.T) {
	// 包目录相对仓库根固定四层下；filepath.Join 会把相对段拾成绝对路径，
	// 直接传 "../../.." 会被解析器的路径遍历检查拒掉。
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("取当前目录失败: %v", err)
	}
	path := filepath.Join(wd, "../../../../config/default.yaml")
	cfg := Default()
	if err := ParseConfigFile(path, &cfg, true); err != nil {
		t.Fatalf("仓库默认配置无法加载: %v", err)
	}
	if cfg.ThreatFeeds.CacheDir == "" {
		t.Fatal("默认配置应启用情报源磁盘缓存")
	}
}

func TestApplyThreatFeedsValidation(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "cooldown_duration 毫秒误填被拒绝",
			yaml: `threat_feeds:
  cooldown_duration: 3600000`,
			wantErr: "threat_feeds.cooldown_duration",
		},
		{
			name: "cooldown_duration 为零保留默认语义",
			yaml: `threat_feeds:
  cooldown_duration: 0`,
		},
		{
			name: "confidence 超过 1 被拒绝",
			yaml: `threat_feeds:
  sources:
    - name: ipsum
      url: https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
      confidence: 2.0`,
			wantErr: "confidence",
		},
		{
			name: "confidence 为负被拒绝",
			yaml: `threat_feeds:
  sources:
    - name: ipsum
      url: https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
      confidence: -0.1`,
			wantErr: "confidence",
		},
		{
			name: "preload 下发速率越界被拒绝",
			yaml: `threat_feeds:
  preload:
    rate_per_sec: 200001`,
			wantErr: "threat_feeds.preload.rate_per_sec",
		},
		{
			name: "preload 条目上限为零被拒绝",
			yaml: `threat_feeds:
  preload:
    max_entries: 0`,
			wantErr: "threat_feeds.preload.max_entries",
		},
		{
			name: "preload 置信度越界被拒绝",
			yaml: `threat_feeds:
  preload:
    min_confidence: 1.5`,
			wantErr: "threat_feeds.preload.min_confidence",
		},
		{
			// NaN 与任何数比较都为 false，`<= 0 || > 1` 拦不住它。
			name: "preload 置信度 NaN 被拒绝",
			yaml: `threat_feeds:
  preload:
    min_confidence: .nan`,
			wantErr: "threat_feeds.preload.min_confidence",
		},
		{
			name: "preload 合法取值被接受",
			yaml: `threat_feeds:
  preload:
    enabled: true
    max_entries: 5000
    min_confidence: 0.85
    rate_per_sec: 50
    duration_secs: 0
    sources: [ipsum, firehol_level1]`,
		},
		{
			name: "合法取值被接受",
			yaml: `threat_feeds:
  cooldown_duration: 3600
  sources:
    - name: ipsum
      url: https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
      confidence: 0.8`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			err := ParseConfig(tt.yaml, &cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("合法配置被拒绝: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("期望包含 %q 的错误，实际通过", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("错误 %q 不包含 %q", err, tt.wantErr)
			}
		})
	}
}

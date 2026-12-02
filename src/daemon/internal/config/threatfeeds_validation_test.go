package config

import (
	"strings"
	"testing"
)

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
    rate_per_sec: 5001`,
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

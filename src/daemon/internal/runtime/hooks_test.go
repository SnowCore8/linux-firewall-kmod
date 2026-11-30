package runtime

import (
	"io"
	"log/slog"
	"testing"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/persist"
)

// 清理周期每 5 分钟跑一次，保留天数必须来自配置，不能退回硬编码默认值。
func TestNewMaintenanceHooksUsesConfiguredRetention(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hooks, ok := NewMaintenanceHooks(&persist.DB{}, logger, 90).(*maintenanceHooks)
	if !ok {
		t.Fatalf("NewMaintenanceHooks 返回了意外类型 %T", hooks)
	}
	if hooks.retentionDays != 90 {
		t.Errorf("retentionDays = %d，期望 90", hooks.retentionDays)
	}
}

func TestNewMaintenanceHooksDefaultsRetention(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hooks, ok := NewMaintenanceHooks(&persist.DB{}, logger, 0).(*maintenanceHooks)
	if !ok {
		t.Fatalf("NewMaintenanceHooks 返回了意外类型 %T", hooks)
	}
	if hooks.retentionDays != 7 {
		t.Errorf("retentionDays = %d，期望默认 7", hooks.retentionDays)
	}
}

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// 单文件模式：就地改写目标 jail 的 enabled，其余段落与另一个 jail 不受影响。
func TestPersistJailEnabledFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "defaults:\n  max_retries: 3\n" +
		"jails:\n" +
		"  sshd:\n    log_files: [/var/log/auth.log]\n    enabled: true\n" +
		"  nginx:\n    log_files: [/var/log/nginx/access.log]\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PersistJailEnabled(path, "sshd", false); err != nil {
		t.Fatalf("PersistJailEnabled() 错误 = %v", err)
	}

	cfg := Default()
	if err := ParseConfigFile(path, &cfg, true); err != nil {
		t.Fatalf("写回后的文件无法加载: %v", err)
	}
	sshd := cfg.FindJail("sshd")
	if sshd == nil || sshd.Enabled {
		t.Fatalf("sshd.Enabled = %v，期望 false", sshd)
	}
	nginx := cfg.FindJail("nginx")
	if nginx == nil || !nginx.Enabled {
		t.Fatalf("nginx 不应被改写，Enabled = %v", nginx)
	}
}

// 目录模式：写 `_jail_enabled.yaml`，加载时最后合并；多次切换要累积而不是互相覆盖。
func TestPersistJailEnabledDirMode(t *testing.T) {
	dir := t.TempDir()
	base := "jails:\n" +
		"  sshd:\n    log_files: [/var/log/auth.log]\n    enabled: true\n" +
		"  nginx:\n    log_files: [/var/log/nginx/access.log]\n    enabled: true\n"
	if err := os.WriteFile(filepath.Join(dir, "01-base.yaml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PersistJailEnabled(dir, "sshd", false); err != nil {
		t.Fatalf("PersistJailEnabled(sshd) 错误 = %v", err)
	}
	if err := PersistJailEnabled(dir, "nginx", false); err != nil {
		t.Fatalf("PersistJailEnabled(nginx) 错误 = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, RuntimeJailStateFile)); err != nil {
		t.Fatalf("运行期覆盖文件未创建: %v", err)
	}

	cfg := Default()
	if err := LoadConfigDirectory(dir, &cfg, true); err != nil {
		t.Fatalf("目录加载失败: %v", err)
	}
	if j := cfg.FindJail("sshd"); j == nil || j.Enabled {
		t.Fatalf("sshd.Enabled = %v，期望 false", j)
	}
	if j := cfg.FindJail("nginx"); j == nil || j.Enabled {
		t.Fatalf("nginx.Enabled = %v，期望 false（第二次写入不应覆盖第一次）", j)
	}
}

// 目标文件没有该 jail 时必须报错：静默成功会让面板与磁盘再次分叉。
func TestPersistJailEnabledMissingJail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("jails:\n  sshd:\n    log_files: [/var/log/auth.log]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PersistJailEnabled(path, "missing", false); err == nil {
		t.Fatal("不存在的 jail 应返回错误")
	}
}

package threatfeeds

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// diskCache 保存每个源最近一次成功拉取的原文，供拉取失败时回退解析。
//
// 只存原文、不存解析结果：回退路径复用同一个 Parse，源格式升级后旧缓存不会
// 以过时的结构被读回；解析失败就等于没有缓存，不会把脏数据灌进名单。
//
// 目录为空（配置 cache_dir: ""）时关闭，newDiskCache 返回 nil，所有方法退化
// 为无操作。
type diskCache struct {
	dir string
}

// newDiskCache 创建磁盘缓存；dir 为空表示关闭。
func newDiskCache(dir string) *diskCache {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	return &diskCache{dir: dir}
}

// sourceFileName 把源名收敛成安全文件名：只保留字母、数字、下划线与短横线。
//
// 源名来自配置，可能含路径分隔符或 ".."；收敛后不可能逃出缓存目录（路径
// 穿越在这一层就被消除，而非依赖 filepath.Join 的清理）。
func sourceFileName(source string) string {
	var b strings.Builder
	for _, r := range source {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

func (c *diskCache) path(source string) string {
	return filepath.Join(c.dir, sourceFileName(source)+".txt")
}

// save 原子写入：先写临时文件再 rename，进程崩溃不会留下半份名单。
// 调用方在拉取成功且解析出条目后调用；失败只影响下次回退能力，不影响本轮刷新。
func (c *diskCache) save(source string, data []byte) error {
	if c == nil || len(data) == 0 {
		return nil
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return fmt.Errorf("创建缓存目录 %s 失败: %w", c.dir, err)
	}
	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("创建缓存临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功后返回 ENOENT，忽略
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("写入缓存失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("刷盘缓存失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭缓存临时文件失败: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("设置缓存权限失败: %w", err)
	}
	if err := os.Rename(tmpName, c.path(source)); err != nil {
		return fmt.Errorf("替换缓存文件失败: %w", err)
	}
	return nil
}

// load 读取上次成功保存的原文；缓存关闭时返回错误，调用方按「无缓存」处理。
func (c *diskCache) load(source string) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("磁盘缓存未启用")
	}
	data, err := os.ReadFile(c.path(source))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("缓存文件为空")
	}
	return data, nil
}

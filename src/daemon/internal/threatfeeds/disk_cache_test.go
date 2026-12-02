package threatfeeds

import (
	"os"
	"strings"
	"testing"
)

func TestDiskCacheSaveLoad(t *testing.T) {
	dir := t.TempDir()
	c := newDiskCache(dir)
	payload := []byte("1.2.3.4\n5.6.7.8\n")

	if err := c.save("ipsum", payload); err != nil {
		t.Fatalf("save() 错误 = %v", err)
	}
	got, err := c.load("ipsum")
	if err != nil {
		t.Fatalf("load() 错误 = %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("load() = %q, 期望 %q", got, payload)
	}
}

// TestDiskCacheSourceNameCannotEscape 核对源名里的路径分隔符与 .. 被收敛：
// 缓存文件必须留在缓存目录内，不能借源名写到目录之外。
func TestDiskCacheSourceNameCannotEscape(t *testing.T) {
	dir := t.TempDir()
	c := newDiskCache(dir)
	const hostile = "../../etc/passwd"

	if err := c.save(hostile, []byte("x")); err != nil {
		t.Fatalf("save() 错误 = %v", err)
	}
	got, err := c.load(hostile)
	if err != nil {
		t.Fatalf("load() 错误 = %v", err)
	}
	if string(got) != "x" {
		t.Fatalf("load() = %q, 期望 \"x\"", got)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() 错误 = %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("缓存目录内文件数 = %d，期望 1", len(entries))
	}
	if name := entries[0].Name(); strings.ContainsAny(name, `/\`) {
		t.Fatalf("缓存文件名仍含路径分隔符: %q", name)
	}
}

func TestDiskCacheDisabled(t *testing.T) {
	if c := newDiskCache("  "); c != nil {
		t.Fatalf("空目录应返回 nil，得到 %#v", c)
	}

	// nil 接收者：save 是安全无操作，load 报错（调用方按「无缓存」处理）。
	var c *diskCache
	if err := c.save("ipsum", []byte("x")); err != nil {
		t.Fatalf("nil save() 错误 = %v", err)
	}
	if _, err := c.load("ipsum"); err == nil {
		t.Fatal("nil load() 应返回错误")
	}
}

// TestDiskCacheLeavesNoTempFiles 核对原子写入不留下 .tmp-* 残留。
func TestDiskCacheLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	c := newDiskCache(dir)
	for i := 0; i < 3; i++ {
		if err := c.save("ipsum", []byte("x")); err != nil {
			t.Fatalf("save() 错误 = %v", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() 错误 = %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("残留临时文件: %s", e.Name())
		}
	}
}

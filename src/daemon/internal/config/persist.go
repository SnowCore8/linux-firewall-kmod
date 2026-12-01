package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// RuntimeJailStateFile 是目录模式下 jail 启停状态的自动管理文件名。
//
// `_` 前缀让 LoadConfigDirectory 把它排在最后合并，且 parseConfigFrom 以
// runtimeOverride 模式解析：文件里出现的未定义 jail 会被忽略，只应用 enabled。
const RuntimeJailStateFile = "_jail_enabled.yaml"

// PersistJailEnabled 把 jail 的启用状态写回配置源。
//
// 路径是目录时写 <dir>/_jail_enabled.yaml；是文件时在 jails.<name>.enabled 上
// 就地改写，保留其余段落与注释。写盘原子（同目录临时文件 + rename），失败时
// 调用方必须把错误回给用户——「面板显示已禁用、重启后又被启用」比拒绝写入更糟。
func PersistJailEnabled(path, name string, enabled bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("读取配置路径失败: %w", err)
	}
	if info.IsDir() {
		return persistJailEnabledDir(path, name, enabled)
	}
	return persistJailEnabledFile(path, name, enabled)
}

// jailEnabledState 是运行期覆盖文件的形状。
type jailEnabledState struct {
	Jails map[string]struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"jails"`
}

func persistJailEnabledDir(dir, name string, enabled bool) error {
	path := filepath.Join(dir, RuntimeJailStateFile)

	state := jailEnabledState{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("解析 %s 失败: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	if state.Jails == nil {
		state.Jails = make(map[string]struct {
			Enabled bool `yaml:"enabled"`
		})
	}
	entry := struct {
		Enabled bool `yaml:"enabled"`
	}{Enabled: enabled}
	state.Jails[name] = entry

	data, err := yaml.Marshal(state)
	if err != nil {
		return fmt.Errorf("序列化 jail 状态失败: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

func persistJailEnabledFile(path, name string, enabled bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取配置文件失败: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("解析配置文件失败: %w", err)
	}
	root := documentRoot(&doc)
	if root == nil {
		return fmt.Errorf("配置文件为空")
	}
	jails := mappingValue(root, "jails")
	if jails == nil || jails.Kind != yaml.MappingNode {
		return fmt.Errorf("配置文件没有 jails 段")
	}
	jail := mappingValue(jails, name)
	if jail == nil || jail.Kind != yaml.MappingNode {
		return fmt.Errorf("配置文件没有 jail %q", name)
	}
	value := "false"
	if enabled {
		value = "true"
	}
	if node := mappingValue(jail, "enabled"); node != nil {
		node.Kind = yaml.ScalarNode
		node.Tag = "!!bool"
		node.Value = value
	} else {
		jail.Content = append(jail.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enabled"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: value})
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("序列化配置文件失败: %w", err)
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	return writeFileAtomic(path, out, mode)
}

// documentRoot 取 YAML 文档节点的根映射。
func documentRoot(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode {
		if len(doc.Content) == 0 {
			return nil
		}
		return doc.Content[0]
	}
	return doc
}

// mappingValue 在映射节点里按 key 找 value；找不到返回 nil。
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// writeFileAtomic 用「同目录临时文件 + rename」替换文件，避免留下半份 YAML。
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

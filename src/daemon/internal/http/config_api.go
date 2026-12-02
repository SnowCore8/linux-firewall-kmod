package http

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/config"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/contract"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/httpcontract"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/jail"
	"gopkg.in/yaml.v3"
)

// KernelConfig 是配置的下发出口（生产实现是组合根里的 kernel 客户端包装）。
//
// 返回的是内核在 ConfigAck 里给的**拒绝位图**，而不是「整体成功/失败」：SET_CONFIG 是逐位
// 采纳的（fw_nl_apply_config 一位一判，rejected 只累计没收下那位），全批失败与只有一条速率
// 被拒是两个不同的运维动作——前者要查链路，后者要改配置里的取值。
//
// 与 KernelBan / KernelWhitelist 同为可空：为空时配置只落盘，与「内核客户端未装配」同一个
// 口径（这条路由的 50003 留给「装配了但发不出去」，不留给「本来就没装」）。
type KernelConfig interface {
	ApplyConfig(change *contract.SetConfig) (rejected contract.ConfigFlags, err error)
}

// GetConfig 返回当前 Web UI 配置的 JSON 快照（契约载荷 WebuiConfigResponse）。
//
// 只投影 config.Webui 那一段，**不是**整份 config.Config：整份配置含 MetricsPassword 等
// 凭据，读路径不该把凭据发出去，线上面也不该随内部结构漂移。返回的是按值取出的新 struct，
// getCurrentConfig 给的那份活配置一个字节也不会被改（旧写法在活配置的副本上清零密码，靠
// 「记得清零」来保密；现在是取值范围本身就不含凭据）。
func (h *APIHandlers) GetConfig(w http.ResponseWriter, r *http.Request) {
	if h.getCurrentConfig == nil {
		WriteServiceUnavailable(w, "config not available")
		return
	}
	cfg := h.getCurrentConfig()
	if cfg == nil {
		WriteServiceUnavailable(w, "config not available")
		return
	}
	WriteSuccess(w, h.webuiConfigSnapshot(cfg))
}

// UpdateConfig 接收 Web UI 配置的**局部更新**（PUT /api/v2/config）。
//
// 流程：认证（注册面已保证）→ 解出 UpdateConfigRequest → 逐字段覆盖到当前 webui 段
// （未提交的字段保持现值）→ 校验取值 → 把 webui 段并回配置文件 → 按加载口径复核 →
// 下发内核 → 回更新后的 WebuiConfigResponse。
//
// # 为什么是局部更新而不是整文件替换
//
// 请求体是契约的 UpdateConfigRequest：19 个 Option 字段，语义是「只提交要改的字段」。因此
// body 里不携带 defaults / jails / ddos 这些段落——那些段落属于运维的文件，不是这条路由的
// 输入。写盘时只把 webui 段并回去（其余段落原样保留），所以一次 PUT 不可能顶掉一份 jails。
//
// # clear_logs_at 是 webui 段的一部分（照常落盘）
//
// 它随其余 18 个字段一起并回配置文件：webui 段里有 `clear_logs_at` 这一项（config 的
// yamlWebui 有此键），因此热重载与重启都会保留——这正是前端 Settings/Logs 页承诺的
// 「持久化该过滤起点」「重启后保留」。空串表示「取消过滤」，与非空时间戳一样照常写入。
//
// # 为什么校验要在写盘之前
//
// 写下去的 webui 段会成为下一次重载的一部分。不校验就写，坏内容会顶掉一份能用的阈值，而接口
// 照样回 200——重载器拒绝它、守护进程继续按旧值跑，面板显示的却是文件里的新值。越界取值与
// 合并/写入失败都归 40004：「这次更新没生效」，运维改完再试，而不是当服务端 bug 报警。
//
// # 内核下发
//
// 三个检测开关随 webui 段落盘，但内核投影读的是 ddos 段；patchWebuiYAML 会把
// 同一组值同步写进 ddos 段，persistWebui 也会同步内存里的 cfg.Ddos。因此这条
// 路由改动的开关会通过 KernelConfigChange 到达内核，不存在「面板显示改了、
// 内核没变」的静默漂移。
//
// 契约给这条路由编了 50003，通道发不出去时按「依赖未就绪」回，与 GET /config
// 的 50003 同一口径。
//
// # 业务码映射
//
// 契约给这条路由编了 40004 / 40007 / 40008 / 50003：请求体本身的问题 40007/40008（decodeJSON
// 负责），取值与落盘问题 40004，内核通道发不出去 50003。
func (h *APIHandlers) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	cfg := h.currentConfig()
	if cfg == nil {
		WriteServiceUnavailable(w, "配置不可用")
		return
	}

	var req UpdateConfigRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// 只判断「有没有字段要落盘」：底值用零值，不读共享的 cfg.Webui——并发的另一个 PUT
	// 可能正在锁内改写它，锁外读就是数据竞争。
	//
	// 功能开关不属于 webui 段，但 patchWebuiYAML 会把它们写进各自的配置段；漏算它们会让
	// 「只改风险引擎开关」的请求命中下面的空 body 短路：回 200，文件与内存都没变。
	_, fileBacked := applyWebuiUpdate(config.WebuiConfig{}, &req)
	if !fileBacked && !hasFeatureToggle(&req) {
		// 空 body（什么都没提交）既不改文件也不下发，只回当前快照。
		WriteSuccess(w, h.webuiConfigSnapshot(cfg))
		return
	}
	// 合并与校验都必须在 configFileMu 内按**当时的** cfg.Webui 重算：两个并发 PUT 各自
	// 用请求开始时的旧值做局部更新，后写的那个会把先写的字段覆盖回旧值（锁只保护文件
	// 读写、保护不了锁外算出的 updated）。
	if !h.persistWebui(w, cfg, &req) {
		return
	}

	WriteSuccess(w, h.webuiConfigSnapshot(cfg))
}

// webuiConfigSnapshot 在读锁内把配置投影成 Web UI 载荷。
//
// 必须整段持锁投影，而不是「拷一份 *cfg 再解锁」：cfg.Jails 是 slice，值拷贝只复制
// slice 头，元素仍与 persistWebui 在写锁内改的 Cluster 开关共享内存；解锁后再读
// cfgCopy.Jails[0] 就是一次数据竞争。webuiConfigResponse 只做字段读取，锁窗口可忽略。
func (h *APIHandlers) webuiConfigSnapshot(cfg *config.Config) WebuiConfigResponse {
	config.RLockConfig()
	defer config.RUnlockConfig()
	return webuiConfigResponse(cfg)
}

// snapshotConfig 在读锁内取一份完整配置的值拷贝。
//
// 调用方要的是「此刻的取值」，而不是一个指向共享实例的指针：解锁之后配置还可能
// 被 SIGHUP 重载或另一个 PUT 改写。注意值拷贝只复制 Jails 等 slice 的头部，
// 要读元素里的字段（如 webuiConfigResponse 的 Cluster 开关）必须走
// webuiConfigSnapshot，让读取落在读锁内。
func (h *APIHandlers) snapshotConfig(cfg *config.Config) *config.Config {
	config.RLockConfig()
	defer config.RUnlockConfig()
	cfgCopy := *cfg
	return &cfgCopy
}

// persistWebui 把新的 webui 段写回配置源、按加载口径复核并下发内核，返回是否成功。
//
// 失败时自行写出响应（40004 取值/落盘、50003 内核通道）并回 false；调用方据此停止。
//
// 配置源有两种形态，写回方式不同但语义一致——「写下去的就是下一次重载会加载的」：
//   - 单文件：把 webui 段并回该文件，其余段落原样保留；
//   - 目录：写 <dir>/_webui.yaml，即 `_` 前缀的运行期覆盖文件（加载时最后合并）。
//     运维的预置文件一个字节都不动，面板只维护自己那份覆盖文件。
//
// 两种形态都先复核再落盘：复核用的是**重载器会加载出来的那一份**（目录形态下把待写入
// 的覆盖内容按最后合并的顺序代入），因此校验通过就意味着写下去的文件下一次重载能起来。
//
// 内存对齐的时点：**文件写成功之后、下发内核之前**就把 cfg.Webui 置成新值。这样内核下发
// 失败（回 50003，属「文件对了、通道没通」）时内存已跟文件一致，GET /config 不会在下次热重载
// 前一直回旧值；而读文件/合并/复核/写文件任一失败时都还没动内存、文件也没改，两者仍然一致。
func (h *APIHandlers) persistWebui(w http.ResponseWriter, cfg *config.Config, req *UpdateConfigRequest) bool {
	if h.getConfigPath == nil || h.getConfigPath() == "" {
		WriteServiceUnavailable(w, "配置文件路径不可用")
		return false
	}
	path := h.getConfigPath()

	// 持锁保护读-改-写序列，防止并发请求互相覆盖
	h.configFileMu.Lock()
	defer h.configFileMu.Unlock()

	// 部署形态检查必须在锁内：检查与加锁之间配置路径可能被热重载改变，
	// 锁外检查会导致误判或写入错误路径。
	info, statErr := os.Stat(path)
	if statErr != nil {
		// 配置源在加载后被删掉：契约没有为「路径消失」编更具体的码，归 40004。
		h.server.logger.Error("读取配置路径失败", "path", path, "error", statErr)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：读取配置路径失败")
		return false
	}

	// 局部更新以锁内的现值为底：锁外的旧值在并发请求下会丢掉另一个请求刚写的字段。
	// 读锁只包住这一次拷贝；后续的读文件/合并/校验/写盘都在配置锁之外，不与热重载的
	// 整份替换互斥，靠 configFileMu 串行化「合并 + 校验 + 写盘」这一段。
	cfgCopy := h.snapshotConfig(cfg)
	updated, _ := applyWebuiUpdate(cfgCopy.Webui, req)
	if err := validateWebui(updated); err != nil {
		WriteCode(w, httpcontract.Code40004, "更新配置失败："+err.Error())
		return false
	}

	var (
		probe  config.Config
		ok     bool
		target string
	)
	if info.IsDir() {
		probe, target, ok = h.writeWebuiOverride(w, path, cfgCopy.StrictMode, updated, req, cfgCopy.Jails)
	} else {
		probe, target, ok = h.writeWebuiSection(w, path, cfgCopy.StrictMode, updated, req)
	}
	if !ok {
		// 具体失败响应已由写入函数报出（40004）；文件与内存都没被改。
		return false
	}

	// 文件已落新值，内存立即对齐（见函数注释）：此后内核下发成败都不再改变 GET /config 的答案。
	// 写的是共享实例上的一段，必须在写锁内；内核 netlink 下发在锁外，不让它挡住读方。
	config.LockConfig()
	cfg.Webui = updated
	syncDdosToggles(cfg, updated)
	syncDdosRates(cfg, updated)
	syncCapacity(cfg, updated)
	// 功能开关直接更新内存（这些字段不属于 webui 段，但有各自的配置段）
	syncFeatureToggles(cfg, req)
	config.UnlockConfig()

	if h.kernelConfig != nil {
		change := probe.KernelConfigChange()
		rejected, err := h.kernelConfig.ApplyConfig(&change)
		if err != nil {
			// 文件已经写对，是通道的问题：回 50003 而不是 40004，别让运维去改一份其实没错的
			// 配置。重载器随后还会重试，这里不把它算成已生效。
			h.server.logger.Error("配置已落盘但下发内核失败", "path", target, "error", err)
			WriteCode(w, httpcontract.Code50003,
				"配置已写入，但下发内核失败：内核保持原有取值，重载时会再次尝试")
			return false
		}
		if names := rejected.Names(); len(names) > 0 {
			// 载荷里没有承载内核结论的字段，拒绝位只记日志（见函数注释）。
			h.server.logger.Warn("配置下发内核：部分位未被采纳", "rejected", strings.Join(names, ","))
		}
	}
	return true
}

// writeWebuiSection 是单文件形态的写回：把 webui 段并回该文件、复核、原子落盘。
//
// 返回的 probe 是「这份内容被加载器解出来的配置」，用于投影 SET_CONFIG——它必须与重载器
// 最终拿到的那一份同值，不能用活配置顶替（活配置还带着文件里没有的运行期状态）。
func (h *APIHandlers) writeWebuiSection(w http.ResponseWriter, path string, strict bool,
	updated config.WebuiConfig, req *UpdateConfigRequest) (config.Config, string, bool) {
	content, err := os.ReadFile(path)
	if err != nil {
		h.server.logger.Error("读取配置文件失败", "path", path, "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：读取配置文件失败")
		return config.Config{}, "", false
	}

	merged, err := patchWebuiYAML(string(content), updated, req)
	if err != nil {
		h.server.logger.Error("合并 webui 段失败", "path", path, "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：合并配置段失败")
		return config.Config{}, "", false
	}

	probe, warnings, err := loadConfigContent(merged, strict)
	if err != nil {
		h.server.logger.Warn("配置内容未通过加载校验，拒绝写入", "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：配置内容校验未通过，配置文件保持原样")
		return config.Config{}, "", false
	}
	// 正则编译告警不拒绝写入（与启动/重载同口径），只逐条记下来。
	for _, warning := range warnings {
		h.server.logger.Warn("配置正则未能编译，该 jail 退化为其关键字回退", "detail", warning)
	}

	if err := writeFileAtomic(path, []byte(merged)); err != nil {
		h.server.logger.Error("写入配置文件失败", "path", path, "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：写入配置文件失败")
		return config.Config{}, "", false
	}
	h.server.logger.Info("配置文件 webui 段已通过 API 更新", "path", path)
	return probe, path, true
}

// writeWebuiOverride 是目录形态的写回：生成 `_webui.yaml`、按目录加载口径复核、原子落盘。
//
// 只写面板负责的段（webui / ddos / capacity / 三个功能开关 / 各 jail 的 cluster），不复制
// 预置文件里的 jails、凭据与正则：这是运行期覆盖文件，不是配置副本。
func (h *APIHandlers) writeWebuiOverride(w http.ResponseWriter, dir string, strict bool,
	updated config.WebuiConfig, req *UpdateConfigRequest, jails []config.Jail) (config.Config, string, bool) {
	override, err := buildWebuiOverride(updated, req, jails)
	if err != nil {
		h.server.logger.Error("生成 webui 覆盖配置失败", "dir", dir, "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：生成 webui 覆盖配置失败")
		return config.Config{}, "", false
	}

	probe, warnings, err := loadConfigDirectoryContent(dir, strict, string(override))
	if err != nil {
		h.server.logger.Warn("配置内容未通过目录加载校验，拒绝写入", "dir", dir, "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：配置内容校验未通过，配置文件保持原样")
		return config.Config{}, "", false
	}
	for _, warning := range warnings {
		h.server.logger.Warn("配置正则未能编译，该 jail 退化为其关键字回退", "detail", warning)
	}

	name := config.RuntimeWebuiFile
	if err := config.WriteRuntimeOverrideFile(dir, name, override); err != nil {
		h.server.logger.Error("写入运行期覆盖配置失败", "dir", dir, "name", name, "error", err)
		WriteCode(w, httpcontract.Code40004, "更新配置失败：写入配置文件失败")
		return config.Config{}, "", false
	}
	target := filepath.Join(dir, name)
	h.server.logger.Info("配置目录的 webui 段已通过 API 更新", "path", target)
	return probe, target, true
}

// writeFileAtomic 用「同目录临时文件 + rename」替换配置文件。
//
// 直接 WriteFile 会先截断再写：进程在两步之间被杀、或磁盘写满，留下的是半份 YAML，
// 下一次启动/重载就再也起不来——而这份文件里还有运维的 jails 与凭据。rename 是原子的，
// 读侧要么看到旧文件、要么看到完整的新文件。
//
// 权限沿用旧文件的 mode：历史部署里可能有 0640（组可读），静默改成 0600 会让依赖它的
// 监控/备份脚本失效；文件不存在时按 0600（含凭据）。
func writeFileAtomic(path string, data []byte) error {
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// rename 成功后临时文件已不存在，这里的 Remove 只清理失败路径。
	defer os.Remove(tmpName)

	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	// 先落盘再 rename：否则断电后可能留下一个「名字已换、内容还在页缓存」的空文件。
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// applyWebuiUpdate 把请求里**显式给出**的字段覆盖到现值上，返回新值与「是否有字段要落盘」。
//
// 19 个字段全部随 webui 段落盘（含 clear_logs_at），所以只要有字段被提交，fileBacked 就为真；
// 空 body 时全为假，调用方据此跳过写盘与下发。
func applyWebuiUpdate(cur config.WebuiConfig, req *UpdateConfigRequest) (config.WebuiConfig, bool) {
	out := cur
	fileBacked := false
	if req.SSEPushInterval != nil {
		out.SSEPushInterval = *req.SSEPushInterval
		fileBacked = true
	}
	if req.RateWarningPPS != nil {
		out.RateWarningPPS = *req.RateWarningPPS
		fileBacked = true
	}
	if req.RateCriticalPPS != nil {
		out.RateCriticalPPS = *req.RateCriticalPPS
		fileBacked = true
	}
	if req.RateWarningSYN != nil {
		out.RateWarningSYN = *req.RateWarningSYN
		fileBacked = true
	}
	if req.RateCriticalSYN != nil {
		out.RateCriticalSYN = *req.RateCriticalSYN
		fileBacked = true
	}
	if req.MaxSynPerSecond != nil {
		out.MaxSynPerSecond = *req.MaxSynPerSecond
		fileBacked = true
	}
	if req.MaxUDPPerSecond != nil {
		out.MaxUDPPerSecond = *req.MaxUDPPerSecond
		fileBacked = true
	}
	if req.MaxICMPPerSecond != nil {
		out.MaxICMPPerSecond = *req.MaxICMPPerSecond
		fileBacked = true
	}
	if req.MaxACKPerSecond != nil {
		out.MaxACKPerSecond = *req.MaxACKPerSecond
		fileBacked = true
	}
	if req.MaxRSTPerSecond != nil {
		out.MaxRSTPerSecond = *req.MaxRSTPerSecond
		fileBacked = true
	}
	if req.MaxFINPerSecond != nil {
		out.MaxFINPerSecond = *req.MaxFINPerSecond
		fileBacked = true
	}
	if req.StaticThreshold != nil {
		out.StaticThreshold = *req.StaticThreshold
		fileBacked = true
	}
	if req.DynamicThreshold != nil {
		out.DynamicThreshold = *req.DynamicThreshold
		fileBacked = true
	}
	if req.DdosDetection != nil {
		out.DdosDetection = *req.DdosDetection
		fileBacked = true
	}
	if req.MaxBanEntries != nil {
		out.MaxBanEntries = *req.MaxBanEntries
		fileBacked = true
	}
	if req.MaxWhitelistEntries != nil {
		out.MaxWhitelistEntries = *req.MaxWhitelistEntries
		fileBacked = true
	}
	if req.MaxRateEntries != nil {
		out.MaxRateEntries = *req.MaxRateEntries
		fileBacked = true
	}
	if req.MaxLocalIPCache != nil {
		out.MaxLocalIPCache = *req.MaxLocalIPCache
		fileBacked = true
	}
	if req.ClearLogsAt != nil {
		out.ClearLogsAt = *req.ClearLogsAt
		fileBacked = true
	}
	return out, fileBacked
}

// syncDdosToggles 把面板的三个检测开关同步到内核投影读取的 ddos 段。
//
// 调用方必须持有 config.LockConfig：写的是共享实例上的 cfg.Ddos。这里是纯字段赋值，
// 不带任何日志或 I/O，便于把整个写窗口压到最短。
func syncDdosToggles(cfg *config.Config, w config.WebuiConfig) {
	cfg.Ddos.StaticThreshold = w.StaticThreshold
	cfg.Ddos.DynamicThreshold = w.DynamicThreshold
	cfg.Ddos.DdosDetection = w.DdosDetection
}

// syncDdosRates 把面板的协议速率上限同步到 ddos 段。
//
// KernelConfigChange 读的是 cfg.Ddos.Max*，不读 cfg.Webui；不同步的话 PUT 只改文件与
// 面板回显，内核仍按旧阈值运行，重启后 ddos 段（以及内核投影）也还是旧值。
func syncDdosRates(cfg *config.Config, w config.WebuiConfig) {
	cfg.Ddos.MaxSynPerSecond = w.MaxSynPerSecond
	cfg.Ddos.MaxUDPPerSecond = w.MaxUDPPerSecond
	cfg.Ddos.MaxICMPPerSecond = w.MaxICMPPerSecond
	cfg.Ddos.MaxACKPerSecond = w.MaxACKPerSecond
	cfg.Ddos.MaxRSTPerSecond = w.MaxRSTPerSecond
	cfg.Ddos.MaxFINPerSecond = w.MaxFINPerSecond
	cfg.Ddos.MaxRateEntries = w.MaxRateEntries
}

// syncCapacity 把面板的容量字段同步到 capacity 段（GET /stats 的回退分母）。
func syncCapacity(cfg *config.Config, w config.WebuiConfig) {
	cfg.Capacity.MaxBanEntries = w.MaxBanEntries
	cfg.Capacity.MaxWhitelistEntries = w.MaxWhitelistEntries
	cfg.Capacity.MaxRateEntries = w.MaxRateEntries
	cfg.Capacity.MaxLocalIPCache = w.MaxLocalIPCache
}

// syncFeatureToggles 把面板的功能开关同步到各自的配置段。
//
// 调用方必须持有 config.LockConfig：写的是共享实例上的 cfg.RiskEngine / cfg.ThreatFeeds / cfg.Jails。
// 这里是纯字段赋值，不带任何日志或 I/O，便于把整个写窗口压到最短。
func syncFeatureToggles(cfg *config.Config, req *UpdateConfigRequest) {
	if req.RiskEngineEnabled != nil {
		cfg.RiskEngine.Enabled = *req.RiskEngineEnabled
	}
	if req.ThreatFeedsEnabled != nil {
		cfg.ThreatFeeds.Enabled = *req.ThreatFeedsEnabled
	}
	// 集群设置是 per-jail 的，应用到所有 jail
	if req.ClusterEnabled != nil || req.ClusterAuditOnly != nil {
		for i := range cfg.Jails {
			if req.ClusterEnabled != nil {
				cfg.Jails[i].Cluster.Enabled = *req.ClusterEnabled
			}
			if req.ClusterAuditOnly != nil {
				cfg.Jails[i].Cluster.AuditOnly = *req.ClusterAuditOnly
			}
		}
	}
}

// hasFeatureToggle 报告请求是否提交了功能开关。
//
// 这些字段不走 applyWebuiUpdate（它们有各自的配置段），但同样需要落盘与下发；
// UpdateConfig 的「空 body 短路」必须把它们算进来。
func hasFeatureToggle(req *UpdateConfigRequest) bool {
	return req.RiskEngineEnabled != nil || req.ThreatFeedsEnabled != nil ||
		req.ClusterEnabled != nil || req.ClusterAuditOnly != nil
}

// validateWebui 校验合并后的 webui 取值（前端 types.ts 记的那组约束）。
//
// 校验的是**合并后的最终状态**而不是逐个提交字段：局部更新只改一两个字段，但契约的约束
// （warning < critical 等）是字段之间的关系，只有看最终值才能判。
func validateWebui(w config.WebuiConfig) error {
	if w.SSEPushInterval < 1 || w.SSEPushInterval > 60 {
		return fmt.Errorf("sse_push_interval 必须在 1-60 之间，实际 %d", w.SSEPushInterval)
	}
	if w.RateWarningPPS >= w.RateCriticalPPS {
		return fmt.Errorf("rate_warning_pps(%d) must be less than rate_critical_pps(%d)", w.RateWarningPPS, w.RateCriticalPPS)
	}
	if w.RateWarningSYN >= w.RateCriticalSYN {
		return fmt.Errorf("rate_warning_syn(%d) must be less than rate_critical_syn(%d)", w.RateWarningSYN, w.RateCriticalSYN)
	}
	for _, f := range []struct {
		name string
		v    uint32
	}{
		{"max_syn_per_second", w.MaxSynPerSecond},
		{"max_udp_per_second", w.MaxUDPPerSecond},
		{"max_icmp_per_second", w.MaxICMPPerSecond},
		{"max_ack_per_second", w.MaxACKPerSecond},
		{"max_rst_per_second", w.MaxRSTPerSecond},
		{"max_fin_per_second", w.MaxFINPerSecond},
		{"max_ban_entries", w.MaxBanEntries},
		{"max_whitelist_entries", w.MaxWhitelistEntries},
		{"max_rate_entries", w.MaxRateEntries},
		{"max_local_ip_cache", w.MaxLocalIPCache},
	} {
		if f.v == 0 {
			return fmt.Errorf("%s 不能为 0", f.name)
		}
	}
	return nil
}

// patchWebuiYAML 把 webui 段整段替换成 w，其余段落原样保留，返回新的 YAML 文本。
// 同时把功能开关写入各自的配置段（risk_engine、threat_feeds、cluster）。
//
// 走通用 map 而不是 config 包里的 yamlWebui：那个 DTO 不导出，且它的字段与 webui 段一一对应，
// 由 map 覆盖能保证**未在此处列出的键也原样留下**（未来 webui 段加键时，这条路由不会顺手
// 把它们删掉）。这里列出的 19 个键必须与 config 的 yamlWebui 字段保持一致。
func patchWebuiYAML(content string, w config.WebuiConfig, req *UpdateConfigRequest) (string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", err
	}
	if doc == nil {
		doc = map[string]any{}
	}
	patchWebuiDoc(doc, w, req)
	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// patchWebuiDoc 在已解出的文档上覆盖面板负责的段：webui 整段替换，ddos / capacity 里与
// webui 重叠的键同步，功能开关写进各自的段，集群开关写进每个 jail 的 cluster 段。
//
// 单文件模式（patchWebuiYAML）与目录模式的运行期覆盖文件（buildWebuiOverride）共用这一段，
// 避免两处各维护一份键名表而漂移。
func patchWebuiDoc(doc map[string]any, w config.WebuiConfig, req *UpdateConfigRequest) {
	doc["webui"] = map[string]any{
		"sse_push_interval":     w.SSEPushInterval,
		"rate_warning_pps":      w.RateWarningPPS,
		"rate_critical_pps":     w.RateCriticalPPS,
		"rate_warning_syn":      w.RateWarningSYN,
		"rate_critical_syn":     w.RateCriticalSYN,
		"max_syn_per_second":    w.MaxSynPerSecond,
		"max_udp_per_second":    w.MaxUDPPerSecond,
		"max_icmp_per_second":   w.MaxICMPPerSecond,
		"max_ack_per_second":    w.MaxACKPerSecond,
		"max_rst_per_second":    w.MaxRSTPerSecond,
		"max_fin_per_second":    w.MaxFINPerSecond,
		"static_threshold":      w.StaticThreshold,
		"dynamic_threshold":     w.DynamicThreshold,
		"ddos_detection":        w.DdosDetection,
		"max_ban_entries":       w.MaxBanEntries,
		"max_whitelist_entries": w.MaxWhitelistEntries,
		"max_rate_entries":      w.MaxRateEntries,
		"max_local_ip_cache":    w.MaxLocalIPCache,
		"clear_logs_at":         w.ClearLogsAt,
	}
	// 三个检测开关同时写进 ddos 段：内核投影读这一段，重载也按 ddos 段取值。
	// 六个协议速率上限同理：面板把它们持久化在 webui 段，而 KernelConfigChange 与
	// 重载后的内核投影读的是 ddos 段。只写 webui 会让「PUT 成功、内核与重启后仍是旧值」。
	ddos, _ := doc["ddos"].(map[string]any)
	if ddos == nil {
		ddos = map[string]any{}
	}
	ddos["static_threshold"] = w.StaticThreshold
	ddos["dynamic_threshold"] = w.DynamicThreshold
	ddos["ddos_detection"] = w.DdosDetection
	ddos["max_syn_per_second"] = w.MaxSynPerSecond
	ddos["max_udp_per_second"] = w.MaxUDPPerSecond
	ddos["max_icmp_per_second"] = w.MaxICMPPerSecond
	ddos["max_ack_per_second"] = w.MaxACKPerSecond
	ddos["max_rst_per_second"] = w.MaxRSTPerSecond
	ddos["max_fin_per_second"] = w.MaxFINPerSecond
	ddos["max_rate_entries"] = w.MaxRateEntries
	doc["ddos"] = ddos

	// 容量段是 GET /stats 在「内核没给 ban_capacity」时的回退来源（config.Capacity），
	// 与面板同名的四个字段必须一起落盘，否则重启后回退值又变回旧配置。
	capacity, _ := doc["capacity"].(map[string]any)
	if capacity == nil {
		capacity = map[string]any{}
	}
	capacity["max_ban_entries"] = w.MaxBanEntries
	capacity["max_whitelist_entries"] = w.MaxWhitelistEntries
	capacity["max_rate_entries"] = w.MaxRateEntries
	capacity["max_local_ip_cache"] = w.MaxLocalIPCache
	doc["capacity"] = capacity

	// 功能开关写入各自的配置段
	if req.RiskEngineEnabled != nil {
		riskEngine, _ := doc["risk_engine"].(map[string]any)
		if riskEngine == nil {
			riskEngine = map[string]any{}
		}
		riskEngine["enabled"] = *req.RiskEngineEnabled
		doc["risk_engine"] = riskEngine
	}
	if req.ThreatFeedsEnabled != nil {
		threatFeeds, _ := doc["threat_feeds"].(map[string]any)
		if threatFeeds == nil {
			threatFeeds = map[string]any{}
		}
		threatFeeds["enabled"] = *req.ThreatFeedsEnabled
		doc["threat_feeds"] = threatFeeds
	}
	// 集群设置是 per-jail 的，写入每个 jail 的 cluster 段
	if req.ClusterEnabled != nil || req.ClusterAuditOnly != nil {
		jails, _ := doc["jails"].(map[string]any)
		if jails != nil {
			for jailName, jailVal := range jails {
				jail, _ := jailVal.(map[string]any)
				if jail == nil {
					continue
				}
				cluster, _ := jail["cluster"].(map[string]any)
				if cluster == nil {
					cluster = map[string]any{}
				}
				if req.ClusterEnabled != nil {
					cluster["enabled"] = *req.ClusterEnabled
				}
				if req.ClusterAuditOnly != nil {
					cluster["audit_only"] = *req.ClusterAuditOnly
				}
				jail["cluster"] = cluster
				jails[jailName] = jail
			}
			doc["jails"] = jails
		}
	}

}

// buildWebuiOverride 生成目录模式下的 `_webui.yaml` 内容。
//
// 只携带面板负责的段：webui（19 个键）、ddos 与 webui 重叠的键、capacity 四键、三个功能
// 开关各自的段，以及提交了集群开关时每个现存 jail 的 cluster 段。段集合与单文件模式共用
// patchWebuiDoc，避免两处各维护一份键名表而漂移。
//
// jails 段只按当前配置里存在的 jail 名写 cluster：运行期覆盖文件引用的未定义 jail 会被
// 忽略，运维新增的 jail 由预置文件负责。
func buildWebuiOverride(w config.WebuiConfig, req *UpdateConfigRequest, jails []config.Jail) ([]byte, error) {
	doc := map[string]any{}
	if req.ClusterEnabled != nil || req.ClusterAuditOnly != nil {
		defs := make(map[string]any, len(jails))
		for i := range jails {
			defs[jails[i].Name] = map[string]any{}
		}
		if len(defs) > 0 {
			doc["jails"] = defs
		}
	}
	patchWebuiDoc(doc, w, req)
	return yaml.Marshal(doc)
}

// loadConfigContent 按守护进程真正加载配置的口径校验一份 YAML 内容，返回它落成的配置
// 以及正则编译告警（告警不致命，见 jail.Finalize：对应 jail 退化为关键字回退）。
//
// 与启动/重载同一条流水线：config.Default() 打底 → 解析内容 → jail 后处理（智能默认、
// 校验、编译正则）。打底必须是 Default() 而不是零值，也必须是 Default() 而不是当前活配置：
// 重载器从 Default() 起步，而 PUT 写下去的是「文件其余段落 + 新 webui 段」的合并结果，所以
// 「这份内容会被加载成什么」的答案只能这么算。返回的配置用来投影 SET_CONFIG，故它必须与
// 重载器最终拿到的那一份同值。
//
// strict 取当前配置的严格度（cfg.StrictMode）而不是写死 true：`--no-strict` 部署下，一份重载
// 本来能接受的 webui 段不该被面板判成非法。
func loadConfigContent(content string, strict bool) (cfg config.Config, warnings []string, err error) {
	probe := config.Default()
	if err := config.ParseConfigWithStrict(content, &probe, strict); err != nil {
		return config.Config{}, nil, err
	}
	warnings, err = jail.Finalize(&probe)
	if err != nil {
		return config.Config{}, nil, err
	}
	return probe, warnings, nil
}

// loadConfigDirectoryContent 是目录模式的同一条流水线：整目录加载，并把尚未落盘的
// `_webui.yaml` 内容按「运行期覆盖最后合并」的顺序代入，因此校验通过就意味着落盘后重载能起来。
func loadConfigDirectoryContent(dir string, strict bool, override string) (cfg config.Config, warnings []string, err error) {
	probe := config.Default()
	err = config.LoadConfigDirectoryWithOverride(dir, &probe, strict, config.RuntimeWebuiFile, override)
	if err != nil {
		return config.Config{}, nil, err
	}
	warnings, err = jail.Finalize(&probe)
	if err != nil {
		return config.Config{}, nil, err
	}
	return probe, warnings, nil
}

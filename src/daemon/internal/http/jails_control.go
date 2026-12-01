package http

import (
	"net/http"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/config"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/httpcontract"
)

// UpdateJail 启用或禁用指定 jail（PUT /api/v2/jails/{name}）。
//
// 请求体：{"enabled": true/false}
//
// 状态变更通过 JailController 写入权威源，InboundExecutor 在下一个 poll 周期自动同步
// 并重建监视集合。
//
// **这里不推 jails 帧**：这条写路径改的是「期望状态」，而 jails 帧与 GET /api/v2/jails 报的是
// 执行体发布的那份快照，两者在同步之前本就不同——在这里推一帧反而会把改动**前**的快照发给
// 订阅者，前端按 `sseJails ?? restJails.data` 取值，界面上刚拨的开关立刻弹回原位。推送点因此
// 收在快照真正换形状的那一刻（runtime.JailSnapshotListener），而不是在各个写入点各推一次。
//
// 名字不在配置里回**信封 404 + 业务码 404**（契约给这条路由编的就是这个码），而不是
// ServeMux 自产的纯文本 404：路径确实匹配了模式，只是那个 jail 不存在。两种 404 的含义
// 由形状区分——信封是「资源存在性失败」，纯文本是「这条路由根本没接」。
func (h *APIHandlers) UpdateJail(w http.ResponseWriter, r *http.Request) {
	if h.jailController == nil {
		WriteServiceUnavailable(w, "jail 控制器缺席，无法改启用状态")
		return
	}

	name := r.PathValue("name")
	if _, ok := config.GetJail(name); !ok {
		WriteCode(w, httpcontract.Code404, "Jail 不存在: "+name)
		return
	}

	var req UpdateJailRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// 先落盘再改内存：启停是应急动作，进程重启后必须仍保持禁用。目录模式写
	// `_jail_enabled.yaml`（加载时最后合并），单文件模式就地改写该 jail 的
	// enabled。写失败就回 40004 并保持内存不变，不能让面板显示已禁用、重启后
	// 又从文件恢复启用。
	if h.getConfigPath != nil {
		if path := h.getConfigPath(); path != "" {
			h.configFileMu.Lock()
			err := config.PersistJailEnabled(path, name, req.Enabled)
			h.configFileMu.Unlock()
			if err != nil {
				h.server.logger.Error("jail 启用状态写回配置失败", "jail", name, "path", path, "error", err)
				WriteCode(w, httpcontract.Code40004, "更新 jail 状态失败："+err.Error())
				return
			}
		}
	}

	h.jailController.SetEnabled(name, req.Enabled)

	h.server.logger.Info("Jail 启用状态已更新", "jail", name, "enabled", req.Enabled)
	WriteSuccess(w, map[string]any{
		"name":    name,
		"enabled": req.Enabled,
		"status":  "updated",
	})
}

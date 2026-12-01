# 功能缺陷清单

当前代码路径中未发现仍可复现的功能缺陷。下列八类是曾经的设计债高发点，现在各有对应机制，保留为回归核对要点。

## 回归核对要点

| 类别 | 当前机制 | 落点 |
|------|----------|------|
| 状态持久 | 封禁/白名单变更只置脏标记，工作队列按 `state_save_interval`（默认 60 秒，0 关闭）落盘；文件为 v3 格式，记绝对到期时刻与总时长，恢复时按真实经过时间扣减剩余时长 | `fw_state.c`、`fw_state.h` |
| 守护进程租约 | 只有 `DAEMON_REGISTER` 能取得租约，且先探活旧 portid；未注册 portid 一律 `-EPERM`，静默不视为死亡 | `fw_netlink.c` |
| 分页一致性 | `LIST_BANS` / `LIST_WHITELIST` / `LIST_RATES` 在 `offset == 0` 建立冻结行集会话，后续页只从快照取，走完或超时释放；快照不可用时降级实时分页并告警 | `fw_netlink.c` |
| 事件泵职责 | 底账写库交给独立 `ban-ledger` 协程（2048 缓冲，满即丢弃并计数，关停排空至多 256 条）；泵只做采样、对账与域发布 | `cmd/firewall-daemon/main.go` |
| 数据库连接 | 写走单写连接；全部 `SELECT` 走独立只读连接池，WAL 下与写不互斥 | `internal/persist/db.go` |
| SSE 推送节拍 | `webui.sse_push_interval` 驱动周期快照推送（≤0 退回 5 秒），逐拍重读，改配置不需重启 | `main.go` 的 `runSSEPush`、`internal/kernel/consumer.go` |
| 情报缓存刷新 | `Merge` 在写锁外完成全量复制与索引重建，判定层 `Lookup` 不被大源刷新阻塞 | `internal/threatfeeds/cache.go` |
| 封禁次数缓存 | `ban_history` 按保留期清理后重载进程内封禁次数，同一进程内不会按已遗忘的历史升级时长 | `internal/persist/facts.go` |

## 验证边界

- 已跑：`gofmt -l`（输出为空）、`go vet ./cmd/... ./internal/...`、`go test ./...`（守护进程全包）、`make kmod`（`7.0.0-44-generic`）、`make format-check`、`make contract-check`、`make build-quick`。
- 未跑：需要 root/QEMU 的 `tests/` 集成套件、Playwright e2e。内核侧新增逻辑（周期落盘、v3 状态文件、分页快照会话、租约拒绝）只有编译与代码审查级验证，未做 KASAN、加载级或断电恢复复现。

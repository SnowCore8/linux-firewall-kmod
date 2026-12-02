# 架构图集

本页只放图，事实细节见各专章：[内核模块](kernel-module.md)、[守护进程](daemon.md)、
[Web 前端](frontend.md)、[数据流](data-flow.md)。图中节点名与代码标识符一致，可直接检索。

## 1. 部署与进程视图

```mermaid
graph LR
    Browser["浏览器<br/>React 面板"]

    subgraph Host["单台主机"]
        subgraph Kernel["内核态"]
            Hook["netfilter PRE_ROUTING<br/>fw_hook_ipv4 / fw_hook_ipv6"]
            Tables["白名单 / 本机地址 / 封禁表<br/>速率表 / 受保护端口位图"]
            Nl["fw_netlink.c<br/>generic netlink"]
            Proc["/proc/firewall/*<br/>13 条目（3 可写）"]
            StateFile[("state_file<br/>封禁 + 白名单快照")]
            Hook --> Tables
            Nl --> Tables
            Proc --> Tables
            Tables --> StateFile
        end

        subgraph User["用户态"]
            Systemd["systemd<br/>firewall-daemon.service"]
            Daemon["firewall-daemon<br/>默认 :9119"]
            HistoryDb[("history.db<br/>SQLite")]
            FeedCache[("threat-cache/<br/>情报源原文")]
            Systemd --> Daemon
            Daemon --> HistoryDb
            Daemon --> FeedCache
        end

        Logs[("/var/log/**<br/>auth.log、nginx、frp …")]
        Logs --> Daemon
        Daemon <-->|"命令 / 分页响应 / 多播事件"| Nl
        Daemon -->|"只读查询 + 运维写入"| Proc
    end

    Browser -->|"HTTP Basic<br/>REST + SSE + /metrics"| Daemon
```

出处：`src/kernel-module/fw_hook.c`、`fw_netlink.c`、`fw_procfs.c`；
`src/daemon/internal/kernel/`、`internal/http/`；`contract/procfs.fwidl`。

## 2. 守护进程组合根与执行体

组合根 `src/daemon/cmd/firewall-daemon/main.go` 持有全部装配；执行体由
`internal/runtime` 的 supervisor 统一登记与关停，逆序停止。

```mermaid
graph TB
    Main["cmd/firewall-daemon/main.go<br/>组合根"]

    Main --> Cfg["internal/config<br/>加载 + 热重载"]
    Main --> Log["internal/logger"]
    Main --> DB["internal/persist<br/>SQLite"]
    Main --> KC["internal/kernel.Client<br/>netlink 客户端"]

    subgraph Sup["supervisor 执行体"]
        Ingest["ingest<br/>入站主链路：日志采集 + 信号 + 反向指令"]
        Reactor["kernel-reactor<br/>netlink 接收回路 + 断链处理"]
        Ports["protected-ports<br/>30 秒重扫监听端口"]
        Http["http-server<br/>REST / SSE / metrics / 面板"]
        Ledger["ban-ledger<br/>底账写库"]
        Pump["kernel-event-pump<br/>采样 / 对账 / 续约"]
        Push["sse-periodic-push"]
    end

    Main --> Sup
    KC --> Pump
    Pump --> Telemetry["internal/telemetry<br/>快照与域发布"]
    Http --> Telemetry
    Ledger --> DB
    Ports --> KC
    Ingest -->|"封禁决策"| Bans["internal/bans<br/>活跃封禁缓存"]
    Bans --> KC
    Pump -->|"OnBanConfirmed"| Ledger
    Pump -->|"kernelCmd：CONFIG_CHANGE / CMD_RESULT"| Ingest
```

出处：`main.go` 中 `sup.Spawn` 的 7 处登记；`internal/kernel/consumer.go`。

## 3. 守护进程包依赖

实线方向=编译期依赖，由 `go list` 输出整理；不存在环。

```mermaid
graph LR
    Cmd["cmd/firewall-daemon"] --> Runtime["runtime"]
    Cmd --> Http["http"]
    Cmd --> Kernel["kernel"]
    Cmd --> Persist["persist"]

    Runtime --> Ingest["ingest"]
    Runtime --> Decision["decision"]
    Runtime --> Jail["jail"]
    Runtime --> Logparse["logparse"]
    Runtime --> Detect["detect"]
    Runtime --> Bans["bans"]
    Runtime --> Config["config"]

    Http --> Decision
    Http --> Bans
    Http --> Telemetry["telemetry"]
    Http --> ThreatFeeds["threatfeeds"]
    Http --> Analysis["analysis"]
    Http --> Kernel
    Http --> Jail
    Http --> GeoIP["geoip"]

    Kernel --> Contract["contract"]
    Kernel --> Runtime
    Kernel --> Telemetry
    Kernel --> Bans

    ThreatFeeds --> Sources["threatfeeds/sources"]
    ThreatFeeds --> Bans
    Telemetry --> Analysis
    Analysis --> Persist
    Persist --> Risk["risk"]
    Config --> Detect
    Config --> Contract
    Jail --> Logparse
    Logger["logger"] --> Config
```

出处：`cd src/daemon && go list -f '{{.ImportPath}}|{{join .Imports " "}}' ./cmd/... ./internal/...`。

## 4. 日志 → 判定 → 封禁主链路

```mermaid
sequenceDiagram
    autonumber
    participant L as 日志文件
    participant I as ingest
    participant P as logparse
    participant R as runtime 入站流水线
    participant T as threatfeeds 缓存
    participant D as decision
    participant B as bans
    participant K as kernel.Client
    participant M as 内核模块
    participant H as 钩子

    L->>I: inotify 事件 / 增量读
    I->>P: 字节流
    P->>R: 来源 IP + 行
    R->>T: ThreatLookup(ip)（内网地址跳过）
    alt 置信度 ≥ 0.8
        T-->>R: 命中
        R->>B: 直接封禁（跳过失败窗口）
    else 未命中或低于阈值
        R->>D: 失败窗口 + 阈值判定
        D->>B: 达阈值则封禁
    end
    B->>K: Ban / Unban
    K->>M: netlink BAN_IP / UNBAN_IP
    M->>M: fw_ban_try_add / fw_ban_intel_add
    M-->>K: BAN_STATE_CHANGE（多播）
    K-->>B: 确认回调 → 活跃集合
    H->>H: 后续报文命中封禁表即丢包
```

出处：`internal/ingest/`、`internal/runtime/pipeline.go`（`ThreatLookup` 与 `feedBanConfidence`）、
`internal/decision/`、`internal/threatfeeds/manager.go`、`internal/kernel/client.go`、
`fw_netlink.c`、`fw_ban.c`。

## 5. 情报前置拦截（preload）链路

```mermaid
graph LR
    Sched["scheduler<br/>定时 / 手动刷新"] --> Fetcher["http.go<br/>SSRF 校验 + 重试"]
    Fetcher --> Sources["sources/<br/>ipsum、firehol、dshield<br/>blocklist、feodo"]
    Sources --> Parser["parser.go<br/>文本 → FeedEntry"]
    Parser --> Mgr["manager.go<br/>合并 / 置信度 / entry_count"]
    Mgr <--> Cache[("threat-cache/<br/>原子写原文")]
    Mgr -->|"刷新完成回调"| RT["preloadRuntime<br/>pending + syncWake"]
    RT -->|"runSync（租约确认后）"| Pre["Preloader.Sync<br/>过滤 / 排序 / 预算截断 / 差集"]
    Pre --> Q["ops 队列 1024<br/>满即背压"]
    Q --> Worker["worker<br/>rate_per_sec 节流"]
    Worker --> Syncer["kernelBanSyncer"]
    Syncer --> NL["netlink BAN_IP / UNBAN_IP<br/>reason = intel:源名"]
    NL --> KIntel["fw_ban_intel_add<br/>跳过泛洪闸门，保留白名单与容量检查"]
    Sysfs[("/sys/module/firewall/<br/>parameters/fw_max_ban_entries")] --> RT
    RT -->|"预算收敛到 4/5"| Pre
```

出处：`internal/threatfeeds/`（`manager.go`、`preload.go`、`scheduler.go`、`cache.go`）、
`cmd/firewall-daemon/preload_runtime.go`、`internal/kernel/client.go`、`fw_ban.c`。

## 6. 内核报文判定流程

顺序即 `fw_ban_check()` 的代码顺序，四张表在同一 RCU 读侧临界区内读完。

```mermaid
flowchart TD
    A["报文进入 PRE_ROUTING"] --> B{"源地址合法？"}
    B -- 否 --> Skip0["放行（不计表、不计流量）"]
    B -- 是 --> C{"从 lo 接口进入？"}
    C -- 是 --> Pass1["放行"]
    C -- 否 --> D{"白名单命中？"}
    D -- 是 --> Pass2["放行（跳过速率判定）"]
    D -- 否 --> E{"本机地址命中？"}
    E -- 是 --> Pass3["放行（跳过速率判定）"]
    E -- 否 --> F{"封禁表命中？"}
    F -- 是 --> Drop1["丢包 + 统计"]
    F -- 否 --> G{"DDoS 开启 且 目的端口受保护？"}
    G -- 否 --> Pass4["放行"]
    G -- 是 --> H["速率判定<br/>窗口 / EWMA / 协议阈值"]
    H -- 未违规 --> Pass5["放行 + 统计"]
    H -- 违规 --> I["自决封禁 + 丢包"]
    I --> J["BAN_STATE_CHANGE 事件"]
```

解析阶段的提前返回：IPv4 校验和错误、源地址非法、报文头拉取失败一律**放行**（不计表）；
TCP 标志异常与 IPv6 扩展头超过 8 层才是丢弃；非首片按无传输层处理。
出处：`fw_hook.c` 文件头注释与 `fw_ban_check()`；`fw_ports.c`。

## 7. netlink 命令地图

```mermaid
graph LR
    subgraph D2K["daemon → 内核"]
        BAN["BAN_IP 2"]
        UNBAN["UNBAN_IP 3"]
        SETCFG["SET_CONFIG 4"]
        LISTB["LIST_BANS_QUERY 6"]
        STATS["STATS_QUERY 8"]
        LISTW["LIST_WHITELIST_QUERY 10"]
        ADDW["ADD_WHITELIST 12"]
        DELW["REMOVE_WHITELIST 13"]
        LISTR["LIST_RATES_QUERY 15"]
        ANALY["ANALYSIS_QUERY 20"]
        REG["DAEMON_REGISTER 22"]
        PORTS["SET_PROTECTED_PORTS 24"]
        CLEAR["CLEAR_INTEL_BANS 25"]
    end

    subgraph K2D["内核 → daemon"]
        DDOS["DDOS_EVENT 1"]
        BANSC["BAN_STATE_CHANGE 5"]
        LISTBR["LIST_BANS_RESPONSE 7"]
        STATSR["STATS_RESPONSE 9"]
        LISTWR["LIST_WHITELIST_RESPONSE 11"]
        CFGACK["CONFIG_ACK 14"]
        LISTRR["LIST_RATES_RESPONSE 16"]
        WLSC["WHITELIST_STATE_CHANGE 17"]
        CMD["CMD_RESULT 18"]
        CFGCH["CONFIG_CHANGE 19"]
        ANALYR["ANALYSIS_RESPONSE 21"]
        REGACK["DAEMON_REGISTER_ACK 23"]
    end

    BAN --> BANSC
    UNBAN --> BANSC
    LISTB --> LISTBR
    STATS --> STATSR
    LISTW --> LISTWR
    LISTR --> LISTRR
    ANALY --> ANALYR
    SETCFG --> CFGACK
    SETCFG --> CMD
    ADDW --> WLSC
    DELW --> WLSC
    REG --> REGACK
    DDOS -.->|"多播"| CMD
```

编号以 `contract/netlink.fwidl` 的 `enum MsgType` 为准；`SET_CONFIG` 与 `ADD_WHITELIST` 等写命令失败时
额外回 `CMD_RESULT`。

## 8. 启动、租约与续约

```mermaid
sequenceDiagram
    autonumber
    participant D as firewall-daemon
    participant P as kernel-event-pump
    participant K as 内核模块
    participant T as 前置名单同步器

    D->>D: 加载配置（目录/文件、严格校验）
    D->>P: 装配（缓存、白名单、Directives、回调）
    D->>P: ClaimLease → DAEMON_REGISTER
    P->>K: DAEMON_REGISTER
    alt 无活跃守护进程
        K-->>P: DAEMON_REGISTER_ACK accepted=1
    else 已有活跃守护进程
        K-->>P: DAEMON_REGISTER_ACK accepted=0
        D->>D: 非零码退出（单实例约束）
    end
    P->>D: OnLeaseClaimed
    D->>K: trusted_ips + 受保护端口位图
    D->>K: CLEAR_INTEL_BANS（整表撤销 intel: 条目）
    D->>T: MarkLeaseClaimed
    D->>T: Sync(缓存快照)
    loop 每 10 秒
        P->>K: DAEMON_REGISTER（续约）
    end
    loop 每 5 秒 / 30 秒
        P->>K: STATS_QUERY / LIST_BANS_QUERY（采样与对账）
    end
```

清理必须早于 `MarkLeaseClaimed`：闸门一开，下发协程就会与清理并发，先发的条目会被删掉，
而同步器已把它们记成「已生效」。出处：`main.go` 的 `OnLeaseClaimed`、
`internal/kernel/consumer.go`、`preload_runtime.go`。

## 9. procfs 对外面

| 条目 | 权限 | 用途 |
|------|------|------|
| `bans` | 0600，可写 | 列表 / 封禁 / 解封；读侧跳过 `intel:` 条目 |
| `whitelist` | 0600，可写 | 列表 / 增删；移除联动解封覆盖范围 |
| `config` | 0600，可写 | 读配置；写 `ban_time` 推 `CONFIG_CHANGE` |
| `stats` | 0400 | 13 行 `key value`，稳定格式 |
| `rates` | 0400 | 速率表快照 |
| `udp_ports` / `icmp_types` / `pkt_sizes` / `ttl_dist` / `ip_frags` | 0400 | 分布直方图 |
| `port_scanners` / `service_probes` | 0400 | 扫描与探测检测结果 |
| `protected_ports` | 0400 | 位图只读视图；由 `SET_PROTECTED_PORTS` 写入 |

出处：`contract/procfs.fwidl`、`fw_procfs.c`。13 个条目中只有前 3 个可写。

## 10. HTTP 与面板

```mermaid
graph TB
    subgraph Auth["无认证"]
        Health["/api/v2/health<br/>/api/v2/healthz"]
    end
    subgraph Basic["HTTP Basic"]
        Metrics["/metrics"]
        SSE["/api/v2/events"]
        BansApi["/api/v2/bans*<br/>列表 / 封禁 / 解封 / 批量"]
        JailApi["/api/v2/jails*"]
        CfgApi["/api/v2/config"]
        WlApi["/api/v2/whitelist*"]
        RateApi["/api/v2/rates/*"]
        StatsApi["/api/v2/stats/*"]
        RiskApi["/api/v2/risk/*"]
        LogsApi["/api/v2/logs<br/>/api/v2/logs/stream"]
        FeedApi["/api/v2/threat-feeds*"]
        AnalysisApi["/api/v2/analysis/*"]
    end
    subgraph UI["面板视图（hash 路由）"]
        V1["Dashboard / Bans / Whitelist / Jails"]
        V2["Ddos / Risk / ThreatFeeds / Analysis"]
        V3["Logs / Settings / Login"]
    end
    UI --> BansApi
    UI --> FeedApi
    UI --> RiskApi
    UI --> StatsApi
    UI --> SSE
```

视图清单见 `frontend/src/views/`；路由与 handler 的对应由 `internal/http/routes.go` 的
`httpcontract.Route*` 常量固定，`contract/verify_http.py` 核对。

## 11. 持久化模型

```mermaid
erDiagram
    ban_history {
        text ip PK
        integer ban_count
        integer last_banned_at
        integer is_permanent
        integer last_unbanned_at
        integer created_at
    }
    ban_events {
        integer id PK
        text ip
        text jail_name
        integer banned_at
        integer ban_count
        integer is_permanent
        integer duration_secs
        integer created_at
    }
    ip_reputation {
        text ip PK
        integer score
        integer last_updated
        integer last_failure
        integer last_ban
        integer total_failures
        integer total_bans
    }
    attack_events {
        integer id PK
        text ip
        text event_type
        real increment
        integer occurred_at
    }
    ip_risk_vectors {
        text ip PK
        real failure
        real ban
        real scan
        real bruteforce
        real ddos
        real geo
        real cluster
        integer last_event_at
        integer updated_at
    }
    schema_migrations {
        integer version PK
        integer applied_at
    }
```

写路径全部经 `ban-ledger` 协程串行落盘；读路径走独立只读连接池。
出处：`internal/persist/db.go` 的建表语句与 `internal/persist/` 各仓储。

## 12. 契约生成链

```mermaid
graph LR
    Fw["contract/netlink.fwidl<br/>contract/procfs.fwidl<br/>contract/http.fwidl"] --> Gen["contract/gen.py"]
    Gen --> C["generated/netlink_uapi.h<br/>generated/procfs_uapi.h"]
    Gen --> GoC["internal/httpcontract/*.go<br/>（HTTP 路由契约）"]
    Gen --> Ts["generated/netlink.d.ts<br/>generated/http_contract.ts"]
    Gen --> Layout["*_layout.json<br/>openapi.json"]
    C --> Kmod["内核模块"]
    GoC --> Daemon["守护进程"]
    Ts --> Front["前端"]
    Layout --> Verify["verify_layout.py<br/>verify_procfs.py<br/>verify_http.py"]
    Hand["internal/contract/*.go<br/>手写编解码"] --> Daemon
    Hand -->|Go 单测对齐布局清单| Layout
```

`make contract-check` 同时跑生成物漂移检查与三个 verify 脚本：C 头、布局清单与
内核结构断言三方比对，HTTP 路由按 `frontend/src/views/` 与处理函数逐条核对。
netlink 的 Go 侧是手写编解码，靠 `internal/contract` 的单测对齐布局清单。

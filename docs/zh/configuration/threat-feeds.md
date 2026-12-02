# 威胁情报源配置指南

本文档说明如何配置和使用防火墙的威胁情报源自动聚合系统。

## 概述

威胁情报源系统自动从公网拉取恶意 IP，经过解析、聚合后缓存到内存中。本地日志解析出一个来源 IP 时先查情报缓存：置信度不低于 0.8 的命中直接封禁（时长取该 jail 的 `ban_time`，跳过失败窗口计数）；低于 0.8 的命中仍走常规阈值判定。白名单与本机地址在内核下发路径上照常拦截。

**核心特性**：

- **自动更新**：每日自动拉取最新情报（可配置间隔）
- **命中封禁**：高置信度情报源命中即封禁，不依赖窗口计数；低置信度名单只作为常规判定的补充
- **刷新**：按 `refresh_interval` 定时刷新，也可通过 `POST /api/v2/threat-feeds/sync` 立即触发
- **并发拉取**：多个源并行刷新，总耗时取最慢源
- **错误隔离**：单个源失败不影响其他源
- **性能隔离**：情报更新在后台 goroutine，不阻塞主判定链路

## 配置示例

```yaml
threat_feeds:
  enabled: true
  refresh_interval: 86400  # 24 小时
  http_timeout: 30
  max_retries: 3
  sources:
    - name: ipsum
      url: https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
      enabled: true
      category: abuse
      confidence: 0.8
    - name: firehol_level1
      url: https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset
      enabled: true
      category: abuse
      confidence: 0.85
```

## 配置参数

### 全局参数

| 参数 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `enabled` | bool | `true` | 总开关，`false` 时整个情报系统不启动 |
| `refresh_interval` | uint32 | `86400` | 自动刷新间隔（秒），默认 24 小时 |
| `http_timeout` | uint32 | `30` | 单次拉取的 HTTP 超时（秒） |
| `max_retries` | int | `3` | 拉取失败后的重试次数 |

### 情报源参数

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `name` | string | 是 | 源的唯一标识（如 `ipsum`, `firehol`） |
| `url` | string | 是 | 拉取地址（必须是 HTTPS） |
| `enabled` | bool | 否 | 该源是否启用；内置源默认 `true`，自定义源未指定时为 `false` |
| `category` | string | 否 | 默认分类（如 `abuse`, `scanner`, `botnet`） |
| `confidence` | float64 | 否 | 默认置信度，范围 [0.0, 1.0] |

`confidence` 是源的基数。IPsum 的行格式是 `IP<TAB>COUNT`，`COUNT` 是同时列出该地址的源数量；解析时按 `基数 + COUNT × 0.01` 派生每条记录的置信度（上限 1.0，无 COUNT 的行保持基数）。被更多源列出的地址因此更可信，前置拦截的预算截断会优先保住它们。派生只影响排序与展示，不改变「≥ 0.8 即直封」的判定结论。

## 推荐情报源

### 默认启用

#### IPsum

多源聚合的恶意 IP 名单，质量高，每日更新。

```yaml
- name: ipsum
  url: https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
  enabled: true
  category: abuse
  confidence: 0.8
```

- **格式**：纯 IP 列表，`#` 开头为注释
- **条目数**：~20K
- **更新频率**：每日
- **特点**：聚合多个黑名单源，质量高

#### FireHOL Level 1

FireHOL 维护的保守名单，误报最低。

```yaml
- name: firehol_level1
  url: https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset
  enabled: true
  category: abuse
  confidence: 0.85
```

- **格式**：IP/CIDR 列表，`#` 开头为注释
- **条目数**：~3K
- **更新频率**：每日
- **特点**：保守名单，误报低

#### DShield

老牌扫描者 IP 名单，每日更新。名单由 SANS ISC 提供：`www.dshield.org` 的地址现返回 Cloudflare 403，配置须指向 ISC 入口。

```yaml
- name: dshield
  url: https://isc.sans.edu/block.txt
  enabled: true
  category: scanner
  confidence: 0.7
```

- **格式**：TSV（Tab 分隔），列：`start_ip\tend_ip\tprefixlen\tcount\tname\tcountry\tcontact`；解析时按 `start_ip` + `prefixlen` 建网段
- **条目数**：20 条网段（Top 20 推荐封禁名单，每行一个 /24 或更短前缀）
- **更新频率**：每日
- **特点**：专注扫描者 IP

#### Blocklist.de

按攻击类型分类的黑名单。

```yaml
- name: blocklist_de
  url: https://lists.blocklist.de/lists/all.txt
  enabled: true
  category: abuse
  confidence: 0.75
```

- **格式**：纯 IP 列表
- **条目数**：~10K
- **更新频率**：每小时
- **特点**：覆盖面广，更新频繁

#### Feodo Tracker

专注 botnet C2 服务器追踪。

```yaml
- name: feodo
  url: https://feodotracker.abuse.ch/downloads/ipblocklist.csv
  enabled: true
  category: botnet
  confidence: 0.9
```

- **格式**：CSV，第一列是 IP 地址
- **条目数**：~500
- **更新频率**：每日
- **特点**：专注 botnet C2（Emotet、Dridex 等）

## 自定义情报源

你可以添加自己的情报源，只需实现 `FeedSource` 接口：

```go
type FeedSource interface {
    Name() string
    URL() string
    Parse(data []byte) ([]FeedEntry, error)
}
```

**配置示例**：

```yaml
threat_feeds:
  enabled: true
  sources:
    - name: custom_feed
      url: https://example.com/custom-feed.txt
      enabled: true
      category: custom
      confidence: 0.6
```

**注意**：

- URL 必须是 HTTPS（安全限制）
- 域名必须在白名单中（防止 SSRF）
- 当前支持的格式：纯 IP 列表、CIDR 列表、TSV、CSV

## 刷新与热重载

情报按 `refresh_interval` 定时刷新（默认 24 小时）。需要立即更新时调用手动同步接口：

```bash
curl -u admin:changeme -X POST http://127.0.0.1:9119/api/v2/threat-feeds/sync
```

SIGHUP 只重载守护进程的配置与 jail 规则，不会重建情报管理器；要改变情报源列表需重启守护进程。

## 命中封禁

本地日志解析出来源 IP 后，判定层按以下顺序处理：

| 情形 | 行为 |
|------|------|
| 情报命中且置信度 ≥ 0.8 | 直接封禁，时长取该 jail 的 `ban_time`，跳过失败窗口计数 |
| 情报命中但置信度 < 0.8 | 不直接封禁，继续按常规阈值判定 |
| 未命中 / 情报系统关闭 | 按常规阈值判定 |

- 阈值 0.8 与默认 IPsum 源对齐；把某个源的 `confidence` 配到 0.8 及以上，它的命中才会直接封禁。
- 封禁仍受白名单与本机地址保护：拦截发生在内核下发路径，守护进程侧只负责发指令。
- 同一 IP 已在活跃封禁缓存里时不会重复下发，也不会重复记日志。
- 缓存查询是常数级开销：精确条目一次哈希，网段按前缀长度分桶，每条日志最多几次 map 查找。

## 前置拦截（可选）

上一节是「日志先出现、再查情报」：一个 IP 必须先被本地 jail 看到一次失败，情报才有机会把封禁提前。前置拦截把顺序反过来——刷新完成后直接把名单写进内核封禁表，命中的流量在连接阶段就被丢弃，不依赖日志。

默认关闭。开启会改变现网封禁行为，所以必须显式配置：

```yaml
threat_feeds:
  preload:
    enabled: true
    max_entries: 20000
    min_confidence: 0.8
    sources: []          # 留空表示全部启用源
    duration_secs: 0     # 0 表示永久，名单移除时由同步器撤销
    rate_per_sec: 100
```

| 参数 | 默认 | 说明 |
|------|------|------|
| `enabled` | false | 是否把名单下发到内核封禁表 |
| `max_entries` | 20000 | 常驻内核的条目上限 |
| `min_confidence` | 0.8 | 允许下发的置信度下限 |
| `sources` | 空 | 只下发这些源的条目；空表示全部启用源 |
| `duration_secs` | 0 | 下发时长；0 为永久 |
| `rate_per_sec` | 100 | 每秒下发条数，上限 200（内核泛洪闸门） |

### 条目怎么选

- 置信度低于 `min_confidence` 的条目不下发。默认 0.8 与判定层的直封阈值一致，因此 dshield（0.7）、blocklist_de（0.75）只参与日志后置查询。
- 私网、回环、链路本地、组播与未指定网段一律排除，避免把内网客户端封掉。
- 排序是确定的：置信度降序优先，同置信度内网段优先（一条覆盖多个地址），再按前缀长度升序、地址字典序。预算截断因此可复现，不会在两次刷新之间把条目来回封禁/解封。
- 超出 `max_entries` 的条目只留在内存缓存里，继续走后置查询。

### 容量约束

内核封禁表默认容量 65535 条（`fw_max_ban_entries`），名单与真实攻击封禁共用这张表。表满时内核拒绝新增并递增 `ban_table_full_rejects`——**真实封禁会失败**。因此 `max_entries` 必须留出余量；确需放大时先确认内核容量。

默认 IPsum 全量约 19 万条，把它常驻需要同时调大两个模块参数（写入 `/etc/modprobe.d/firewall.conf` 后重启或重载模块）：

```
options firewall fw_max_ban_entries=300000 fw_max_bans_per_second=2000
```

- `fw_max_ban_entries` 要大于「名单条目 + 真实封禁」的总和，否则表满后攻击封禁被拒。
- `fw_max_bans_per_second` 是内核泛洪闸门，前缀名单的下发同样受它限制。默认 200 条/秒意味着 19 万条要灌 16 分钟；调到 2000 后约 100 秒，期间名单逐步生效。
- 对应的 `preload.rate_per_sec` 不能低于闸门，否则下发跟不上（上限 5000）。
- 桶数随内核固定为 65536，与容量无关：19 万条时长链约 3 个节点，热路径对未命中报文只需一次桶访问。

### 下发与撤销

每次情报刷新都会用整份缓存快照与「已下发集合」求差：新条目下发，消失的条目撤销。撤销逐条下发，不受泛洪闸门限制；下发按 `rate_per_sec` 限速，不得超过内核的 `fw_max_bans_per_second`。

首次下发要等内核确认守护进程租约之后：注册前内核丢弃一切指令。启动时会先清理上一进程遗留的 `intel:` 条目，再按当前缓存重建，所以关掉 `preload` 重启后旧名单不会残留。

### 与封禁列表、底账的关系

前置条目在内核里生效，但不进入读侧遍历：它的 reason 以 `intel:` 开头，内核的状态快照、封禁列表回包与 procfs `bans` 都不包含它，事件泵与对账也跳过它。因此不写 `ban_history` / `ban_events`、不进 SSE、不参与封禁统计，重启后由守护进程按源重新下发而不是从状态文件恢复。区别只在面板「威胁情报」页的「前置拦截」卡片：已下发条数、目标数、队列积压与被预算截断的条数。

### 查询开销

内核查找仍是一趟分层哈希：先精确层一次，再遍历实际用到的短前缀层，命中即返回。前置名单只改变「表里有什么」，不改变查找次数；网段条目的前缀种类越多，每包哈希次数越多，预算与源选择应保持保守。

## 性能影响

- **CPU**：并发拉取 5 个源 ~200ms（网络 IO 为主），解析 ~50ms（纯 CPU）
- **内存**：~10MB（100K 条目 × 100 字节/条目）
- **查询延迟**：精确匹配 < 100ns，CIDR 匹配 < 1ms（遍历 100K 条目）
- **磁盘 IO**：无持久化（纯内存缓存，重启后重新拉取）

## 故障排查

### 情报源拉取失败

检查日志：

```bash
journalctl -u firewall-daemon | grep "threat feed"
```

常见原因：

- 网络连接问题
- DNS 解析失败
- HTTPS 证书验证失败
- 域名不在白名单中

### 情报未生效

1. 检查配置是否启用：

```yaml
threat_feeds:
  enabled: true
```

2. 检查具体源是否启用：

```yaml
sources:
  - name: ipsum
    enabled: true  # 确保为 true
```

3. 手动触发刷新：

```bash
curl -u admin:changeme -X POST http://127.0.0.1:9119/api/v2/threat-feeds/sync
```

4. 确认置信度：只有 ≥ 0.8 的命中才直接封禁，低于该值的源仍要攒够本地失败窗口。

### 查询性能问题

如果 CIDR 匹配延迟过高（> 1ms），考虑：

- 减少启用的情报源数量
- 优化情报源的数据格式（优先使用精确 IP 而非 CIDR）
- 增加刷新间隔（减少缓存条目数）

## 安全考虑

### SSRF 防护

情报系统实施了严格的 SSRF 防护：

- **HTTPS 强制**：只允许 HTTPS 协议
- **域名白名单**：只允许访问已知的情报源域名
- **重定向限制**：最多跟随 3 次重定向，每次重定向都校验目标域名

### 数据隔离

- 情报缓存纯内存，不持久化到磁盘
- 每个源的数据独立解析，失败不影响其他源
- 过期数据自动清理（默认 24 小时过期）

## 回滚计划

如果情报系统出现问题，可以通过配置快速禁用：

```yaml
threat_feeds:
  enabled: false
```

然后重启守护进程：

```bash
sudo systemctl restart firewall-daemon
```

`threat_feeds.enabled` 只在启动时决定是否创建情报管理器，SIGHUP 不会停掉它，必须重启进程。

禁用后系统退化为纯本地日志判定，不影响核心封禁功能。

## 参考资料

- [IPsum 项目](https://github.com/stamparm/ipsum)
- [FireHOL 黑名单](https://github.com/firehol/blocklist-ipsets)
- [DShield 黑名单](https://isc.sans.edu/block.txt)
- [Blocklist.de](https://www.blocklist.de/)
- [Feodo Tracker](https://feodotracker.abuse.ch/)

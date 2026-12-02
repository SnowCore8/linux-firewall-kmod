// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * fw_netlink.c - netlink socket、事件推送、指令接收
 *
 * 线格式定义**只有一处**：contract/generated/netlink_uapi.h（由 contract/gen.py
 * 从 netlink.fwidl 生成）。本文件不重复声明任何报文结构——旧实现在 netlink.c
 * 里手抄了 16 个与契约同形的 __packed 结构体，与生成头各改各的，是契约漂移的
 * 主要来源。现在一律用 `struct fw_*`。
 *
 * 与旧实现的行为差别（见 docs/zh/development/kernel-module-design.md）：
 *
 *   1. **DaemonRegisterAck 载荷错位修复**：旧实现把 accepted 写进 12 字节头的
 *      最后一个字节（offset 11）并用 NLMSG_DONE 做 nlmsg_type，契约要求
 *      accepted 是紧随头之后的独立字节（offset 12，总长 13）。本实现按契约写。
 *   2. **分页**：LIST_BANS / LIST_RATES / LIST_WHITELIST 全部按 offset/limit 分页，
 *      单页条目数由 u16 msg_len 上限反推（见各 PAGE_MAX 注释）。旧实现无分页，
 *      780 条以上 msg_len（u16）回绕。
 *   3. **长度用 size_t 累加**，不经过 u16，避免回绕后再赋值。
 *   4. **global_pps/global_bps 用真实间隔折算**：旧实现硬编码 `pkts / 2`，与
 *      daemon 的 2 秒轮询周期耦合（daemon 侧改周期即静默错值）。契约对这两个
 *      字段的定义是「自上次查询以来的平均速率」，因此本实现记录两次查询之间的
 *      实际 jiffies 间隔并据此折算，不再依赖任何跨模块常数。
 *   5. **控制面权限用 netlink_capable(skb, CAP_NET_ADMIN)**，与旧实现一致但
 *      用 6.17 存在的声明（linux/netlink.h）。
 *   6. **单守护进程互斥**：portid 独占；接管**只能**通过 DAEMON_REGISTER 取得，该路径
 *      先探活旧 portid，已死则立即放行，30 秒活动超时是「活着但卡死」的兜底。其他
 *      任何报文类型都不接受租约转移：未注册 portid 一律 -EPERM，即使旧 portid 已静默
 *      超过 30 秒。静默不等于死亡（卡死的 daemon 同样静默），而无需握手的接管意味着
 *      任何拿到 CAP_NET_ADMIN 的进程都能顶替执行面。探活见 `fw_nl_daemon_alive()`。
 *
 * 上下文：netlink input 回调在发送方（daemon 进程）上下文中执行，可睡眠，
 * 因此 SET_CONFIG 触发的 fw_rate_clear_all()（on_each_cpu 同步等待）是安全的。
 *
 * skb 所有权：netlink_unicast / netlink_broadcast 成功与失败都会消费 skb，
 * 因此发送路径绝不 kfree_skb（仅 nlmsg_new → nlmsg_put 失败时释放）。
 */

#define pr_fmt(fmt) "firewall: " fmt

#include <linux/capability.h>
#include <linux/jiffies.h>
#include <linux/netlink.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <net/net_namespace.h>
#include <net/netlink.h>
#include <net/sock.h>

#include "fw_netlink.h"
#include "fw_ban.h"
#include "fw_ports.h"
#include "fw_wl.h"
#include "fw_stats.h"
#include "fw_rate.h"

/* 协议号：NETLINK_USERSOCK 是线格式的冻结面（契约 header 亦注明） */
#define FW_NL_PROTO NETLINK_USERSOCK

/* 事件多播组；daemon 订阅组 1（与旧实现一致，属冻结面） */
#define FW_NL_GROUP 1

/* 单守护进程互斥兜底：30 秒无消息视为死亡，允许新守护进程通过注册接管；注册另先探活（见 fw_nl_daemon_alive） */
#define FW_NL_DAEMON_TIMEOUT (30 * HZ)

/*
 * 探活报文的载荷长度。取 16 字节仅为走真实投递路径；内容全零，使 daemon 侧的
 * 自定义头魔数校验必然失败——这样即便旧 daemon 还活着，探针也只被记成一次
 * malformed 告警，不会执行任何指令或改任何状态（daemon 侧不认「非内核来源」以外的
 * 分流，而探针的 netlink 源 portid 为 0，与内核广播同源）。
 */
#define FW_NL_PROBE_PAYLOAD 16

/*
 * 分页默认页大小与硬上限。
 *
 * 硬上限 = 「公共头 + n 个条目」仍装得进 u16 msg_len（65535）的最大 n，条目
 * 大小由契约生成物 netlink_uapi.h 的 _Static_assert 固定：
 *   bans        24 + n*95 <= 65535 → n <= 689
 *   whitelist   24 + n*34 <= 65535 → n <= 1926
 *   rates       40 + n*88 <= 65535 → n <= 744
 * fw_netlink_init() 用 BUILD_BUG_ON 与 sizeof 双向对账（既装得下、且再加一条
 * 就放不下），改任一 wire 结构都会当场编译失败。bans 曾按 94 B 反推成 696，
 * 多出的 7 条把 msg_len 挤回绕。
 */
#define FW_NL_DEFAULT_PAGE 256
#define FW_NL_BANS_PAGE_MAX 689
#define FW_NL_WL_PAGE_MAX 1926
#define FW_NL_RATES_PAGE_MAX 744

static struct sock *fw_nl_sock;
static atomic_t fw_nl_seq = ATOMIC_INIT(0);
/* 事件广播失败（非「无订阅者」）的累计条数，随告警一并输出（见 fw_nl_broadcast_event） */
static atomic64_t fw_nl_event_drops = ATOMIC64_INIT(0);
static u32 fw_nl_daemon_portid;
static unsigned long fw_nl_daemon_activity;
/* 守护进程注册锁：保护 portid/activity 的读写，避免并发注册导致竞态 */
static DEFINE_SPINLOCK(fw_nl_daemon_lock);

/* 发送锁：保护发送与 socket 销毁之间的竞态。
 * 到期回调在 rcu_read_unlock() 之后发送，此时 fw_netlink_exit() 可能正在释放 socket。
 * 读锁允许多个发送并发，写锁在 exit() 中独占，确保所有发送完成后才释放 socket。 */
static DECLARE_RWSEM(fw_nl_send_sem);

/*
 * 接收生命周期：fw_nl_recv_msg() 是 netlink 内核回调，fw_exit() 清表与
 * fw_netlink_exit() 释放 socket 可能与之并发。进入回调时在 mutex 下检查
 * accepting 并递增在途计数，返回时递减；quiesce 置 accepting=false 后等待
 * 计数归零，即可确认没有回调还在改表或发送事件。
 *
 * 不用读写信号量：回调自身还会取 fw_nl_send_sem 的读锁发事件，若这里用写锁
 * 排队会与回调形成死锁（回调等读锁、退出等回调）。mutex 只保护入口那一刻。
 */
static DEFINE_MUTEX(fw_nl_lifecycle_lock);
static bool fw_nl_accepting;
static atomic_t fw_nl_inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(fw_nl_quiesce_wq);

void fw_nl_send_lock(void) {
  down_read(&fw_nl_send_sem);
}

bool fw_nl_send_trylock(void) {
  return down_read_trylock(&fw_nl_send_sem);
}

void fw_nl_send_unlock(void) {
  up_read(&fw_nl_send_sem);
}

bool fw_nl_sock_available(void) {
  return READ_ONCE(fw_nl_sock) != NULL;
}

/* 上一次 LIST_RATES_RESPONSE 的时刻，用于把累计增量折算成「包/秒」 */
static unsigned long fw_nl_rates_last_jiffies;
/* 同一次分页查询首页算出的全局速率；offset>0 的后续页复用，避免把页间隔当查询周期 */
static u64 fw_nl_rates_last_pps;
static u64 fw_nl_rates_last_bps;

/* ============================================================================
 * 公共发送原语
 * ==========================================================================*/

/* 填公共头：magic / 类型 / 总长 / 序列号（全部大端） */
static void fw_nl_init_hdr(struct fw_msg_hdr *h, u16 type, u32 seq, size_t len) {
  h->magic = cpu_to_be32(FW_NL_MAGIC);
  h->msg_type = cpu_to_be16(type);
  h->msg_len = cpu_to_be16((u16)len);
  h->seq = cpu_to_be32(seq);
}

/*
 * 裸地址字节：IPv4 占前 4 字节、其余置 0；IPv6 占满 16 字节。
 * 先清零再拷贝，避免把栈上的旧字节带进线格式（契约要求定长字段无垃圾）。
 */
static void fw_nl_copy_addr(u8 *dst, u8 af, const void *src) {
  memset(dst, 0, 16);
  if (!src)
    return;
  memcpy(dst, src, af == FW_ADDR_FAMILY_INET ? 4 : 16);
}

/* 定长字符串字段：清零 + strscpy，保证 NUL 结尾且无残留 */
static void fw_nl_copy_str(u8 *dst, size_t len, const char *src) {
  memset(dst, 0, len);
  if (src && src[0])
    strscpy((char *)dst, src, len);
}

/*
 * 分配 skb 并写入公共头。
 * 成功时 *out_skb 回传 skb（发送函数需要它作为 netlink_unicast/broadcast 的
 * 实参）；失败时 *out_skb 置 NULL 且返回 NULL（skb 已释放，调用者不应再动）。
 */
static struct nlmsghdr *fw_nl_begin(struct sk_buff **out_skb, size_t payload,
                                    u16 type, u32 seq) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;

  *out_skb = NULL;
  if (!fw_nl_sock)
    return NULL;

  skb = nlmsg_new(payload, GFP_ATOMIC);
  if (!skb)
    return NULL;

  nlh = nlmsg_put(skb, 0, 0, type, payload, 0);
  if (!nlh) {
    kfree_skb(skb);
    return NULL;
  }

  fw_nl_init_hdr((struct fw_msg_hdr *)nlmsg_data(nlh), type, seq, payload);
  *out_skb = skb;
  return nlh;
}

/* ============================================================================
 * 事件：内核 → daemon（多播组 1）
 * ==========================================================================*/

/*
 * 多播事件统一出口：广播失败时累加计数，并把累计值一并告警。
 *
 * -ESRCH 表示当前没有订阅者（daemon 未运行），不属于事件丢失，跳过不计。
 * 其余失败（典型是接收队列满导致的 -ENOBUFS）是真丢了事件：pr_warn_ratelimited
 * 会吞掉次数，单看日志条数读不出丢了多少，故把只增不减的累计值打进每条告警。
 * 事件不重发；daemon 侧的丢失补偿由 LIST_BANS 全量采样负责。
 */
static void fw_nl_broadcast_event(const char *what, struct sk_buff *skb) {
  int ret = netlink_broadcast(fw_nl_sock, skb, 0, FW_NL_GROUP, GFP_ATOMIC);

  if (ret && ret != -ESRCH) {
    u64 dropped = (u64)atomic64_inc_return(&fw_nl_event_drops);

    pr_warn_ratelimited("%s 广播失败: %d（累计已丢 %llu 条事件）\n", what, ret,
                        (unsigned long long)dropped);
  }
}

void fw_nl_send_ddos_event(u8 af, const void *addr, const char *reason, u32 rate_pps) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_ddos_event *e;

  nlh = fw_nl_begin(&skb, sizeof(*e), FW_MSG_TYPE_DDOS_EVENT, atomic_inc_return(&fw_nl_seq));
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->af = af;
  e->rate_pps = cpu_to_be32(rate_pps);
  fw_nl_copy_str(e->reason, sizeof(e->reason), reason);
  fw_nl_copy_addr(e->addr, af, addr);

  fw_nl_broadcast_event("DdosEvent", skb);
}

void fw_nl_send_ban_state_change(u8 action, u8 af, u8 prefix_len, const void *addr,
                                 u32 duration_secs, const char *reason, const char *jail) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_ban_state_change *e;

  nlh = fw_nl_begin(&skb, sizeof(*e), FW_MSG_TYPE_BAN_STATE_CHANGE,
                    atomic_inc_return(&fw_nl_seq));
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->action = action;
  e->af = af;
  e->prefix_len = prefix_len;
  e->duration_secs = cpu_to_be32(duration_secs);
  fw_nl_copy_addr(e->addr, af, addr);
  fw_nl_copy_str(e->reason, sizeof(e->reason), reason);
  fw_nl_copy_str(e->jail_name, sizeof(e->jail_name), jail);
  e->packets_dropped = cpu_to_be64(atomic64_read(&fw_info.packets_dropped));
  e->packets_accepted = cpu_to_be64(atomic64_read(&fw_info.packets_accepted));
  e->current_bans = cpu_to_be32(fw_ban_count());
  e->whitelist_count = cpu_to_be32(fw_wl_count());

  fw_nl_broadcast_event("BanStateChange", skb);
}

void fw_nl_send_whitelist_state_change(u8 action, u8 af, const void *addr,
                                       u8 prefix_len, const char *device) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_whitelist_state_change *e;

  nlh = fw_nl_begin(&skb, sizeof(*e), FW_MSG_TYPE_WHITELIST_STATE_CHANGE,
                    atomic_inc_return(&fw_nl_seq));
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->action = action;
  e->af = af;
  e->prefix_len = prefix_len;
  fw_nl_copy_addr(e->addr, af, addr);
  fw_nl_copy_str(e->device, sizeof(e->device), device);
  e->whitelist_count = cpu_to_be32(fw_wl_count());

  fw_nl_broadcast_event("WhitelistStateChange", skb);
}

void fw_nl_send_config_change(u32 flags, u32 ban_time) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_config_change *e;

  nlh = fw_nl_begin(
    &skb, sizeof(*e), FW_MSG_TYPE_CONFIG_CHANGE, atomic_inc_return(&fw_nl_seq));
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->flags = cpu_to_be32(flags);
  e->ban_time = cpu_to_be32(ban_time);
  e->rate_window_seconds = cpu_to_be32(fw_info.rate_window_seconds);
  e->max_packets_per_second = cpu_to_be64(fw_info.max_packets_per_second);
  e->max_bytes_per_second = cpu_to_be64(fw_info.max_bytes_per_second);
  e->max_syn_per_second = cpu_to_be64(fw_info.max_syn_per_second);
  e->max_udp_per_second = cpu_to_be64(fw_info.max_udp_per_second);
  e->max_icmp_per_second = cpu_to_be64(fw_info.max_icmp_per_second);
  e->max_ack_per_second = cpu_to_be64(fw_info.max_ack_per_second);
  e->max_rst_per_second = cpu_to_be64(fw_info.max_rst_per_second);
  e->max_fin_per_second = cpu_to_be64(fw_info.max_fin_per_second);
  e->dynamic_threshold_flags = cpu_to_be32(
    fw_info.dynamic_threshold_enabled ? FW_DYN_THRESHOLD_FLAGS_ENABLED : 0);
  e->dynamic_threshold_ratio_x100 = cpu_to_be32(fw_info.dynamic_threshold_ratio_x100);
  e->baseline_pps = cpu_to_be64(fw_info.baseline_pps);
  e->baseline_bps = cpu_to_be64(fw_info.baseline_bps);
  e->ddos_ban_duration = cpu_to_be32(fw_info.ddos_ban_duration);

  fw_nl_broadcast_event("ConfigChange", skb);
}

/* 命令失败通知（单播回发起方） */
static void fw_nl_send_cmd_result(u32 portid, u16 original_cmd, s32 error_code,
                                  u8 af, const void *addr) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_cmd_result *e;
  int ret;

  nlh = fw_nl_begin(&skb, sizeof(*e), FW_MSG_TYPE_CMD_RESULT, atomic_inc_return(&fw_nl_seq));
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->original_cmd = cpu_to_be16(original_cmd);
  e->pad = 0;
  e->error_code = cpu_to_be32((u32)error_code);
  e->af = af;
  fw_nl_copy_addr(e->addr, af, addr);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("CmdResult 单播失败: %d\n", ret);
}

/* 单守护进程注册确认；accepted 为紧随头之后的独立字节（契约 13 字节） */
static void fw_nl_send_register_ack(u32 portid, u32 seq, u8 accepted) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_daemon_register_ack *e;
  int ret;

  nlh = fw_nl_begin(&skb, sizeof(*e), FW_MSG_TYPE_DAEMON_REGISTER_ACK, seq);
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->accepted = accepted;

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("DaemonRegisterAck 单播失败: %d\n", ret);
}

static void fw_nl_send_config_ack(u32 portid, u32 seq, u32 applied, u32 rejected) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_config_ack *e;
  int ret;

  nlh = fw_nl_begin(&skb, sizeof(*e), FW_MSG_TYPE_CONFIG_ACK, seq);
  if (!nlh)
    return;

  e = nlmsg_data(nlh);
  e->applied_flags = cpu_to_be32(applied);
  e->rejected_flags = cpu_to_be32(rejected);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("ConfigAck 单播失败: %d\n", ret);
}

/* ============================================================================
 * 查询响应：内核 → daemon（单播）
 * ==========================================================================*/

/* 分页归一：limit == 0 取默认页大小；超过硬上限则收紧到硬上限 */
static void fw_nl_page(u32 *limit, u32 page_max) {
  if (!*limit)
    *limit = FW_NL_DEFAULT_PAGE;
  if (*limit > page_max)
    *limit = page_max;
}

/* ============================================================================
 * 分页快照会话
 *
 * LIST_* 原本直接对可变哈希表按下标取页：两次请求之间只要有增删，后面的页就会
 * 漏项或重复。daemon 把这种中间态当成「内核真相」去对账，结果是把仍在生效的封禁
 * 当成已解封，或把同一条目记两次。
 *
 * 这里改成「一次枚举 = 一份冻结行集」：offset == 0 用一趟遍历把整张表拷进行集，
 * 后续页只从行集取，走完即释放；超过 TTL 的会话由下一次分配回收。分配失败或会话
 * 丢失时退回实时分页并告警——降级仍可用，只是丢了冻结语义。
 *
 * 行集必须一趟拷完：fill 以 offset 跳过前 offset 条，分块采集会让大表退化成
 * O(n²)，且每块都是独立遍历，中途增删依旧会让行集错位。
 *
 * 快照会话是内核内部状态，不是线格式报文，因此不叫 fw_nl_*，免得与契约结构混淆。
 * ==========================================================================*/

enum fw_nl_snap_kind {
  FW_NL_SNAP_BANS = 0,
  FW_NL_SNAP_WL,
  FW_NL_SNAP_RATES,
  FW_NL_SNAP_KINDS,
};

/* 会话槽位：三类表各留两份，够「泵周期采样 + 面板手动刷新」并发 */
#define FW_NL_SNAP_SLOTS 6
/* 会话 TTL：一页之内没续上就作废，避免快照长期占内存 */
#define FW_NL_SNAP_TTL (30 * HZ)
/* 单份快照的行数上限：最大行宽约 96B，65536 行约 6.3MB，走 kvcalloc */
#define FW_NL_SNAP_MAX_ROWS 65536U

struct fw_list_snap {
  u32 portid;
  u32 count;
  u32 next;
  unsigned long expires;
  u8 kind;
  bool used;
  /* 按 kind 对应的 fw_ban_row / fw_wl_row / fw_rate_row 数组：fill 直接写进来，
   * 省掉一次等长临时缓冲与逐行搬运 */
  void *rows;
};

static struct fw_list_snap fw_nl_snaps[FW_NL_SNAP_SLOTS];
static DEFINE_MUTEX(fw_nl_snap_lock);

static u32 fw_nl_snap_live_total(u8 kind) {
  switch (kind) {
  case FW_NL_SNAP_BANS:
    return fw_ban_count();
  case FW_NL_SNAP_WL:
    return fw_wl_count();
  default:
    return fw_rate_count();
  }
}

/* kind 对应的行宽：行集与降级路径按它算字节数 */
static size_t fw_nl_row_size(u8 kind) {
  switch (kind) {
  case FW_NL_SNAP_BANS:
    return sizeof(struct fw_ban_row);
  case FW_NL_SNAP_WL:
    return sizeof(struct fw_wl_row);
  default:
    return sizeof(struct fw_rate_row);
  }
}

/* 实时取一页到 kind 对应的行数组（offset == 0 即整表），行集与降级路径共用 */
static u32 fw_nl_snap_live_page(u8 kind, u32 offset, u32 limit, void *out) {
  switch (kind) {
  case FW_NL_SNAP_BANS:
    return fw_ban_fill_entries(offset, limit, out);
  case FW_NL_SNAP_WL:
    return fw_wl_fill_entries(offset, limit, out);
  default:
    return fw_rate_fill_entries(offset, limit, out);
  }
}

static void fw_nl_snap_release_locked(struct fw_list_snap *s) {
  kvfree(s->rows);
  memset(s, 0, sizeof(*s));
}

static struct fw_list_snap *fw_nl_snap_find_locked(u8 kind, u32 portid, u32 offset) {
  u32 i;

  for (i = 0; i < FW_NL_SNAP_SLOTS; i++) {
    struct fw_list_snap *s = &fw_nl_snaps[i];

    if (!s->used || s->kind != kind || s->portid != portid || s->next != offset)
      continue;
    if (time_after(jiffies, s->expires)) {
      fw_nl_snap_release_locked(s);
      return NULL;
    }
    return s;
  }
  return NULL;
}

/*
 * 分配一个会话槽并把行集容量设为 count（后续由调用方一趟填满）。
 * count 为 0、超过行数上限或内存不够时返回 NULL，调用方退回实时分页。
 */
static struct fw_list_snap *fw_nl_snap_alloc_locked(u8 kind, u32 portid, u32 count) {
  struct fw_list_snap *s = NULL;
  void *rows;
  u32 i;

  if (!count || count > FW_NL_SNAP_MAX_ROWS)
    return NULL;

  for (i = 0; i < FW_NL_SNAP_SLOTS; i++) {
    if (!fw_nl_snaps[i].used) {
      s = &fw_nl_snaps[i];
      break;
    }
  }
  if (!s) {
    for (i = 0; i < FW_NL_SNAP_SLOTS; i++) {
      if (time_after(jiffies, fw_nl_snaps[i].expires)) {
        fw_nl_snap_release_locked(&fw_nl_snaps[i]);
        s = &fw_nl_snaps[i];
        break;
      }
    }
  }
  if (!s) {
    /* 仍然满：回收最早到期的（最不可能还在续页），保证新枚举不会无故降级 */
    s = &fw_nl_snaps[0];
    for (i = 1; i < FW_NL_SNAP_SLOTS; i++)
      if (time_before(fw_nl_snaps[i].expires, s->expires))
        s = &fw_nl_snaps[i];
    fw_nl_snap_release_locked(s);
  }

  /* 先分配成功再占用槽位：失败时槽位保持空闲，不能留下 used=true 的半成品 */
  rows = kvcalloc(count, fw_nl_row_size(kind), GFP_KERNEL);
  if (!rows)
    return NULL;

  memset(s, 0, sizeof(*s));
  s->portid = portid;
  s->kind = kind;
  s->used = true;
  s->count = count;
  s->rows = rows;
  s->expires = jiffies + FW_NL_SNAP_TTL;
  return s;
}

/* 释放全部会话（netlink 退出时）；行集是本模块的拷贝，不引用任何表节点。 */
static void fw_nl_snap_reset(void) {
  u32 i;

  mutex_lock(&fw_nl_snap_lock);
  for (i = 0; i < FW_NL_SNAP_SLOTS; i++)
    if (fw_nl_snaps[i].used)
      fw_nl_snap_release_locked(&fw_nl_snaps[i]);
  mutex_unlock(&fw_nl_snap_lock);
}

/*
 * 取一页：offset == 0 建立新快照（一页能装下时直接实时填，不建会话），
 * 否则必须在会话里续页。
 * *total 返回「本次枚举的总条数」（快照条数，或降级时的实时表计数）。
 */
static u32 fw_nl_snap_page(u8 kind, u32 portid, u32 offset, u32 limit, void *out, u32 *total) {
  struct fw_list_snap *s = NULL;
  size_t row_size = fw_nl_row_size(kind);
  u32 live, got = 0;

  mutex_lock(&fw_nl_snap_lock);
  live = fw_nl_snap_live_total(kind);

  if (!offset) {
    /* 一页能取完：实时填一页就够，省掉整表拷贝与一个会话槽 */
    if (live <= limit) {
      mutex_unlock(&fw_nl_snap_lock);
      got = fw_nl_snap_live_page(kind, 0, limit, out);
      *total = got > live ? got : live;
      return got;
    }

    /* 不主动作废旧会话：同一 portid 上「泵采样 + 面板刷新」可能同时在枚举，
     * 新枚举若把对方那份删掉，对方下一页就只能退回实时分页。槽位不够时由
     * 下面的 alloc 按 TTL/LRU 回收。 */
    s = fw_nl_snap_alloc_locked(kind, portid, live);
    if (s) {
      /* 一趟拷完：分块采集既 O(n²)，又会在两次遍历之间漏掉增删的行 */
      s->count = fw_nl_snap_live_page(kind, 0, s->count, s->rows);
      if (live && !s->count) {
        /* 采集失败：不能把空表当成「内核真相」报给 daemon */
        fw_nl_snap_release_locked(s);
        s = NULL;
      } else {
        s->next = 0;
        s->expires = jiffies + FW_NL_SNAP_TTL;
      }
    }
  } else {
    s = fw_nl_snap_find_locked(kind, portid, offset);
  }

  if (!s) {
    mutex_unlock(&fw_nl_snap_lock);
    /* 只有「表里确实还有这些行、却找不到会话」才值得告警；枚举已走完的收尾空页
     * 与降级后的末页都属于正常情况。 */
    if (offset && offset < live)
      pr_warn_ratelimited(
        "netlink: 分页快照缺失（kind=%u offset=%u），退回实时分页\n", kind, offset);
    *total = live;
    return fw_nl_snap_live_page(kind, offset, limit, out);
  }

  *total = s->count;
  if (offset < s->count) {
    got = min_t(u32, limit, s->count - offset);
    memcpy(out, (char *)s->rows + (size_t)offset * row_size, (size_t)got * row_size);
  }
  s->next = offset + got;
  if (s->next >= s->count)
    fw_nl_snap_release_locked(s); /* 枚举走完 */
  else
    s->expires = jiffies + FW_NL_SNAP_TTL;
  mutex_unlock(&fw_nl_snap_lock);
  return got;
}

static void fw_nl_send_bans_page(u32 portid, u32 seq, u32 offset, u32 limit) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_list_bans_response *r;
  struct fw_ban_row *rows;
  struct fw_ban_entry *out;
  u32 got, total = 0, i;
  int ret;

  fw_nl_page(&limit, FW_NL_BANS_PAGE_MAX);

  rows = kvcalloc(limit ? limit : 1, sizeof(*rows), GFP_KERNEL);
  if (!rows) {
    fw_nl_send_cmd_result(
      portid, FW_MSG_TYPE_LIST_BANS_QUERY, -ENOMEM, FW_ADDR_FAMILY_INET, NULL);
    return;
  }
  got = fw_nl_snap_page(FW_NL_SNAP_BANS, portid, offset, limit, rows, &total);

  nlh = fw_nl_begin(
    &skb, sizeof(*r) + got * sizeof(*out), FW_MSG_TYPE_LIST_BANS_RESPONSE, seq);
  if (!nlh) {
    kvfree(rows);
    return;
  }

  r = nlmsg_data(nlh);
  r->count = cpu_to_be32(got);
  r->total = cpu_to_be32(total);
  r->offset = cpu_to_be32(offset);

  out = (struct fw_ban_entry *)(r + 1);
  for (i = 0; i < got; i++) {
    const struct fw_ban_row *br = &rows[i];

    out[i].af = br->af;
    out[i].is_permanent = br->is_permanent;
    out[i].prefix_len = br->prefix_len;
    out[i].duration_secs = cpu_to_be32(br->duration_secs);
    out[i].banned_at = cpu_to_be64(br->banned_at);
    fw_nl_copy_addr(out[i].addr, br->af, &br->addr);
    fw_nl_copy_str(out[i].jail_name, sizeof(out[i].jail_name), br->jail_name);
    fw_nl_copy_str(out[i].reason, sizeof(out[i].reason), br->reason);
  }

  kvfree(rows);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("ListBansResponse 单播失败: %d\n", ret);
}

static void fw_nl_send_stats_response(u32 portid, u32 seq) {
  struct fw_stats_snapshot s;
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_stats_response *r;
  int ret;

  fw_stats_snapshot(&s);

  nlh = fw_nl_begin(&skb, sizeof(*r), FW_MSG_TYPE_STATS_RESPONSE, seq);
  if (!nlh)
    return;

  r = nlmsg_data(nlh);
  r->current_bans = cpu_to_be64(fw_ban_count());
  r->total_bans = cpu_to_be64(s.total_bans);
  r->total_unbans = cpu_to_be64(s.total_unbans);
  r->whitelist_count = cpu_to_be64(fw_wl_count());
  r->packets_dropped = cpu_to_be64(s.packets_dropped);
  r->packets_accepted = cpu_to_be64(s.packets_accepted);
  r->ban_capacity = cpu_to_be32(fw_info.max_ban_entries);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("StatsResponse 单播失败: %d\n", ret);
}

static void fw_nl_send_whitelist_page(u32 portid, u32 seq, u32 offset, u32 limit) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_list_whitelist_response *r;
  struct fw_whitelist_entry *out;
  struct fw_wl_row *rows;
  u32 got, total = 0, i;
  int ret;

  fw_nl_page(&limit, FW_NL_WL_PAGE_MAX);

  rows = kvcalloc(limit ? limit : 1, sizeof(*rows), GFP_KERNEL);
  if (!rows) {
    fw_nl_send_cmd_result(portid, FW_MSG_TYPE_LIST_WHITELIST_QUERY, -ENOMEM,
                          FW_ADDR_FAMILY_INET, NULL);
    return;
  }
  got = fw_nl_snap_page(FW_NL_SNAP_WL, portid, offset, limit, rows, &total);

  nlh = fw_nl_begin(&skb, sizeof(*r) + got * sizeof(*out),
                    FW_MSG_TYPE_LIST_WHITELIST_RESPONSE, seq);
  if (!nlh) {
    kvfree(rows);
    return;
  }

  r = nlmsg_data(nlh);
  r->count = cpu_to_be32(got);
  r->total = cpu_to_be32(total);
  r->offset = cpu_to_be32(offset);

  out = (struct fw_whitelist_entry *)(r + 1);
  for (i = 0; i < got; i++) {
    const struct fw_wl_row *wr = &rows[i];

    out[i].af = wr->af;
    out[i].prefix_len = wr->prefix_len;
    fw_nl_copy_addr(out[i].addr, wr->af, &wr->addr);
    fw_nl_copy_str(out[i].device, sizeof(out[i].device), wr->device_name);
  }

  kvfree(rows);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("ListWhitelistResponse 单播失败: %d\n", ret);
}

/*
 * 全局速率的「包/秒」「字节/秒」折算。
 *
 * 这两个字段的定义是「自上次查询以来的平均速率」，而查询周期由 daemon 决定
 * （旧实现把它硬编码成 2 秒，daemon 侧改周期即静默出错）。这里记录两次响应
 * 之间的实际 jiffies 间隔来折算：首次查询没有基准，退回当前窗口长度。
 */
static u32 fw_nl_rates_elapsed_secs(void) {
  unsigned long now = jiffies;
  u64 ms;
  u32 elapsed;

  if (!fw_nl_rates_last_jiffies) {
    elapsed = READ_ONCE(fw_info.rate_window_seconds);
  } else {
    ms = jiffies_to_msecs(now - fw_nl_rates_last_jiffies);
    elapsed = (u32)((ms + 999) / 1000);
  }

  fw_nl_rates_last_jiffies = now;

  return elapsed ? elapsed : 1;
}

static void fw_nl_send_rates_page(u32 portid, u32 seq, u32 offset, u32 limit) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_list_rates_response *r;
  struct fw_rate_entry *out;
  struct fw_rate_row *rows;
  u64 pps, bps;
  u32 got, total = 0, i;
  int ret;

  /*
   * 全局速率只在首页结算：fw_stats_take_traffic 会清零累计计数，每页都取会把
   * 「页间隔（毫秒级）」当成查询周期，后续页的 global_pps/bps 掉到接近 0。
   * 后续页复用首页那一组读数。
   */
  if (offset == 0) {
    u64 bytes = 0;
    u64 pkts = fw_stats_take_traffic(&bytes);
    u32 elapsed = fw_nl_rates_elapsed_secs();

    pps = pkts / elapsed;
    bps = bytes / elapsed;
    fw_nl_rates_last_pps = pps;
    fw_nl_rates_last_bps = bps;
  } else {
    pps = fw_nl_rates_last_pps;
    bps = fw_nl_rates_last_bps;
  }

  fw_nl_page(&limit, FW_NL_RATES_PAGE_MAX);

  rows = kvcalloc(limit ? limit : 1, sizeof(*rows), GFP_KERNEL);
  if (!rows) {
    fw_nl_send_cmd_result(
      portid, FW_MSG_TYPE_LIST_RATES_QUERY, -ENOMEM, FW_ADDR_FAMILY_INET, NULL);
    return;
  }
  got = fw_nl_snap_page(FW_NL_SNAP_RATES, portid, offset, limit, rows, &total);

  nlh = fw_nl_begin(
    &skb, sizeof(*r) + got * sizeof(*out), FW_MSG_TYPE_LIST_RATES_RESPONSE, seq);
  if (!nlh) {
    kvfree(rows);
    return;
  }

  r = nlmsg_data(nlh);
  r->count = cpu_to_be32(got);
  r->total = cpu_to_be32(total);
  r->offset = cpu_to_be32(offset);
  r->global_pps = cpu_to_be64(pps);
  r->global_bps = cpu_to_be64(bps);

  out = (struct fw_rate_entry *)(r + 1);
  for (i = 0; i < got; i++) {
    const struct fw_rate_row *rr = &rows[i];

    out[i].af = rr->af;
    memset(out[i].pad, 0, sizeof(out[i].pad));
    out[i].packets = cpu_to_be64(rr->packets);
    out[i].bytes = cpu_to_be64(rr->bytes);
    out[i].syn_packets = cpu_to_be64(rr->syn_packets);
    out[i].udp_packets = cpu_to_be64(rr->udp_packets);
    out[i].icmp_packets = cpu_to_be64(rr->icmp_packets);
    out[i].ack_packets = cpu_to_be64(rr->ack_packets);
    out[i].rst_packets = cpu_to_be64(rr->rst_packets);
    out[i].fin_packets = cpu_to_be64(rr->fin_packets);
    out[i].unique_ports = cpu_to_be32(rr->unique_ports);
    fw_nl_copy_addr(out[i].addr, rr->af, &rr->addr);
  }

  kvfree(rows);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("ListRatesResponse 单播失败: %d\n", ret);
}

static void fw_nl_send_analysis_response(u32 portid, u32 seq) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  struct fw_analysis_response *r;
  struct fw_analysis_snapshot *s;
  u32 i;
  int ret;

  s = kmalloc(sizeof(*s), GFP_KERNEL);
  if (!s) {
    fw_nl_send_cmd_result(
      portid, FW_MSG_TYPE_ANALYSIS_QUERY, -ENOMEM, FW_ADDR_FAMILY_INET, NULL);
    return;
  }
  fw_stats_read_analysis(s);

  nlh = fw_nl_begin(&skb, sizeof(*r), FW_MSG_TYPE_ANALYSIS_RESPONSE, seq);
  if (!nlh) {
    kfree(s);
    return;
  }

  r = nlmsg_data(nlh);
  for (i = 0; i < FW_PKT_SIZE_BUCKETS; i++)
    r->pkt_sizes[i] = cpu_to_be64(s->pkt_sizes[i]);
  for (i = 0; i < FW_TTL_BUCKETS; i++)
    r->ttl_dist[i] = cpu_to_be64(s->ttl_dist[i]);
  r->ip_frag_total = cpu_to_be64(s->ip_frag_total);
  r->ip_frag_count = cpu_to_be64(s->ip_frag_count);

  r->udp_port_count = cpu_to_be32(s->udp_count);
  r->udp_port_capacity = cpu_to_be32(s->udp_capacity);
  for (i = 0; i < FW_ANALYSIS_UDP_PACK_MAX; i++) {
    r->udp_ports[i].port = cpu_to_be16(s->udp[i].port);
    r->udp_ports[i].packets = cpu_to_be64(s->udp[i].packets);
    r->udp_ports[i].bytes = cpu_to_be64(s->udp[i].bytes);
    r->udp_ports[i].last_seen_secs = cpu_to_be64(s->udp[i].last_seen_secs);
  }

  r->icmp_type_count = cpu_to_be32(s->icmp_count);
  r->icmp_type_capacity = cpu_to_be32(s->icmp_capacity);
  for (i = 0; i < FW_ANALYSIS_ICMP_PACK_MAX; i++) {
    r->icmp_types[i].type = s->icmp[i].type;
    r->icmp_types[i].code = s->icmp[i].code;
    r->icmp_types[i].packets = cpu_to_be64(s->icmp[i].packets);
    r->icmp_types[i].bytes = cpu_to_be64(s->icmp[i].bytes);
    r->icmp_types[i].last_seen_secs = cpu_to_be64(s->icmp[i].last_seen_secs);
  }

  r->port_scan_count = cpu_to_be32(s->port_scan_count);
  r->port_scan_threshold = cpu_to_be32(s->port_scan_threshold);
  for (i = 0; i < PORT_SCAN_MAX_RESULTS; i++) {
    r->port_scanners[i].af = s->port_scanners[i].af;
    memset(r->port_scanners[i].pad, 0, sizeof(r->port_scanners[i].pad));
    fw_nl_copy_addr(r->port_scanners[i].addr, s->port_scanners[i].af,
                    &s->port_scanners[i].addr);
    r->port_scanners[i].metric = cpu_to_be32(s->port_scanners[i].metric);
    r->port_scanners[i].packets = cpu_to_be64(s->port_scanners[i].packets);
  }

  r->service_probe_count = cpu_to_be32(s->service_probe_count);
  r->service_probe_threshold = cpu_to_be32(s->service_probe_threshold);
  for (i = 0; i < SERVICE_PROBE_MAX_RESULTS; i++) {
    r->service_probes[i].af = s->service_probes[i].af;
    memset(r->service_probes[i].pad, 0, sizeof(r->service_probes[i].pad));
    fw_nl_copy_addr(r->service_probes[i].addr, s->service_probes[i].af,
                    &s->service_probes[i].addr);
    r->service_probes[i].metric = cpu_to_be32(s->service_probes[i].metric);
    r->service_probes[i].packets = cpu_to_be64(s->service_probes[i].packets);
  }

  kfree(s);

  ret = netlink_unicast(fw_nl_sock, skb, portid, MSG_DONTWAIT);
  if (ret < 0)
    pr_warn_ratelimited("AnalysisResponse 单播失败: %d\n", ret);
}

/* ============================================================================
 * 接收：daemon → 内核
 * ==========================================================================*/

/*
 * 应用 SET_CONFIG 的一个子集，返回**被拒绝**的标志位（0 表示全部接受）。
 *
 * ban_time 的默认时长是模块参数 fw_ban_time（契约 procfs.fwidl 的
 * BAN_DEFAULT 明示「使用内核默认时长 fw_ban_time」），因此这里直接写该参数，
 * 不再另设 fw_info.ban_time —— 旧实现同时维护两份并需要手工同步（见旧
 * procfs.c 的「同步到 fw_info.ban_time，消除双变量不一致」注释），是漂移源。
 */
static u32 fw_nl_apply_config(const struct fw_set_config *c) {
  u32 flags = be32_to_cpu(c->flags);
  u32 rejected = 0;

  if (flags & FW_CONFIG_FLAGS_BAN_TIME) {
    u32 v = be32_to_cpu(c->ban_time);

    if (v < FW_BAN_TIME_MIN || v > FW_BAN_TIME_MAX)
      rejected |= FW_CONFIG_FLAGS_BAN_TIME;
    else
      WRITE_ONCE(fw_ban_time, v);
  }

  if (flags & FW_CONFIG_FLAGS_RATE_WINDOW) {
    u32 v = be32_to_cpu(c->rate_window_seconds);

    if (!v || v > 60) {
      rejected |= FW_CONFIG_FLAGS_RATE_WINDOW;
    } else if (v != READ_ONCE(fw_info.rate_window_seconds)) {
      WRITE_ONCE(fw_info.rate_window_seconds, v);
      smp_wmb();
      WRITE_ONCE(fw_info.rate_window_jiffies, v * HZ);
      /* 只有窗口长度真的变了，旧条目的窗口起点才失去意义；重复下发相同
       * 窗口（daemon 周期配置）不得清表，否则累计速率每轮被清零。 */
      fw_rate_clear_all();
    }
  }

#define FW_NL_APPLY_U64(bit, field, val) \
  do {                                   \
    if (flags & (bit)) {                 \
      u64 v = be64_to_cpu(val);          \
      if (!v)                            \
        rejected |= (bit);               \
      else                               \
        WRITE_ONCE(fw_info.field, v);    \
    }                                    \
  } while (0)

  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_PPS, max_packets_per_second, c->max_packets_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_BPS, max_bytes_per_second, c->max_bytes_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_SYN, max_syn_per_second, c->max_syn_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_UDP, max_udp_per_second, c->max_udp_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_ICMP, max_icmp_per_second, c->max_icmp_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_ACK, max_ack_per_second, c->max_ack_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_RST, max_rst_per_second, c->max_rst_per_second);
  FW_NL_APPLY_U64(FW_CONFIG_FLAGS_MAX_FIN, max_fin_per_second, c->max_fin_per_second);
#undef FW_NL_APPLY_U64

  if (flags & FW_CONFIG_FLAGS_DYNAMIC_THRESHOLD) {
    u32 dt = be32_to_cpu(c->dynamic_threshold_flags);
    u32 ratio = be32_to_cpu(c->dynamic_threshold_ratio_x100);

    if (!ratio) {
      rejected |= FW_CONFIG_FLAGS_DYNAMIC_THRESHOLD;
    } else {
      WRITE_ONCE(fw_info.dynamic_threshold_ratio_x100, ratio);
      WRITE_ONCE(fw_info.dynamic_threshold_enabled, !!(dt & FW_DYN_THRESHOLD_FLAGS_ENABLED));
    }
  }

  /*
   * 三个检测开关共用 dynamic_threshold_flags 这个 u32：新加位而不加字段，
   * SET_CONFIG 的长度因此保持不变，旧内核只是忽略未知的 flags 位。
   * 动态阈值启用时必须带 ratio；关闭时不再要求 ratio（旧分支的「ratio 为 0
   * 即拒绝」语义保留给单独使用 DYNAMIC_THRESHOLD 位的调用方）。
   */
  if (flags & FW_CONFIG_FLAGS_THRESHOLD_TOGGLES) {
    u32 dt = be32_to_cpu(c->dynamic_threshold_flags);
    u32 ratio = be32_to_cpu(c->dynamic_threshold_ratio_x100);
    bool dyn = !!(dt & FW_DYN_THRESHOLD_FLAGS_ENABLED);

    if (dyn && !ratio) {
      rejected |= FW_CONFIG_FLAGS_THRESHOLD_TOGGLES;
    } else {
      WRITE_ONCE(fw_info.static_threshold_enabled, !!(dt & FW_DYN_THRESHOLD_FLAGS_STATIC));
      WRITE_ONCE(fw_info.ddos_detection_enabled,
                 !!(dt & FW_DYN_THRESHOLD_FLAGS_DDOS_DETECTION));
      WRITE_ONCE(fw_info.dynamic_threshold_enabled, dyn);
      if (dyn)
        WRITE_ONCE(fw_info.dynamic_threshold_ratio_x100, ratio);
    }
  }

  if (flags & FW_CONFIG_FLAGS_BASELINE_UPDATE)
    fw_rate_update_baseline(be64_to_cpu(c->baseline_pps), be64_to_cpu(c->baseline_bps));

  if (flags & FW_CONFIG_FLAGS_DDOS_BAN_DURATION) {
    u32 v = be32_to_cpu(c->ddos_ban_duration);

    /*
     * 0 表示走 fw_ban_time（见 DEFAULT_DDOS_BAN_DURATION）；非零不得超过
     * FW_BAN_TIME_MAX——更长的时长在 fw_state.c 恢复时会被当成损坏行丢弃
     * （以 365 天为界），封禁重启后静默消失。
     */
    if (v > FW_BAN_TIME_MAX)
      rejected |= FW_CONFIG_FLAGS_DDOS_BAN_DURATION;
    else
      WRITE_ONCE(fw_info.ddos_ban_duration, v);
  }

  return rejected;
}

/*
 * 封禁/解封指令。prefix_len 由 daemon 下发（32/128 = 精确单机，与加该字段之前
 * 的语义等价）；越界前缀长度由封禁表按 -EINVAL 拒绝。条目身份是三元组
 * (af, addr, prefix_len)，故解封必须带同一个前缀长度才能命中。
 */
static void fw_nl_handle_ban(u32 portid, u16 type, u8 af, u8 prefix_len,
                             const void *addr, u32 duration, const char *reason) {
  int ret;

  if (type == FW_MSG_TYPE_UNBAN_IP) {
    ret = fw_ban_del(af, addr, prefix_len, true);
    if (ret)
      fw_nl_send_cmd_result(portid, type, ret, af, addr);
    return;
  }

  /*
   * 超过 FW_BAN_TIME_MAX 的时长在 fw_state.c 恢复时会被当成损坏行丢弃（以
   * 365 天为界），封禁重启后静默消失，故在入口直接拒绝，经 CmdResult 回传。
   */
  if (duration > FW_BAN_TIME_MAX) {
    fw_nl_send_cmd_result(portid, type, -EINVAL, af, addr);
    return;
  }

  /* 封禁理由缺省为 "manual"，便于在 bans 列表里辨识来源。
   * 情报前置条目（reason 以 "intel:" 开头）走跳过泛洪闸门的入口：名单重建是
   * daemon 的一次性批量下发，与攻击触发的动态封禁共用 200 条/秒的闸门会把真正
   * 的实时封禁挤掉。白名单前检与容量检查仍照常生效。 */
  if (strncmp(reason, FW_BAN_REASON_INTEL_PREFIX, FW_BAN_REASON_INTEL_PREFIX_LEN) == 0)
    ret = fw_ban_intel_add(af, addr, prefix_len, duration, reason, NULL, true);
  else
    ret = fw_ban_try_add(
      af, addr, prefix_len, duration, reason[0] ? reason : "manual", NULL, true);
  if (ret)
    fw_nl_send_cmd_result(portid, type, ret, af, addr);
}

/*
 * 白名单增删。成功后的 WHITELIST_STATE_CHANGE 由本函数推送：fw_wl_add /
 * fw_wl_remove 自身不推送事件（与 fw_ban_try_add / fw_ban_del 不同，后者在
 * notify=true 时自行推送），因此这里若漏推，daemon 就看不到白名单变化。
 */
static void fw_nl_handle_whitelist(u32 portid, u16 type, u8 af, const void *addr,
                                   u8 prefix_len, const char *device) {
  bool adding = type == FW_MSG_TYPE_ADD_WHITELIST;
  int ret;

  /*
   * 地址校验必须在归一化前做：主机的原始地址决定它是不是 0.0.0.0 / :: / 回环 /
   * 组播这类不可作为白名单目标的地址。归一化后还要再查一次，因为 1.2.3.4/0 这种
   * 请求会归一化成 0.0.0.0/0 / ::/0——它覆盖全部地址（白名单短路一切封禁），
   * 删除时还会经 fw_wl_remove → fw_ban_del_matching 的前缀匹配清空整张封禁表。
   * 前缀长度与地址族也要在这里挡：fw_addr_normalize 按 prefix_len 算掩码，
   * 越界前缀是未定义移位。
   */
  if ((af != FW_AF_INET && af != FW_AF_INET6) ||
      prefix_len > fw_max_prefix_len(af) || !fw_addr_is_valid(af, addr)) {
    fw_nl_send_cmd_result(portid, type, -EINVAL, af, addr);
    return;
  }

  /*
   * 入参约定是**已归一化**地址：fw_wl_add / fw_wl_remove 按 (af, 归一化地址,
   * prefix_len) 去重、并按归一化地址查删。procfs 路径自归一化，netdev 路径由
   * fw_netdev.c 保证；这条若漏了，加 <网络地址>/<prefix> 会入表成主机位非零的
   * 键——与 procfs 加的同一子网各占一条，且按网络地址 remove 查不到。故这里与
   * procfs 同序归一化，且是原地改：后续的移表与事件推送都用归一化值。
   * 归一化会把主机位清零，故需再次校验（见上）。
   */
  fw_addr_normalize(af, (void *)addr, prefix_len);
  if (!fw_addr_is_valid(af, addr)) {
    fw_nl_send_cmd_result(portid, type, -EINVAL, af, addr);
    return;
  }

  if (adding)
    ret = fw_wl_add(af, addr, prefix_len, device[0] ? device : NULL);
  else
    ret = fw_wl_remove(af, addr, prefix_len);

  if (ret) {
    fw_nl_send_cmd_result(portid, type, ret, af, addr);
    return;
  }

  fw_nl_send_whitelist_state_change(adding ? FW_WHITELIST_ACTION_ADD : FW_WHITELIST_ACTION_REMOVE,
                                    af, addr, prefix_len, device);
}

/*
 * 探测内核记着的旧守护进程 portid 是否仍有一个存活的 socket。
 *
 * 判据：向该 portid 单播一条报文，取返回码。返回 -ECONNREFUSED 说明该 portid 已无
 * socket（本机实测：`netlink_unicast(已死 portid) = -ECONNREFUSED`）；对存活 socket
 * 返回接收方缓冲区剩余字节数（为正）。**只有 -ECONNREFUSED 算已死**：接收队列满的
 * 存活 socket 会返回 -EAGAIN，把它当成已死会让一个只是暂时处理不过来的 daemon 被
 * 顶掉，而它连一条撤销通知都收不到。其余错误（含内存紧张时的分配失败）一律按
 * 「仍活着」处理，保持互斥语义。
 *
 * 为什么必须有它：daemon 崩溃（SIGKILL / OOM / panic）不会发出任何注销报文，
 * 内核与用户态都没有这种报文，于是「旧 daemon 是否还在」只能靠探活或等超时。
 *
 * 副作用与失败处置：旧 daemon 若真还活着，会收到这条全零报文，其自定义头魔数
 * 校验必失败，只记一次 malformed 告警，不执行指令、不改状态。skb 分配不出来时
 * 按「仍活着」处理（返回 true），保持原互斥语义，不因内存紧张而误放行。
 */
static bool fw_nl_daemon_alive(void) {
  struct sk_buff *skb;
  struct nlmsghdr *nlh;
  int rc;

  skb = nlmsg_new(FW_NL_PROBE_PAYLOAD, GFP_KERNEL);
  if (!skb)
    return true;

  nlh = nlmsg_put(skb, 0, 0, 0, FW_NL_PROBE_PAYLOAD, 0);
  if (!nlh) {
    kfree_skb(skb); /* 尚未交给 netlink，失败时须自行释放 */
    return true;
  }
  memset(nlmsg_data(nlh), 0, FW_NL_PROBE_PAYLOAD);

  rc = netlink_unicast(fw_nl_sock, skb, fw_nl_daemon_portid, MSG_DONTWAIT);
  return rc != -ECONNREFUSED;
}

static void fw_nl_recv_msg_body(struct sk_buff *skb) {
  while (skb->len >= nlmsg_total_size(0)) {
    struct nlmsghdr *nlh;
    struct fw_msg_hdr *h;
    size_t payload;
    u32 portid = NETLINK_CB(skb).portid;
    u16 type;

    /*
     * fw_exit() 先置位 shutting_down，但要到最后一步才销毁 netlink socket：
     * 这个窗口里 daemon 仍能下发 BAN_IP / ADD_WHITELIST 等指令，而 ban / wl /
     * rate / stats 表已被清表释放——照常处理就是 UAF，并会在卸载后重建出无人
     * 回收的定时器。故关闭中一律丢弃，不改表、不广播。skb 由 netlink 核心在
     * input 回调返回后释放，这里直接 return 是安全的。
     */
    if (fw_is_shutting_down()) {
      pr_debug_ratelimited("netlink: 模块关闭中，丢弃指令\n");
      return;
    }

    nlh = nlmsg_hdr(skb);

    if (!nlmsg_ok(nlh, skb->len))
      break;

    payload = nlh->nlmsg_len - NLMSG_HDRLEN;
    if (payload < sizeof(*h)) {
      pr_warn_ratelimited("netlink: 载荷过短 %zu < %zu\n", payload, sizeof(*h));
      goto next;
    }

    h = nlmsg_data(nlh);
    if (be32_to_cpu(h->magic) != FW_NL_MAGIC) {
      pr_warn_ratelimited("netlink: magic 不匹配 0x%x\n", be32_to_cpu(h->magic));
      goto next;
    }

    /* 任意本地进程都能连 NETLINK_USERSOCK，控制面必须要求 CAP_NET_ADMIN */
    if (!netlink_capable(skb, CAP_NET_ADMIN)) {
      pr_warn_ratelimited("netlink: 拒绝无 CAP_NET_ADMIN 的指令\n");
      goto next;
    }

    type = be16_to_cpu(h->msg_type);

    /* ---- 单守护进程互斥：不同 portid 抢注册时，先探活旧 portid ---- */
    if (type == FW_MSG_TYPE_DAEMON_REGISTER) {
      unsigned long flags;
      bool reject = false;

      spin_lock_irqsave(&fw_nl_daemon_lock, flags);
      if (fw_nl_daemon_portid && portid != fw_nl_daemon_portid) {
        bool within_timeout = time_before(jiffies, fw_nl_daemon_activity + FW_NL_DAEMON_TIMEOUT);

        if (within_timeout) {
          /* 释放锁后再探活（netlink_unicast 不可在持锁时调用） */
          u32 old_portid = fw_nl_daemon_portid;
          spin_unlock_irqrestore(&fw_nl_daemon_lock, flags);
          if (fw_nl_daemon_alive()) {
            pr_warn("netlink: 拒绝注册 portid=%u（已注册 %u 仍活跃）\n", portid, old_portid);
            fw_nl_send_register_ack(portid, be32_to_cpu(h->seq), 0);
            goto next;
          }
          pr_info("netlink: 原守护进程 portid=%u 已死，portid=%u 立即接管\n",
                  old_portid, portid);
          /* 重新加锁以完成注册 */
          spin_lock_irqsave(&fw_nl_daemon_lock, flags);
          /* 探活期间可能有第三个 daemon 抢先注册，需重新校验 */
          if (fw_nl_daemon_portid != old_portid && fw_nl_daemon_portid != portid) {
            pr_warn("netlink: 注册期间 portid 已变更为 %u，放弃注册\n", fw_nl_daemon_portid);
            spin_unlock_irqrestore(&fw_nl_daemon_lock, flags);
            fw_nl_send_register_ack(portid, be32_to_cpu(h->seq), 0);
            goto next;
          }
        }
      }
      fw_nl_daemon_portid = portid;
      fw_nl_daemon_activity = jiffies;
      spin_unlock_irqrestore(&fw_nl_daemon_lock, flags);

      if (!reject) {
        pr_info("netlink: 守护进程已注册 portid=%u\n", portid);
        fw_nl_send_register_ack(portid, be32_to_cpu(h->seq), 1);
      }
      goto next;
    }

    {
      unsigned long flags;
      u32 registered_portid;

      spin_lock_irqsave(&fw_nl_daemon_lock, flags);
      registered_portid = fw_nl_daemon_portid;
      if (!registered_portid) {
        spin_unlock_irqrestore(&fw_nl_daemon_lock, flags);
        pr_warn_ratelimited("netlink: 无守护进程注册，丢弃类型 %u\n", type);
        /*
         * 回一条失败回执，而不是只留 pr_warn：下发方（例如模块重载后尚未续约的
         * daemon）否则会把 sendto 成功读成「指令已执行」，面板与底账显示已封，
         * 内核一个包也不丢。CmdResult 是契约里已有的「仅失败时推送」通道。
         */
        fw_nl_send_cmd_result(portid, type, -EPERM, FW_ADDR_FAMILY_INET, NULL);
        goto next;
      }
      if (portid != registered_portid) {
        /*
         * 租约只能通过 DAEMON_REGISTER 取得（那条路径会先探活旧持有者）。这里不做
         * 「30 秒静默即接管」：静默不等于死亡，卡死的 daemon 同样静默；而免握手的
         * 接管等于允许任何具备 CAP_NET_ADMIN 的进程顶替执行面。
         */
        spin_unlock_irqrestore(&fw_nl_daemon_lock, flags);
        pr_warn_ratelimited("netlink: 拒绝未注册 portid=%u 的指令\n", portid);
        fw_nl_send_cmd_result(portid, type, -EPERM, FW_ADDR_FAMILY_INET, NULL);
        goto next;
      }
      fw_nl_daemon_activity = jiffies;
      spin_unlock_irqrestore(&fw_nl_daemon_lock, flags);
    }

    switch (type) {
    case FW_MSG_TYPE_BAN_IP:
    case FW_MSG_TYPE_UNBAN_IP: {
      const struct fw_ban_ip *c;

      if (payload < sizeof(*c)) {
        pr_warn_ratelimited("netlink: BAN/UNBAN 载荷过短 %zu\n", payload);
        break;
      }
      /*
       * 批处理竞态：外层 while 循环顶部的 shutting_down 检查只在第一条消息前
       * 做一次；fw_exit() 可能在处理前一条消息期间完成清表，此时 ban/wl/rate
       * 表已销毁，继续调用会 UAF。修改操作前再检一次。
       */
      if (fw_is_shutting_down())
        break;
      c = (const struct fw_ban_ip *)h;
      fw_nl_handle_ban(portid, type, c->af, c->prefix_len, c->addr,
                       be32_to_cpu(c->duration_secs), (const char *)c->reason);
      break;
    }

    case FW_MSG_TYPE_ADD_WHITELIST:
    case FW_MSG_TYPE_REMOVE_WHITELIST: {
      const struct fw_add_whitelist *c;

      if (payload < sizeof(*c)) {
        pr_warn_ratelimited("netlink: 白名单载荷过短 %zu\n", payload);
        break;
      }
      if (fw_is_shutting_down())
        break;
      c = (const struct fw_add_whitelist *)h;
      fw_nl_handle_whitelist(
        portid, type, c->af, c->addr, c->prefix_len, (const char *)c->device);
      break;
    }

    case FW_MSG_TYPE_SET_CONFIG: {
      const struct fw_set_config *c;

      if (payload < sizeof(*c)) {
        pr_warn_ratelimited("netlink: SET_CONFIG 载荷过短 %zu\n", payload);
        break;
      }
      if (fw_is_shutting_down())
        break;
      c = (const struct fw_set_config *)h;
      {
        u32 requested = be32_to_cpu(c->flags);
        u32 rejected = fw_nl_apply_config(c);

        fw_nl_send_config_ack(portid, be32_to_cpu(h->seq), requested & ~rejected, rejected);
      }
      break;
    }

    case FW_MSG_TYPE_LIST_BANS_QUERY: {
      const struct fw_list_bans_query *q;
      u32 offset = 0, limit = 0;

      if (payload >= sizeof(*q)) {
        q = (const struct fw_list_bans_query *)h;
        offset = be32_to_cpu(q->offset);
        limit = be32_to_cpu(q->limit);
      }
      fw_nl_send_bans_page(portid, be32_to_cpu(h->seq), offset, limit);
      break;
    }

    case FW_MSG_TYPE_STATS_QUERY:
      fw_nl_send_stats_response(portid, be32_to_cpu(h->seq));
      break;

    case FW_MSG_TYPE_LIST_WHITELIST_QUERY: {
      const struct fw_list_whitelist_query *q;
      u32 offset = 0, limit = 0;

      if (payload >= sizeof(*q)) {
        q = (const struct fw_list_whitelist_query *)h;
        offset = be32_to_cpu(q->offset);
        limit = be32_to_cpu(q->limit);
      }
      fw_nl_send_whitelist_page(portid, be32_to_cpu(h->seq), offset, limit);
      break;
    }

    case FW_MSG_TYPE_LIST_RATES_QUERY: {
      const struct fw_list_rates_query *q;
      u32 offset = 0, limit = 0;

      if (payload >= sizeof(*q)) {
        q = (const struct fw_list_rates_query *)h;
        offset = be32_to_cpu(q->offset);
        limit = be32_to_cpu(q->limit);
      }
      fw_nl_send_rates_page(portid, be32_to_cpu(h->seq), offset, limit);
      break;
    }

    case FW_MSG_TYPE_SET_PROTECTED_PORTS: {
      const struct fw_set_protected_ports *c;
      int rc;

      if (payload < sizeof(*c)) {
        pr_warn_ratelimited("netlink: SET_PROTECTED_PORTS 载荷过短 %zu\n", payload);
        break;
      }
      if (fw_is_shutting_down())
        break;
      c = (const struct fw_set_protected_ports *)h;
      rc = fw_ports_replace(c->bitmap);
      if (rc)
        fw_nl_send_cmd_result(portid, type, rc, FW_AF_INET, NULL);
      break;
    }

    case FW_MSG_TYPE_ANALYSIS_QUERY:
      fw_nl_send_analysis_response(portid, be32_to_cpu(h->seq));
      break;

    case FW_MSG_TYPE_CLEAR_INTEL_BANS: {
      u32 removed;

      if (fw_is_shutting_down())
        break;
      removed = fw_ban_clear_intel();
      pr_info("netlink: 清除情报名单条目 %u 条\n", removed);
      break;
    }

    default:
      pr_warn_ratelimited("netlink: 未知消息类型 %u\n", type);
      break;
    }

  next:
    /*
     * 按 NLMSG_ALIGN 推进：nlmsg_len 不含尾部对齐填充，直接跳过它会让下一条
     * nlmsghdr 落在非对齐地址上，ARM64 等严格对齐架构随即报对齐异常。
     * 最后一条报文在 skb 中可能没有填充，对齐后的长度会超出 skb->len，此时
     * 按剩余长度截断（与内核 netlink_rcv_skb 的处置一致），否则 skb_pull 因
     * 长度越界不做任何事，循环会原地打转。
     */
    {
      u32 msglen = NLMSG_ALIGN(nlh->nlmsg_len);

      if (msglen > skb->len)
        msglen = skb->len;
      skb_pull(skb, msglen);
    }
  }
}

/*
 * 生命周期包装：原回调体（fw_nl_recv_msg_body）的各分支 return/break 语义保持
 * 不变；这里只负责「进入时登记、返回时注销」，让 quiesce 能等待在途回调结束。
 */
static void fw_nl_recv_msg(struct sk_buff *skb) {
  mutex_lock(&fw_nl_lifecycle_lock);
  if (!fw_nl_accepting) {
    mutex_unlock(&fw_nl_lifecycle_lock);
    pr_debug_ratelimited("netlink: 接收已停止，丢弃指令\n");
    return;
  }
  atomic_inc(&fw_nl_inflight);
  mutex_unlock(&fw_nl_lifecycle_lock);

  fw_nl_recv_msg_body(skb);

  if (atomic_dec_and_test(&fw_nl_inflight))
    wake_up(&fw_nl_quiesce_wq);
}

/* ============================================================================
 * 生命周期
 * ==========================================================================*/

/*
 * 停止接收并等待在途回调退出。必须在清表之前调用：回调可继续下发改表指令，
 * 若先清表再停接收，已通过 shutting_down 检查的回调会碰到已释放的表。
 * 幂等：重复调用只会在计数已归零时立即返回。
 */
void fw_netlink_quiesce(void) {
  mutex_lock(&fw_nl_lifecycle_lock);
  fw_nl_accepting = false;
  mutex_unlock(&fw_nl_lifecycle_lock);

  wait_event(fw_nl_quiesce_wq, atomic_read(&fw_nl_inflight) == 0);
}

int fw_netlink_init(void) {
  struct netlink_kernel_cfg cfg = {
    .input = fw_nl_recv_msg,
  };

  /*
   * 分页上限与 wire 结构双向对账：既装得进 u16 msg_len，又是装得下的最大值。
   * 任一侧（契约条目布局或这里的常数）漂移都会在编译期失败。下面的缩写只为把
   * 断言写进 80 列，算式本身不变。
   */
#define BANS_HDR sizeof(struct fw_list_bans_response)
#define BANS_ESZ sizeof(struct fw_ban_entry)
#define WL_HDR sizeof(struct fw_list_whitelist_response)
#define WL_ESZ sizeof(struct fw_whitelist_entry)
#define RATES_HDR sizeof(struct fw_list_rates_response)
#define RATES_ESZ sizeof(struct fw_rate_entry)
  BUILD_BUG_ON(BANS_HDR + FW_NL_BANS_PAGE_MAX * BANS_ESZ > 65535);
  BUILD_BUG_ON(BANS_HDR + (FW_NL_BANS_PAGE_MAX + 1) * BANS_ESZ <= 65535);
  BUILD_BUG_ON(WL_HDR + FW_NL_WL_PAGE_MAX * WL_ESZ > 65535);
  BUILD_BUG_ON(WL_HDR + (FW_NL_WL_PAGE_MAX + 1) * WL_ESZ <= 65535);
  BUILD_BUG_ON(RATES_HDR + FW_NL_RATES_PAGE_MAX * RATES_ESZ > 65535);
  BUILD_BUG_ON(RATES_HDR + (FW_NL_RATES_PAGE_MAX + 1) * RATES_ESZ <= 65535);
#undef BANS_HDR
#undef BANS_ESZ
#undef WL_HDR
#undef WL_ESZ
#undef RATES_HDR
#undef RATES_ESZ

  /* 允许回调进入，并清零在途计数（静态初值之外，多一次显式初始化） */
  mutex_lock(&fw_nl_lifecycle_lock);
  fw_nl_accepting = true;
  mutex_unlock(&fw_nl_lifecycle_lock);
  atomic_set(&fw_nl_inflight, 0);

  fw_nl_sock = netlink_kernel_create(&init_net, FW_NL_PROTO, &cfg);
  if (!fw_nl_sock) {
    pr_err("netlink socket 创建失败\n");
    return -ENOMEM;
  }

  atomic_set(&fw_nl_seq, 0);
  fw_nl_daemon_portid = 0;
  fw_nl_daemon_activity = 0;
  fw_nl_rates_last_jiffies = 0;
  pr_info("netlink socket 已创建（proto=%d）\n", FW_NL_PROTO);
  return 0;
}

void fw_netlink_exit(void) {
  /* 先停接收并等回调退出，再释放 socket（init 失败路径也走这里） */
  fw_netlink_quiesce();

  /* 分页会话是普通内核内存，与 socket 无关；init 失败路径同样要清 */
  fw_nl_snap_reset();

  if (!fw_nl_sock)
    return;

  /* 获取写锁，等待所有发送完成后再释放 socket */
  down_write(&fw_nl_send_sem);
  netlink_kernel_release(fw_nl_sock);
  fw_nl_sock = NULL;
  up_write(&fw_nl_send_sem);

  fw_nl_daemon_portid = 0;
  fw_nl_rates_last_jiffies = 0;
  pr_info("netlink socket 已释放\n");
}

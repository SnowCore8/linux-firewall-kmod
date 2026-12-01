// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * fw_netdev.c - netdev notifier、本机地址集合重建、自动白名单对账
 *
 * 与旧实现（netdev.c）的差别（见 docs/zh/development/kernel-module-design.md）：
 *
 *   - **空表窗口消除**：旧实现在 `local_ip_cache` 为 NULL / count == 0 时直接
 *     返回「非本机」，那是个失败开放窗口。新实现由 fw_main.c 在注册钩子**之前**
 *     同步调用 fw_netdev_rebuild_local()，运行期必然有一张已发布的表。
 *   - **只存精确主机地址**：不把接口掩码对应的整段子网当作本机豁免。
 *   - **白名单对账用 (af, 地址, 前缀) 三元组精确比较**，而不是旧实现的
 *     「IP + 掩码」比较后按 device_name 猜归属；manual / restored 条目永不被
 *     自动删除（用户手工添加与状态恢复的条目必须活得比接口本身久）。
 *   - **不做无谓的事件推送**：旧实现在 count == 0 时无条件清空自动白名单并逐条
 *     推送；新实现只在「对账真的删掉了某条」时推送。
 *
 * 并发模型：新表整体构建后 rcu_assign_pointer 发布，旧表 kfree_rcu 释放；
 * 发布后表内容不再修改，热路径只需 RCU 只读。重建在 delayed work（进程上下文）
 * 中完成，可能与热路径并发，因此构建期间绝不改动已发布的表。
 */

#define pr_fmt(fmt) "firewall: " fmt

#include <linux/slab.h>
#include <net/addrconf.h>
#include <net/if_inet6.h>
#include <net/net_namespace.h>

#include "fw_netdev.h"
#include "fw_local.h"
#include "fw_wl.h"
#include "fw_netlink.h"

/* notifier 事件后的防抖时延（ms）：USB 插拔/改 IP 常伴随多次事件 */
#define FW_NETDEV_SYNC_DELAY_MS 500

/* 本机地址集合容量的下界与硬上界（上界受 fw_hash_addr 低 16 位限制） */
#define FW_NETDEV_LOCAL_MIN 16
#define FW_NETDEV_LOCAL_MAX (1u << 16)

/* 自动白名单对账的分页大小与单轮最大遍数（每遍至少删掉一条；到上限则重排一轮） */
#define FW_NETDEV_WL_PAGE 128
#define FW_NETDEV_MAX_PASSES 64

/* 自动条目的标记：设备名非空且既非 manual（用户手工）也非 restored（状态恢复） */
#define FW_NETDEV_DEV_MANUAL "manual"
#define FW_NETDEV_DEV_RESTORED "restored"

static bool fw_netdev_work_ready;

static void fw_netdev_sync_work(struct work_struct *work);

/* ============================================================================
 * 地址发现
 * ==========================================================================*/

/*
 * 遍历 init_net 中所有 IFF_UP 接口的精确主机地址。
 * rows 为 NULL 时只计数（第一遍），否则写入至多 max 行并按行记录接口名。
 * 返回发现的地址总数（rows != NULL 时不超过 max）。
 */
static u32 fw_netdev_collect(struct fw_wl_row *rows, u32 max) {
  struct net_device *dev;
  u32 n = 0;

  rcu_read_lock();
  for_each_netdev_rcu(&init_net, dev) {
    struct in_device *in_dev;
    struct inet6_dev *in6_dev;

    if (!(dev->flags & IFF_UP))
      continue;

    /* IPv4：只取接口主机地址本身（/32），不取掩码对应的网段 */
    in_dev = __in_dev_get_rcu(dev);
    if (in_dev) {
      struct in_ifaddr *ifa;

      for (ifa = rcu_dereference(in_dev->ifa_list); ifa;
           ifa = rcu_dereference(ifa->ifa_next)) {
        if (!ifa->ifa_local)
          continue;
        if (rows) {
          if (n >= max)
            break;
          rows[n].af = FW_AF_INET;
          rows[n].prefix_len = 32;
          rows[n].addr.ipv4 = ifa->ifa_local;
          strscpy(rows[n].device_name, dev->name, sizeof(rows[n].device_name));
        }
        n++;
      }
    }

    /* IPv6：inet6_dev->addr_list 受 inet6_dev->lock（rwlock）保护 */
    in6_dev = __in6_dev_get(dev);
    if (in6_dev) {
      struct inet6_ifaddr *ifp;

      read_lock_bh(&in6_dev->lock);
      list_for_each_entry(ifp, &in6_dev->addr_list, if_list) {
        if (rows) {
          if (n >= max)
            break;
          rows[n].af = FW_AF_INET6;
          rows[n].prefix_len = 128;
          rows[n].addr.ipv6 = ifp->addr;
          strscpy(rows[n].device_name, dev->name, sizeof(rows[n].device_name));
        }
        n++;
      }
      read_unlock_bh(&in6_dev->lock);
    }
  }
  rcu_read_unlock();

  return n;
}

/*
 * 集合容量：以 fw_max_local_ips 为下界（向上取 2 的幂），但**以实际地址数为准**
 * ——地址数超过参数时按需要扩容，绝不因为容量不足而漏掉本机地址（漏掉即等于
 * 允许封禁本机地址，属失败开放）。硬上界 FW_NETDEV_LOCAL_MAX。
 */
static u32 fw_netdev_local_capacity(u32 n) {
  u32 want = READ_ONCE(fw_info.max_local_ips);
  u32 cap = FW_NETDEV_LOCAL_MIN;

  while (cap < want && cap < FW_NETDEV_LOCAL_MAX)
    cap <<= 1;

  if (cap < n) {
    pr_warn_once("本机地址数 %u 超过 fw_max_local_ips=%u，本机集合按实际需要扩容\n", n, want);
    while (cap < n && cap < FW_NETDEV_LOCAL_MAX)
      cap <<= 1;
  }
  if (n > FW_NETDEV_LOCAL_MAX)
    pr_warn("本机地址数 %u 超过容量上界 %u，仅保留前 %u 个\n", n,
            FW_NETDEV_LOCAL_MAX, FW_NETDEV_LOCAL_MAX);

  return cap;
}

/* 一次完整快照：本机地址集合 + 地址清单（供白名单对账） */
struct fw_netdev_snapshot {
  struct fw_local_set *set;
  struct fw_wl_row *rows;
  u32 n;
};

static int fw_netdev_snapshot_build(struct fw_netdev_snapshot *s) {
  u32 n, cap, got, i;

  memset(s, 0, sizeof(*s));

  n = fw_netdev_collect(NULL, 0);
  cap = n;
  if (cap > FW_NETDEV_LOCAL_MAX)
    cap = FW_NETDEV_LOCAL_MAX;

  if (!cap) {
    /* 无活动地址：发布空表 */
    s->set = fw_local_set_alloc(fw_netdev_local_capacity(0));
    return s->set ? 0 : -ENOMEM;
  }

  /*
   * 两遍之间可能有地址新增：第二遍返回 got == cap 时无法区分「恰好装满」与
   * 「被截断」，而漏掉的本机地址会重新参与封禁判定（失败开放）。扩容重扫，
   * 直到一遍装得下或达到容量硬上界（超过上界按既有约定只保留前
   * FW_NETDEV_LOCAL_MAX 个）。
   */
  for (;;) {
    s->rows = kcalloc(cap, sizeof(*s->rows), GFP_KERNEL);
    if (!s->rows)
      return -ENOMEM;

    got = fw_netdev_collect(s->rows, cap);
    if (got < cap || cap >= FW_NETDEV_LOCAL_MAX)
      break;

    kfree(s->rows);
    s->rows = NULL;
    cap *= 2;
    if (cap > FW_NETDEV_LOCAL_MAX)
      cap = FW_NETDEV_LOCAL_MAX;
  }

  s->n = got;
  s->set = fw_local_set_alloc(fw_netdev_local_capacity(s->n));
  if (!s->set) {
    kfree(s->rows);
    s->rows = NULL;
    s->n = 0;
    return -ENOMEM;
  }

  for (i = 0; i < s->n; i++)
    fw_local_set_insert(s->set, s->rows[i].af, &s->rows[i].addr);

  return 0;
}

/* ============================================================================
 * 自动白名单对账
 * ==========================================================================*/

static bool fw_netdev_dev_is_auto(const char *name) {
  /*
   * 空串不能算自动条目：契约里空 device 表示「不限定设备」
   * （contract/netlink.fwidl: 空串表示不限定设备），daemon 的 trusted_ips 与
   * 面板白名单都以空设备名下发。若把空串当自动，任何 netdev 事件触发的对账
   * 都会把这些用户信任的条目删掉，可信地址随即重新参与封禁判定。
   * 只有带具体设备名（接口派生）或明确标记为自动的条目才允许被对账清理；
   * manual / restored 永不自动删除。
   */
  if (!name[0])
    return false;
  return strcmp(name, FW_NETDEV_DEV_MANUAL) != 0 &&
         strcmp(name, FW_NETDEV_DEV_RESTORED) != 0;
}

/* 本机地址清单中是否存在与白名单条目完全一致的 (af, 地址, 前缀) */
static bool fw_netdev_local_has(const struct fw_wl_row *locals, u32 n,
                                const struct fw_wl_row *wl) {
  u32 i;

  for (i = 0; i < n; i++) {
    if (locals[i].af != wl->af)
      continue;
    if (locals[i].prefix_len != wl->prefix_len)
      continue;
    if (fw_addr_equal(wl->af, &locals[i].addr, &wl->addr))
      return true;
  }
  return false;
}

/*
 * 移除「接口地址已消失」的自动白名单条目。
 *
 * 分页读取整张白名单表；一旦删掉某条就从头重扫——因为 hlist 删除会改变后续
 * 遍历位置，重扫比在原页上做 offset 补偿更不容易出错。每遍至少删除一条，
 * 但条目数可能远超单轮的 FW_NETDEV_MAX_PASSES 上限（接近白名单容量时），
 * 故到达上限且仍有删除时重新排一轮 delayed work，而不是直接收工——否则残留
 * 条目要等下一次 netdev 事件才可能被清掉，没有事件就永久占着白名单与容量。
 *
 * 用 fw_wl_remove_quiet()：不触发「白名单变更 → 解封」联动（接口消失不是用户
 * 撤销信任的行为，不应连带解封）。
 */
static void fw_netdev_reconcile_whitelist(const struct fw_wl_row *locals, u32 n) {
  struct fw_wl_row *page;
  u32 passes = 0;
  bool removed;

  page = kmalloc_array(FW_NETDEV_WL_PAGE, sizeof(*page), GFP_KERNEL);
  if (!page)
    return; /* 对账失败不影响本机集合已发布 */

  do {
    u32 offset = 0, got, i;

    removed = false;
    for (;;) {
      got = fw_wl_fill_entries(offset, FW_NETDEV_WL_PAGE, page);
      if (!got)
        break;

      for (i = 0; i < got; i++) {
        if (!fw_netdev_dev_is_auto(page[i].device_name))
          continue;
        if (fw_netdev_local_has(locals, n, &page[i]))
          continue;

        if (!fw_wl_remove_quiet(page[i].af, &page[i].addr, page[i].prefix_len)) {
          /*
           * 发送保护：持有 netlink 发送读锁，防止与 fw_netlink_exit() 的 socket 释放并发。
           */
          fw_nl_send_lock();
          if (fw_nl_sock_available())
            fw_nl_send_whitelist_state_change(
              FW_WHITELIST_ACTION_REMOVE, page[i].af, &page[i].addr,
              page[i].prefix_len, page[i].device_name);
          fw_nl_send_unlock();
          removed = true;
          break;
        }
      }
      if (removed)
        break;
      if (got < FW_NETDEV_WL_PAGE)
        break;
      offset += got;
    }
  } while (removed && ++passes < FW_NETDEV_MAX_PASSES);

  /*
   * 到单轮上限时 removed 仍为真：还剩条目未清，重排一次对账（走既有防抖
   * delayed work，不忙等）。这里用 queue_delayed_work 而不是 mod_delayed_work：
   * 调用点就在工作项自身内部，运行中 PENDING 已清零，queue 对工作项自己续排
   * 是既有语义；若期间 netdev 事件已排好下一轮，queue 返回 false，正好不叠加。
   * shutting_down 与 work 是否初始化过都要先查，卸载路径的
   * cancel_delayed_work_sync() 会取消这次重排，故不会无限循环。
   */
  if (removed && fw_netdev_work_ready && !fw_is_shutting_down())
    queue_delayed_work(
      system_wq, &fw_info.sync_work, msecs_to_jiffies(FW_NETDEV_SYNC_DELAY_MS));

  kfree(page);
}

/* ============================================================================
 * 重建与 notifier
 * ==========================================================================*/

int fw_netdev_rebuild_local(void) {
  struct fw_netdev_snapshot s;

  /* 只初始化一次；fw_netdev_cancel_sync() 依赖此标记判断 work 是否可用 */
  if (!fw_netdev_work_ready) {
    INIT_DELAYED_WORK(&fw_info.sync_work, fw_netdev_sync_work);
    fw_netdev_work_ready = true;
  }

  if (fw_netdev_snapshot_build(&s))
    return -ENOMEM;

  fw_local_publish(s.set);
  kfree(s.rows);
  return 0;
}

static void fw_netdev_sync_work(struct work_struct *work) {
  struct fw_netdev_snapshot s;

  (void)work;

  /* 退出中：不再重建，也不启动新的对账 */
  if (fw_is_shutting_down())
    return;

  if (fw_netdev_snapshot_build(&s)) {
    pr_warn("本机地址重建失败，保留原有集合\n");
    return;
  }

  fw_local_publish(s.set);
  fw_netdev_reconcile_whitelist(s.rows, s.n);
  kfree(s.rows);
}

static void fw_netdev_schedule(void) {
  if (fw_is_shutting_down())
    return;
  if (!fw_netdev_work_ready)
    return;
  mod_delayed_work(system_wq, &fw_info.sync_work, msecs_to_jiffies(FW_NETDEV_SYNC_DELAY_MS));
}

static int fw_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr) {
  struct net_device *dev;

  (void)nb;

  if (fw_is_shutting_down())
    return NOTIFY_DONE;

  dev = netdev_notifier_info_to_dev(ptr);
  if (!dev)
    return NOTIFY_DONE;

  switch (event) {
  case NETDEV_UP:
  case NETDEV_DOWN:
  case NETDEV_CHANGE:
  case NETDEV_CHANGEADDR:
  case NETDEV_REGISTER:
  case NETDEV_UNREGISTER:
    fw_netdev_schedule();
    break;
  default:
    break;
  }

  return NOTIFY_DONE;
}

int fw_netdev_init(void) {
  int ret;

  fw_info.netdev_notifier.notifier_call = fw_netdev_event;

  ret = register_netdevice_notifier(&fw_info.netdev_notifier);
  if (ret) {
    fw_info.netdev_notifier_registered = false;
    pr_err("netdev notifier 注册失败: %d\n", ret);
    return ret;
  }

  fw_info.netdev_notifier_registered = true;
  return 0;
}

void fw_netdev_cancel_sync(void) {
  if (fw_netdev_work_ready)
    cancel_delayed_work_sync(&fw_info.sync_work);
}

void fw_netdev_exit(void) {
  if (fw_info.netdev_notifier_registered) {
    unregister_netdevice_notifier(&fw_info.netdev_notifier);
    fw_info.netdev_notifier_registered = false;
  }
}

// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * fw_rate.c - 速率表（65536 桶 hlist + RCU）、窗口滚动、EWMA、违规判定
 *
 * 与旧实现的关键差别（见 docs/zh/development/kernel-module-design.md）：
 *
 *   1. **一次查表**。旧实现的 update_rate_stats / check_rate_violation /
 *      check_protocol_violation / check_tcp_flood_violation 各自调用
 *      find_rate_entry_rcu，合计 2.81 次/包。本文件由 fw_rate_observe() 一次
 *      查表取到条目指针，同一指针完成窗口滚动与四类违规判定。
 *
 *   2. **窗口原始计数落 per-CPU 槽**。热路径只写本 CPU 内存（无共享 cache line
 *      写）；窗口滚动时由抢到选举的那个 CPU 汇总各 CPU 槽并清零 —— 与设计文档
 *      「窗口滚动时（持桶锁的那个 CPU）汇总各 CPU 槽位并清零」一致。跨 CPU 写
 *      只发生在每次窗口滚动一次，不在每包路径上。
 *
 *   3. **热路径只取每槽 port_lock**。旧实现在「窗口未过期」的快速路径上只要
 *      dst_port > 0 就取速率桶锁更新 seen_ports（最多 32 项线性扫描）。这里端口
 *      去重集合在 per-CPU 槽；滚动者要跨 CPU 汇总并清零，写入侧必须与它互斥，
 *      故每槽一把只在本 CPU 取的锁（平时无竞争）。速率桶锁只在**建条目**时取一次。
 *
 * 热路径的正确性要点：
 *   - 条目自带固定槽下标 slot_idx，热路径只写 slots[slot_idx]。同一条目的所有包
 *     永远落在同一组槽位上，因此不存在「条目在槽间漂移」或需要重绑的情形。
 *   - 条目建立时在每 CPU 的 slots[slot_idx] 写入 entry 指针（此后不再改变），
 *     故热路径取到槽位后无需再查表。
 *   - 滚动用 atomic_cmpxchg(&n->rolling, 0, 1) 选出唯一的结算者，其余 CPU 直接
 *     返回；滚动者用 xchg 把各 CPU 计数取走并清零（计数是 atomic64）。
 *   - 条目与槽位一一对应，只有两条删除路径：周期回收静默条目（本文件的回收
 *     工作项）与 SET_CONFIG 的清表。两者都先在桶锁下摘链、再在桶锁外用
 *     on_each_cpu 把各 CPU 上指向该条目的槽置空、最后 call_rcu 释放条目，故
 *     RCU 读者要么读到空槽，要么读到的条目必然存活。
 *
 * 容量：条目固定占槽 ⇒ 同时跟踪的源地址数上限是 FW_RATE_CPU_SLOTS（每 CPU 的
 * per-CPU 内存支付），比 fw_max_rate_entries 更靠前；超出者按契约「满则放行」，
 * 由 rate_slot_spill 观测。回收静默条目是让这一上限得以周转的唯一机制——没有
 * 回收，表在跑满 512 个源地址后就永久停止检测。
 */

#define pr_fmt(fmt) "firewall: " fmt

#include <linux/overflow.h>
#include <linux/slab.h>

#include "fw_rate.h"
#include "fw_stats.h"

/* 读侧保留最近活跃扫描者的时长（秒）；同时是「静默条目可回收」的门限 */
#define FW_RATE_PIN_SECONDS 60

/* 回收扫描周期与单批条目数（批大小决定一次 on_each_cpu 能处理多少条目） */
#define FW_RATE_RECLAIM_INTERVAL (10 * HZ)
#define FW_RATE_RECLAIM_BATCH 64

/* 清表单批摘链条目数：栈上指针数组，避免再引入一张与桶表等大的暂存表 */
#define FW_RATE_DRAIN_BATCH 32

/* 清表互斥：fw_rate_clear_all 与 fw_rate_exit 串行，任一时刻只有一个清表者 */
static DEFINE_MUTEX(fw_rate_clear_lock);

/* ============================================================================
 * 小工具
 * ==========================================================================*/

static inline u32 fw_rate_bucket(u8 af, const void *addr) {
  return fw_hash_addr(af, addr, RATE_HASH_BITS);
}

static inline struct hlist_head *fw_rate_bucket_head(u8 af, u32 bkt) {
  return af == FW_AF_INET6 ? &fw_info.rate_ipv6[bkt] : &fw_info.rate_ipv4[bkt];
}

/* 桶内查找同一 (af, addr)。持锁版本，用非 RCU 遍历宏 */
static struct fw_rate_node *fw_rate_find_locked(u8 af, const void *addr, u32 bkt) {
  struct fw_rate_node *n;

  hlist_for_each_entry(n, fw_rate_bucket_head(af, bkt), hash) {
    if (n->af == af && fw_addr_equal(af, &n->addr, addr))
      return n;
  }
  return NULL;
}

/* 桶内查找同一 (af, addr)。RCU 版本，用于无锁热路径（调用者持 rcu_read_lock） */
static struct fw_rate_node *fw_rate_find_rcu(u8 af, const void *addr, u32 bkt) {
  struct fw_rate_node *n;

  hlist_for_each_entry_rcu(n, fw_rate_bucket_head(af, bkt), hash) {
    if (n->af == af && fw_addr_equal(af, &n->addr, addr))
      return n;
  }
  return NULL;
}

/* EWMA 定点更新：smoothed = (3 * cur + 7 * old) / 10
 * 先除后乘避免中间值溢出：(cur/10)*3 + (old/10)*7
 * 饱和算术：当 (old/10)*7 即将溢出时钳到 U64_MAX，防止回绕使违规判定失效 */
static inline u64 fw_ewma(u64 cur, u64 old) {
  u64 c = cur / FW_EWMA_DEN;
  u64 o = old / FW_EWMA_DEN;

  /* (FW_EWMA_DEN - FW_EWMA_NUM) == 7；检测 o * 7 是否溢出 */
  if (o > U64_MAX / (FW_EWMA_DEN - FW_EWMA_NUM))
    return U64_MAX;
  return c * FW_EWMA_NUM + o * (FW_EWMA_DEN - FW_EWMA_NUM);
}

/* 计数折算为「每秒」。溢出时退化为先除再乘，避免中间值回绕 */
static inline u64 fw_pps(u64 count, unsigned long elapsed) {
  unsigned long e = elapsed ? elapsed : 1;

  if (count > U64_MAX / HZ) {
    /* 先除后乘仍可能溢出，改用饱和算术：上限钳到 U64_MAX/HZ*HZ */
    u64 safe = count / e;
    if (safe > U64_MAX / HZ)
      return U64_MAX / HZ * HZ;
    return safe * HZ;
  }
  return count * HZ / e;
}

/* 槽位下标：与本机 CPU 数无关，只取决于地址（各 CPU 上同地址同下标） */
static inline u16 fw_rate_slot_idx(u8 af, const void *addr) {
  return (u16)(fw_hash_addr(af, addr, 16) & (FW_RATE_CPU_SLOTS - 1));
}

/*
 * 取本 CPU 的槽位：块号 = 全局下标右移 FW_RATE_CHUNK_SHIFT，块内下标 = 取低位。
 *
 * 为什么拆块：内核对单次 per-CPU 申请有 32 KiB 上限（mm/percpu.c 里 size 超过
 * PCPU_MIN_UNIT_SIZE 直接 WARN 并返回 NULL）。整表 512 槽是 168 × 512 = 86016 B，
 * 在 Ubuntu 24.04 GA 的 6.8.0-146 上实测报
 * "illegal size (86016) or align (64) for percpu allocation"，随后模块
 * 初始化失败（速率表初始化失败: -12），insmod 报 Cannot allocate memory。
 * 改成 FW_RATE_CPU_CHUNKS 块、每块 FW_RATE_CHUNK_SLOTS 槽（168 × 128 = 21504 B）
 * 后单块申请合法。索引空间与 slot_idx 的语义都不变（仍是 0..511），只是底层
 * 分了 4 块，探测与回绕逻辑因此无需改动。
 */
static struct fw_rate_cpu_slot *fw_rate_this_slot(u16 idx) {
  struct fw_rate_pcpu_chunk __percpu *chunk;

  chunk = fw_info.rate_pcpu[idx >> FW_RATE_CHUNK_SHIFT];
  return &this_cpu_ptr(chunk)->slots[idx & (FW_RATE_CHUNK_SLOTS - 1)];
}

/* 取指定 CPU 的槽位（槽位发布与窗口滚动汇总用，均非每包路径） */
static struct fw_rate_cpu_slot *fw_rate_slot_on(unsigned int cpu, u16 idx) {
  struct fw_rate_pcpu_chunk __percpu *chunk;

  chunk = fw_info.rate_pcpu[idx >> FW_RATE_CHUNK_SHIFT];
  return &per_cpu_ptr(chunk, cpu)->slots[idx & (FW_RATE_CHUNK_SLOTS - 1)];
}

/* ============================================================================
 * 生命周期
 * ==========================================================================*/

static void fw_rate_free_rcu(struct rcu_head *head) {
  kfree(container_of(head, struct fw_rate_node, rcu));
}

/*
 * 在所有 CPU 上清掉 entry 指向 victim 的槽位。
 * 通过 on_each_cpu(..., wait=1) 在**各 CPU 本地**执行：每个回调在工作队列上下文
 * 运行，可抢占软中断，因此与任意在跑的热路径（软中断或进程上下文）串行。
 * info == NULL 表示清空全部槽位（初始化用）。
 */
static void fw_rate_clear_slots_this_cpu(void *info) {
  struct fw_rate_node *victim = info;
  int i;

  for (i = 0; i < FW_RATE_CPU_SLOTS; i++) {
    struct fw_rate_cpu_slot *s = fw_rate_this_slot((u16)i);

    /*
     * 回调跑在 IPI 上下文，不能取 port_lock：热路径可能正持着它被本 IPI 打断，
     * 这里再自旋就是死锁。只做原子的 pointer 摘除：
     *   - victim 时用 cmpxchg：若槽已被 fw_rate_create 重新发布，比较失败即不动
     *     新条目（「读后写 NULL」会把新条目抹掉）。
     *   - 其余字段全部交给 fw_rate_publish_slots 在下次发布时整体重置。清理晚于
     *     发布执行会覆盖新条目的计数，故这里一个字段都不碰。
     */
    if (victim)
      cmpxchg(&s->entry, victim, NULL);
    else
      rcu_assign_pointer(s->entry, NULL);
  }
}

/* ============================================================================
 * 静默条目回收（进程上下文工作项）
 * ==========================================================================*/

/* 一次 on_each_cpu 能处理的条目：栈上批次，避免再加一张 512 KB 的暂存表 */
struct fw_rate_reclaim_batch {
  u32 n;
  struct fw_rate_node *v[FW_RATE_RECLAIM_BATCH];
};

/*
 * 在本 CPU 上清掉本批条目各自占用的那一格。
 *
 * 槽的窗口残余计数直接作废：条目马上释放，其 EWMA 状态一并消失，折回条目没有
 * 意义（与 fw_rate_clear_all 同语义）。因此回收**不**计 rate_slot_spill——那个
 * 计数只表示契约里的「满则放行」。
 */
static void fw_rate_reclaim_slots_this_cpu(void *info) {
  struct fw_rate_reclaim_batch *b = info;
  u32 i;

  for (i = 0; i < b->n; i++) {
    struct fw_rate_node *n = b->v[i];
    struct fw_rate_cpu_slot *s;

    if (n->slot_idx >= FW_RATE_CPU_SLOTS)
      continue;
    s = fw_rate_this_slot(n->slot_idx);

    /* 同 fw_rate_clear_slots_this_cpu：IPI 上下文不取锁，只原子摘指针；
     * 槽位残余计数/端口集合由下一次 fw_rate_publish_slots 整体重置。 */
    cmpxchg(&s->entry, n, NULL);
  }
}

/* 释放一批已摘链条目；返回本批条数。必须在桶锁之外调用（on_each_cpu 要等全部 CPU） */
static u32 fw_rate_reclaim_flush(struct fw_rate_reclaim_batch *b) {
  u32 n = b->n;
  u32 i;

  if (!n)
    return 0;

  /* b->n 必须留到结算之后再清：本 CPU 回调靠它遍历批次，提前清零等于什么都没清，
   * 槽里会一直留着指向已释放条目的指针（该槽此后永不再被分配，槽位净泄漏） */
  on_each_cpu(fw_rate_reclaim_slots_this_cpu, b, 1);

  for (i = 0; i < n; i++) {
    atomic_dec(&fw_info.rate_count);
    call_rcu(&b->v[i]->rcu, fw_rate_free_rcu);
  }
  b->n = 0;
  return n;
}

/*
 * 回收静默超过 FW_RATE_PIN_SECONDS 的条目——这是槽位唯一的周转机制：条目固定占
 * 槽，没有回收则表在跑满后永久停止检测（新源一律「满则放行」）。
 *
 * 门限与读侧的「只报最近活跃」过滤器同值，因此被回收的条目本来就不出现在扫描者
 * /探测者结果里。代价：静默后重新活跃的来源 EWMA 从零起算，需约 3 个窗口才收敛
 * 到真实速率——远比「表满后永远不再检测」便宜。
 *
 * 摘链在桶锁内完成（与热路径建条目、清表互斥），槽位清理与释放在锁外。清表
 * 进行中跳过本轮：此时槽表正被逐条 on_each_cpu，插手的收益为零且会与 drain
 * 争用桶锁。
 */
static void fw_rate_reclaim_work(struct work_struct *work) {
  struct fw_rate_reclaim_batch batch;
  struct fw_rate_node *n;
  struct hlist_node *tmp;
  struct delayed_work *d = to_delayed_work(work);
  unsigned long cutoff = (unsigned long)FW_RATE_PIN_SECONDS * HZ;
  unsigned long now = jiffies;
  u32 bkt, freed = 0;

  batch.n = 0;

  if (!fw_info.rate_pcpu[0] || READ_ONCE(fw_info.rate_clear_ctx.clearing))
    goto requeue;

  for (bkt = 0; bkt < RATE_HASH_SIZE; bkt++) {
    if (hlist_empty(&fw_info.rate_ipv4[bkt]) && hlist_empty(&fw_info.rate_ipv6[bkt]))
      continue;

    spin_lock_bh(&fw_info.rate_locks[bkt]);
    hlist_for_each_entry_safe(n, tmp, &fw_info.rate_ipv4[bkt], hash) {
      if (time_before(now, READ_ONCE(n->last_activity) + cutoff))
        continue;
      if (batch.n == FW_RATE_RECLAIM_BATCH)
        break;
      hlist_del_rcu(&n->hash);
      batch.v[batch.n++] = n;
    }
    hlist_for_each_entry_safe(n, tmp, &fw_info.rate_ipv6[bkt], hash) {
      if (time_before(now, READ_ONCE(n->last_activity) + cutoff))
        continue;
      if (batch.n == FW_RATE_RECLAIM_BATCH)
        break;
      hlist_del_rcu(&n->hash);
      batch.v[batch.n++] = n;
    }
    spin_unlock_bh(&fw_info.rate_locks[bkt]);

    /* 批次满即结算，剩下的静默条目留到下一轮（10 秒后） */
    if (batch.n == FW_RATE_RECLAIM_BATCH)
      freed += fw_rate_reclaim_flush(&batch);
  }
  freed += fw_rate_reclaim_flush(&batch);

  /*
   * 只在真正回收了条目时计数：cleanup_cycles 是契约里显式保留的「恒为 0」遗留
   * 键（PROC_CLEANUP_CYCLES_DEAD），不拿它承载新语义；空转轮数也不是运维信号，
   * rate_reclaimed 非零就等于「回收工作项在跑并放了槽」。
   */
  if (freed)
    atomic64_add(freed, &fw_info.rate_reclaimed);

requeue:
  /* 用 queue_delayed_work(system_wq)，不用已废弃的 schedule_delayed_work() */
  queue_delayed_work(system_wq, d, FW_RATE_RECLAIM_INTERVAL);
}

/*
 * 清空一张表：逐桶把条目摘链到栈上批次（每批最多 FW_RATE_DRAIN_BATCH 条），
 * 释放桶锁后逐条清槽并 call_rcu，循环到该桶为空。
 *
 * 每条只做一次 hlist_del_rcu：节点的 hash.next 保持指向原桶中的后续节点，
 * 正在遍历旧链的 RCU 读者可以由此续走，不会读到毒化指针。条目不再挂进第二张
 * 表，因此不存在「同一 hlist_node 被两次挂链、其中一次是普通 hlist_del」的窗口。
 *
 * 清槽依赖 on_each_cpu（要等全部 CPU），故只在桶锁之外做。循环到桶空是安全的：
 * 调用者已置位 clearing，此后 fw_rate_create 在桶锁内看到的必然是置位后的值，
 * 该桶不会再出现新条目。
 */
static void fw_rate_drain_table(struct hlist_head *table) {
  struct fw_rate_node *batch[FW_RATE_DRAIN_BATCH];
  u32 bkt;

  for (bkt = 0; bkt < RATE_HASH_SIZE; bkt++) {
    u32 nr;

    do {
      struct fw_rate_node *n;
      u32 i;

      nr = 0;
      spin_lock_bh(&fw_info.rate_locks[bkt]);
      hlist_for_each_entry(n, &table[bkt], hash) {
        if (nr == FW_RATE_DRAIN_BATCH)
          break;
        batch[nr++] = n;
      }
      for (i = 0; i < nr; i++)
        hlist_del_rcu(&batch[i]->hash);
      spin_unlock_bh(&fw_info.rate_locks[bkt]);

      for (i = 0; i < nr; i++) {
        on_each_cpu(fw_rate_clear_slots_this_cpu, batch[i], 1);
        call_rcu(&batch[i]->rcu, fw_rate_free_rcu);
      }
    } while (nr == FW_RATE_DRAIN_BATCH);
  }
}

/* 清空两张表。冷路径专用（清表 / 退出），调用者持 fw_rate_clear_lock */
static void fw_rate_drain_tables(void) {
  fw_rate_drain_table(fw_info.rate_ipv4);
  fw_rate_drain_table(fw_info.rate_ipv6);
}

/*
 * 释放全部槽表块并置 NULL：free_percpu 接受 NULL，因此本函数既可用作 init
 * 失败时的回滚（未分配到的块保持 NULL），也可用作 exit 的收尾。
 */
static void fw_rate_free_pcpu(void) {
  u32 i;

  for (i = 0; i < FW_RATE_CPU_CHUNKS; i++) {
    free_percpu(fw_info.rate_pcpu[i]);
    fw_info.rate_pcpu[i] = NULL;
  }
}

int fw_rate_init(void) {
  u32 i;

  hash_init(fw_info.rate_ipv4);
  hash_init(fw_info.rate_ipv6);
  for (i = 0; i < RATE_HASH_SIZE; i++)
    spin_lock_init(&fw_info.rate_locks[i]);
  spin_lock_init(&fw_info.rate_slot_lock);
  atomic_set(&fw_info.rate_count, 0);
  atomic64_set(&fw_info.rate_reclaimed, 0);
  fw_info.rate_clear_ctx.clearing = false;
  INIT_DELAYED_WORK(&fw_info.rate_reclaim_work, fw_rate_reclaim_work);

  /* 逐块申请（拆块原因见 fw_rate_this_slot）；任一块失败就回滚已分配的部分 */
  for (i = 0; i < FW_RATE_CPU_CHUNKS; i++) {
    fw_info.rate_pcpu[i] = alloc_percpu(struct fw_rate_pcpu_chunk);
    if (!fw_info.rate_pcpu[i]) {
      fw_rate_free_pcpu();
      return -ENOMEM;
    }
  }

  /* 槽锁必须在使用前逐 CPU 初始化；alloc_percpu 的零值不能代替 spin_lock_init */
  for (i = 0; i < FW_RATE_CPU_CHUNKS; i++) {
    int cpu;

    for_each_possible_cpu(cpu) {
      struct fw_rate_pcpu_chunk *chunk = per_cpu_ptr(fw_info.rate_pcpu[i], cpu);
      u32 j;

      for (j = 0; j < FW_RATE_CHUNK_SLOTS; j++)
        spin_lock_init(&chunk->slots[j].port_lock);
    }
  }

  /* 新分配的 per-CPU 块已清零；显式清一遍以防复用残留 */
  on_each_cpu(fw_rate_clear_slots_this_cpu, NULL, 1);

  /* 回收工作项是槽位唯一的周转机制，必须与表同生命周期 */
  queue_delayed_work(system_wq, &fw_info.rate_reclaim_work, FW_RATE_RECLAIM_INTERVAL);
  return 0;
}

void fw_rate_exit(void) {
  mutex_lock(&fw_rate_clear_lock);
  if (!fw_info.rate_pcpu[0]) {
    mutex_unlock(&fw_rate_clear_lock);
    return;
  }

  /* 先停回收，再拆表：否则 drain 与回收会在桶锁上交错 */
  cancel_delayed_work_sync(&fw_info.rate_reclaim_work);

  WRITE_ONCE(fw_info.rate_clear_ctx.clearing, true);
  /* 普通标量的发布屏障：smp_mb__after_atomic 只保证「此前的原子操作」可见，
   * 对这里紧邻的普通写入没有排序语义。 */
  smp_mb();

  fw_rate_drain_tables();

  synchronize_rcu();
  rcu_barrier();
  fw_rate_free_pcpu();
  atomic_set(&fw_info.rate_count, 0);
  WRITE_ONCE(fw_info.rate_clear_ctx.clearing, false);
  mutex_unlock(&fw_rate_clear_lock);
}

void fw_rate_clear_all(void) {
  mutex_lock(&fw_rate_clear_lock);
  if (!fw_info.rate_pcpu[0]) {
    mutex_unlock(&fw_rate_clear_lock);
    return;
  }

  WRITE_ONCE(fw_info.rate_clear_ctx.clearing, true);
  smp_mb();

  fw_rate_drain_tables();

  synchronize_rcu();
  atomic_set(&fw_info.rate_count, 0);
  WRITE_ONCE(fw_info.rate_clear_ctx.clearing, false);
  mutex_unlock(&fw_rate_clear_lock);
}

/* ============================================================================
 * 条目创建（冷路径，持桶锁）
 * ==========================================================================*/

/* 把新条目的 entry 写进每个 CPU 的 slots[slot_idx]（发布槽位） */
static void fw_rate_publish_slots(struct fw_rate_node *n) {
  int cpu;

  for_each_possible_cpu(cpu) {
    struct fw_rate_cpu_slot *s = fw_rate_slot_on((unsigned int)cpu, n->slot_idx);

    /* 与清槽回调的 cmpxchg 串行：字段初始化 + entry 发布必须是一段原子替换 */
    spin_lock_bh(&s->port_lock);
    atomic64_set(&s->packets, 0);
    atomic64_set(&s->bytes, 0);
    atomic64_set(&s->syn, 0);
    atomic64_set(&s->udp, 0);
    atomic64_set(&s->icmp, 0);
    atomic64_set(&s->ack, 0);
    atomic64_set(&s->rst, 0);
    atomic64_set(&s->fin, 0);
    s->af = n->af;
    s->addr = n->addr;
    s->seen_port_n = 0;
    s->port_scan_counted = 0;
    s->last_activity = jiffies;
    rcu_assign_pointer(s->entry, n);
    spin_unlock_bh(&s->port_lock);
  }
}

/*
 * 建立条目。调用者已持对应桶锁；本函数内部再取 rate_slot_lock（桶锁 → 槽锁，
 * 唯一允许的嵌套，见 fw_types.h 锁顺序协议）。
 *
 * 槽位是「一条目固定一槽」：从 slot_idx 起线性探测一个未被任何条目占用的槽位，
 * 保证同一下标的各 CPU 槽位归属同一条目。表满（fw_max_rate_entries）或槽位耗尽
 * 或分配失败时返回 NULL。
 */
static struct fw_rate_node *fw_rate_create(u8 af, const void *addr, u32 bkt) {
  struct fw_rate_node *n;
  u16 slot_idx;
  u32 probe;

  if (atomic_read(&fw_info.rate_count) >= (int)fw_max_rate_entries) {
    fw_stat_bump_rate_spill();
    return NULL;
  }
  /* 清表/退出进行中：不建新条目（否则可能与 on_each_cpu 清槽交错） */
  if (unlikely(READ_ONCE(fw_info.rate_clear_ctx.clearing)))
    return NULL;

  n = kzalloc(sizeof(*n), GFP_ATOMIC);
  if (!n) {
    fw_stat_bump_alloc_fail();
    return NULL;
  }

  spin_lock_bh(&fw_info.rate_slot_lock);

  slot_idx = fw_rate_slot_idx(af, addr);
  for (probe = 0; probe < FW_RATE_CPU_SLOTS; probe++) {
    struct fw_rate_cpu_slot *s = fw_rate_slot_on(0, slot_idx);

    if (!rcu_access_pointer(s->entry))
      break;
    slot_idx = (u16)((slot_idx + 1) & (FW_RATE_CPU_SLOTS - 1));
  }
  if (probe == FW_RATE_CPU_SLOTS) {
    spin_unlock_bh(&fw_info.rate_slot_lock);
    kfree(n);
    fw_stat_bump_rate_spill();
    return NULL;
  }

  n->af = af;
  if (af == FW_AF_INET6)
    memcpy(&n->addr, addr, sizeof(struct in6_addr));
  else
    n->addr.ipv4 = *(__be32 *)addr;
  n->slot_idx = slot_idx;
  n->window_start = jiffies;
  n->last_activity = jiffies;
  atomic_set(&n->rolling, 0);
  INIT_HLIST_NODE(&n->hash);

  hlist_add_head_rcu(&n->hash, fw_rate_bucket_head(af, bkt));
  atomic_inc(&fw_info.rate_count);
  fw_rate_publish_slots(n);

  spin_unlock_bh(&fw_info.rate_slot_lock);

  return n;
}

/* ============================================================================
 * 窗口滚动（由抢到选举的 CPU 执行）
 * ==========================================================================*/

/*
 * 结算上一窗口：汇总各 CPU 槽位并清零，计算新 EWMA，更新端口并集。
 *
 * elapsed 用实际经过的 jiffies（可能略大于一个窗口），因此算法对窗口抖动不敏感。
 */
static void fw_rate_roll(struct fw_rate_node *n, unsigned long now) {
  unsigned long elapsed = now - n->window_start;
  u64 cur_packets = 0, cur_bytes = 0, cur_syn = 0, cur_udp = 0, cur_icmp = 0,
      cur_ack = 0, cur_rst = 0, cur_fin = 0;
  int cpu;

  if (elapsed == 0)
    elapsed = 1;

  for_each_possible_cpu(cpu) {
    struct fw_rate_cpu_slot *s = fw_rate_slot_on((unsigned int)cpu, n->slot_idx);
    u8 i;

    /*
     * 逐槽取锁：热路径在同一把锁内追加 seen_ports，若不互斥，汇总读到一半时
     * 被清零/重写，扫描端口会整批丢失。锁只在本窗口结算时跨 CPU 取一次，
     * 平时无竞争。
     */
    spin_lock_bh(&s->port_lock);
    if (rcu_access_pointer(s->entry) != n) {
      spin_unlock_bh(&s->port_lock);
      continue;
    }

    cur_packets += (u64)atomic64_xchg(&s->packets, 0);
    cur_bytes += (u64)atomic64_xchg(&s->bytes, 0);
    cur_syn += (u64)atomic64_xchg(&s->syn, 0);
    cur_udp += (u64)atomic64_xchg(&s->udp, 0);
    cur_icmp += (u64)atomic64_xchg(&s->icmp, 0);
    cur_ack += (u64)atomic64_xchg(&s->ack, 0);
    cur_rst += (u64)atomic64_xchg(&s->rst, 0);
    cur_fin += (u64)atomic64_xchg(&s->fin, 0);

    for (i = 0; i < s->seen_port_n && i < PORT_SCAN_SEEN_MAX; i++) {
      u16 p = s->seen_ports[i];
      u8 j;
      bool dup = false;

      for (j = 0; j < n->seen_port_n; j++) {
        if (n->seen_ports[j] == p) {
          dup = true;
          break;
        }
      }
      if (!dup && n->seen_port_n < PORT_SCAN_SEEN_MAX)
        n->seen_ports[n->seen_port_n++] = p;
    }
    s->seen_port_n = 0;
    s->port_scan_counted = 0;
    spin_unlock_bh(&s->port_lock);
  }

  atomic64_set(&n->smoothed_pps, fw_ewma(fw_pps(cur_packets, elapsed),
                                         atomic64_read(&n->smoothed_pps)));
  atomic64_set(&n->smoothed_bps,
               fw_ewma(fw_pps(cur_bytes, elapsed), atomic64_read(&n->smoothed_bps)));
  atomic64_set(&n->smoothed_syn,
               fw_ewma(fw_pps(cur_syn, elapsed), atomic64_read(&n->smoothed_syn)));
  atomic64_set(&n->smoothed_udp,
               fw_ewma(fw_pps(cur_udp, elapsed), atomic64_read(&n->smoothed_udp)));
  atomic64_set(&n->smoothed_icmp,
               fw_ewma(fw_pps(cur_icmp, elapsed), atomic64_read(&n->smoothed_icmp)));
  atomic64_set(&n->smoothed_ack,
               fw_ewma(fw_pps(cur_ack, elapsed), atomic64_read(&n->smoothed_ack)));
  atomic64_set(&n->smoothed_rst,
               fw_ewma(fw_pps(cur_rst, elapsed), atomic64_read(&n->smoothed_rst)));
  atomic64_set(&n->smoothed_fin,
               fw_ewma(fw_pps(cur_fin, elapsed), atomic64_read(&n->smoothed_fin)));

  n->unique_ports = n->seen_port_n;
  if (!n->port_scan_counted && n->seen_port_n >= PORT_SCAN_THRESHOLD) {
    n->port_scan_counted = 1;
    atomic_inc(&fw_info.port_scan_detected);
  }

  /* 两个字段都被热路径无锁读，用 WRITE_ONCE 与读侧 READ_ONCE 配对，
   * 保证 32 位平台上不会出现被拆分的两次半字写（torn write） */
  WRITE_ONCE(n->window_start, now);
  WRITE_ONCE(n->last_activity, now);

  /* 释放选举：atomic RMW 自带全屏障，保证 window_start 的写入先行可见 */
  atomic_xchg(&n->rolling, 0);
}

/* ============================================================================
 * 违规判定
 * ==========================================================================*/

/* 协议专项阈值：命中返回理由字符串，否则 NULL */
static const char *fw_rate_protocol_check(const struct fw_rate_node *n,
                                          u8 protocol, u8 tcp_flags) {
  if (protocol == IPPROTO_TCP) {
    if (atomic64_read(&n->smoothed_syn) > READ_ONCE(fw_info.max_syn_per_second))
      return "SYN flood";
    if (tcp_flags & FW_TCP_ACK) {
      if (atomic64_read(&n->smoothed_ack) > READ_ONCE(fw_info.max_ack_per_second))
        return "ACK flood";
    }
    if (tcp_flags & FW_TCP_RST) {
      if (atomic64_read(&n->smoothed_rst) > READ_ONCE(fw_info.max_rst_per_second))
        return "RST flood";
    }
    if (tcp_flags & FW_TCP_FIN) {
      if (atomic64_read(&n->smoothed_fin) > READ_ONCE(fw_info.max_fin_per_second))
        return "FIN flood";
    }
    return NULL;
  }

  if (protocol == IPPROTO_UDP) {
    if (atomic64_read(&n->smoothed_udp) > READ_ONCE(fw_info.max_udp_per_second))
      return "UDP flood";
  } else if (protocol == IPPROTO_ICMP) {
    if (atomic64_read(&n->smoothed_icmp) > READ_ONCE(fw_info.max_icmp_per_second))
      return "ICMP flood";
  }
  return NULL;
}

/* 总速率阈值：静态与动态取较大者；动态项无有效基线时不参与；两者都不适用时不判定 */
static const char *fw_rate_total_check(const struct fw_rate_node *n) {
  u64 pps_threshold = 0, bps_threshold = 0;
  bool pps_active = false, bps_active = false;
  bool use_static = READ_ONCE(fw_info.static_threshold_enabled);
  bool use_dynamic = READ_ONCE(fw_info.dynamic_threshold_enabled);

  if (use_dynamic) {
    u64 ratio = READ_ONCE(fw_info.dynamic_threshold_ratio_x100);
    u64 base_pps = READ_ONCE(fw_info.baseline_pps);
    u64 base_bps = READ_ONCE(fw_info.baseline_bps);
    bool dynamic_used = false;

    /*
     * 基线未学习（对应维度为 0）或比例缺失时，该维度的动态阈值算出来是 0：
     * 任何有流量的源都会被判 total rate 并自决封禁。全仓没有 BASELINE_UPDATE
     * 的发送方，故这是常态而非异常——无基线的维度不参与判定；静态也关闭且
     * 两个维度都不可用时，本函数返回 NULL，不做总速率判定。
     */
    if (ratio && base_pps) {
      u64 d_pps;

      if (check_mul_overflow(base_pps, ratio, &d_pps))
        pps_threshold = U64_MAX; /* 阈值大到不可能命中，绝不退化成 0 */
      else
        pps_threshold = d_pps / 100;
      pps_active = true;
      dynamic_used = true;
    }
    if (ratio && base_bps) {
      u64 d_bps;

      if (check_mul_overflow(base_bps, ratio, &d_bps))
        bps_threshold = U64_MAX;
      else
        bps_threshold = d_bps / 100;
      bps_active = true;
      dynamic_used = true;
    }
    if (!dynamic_used)
      use_dynamic = false;
  }

  if (use_static) {
    u64 s_pps = READ_ONCE(fw_info.max_packets_per_second);
    u64 s_bps = READ_ONCE(fw_info.max_bytes_per_second);

    if (s_pps > pps_threshold) {
      pps_threshold = s_pps;
      pps_active = true;
    }
    if (s_bps > bps_threshold) {
      bps_threshold = s_bps;
      bps_active = true;
    }
  }

  if (!pps_active && !bps_active)
    return NULL;

  if (pps_active && atomic64_read(&n->smoothed_pps) > pps_threshold)
    return "total rate";
  if (bps_active && atomic64_read(&n->smoothed_bps) > bps_threshold)
    return "total rate";
  return NULL;
}

/* ============================================================================
 * 热路径入口（已持 RCU 读锁，由 fw_hook.c 调用）
 * ==========================================================================*/

const char *fw_rate_observe(u8 af, const void *addr, u32 packet_len, u8 protocol,
                            u8 tcp_flags, u16 dst_port, u64 *out_pps) {
  struct fw_rate_node *n;
  struct fw_rate_cpu_slot *s;
  const char *reason;
  unsigned long now = jiffies;
  u32 bkt = fw_rate_bucket(af, addr);
  u16 slot_idx;

  /* 清表/退出进行中：本包不参与速率判定（放行） */
  if (unlikely(READ_ONCE(fw_info.rate_clear_ctx.clearing)))
    return NULL;

  n = fw_rate_find_rcu(af, addr, bkt);
  if (unlikely(!n)) {
    /* 冷路径建条目：rate_locks[bkt] → rate_slot_lock（唯一允许的嵌套） */
    spin_lock_bh(&fw_info.rate_locks[bkt]);
    n = fw_rate_find_locked(af, addr, bkt);
    if (!n)
      n = fw_rate_create(af, addr, bkt);
    spin_unlock_bh(&fw_info.rate_locks[bkt]);
    if (unlikely(!n)) {
      /* 速率表满或分配失败：有意放行（见 fw_rate.h），由 rate_slot_spill 观测 */
      return NULL;
    }
  }

  slot_idx = n->slot_idx;
  if (unlikely(slot_idx >= FW_RATE_CPU_SLOTS))
    return NULL;

  s = fw_rate_this_slot(slot_idx);
  /* 清表/退出窗口内槽位已被置空：本包不计、不判定 */
  if (unlikely(rcu_access_pointer(s->entry) != n))
    return NULL;

  atomic64_inc(&s->packets);
  atomic64_add(packet_len, &s->bytes);
  s->last_activity = now;

  switch (protocol) {
  case IPPROTO_TCP:
    if (tcp_flags & FW_TCP_SYN)
      atomic64_inc(&s->syn);
    if (tcp_flags & FW_TCP_ACK)
      atomic64_inc(&s->ack);
    if (tcp_flags & FW_TCP_RST)
      atomic64_inc(&s->rst);
    if (tcp_flags & FW_TCP_FIN)
      atomic64_inc(&s->fin);
    break;
  case IPPROTO_UDP:
    atomic64_inc(&s->udp);
    break;
  case IPPROTO_ICMP:
    atomic64_inc(&s->icmp);
    break;
  default:
    break;
  }

  /*
   * 端口去重：只写本 CPU 槽。槽锁必须取——窗口滚动者会跨 CPU 汇总并清零这一组
   * 字段；锁是每槽一把，平时只有本 CPU 取，冲突面远小于旧的桶锁。
   */
  if (dst_port) {
    u8 i;
    bool dup = false;

    spin_lock_bh(&s->port_lock);
    for (i = 0; i < s->seen_port_n && i < PORT_SCAN_SEEN_MAX; i++) {
      if (s->seen_ports[i] == dst_port) {
        dup = true;
        break;
      }
    }
    if (!dup && s->seen_port_n < PORT_SCAN_SEEN_MAX)
      s->seen_ports[s->seen_port_n++] = dst_port;
    spin_unlock_bh(&s->port_lock);
  }

  /*
   * 窗口滚动：cmpxchg 选举唯一结算者，热路径不取锁。
   * window_start 由滚动者写、rate_window_jiffies 由 netlink 下发线程写，两者都在
   * 别的 CPU 上，故用 READ_ONCE 与写侧配对：只有 READ_ONCE/WRITE_ONCE 成对时，
   * 编译器才保证这里是单次访问，不会把两次读合并或拆开而拿到不一致的窗口长度。
   */
  if (unlikely(time_after(
        now, READ_ONCE(n->window_start) + READ_ONCE(fw_info.rate_window_jiffies)))) {
    if (atomic_cmpxchg(&n->rolling, 0, 1) == 0)
      fw_rate_roll(n, now);
  }

  if (out_pps)
    *out_pps = (u64)atomic64_read(&n->smoothed_pps);

  reason = fw_rate_total_check(n);
  if (!reason)
    reason = fw_rate_protocol_check(n, protocol, tcp_flags);
  return reason;
}

/* ============================================================================
 * 读侧
 * ==========================================================================*/

u32 fw_rate_count(void) {
  return (u32)atomic_read(&fw_info.rate_count);
}

void fw_rate_update_baseline(u64 total_pps, u64 total_bps) {
  u64 num = FW_BASELINE_EWMA_DEN - 1;

  WRITE_ONCE(fw_info.baseline_pps,
             (total_pps + num * READ_ONCE(fw_info.baseline_pps)) / FW_BASELINE_EWMA_DEN);
  WRITE_ONCE(fw_info.baseline_bps,
             (total_bps + num * READ_ONCE(fw_info.baseline_bps)) / FW_BASELINE_EWMA_DEN);
}

static void fw_rate_fill_row(struct fw_rate_row *row, struct fw_rate_node *n) {
  row->af = n->af;
  row->addr = n->addr;
  /* 速率条目对外语义是「速率」：用 EWMA 平滑值，读侧稳定可比 */
  row->packets = (u64)atomic64_read(&n->smoothed_pps);
  row->bytes = (u64)atomic64_read(&n->smoothed_bps);
  row->syn_packets = (u64)atomic64_read(&n->smoothed_syn);
  row->udp_packets = (u64)atomic64_read(&n->smoothed_udp);
  row->icmp_packets = (u64)atomic64_read(&n->smoothed_icmp);
  row->ack_packets = (u64)atomic64_read(&n->smoothed_ack);
  row->rst_packets = (u64)atomic64_read(&n->smoothed_rst);
  row->fin_packets = (u64)atomic64_read(&n->smoothed_fin);
  /* 端口并集不是 EWMA：它是条目生命周期内的累计并集（只增不减，上限
   * PORT_SCAN_SEEN_MAX），由滚动者在窗口边界把各 CPU 槽的集合并入。
   * READ_ONCE 与滚动者的写入配对，避免读到撕裂值。 */
  row->unique_ports = READ_ONCE(n->unique_ports);
}

u32 fw_rate_fill_entries(u32 offset, u32 limit, struct fw_rate_row *rows) {
  struct fw_rate_node *n;
  u32 idx = 0, count = 0, bkt;

  if (!rows || !limit)
    return 0;

  rcu_read_lock();
  for (bkt = 0; bkt < RATE_HASH_SIZE && count < limit; bkt++) {
    hlist_for_each_entry_rcu(n, &fw_info.rate_ipv4[bkt], hash) {
      if (idx++ < offset)
        continue;
      fw_rate_fill_row(&rows[count], n);
      if (++count >= limit)
        break;
    }
  }
  for (bkt = 0; bkt < RATE_HASH_SIZE && count < limit; bkt++) {
    hlist_for_each_entry_rcu(n, &fw_info.rate_ipv6[bkt], hash) {
      if (idx++ < offset)
        continue;
      fw_rate_fill_row(&rows[count], n);
      if (++count >= limit)
        break;
    }
  }
  rcu_read_unlock();
  return count;
}

/* 服务探测：窗口内出现过 >= SERVICE_PROBE_THRESHOLD 种协议（TCP/UDP/ICMP 各算一种） */
static inline u32 fw_rate_proto_count(struct fw_rate_node *n) {
  u32 proto = 0;

  if (atomic64_read(&n->smoothed_syn) || atomic64_read(&n->smoothed_ack) ||
      atomic64_read(&n->smoothed_rst) || atomic64_read(&n->smoothed_fin))
    proto++;
  if (atomic64_read(&n->smoothed_udp))
    proto++;
  if (atomic64_read(&n->smoothed_icmp))
    proto++;
  return proto;
}

/* 单表扫描：端口扫描者；表由 caller 指定（v4/v6） */
static void fw_rate_scan_table(struct hlist_head *table, u32 *cnt, u32 max,
                               struct fw_scanner_row *out, unsigned long now,
                               unsigned long pin) {
  struct fw_rate_node *n;
  u32 bkt;

  for (bkt = 0; bkt < RATE_HASH_SIZE && *cnt < max; bkt++) {
    hlist_for_each_entry_rcu(n, &table[bkt], hash) {
      u32 metric;

      if (now - READ_ONCE(n->last_activity) > pin)
        continue;
      metric = READ_ONCE(n->unique_ports);
      if (metric < PORT_SCAN_THRESHOLD)
        continue;
      out[*cnt].af = n->af;
      out[*cnt].addr = n->addr;
      out[*cnt].metric = metric;
      out[*cnt].packets = (u64)atomic64_read(&n->smoothed_pps);
      (*cnt)++;
      if (*cnt >= max)
        break;
    }
  }
}

static void fw_rate_probe_table(struct hlist_head *table, u32 *cnt, u32 max,
                                struct fw_scanner_row *out, unsigned long now,
                                unsigned long pin) {
  struct fw_rate_node *n;
  u32 bkt;

  for (bkt = 0; bkt < RATE_HASH_SIZE && *cnt < max; bkt++) {
    hlist_for_each_entry_rcu(n, &table[bkt], hash) {
      u32 proto;

      if (now - READ_ONCE(n->last_activity) > pin)
        continue;
      proto = fw_rate_proto_count(n);
      if (proto < SERVICE_PROBE_THRESHOLD)
        continue;
      out[*cnt].af = n->af;
      out[*cnt].addr = n->addr;
      out[*cnt].metric = proto;
      out[*cnt].packets = (u64)atomic64_read(&n->smoothed_pps);
      (*cnt)++;
      if (*cnt >= max)
        break;
    }
  }
}

void fw_rate_read_scanners(struct fw_scanner_row *port_scanners, u32 port_max,
                           struct fw_scanner_row *service_probes, u32 probe_max,
                           u32 *scan_count, u32 *probe_count) {
  unsigned long now = jiffies;
  unsigned long pin = (unsigned long)FW_RATE_PIN_SECONDS * HZ;
  u32 n_scan = 0, n_probe = 0;

  if (!port_scanners || !service_probes || !probe_count)
    return;
  *probe_count = 0;
  if (scan_count)
    *scan_count = 0;

  rcu_read_lock();
  /* 只取最近活跃的条目，避免哈希顺序把真正的扫描者挤出结果集 */
  fw_rate_scan_table(fw_info.rate_ipv4, &n_scan, port_max, port_scanners, now, pin);
  fw_rate_scan_table(fw_info.rate_ipv6, &n_scan, port_max, port_scanners, now, pin);
  fw_rate_probe_table(fw_info.rate_ipv4, &n_probe, probe_max, service_probes, now, pin);
  fw_rate_probe_table(fw_info.rate_ipv6, &n_probe, probe_max, service_probes, now, pin);
  rcu_read_unlock();

  if (scan_count)
    *scan_count = n_scan;
  *probe_count = n_probe;
}

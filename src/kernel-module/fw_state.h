/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fw_state.h - 状态文件读写（fw_state.c 的窄接口）
 *
 * 对外格式按运维契约对待（仓库内唯一的读者是本模块的恢复路径），改动需同步文档 ：
 *
 *   FW_STATE 3
 *   BAN_V4 <ip>[/<prefix_len>] <expire_unix> <duration_secs> <jail> <reason...>
 *   BAN_V6 <ip>[/<prefix_len>] <expire_unix> <duration_secs> <jail> <reason...>
 *   WL_V4 <network> <prefix_len> <device>
 *   WL_V6 <network> <prefix_len> <device>
 *   CRC32 <8 位十六进制>
 *
 * 说明：
 *   - 版本 3 的 BAN 行存**绝对到期时刻**（expire_unix，Unix 秒），而不是剩余
 *     时长：断电、宿主机挂起或长时间停机后恢复，剩余时长由 `expire_unix - now`
 *     现算，既不会把「停机的这段时间」算成未过期，也不会凭空续期。
 *     `duration_secs` 是当时的总时长，用于还原 banned_at（`expire - duration`）。
 *   - expire_unix == 0 表示永久封禁（duration_secs 也为 0）。已过期的行恢复时
 *     直接跳过。
 *   - 版本 2 的文件仍然可读：BAN 行的第三个字段是剩余秒数，恢复时按「从此刻起
 *     还剩这么多」处理（与当时写入它的实现语义一致）。版本 1 的地址不带斜杠，
 *     按全长（/32、/128）解释。版本 3 的内核读旧文件只丢精度、不丢条目。
 *   - 时间字段 > 365 天（按当前时刻判）视为损坏行，跳过。
 *   - jail 内的空白/换行被替换为 '_'（保持行内分隔）；reason 是行尾剩余字段，
 *     可含空格，故放在最后。
 *   - WL 行的 device 是来源标记而非匹配条件：manual 表示不限定设备、由管理员
 *     或守护进程显式信任，restored 表示恢复时设备名不可知，两者都不会被接口
 *     对账清理；接口派生条目写接口名。恢复时把占位串 api 归一为 manual。
 *   - CRC32 覆盖 CRC 行之前的**全部字节**，存的是 crc32_le 的**反码**
 *     （与旧实现一致，便于与既有文件互认）。CRC 行**必需**：没有它整份拒绝，
 *     否则写盘中途被打断的半截文件会被当成可信状态。
 *   - 写盘走「同目录 .tmp → rename」原子替换，避免掉电留下半截文件。
 *   - 恢复**保留容量检查**：条目数达到模块参数上限时按 -ENOSPC 跳过该行并计数，
 *     不再无条件越限恢复。
 *   - 除了卸载时的最终保存，运行期按 `state_save_interval`（默认 60 秒）在**有过
 *     变更**时落盘：封禁/白名单每次变更置位脏标记，周期工作见脏才写，写失败保留
 *     标记等下一拍重试。断电不再等卸载才保存。
 */

#ifndef FW_STATE_H
#define FW_STATE_H

#include "fw_types.h"

/* 当前写出的格式版本；读取侧同时兼容 1 与 2。 */
#define FW_STATE_VERSION 3

/*
 * 模块加载时调用：探测 /bin/mv 与 /bin/rm 是否存在，缺失则 pr_warn。
 * 始终返回 0（不阻止加载）。
 */
int fw_state_init(void);

/* 把当前封禁表与白名单写入 fw_state_file（内部读取该全局参数） */
int fw_state_save(void);

/*
 * 标记「表已变更」：下一个周期工作拍会落盘。封禁/白名单的增删路径调用，不阻塞。
 */
void fw_state_mark_dirty(void);

/*
 * 启动周期落盘（state_save_interval == 0 时不启动）。只调度「有脏标记才写」，
 * 不改变 fw_state_save() 的行为。在恢复完成之后调用。
 */
int fw_state_periodic_start(void);

/* 取消周期落盘并等待在途工作结束。之后由调用方自己做最终保存。 */
void fw_state_periodic_stop(void);

/*
 * 从 fw_state_file 恢复。成功恢复在模块生命周期内只执行一次（此后重复调用直接
 * 返回 0）；失败会释放一次性标志，故失败可重试。白名单先于封禁恢复，这样封禁
 * 恢复的白名单前检能命中。
 *
 * 返回 0：恢复完成，或文件不存在（ENOENT，首次启动属正常路径）；负 errno：
 * 文件存在但读不到/内容不可用，调用方必须让加载失败而不是带着空白名单运行。
 */
int fw_state_restore(void);

/* 状态保存截断累计次数（procfs stats 读取）。 */
u64 fw_state_truncated_count(void);

#endif /* FW_STATE_H */

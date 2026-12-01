import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useAsync } from './useAsync.ts'
import { pickFresher, stampRestRequest, type StampedRest } from '../lib/freshness.ts'
import type { ApiError } from '../api/client.ts'

/**
 * 实时 + 轮询的合流点 —— 一个域的数据同时有两条来路：SSE 域帧（快、可能断）和
 * REST 拉取（慢、可靠）。本 hook 用全局新鲜度序号仲裁「谁更新」，视图只消费一个值，
 * 不必关心它这次是从哪条路来的。
 *
 * 为什么两条都留着：SSE 断了（'limit' / 重连中 / 未登录）时，REST 轮询是唯一的兜底；
 * SSE 活着时，REST 轮询退化为低频校准（服务端真值），SSE 负责秒级抖动。两者按 seq 取胜，
 * 于是「慢 REST 晚到」不会把「新 SSE 帧」盖掉，界面不会来回跳。
 *
 * 用法：视图从 SseProvider 取出该域的 `sseValue` 与 `sseSeq` 传进来；REST fetcher 直接给
 * endpoints 里的函数。bans 这类「SSE 是整表、REST 是分页」形状不一致的域，不用本 hook，
 * 由页面自行处理（它需要服务端分页/排序，无法用整表镜像替代）。
 */

export interface LiveDataOptions<T> {
  /** SSE 该域最新值；无帧时为 null。 */
  sseValue: T | null
  /** SSE 该域的新鲜度序号（来自 SseSnapshot.seq）。 */
  sseSeq: number
  /** REST 拉取函数（带取消信号）。 */
  rest: (signal: AbortSignal) => Promise<T>
  /** REST 轮询间隔（ms）；SSE 活着时可放慢，断了它就是主数据源。0=只取一次。 */
  refreshInterval?: number
  /** 为 false 时完全不取（如未登录）。 */
  enabled?: boolean
}

export type LiveSource = 'sse' | 'rest' | null

export interface LiveDataResult<T> {
  value: T | null
  /** 当前值取自哪条路；用于实时/新鲜度徽标。 */
  source: LiveSource
  isLoading: boolean
  isRefreshing: boolean
  /** 仅前台取数（首屏 / 手动刷新 / 翻页）在途；后台轮询与可见性补取不置此位。 */
  isUserFetching: boolean
  isStale: boolean
  error: ApiError | null
  lastUpdatedAt: number
  refetch: () => void
}

export function useLiveData<T>(options: LiveDataOptions<T>): LiveDataResult<T> {
  const { sseValue, sseSeq, rest, refreshInterval = 0, enabled = true } = options

  // rest 通常是视图里的内联箭头函数，每次渲染都换身份；存进 ref 让包装函数保持稳定，
  // 避免 useAsync 把它当成新依赖而重建轮询。
  const restRef = useRef(rest)
  restRef.current = rest
  const fetchStamped = useCallback(
    stampRestRequest((signal: AbortSignal) => restRef.current(signal)),
    [],
  )

  const query = useAsync<StampedRest<T>>(fetchStamped, { refreshInterval, enabled })

  // 每次成功的 REST 落地都要推进展示戳：只在「数据变了」时更新会让两类错误发生——
  // ① REST 采样回到旧值 A 时，restStamped 仍停在更早的 A（旧 seq），SSE 的中间帧
  //    B 继续胜出，界面永远回不到 A；② 新一轮请求的 seq 明明更新，却被旧戳压住。
  // seq 在发起时预分配，晚到的响应本来就带着较小的 seq，不会反超期间的 SSE 帧。
  const [restStamped, setRestStamped] = useState<StampedRest<T> | null>(null)
  useEffect(() => {
    const stamped = query.data
    if (stamped == null) return
    setRestStamped((prev) => (prev != null && stamped.seq <= prev.seq ? prev : stamped))
  }, [query.data])

  const sseStamped = useMemo(
    () => (sseValue != null ? { data: sseValue, seq: sseSeq } : null),
    [sseValue, sseSeq],
  )

  // pickFresher：a=SSE（实时源，相等时偏向它），b=REST
  const winner = pickFresher<T>(sseStamped, restStamped)

  return {
    value: winner?.data ?? null,
    source: winner == null ? null : winner === sseStamped ? 'sse' : 'rest',
    isLoading: query.isLoading && winner == null,
    isRefreshing: query.isRefreshing,
    isUserFetching: query.isUserFetching,
    isStale: query.isStale,
    error: query.error,
    lastUpdatedAt: query.lastUpdatedAt,
    refetch: query.refetch,
  }
}

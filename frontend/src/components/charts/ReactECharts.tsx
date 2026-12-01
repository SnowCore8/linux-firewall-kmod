/**
 * 轻量 ECharts React 封装 —— 替代 echarts-for-react，实现真正的按需引入。
 *
 * echarts-for-react 内部静态 import * as echarts from 'echarts' 会拉入全量包（~1.1MB），
 * 即使传了 echarts prop 也无法 tree-shake。本组件直接从 echarts/core 导入，
 * 只注册站点实际使用的 6 种图 + 必需组件，体积从 1.1MB 砍到 ~380KB。
 *
 * 接口兼容 echarts-for-react 的核心 props：option / theme / notMerge / lazyUpdate /
 * showLoading / autoResize / opts / onEvents / style。迁移时只需换 import 路径。
 *
 * 生命周期：useEffect 里 init → 后续 option 变化走 setOption；卸载时 dispose。
 * autoResize 用 ResizeObserver 监听容器宽度变化（比 window.resize 更精确）。
 */
import { useEffect, useRef } from 'react'
import type { EChartsCoreOption } from 'echarts/core'
import * as echarts from '../../lib/echarts-custom'

type EChartsType = ReturnType<typeof echarts.init>

export interface ReactEChartsProps {
  option: EChartsCoreOption
  theme?: string | object
  notMerge?: boolean
  lazyUpdate?: boolean
  showLoading?: boolean
  autoResize?: boolean
  opts?: { renderer?: 'canvas' | 'svg'; devicePixelRatio?: number; width?: number; height?: number }
  onEvents?: Record<string, (params: unknown) => void>
  style?: React.CSSProperties
  className?: string
}

export default function ReactECharts({
  option,
  theme,
  notMerge = false,
  lazyUpdate = false,
  showLoading = false,
  autoResize = true,
  opts,
  onEvents,
  style,
  className,
}: ReactEChartsProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const chartRef = useRef<EChartsType | null>(null)

  // 初始化
  useEffect(() => {
    if (!containerRef.current) return
    const chart = echarts.init(containerRef.current, theme, opts as Parameters<typeof echarts.init>[2])
    chartRef.current = chart

    return () => {
      chart.dispose()
      chartRef.current = null
    }
  }, [theme, opts])

  // 更新 option
  useEffect(() => {
    if (!chartRef.current) return
    chartRef.current.setOption(option, { notMerge, lazyUpdate })
  }, [option, notMerge, lazyUpdate])

  // loading 状态
  useEffect(() => {
    if (!chartRef.current) return
    if (showLoading) {
      chartRef.current.showLoading()
    } else {
      chartRef.current.hideLoading()
    }
  }, [showLoading])

  // 事件绑定
  useEffect(() => {
    if (!chartRef.current || !onEvents) return
    const bindings = Object.entries(onEvents)
    for (const [eventName, handler] of bindings) {
      chartRef.current.on(eventName, handler)
    }
    return () => {
      for (const [eventName, handler] of bindings) {
        chartRef.current?.off(eventName, handler)
      }
    }
  }, [onEvents])

  // autoResize：ResizeObserver 监听容器宽度
  useEffect(() => {
    if (!autoResize || !chartRef.current || !containerRef.current) return
    const observer = new ResizeObserver(() => {
      chartRef.current?.resize()
    })
    observer.observe(containerRef.current)
    return () => observer.disconnect()
  }, [autoResize])

  return <div ref={containerRef} style={style} className={className} />
}

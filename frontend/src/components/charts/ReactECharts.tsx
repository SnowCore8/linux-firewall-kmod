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
 *
 * 刷新纪律 —— 实时页面每秒收到数据帧，下面三条缺一条，图就会「每秒重新刷新」：
 *   1. init 只随画布参数（主题 / 渲染器 / 尺寸）变化，不随 opts 对象身份变化。
 *      调用方常写 `opts={{ renderer: 'canvas' }}`，字面量每次渲染都是新对象；
 *      若它进 init 依赖，每帧都会 dispose + init，画布闪白、动画与交互状态全丢。
 *   2. option 内容未变时跳过 setOption：数据帧的每个对象都是新引用，但很多图的
 *      值（趋势数组、饼图分项、仪表分数）这一秒并没有变。
 *   3. series 结构不变时用 merge 更新，只有结构增减才 notMerge。notMerge 会清空
 *      重建整张图（坐标轴重置、动画从头播、tooltip 被关掉），数据每变一次就闪一次。
 */
import { useEffect, useRef } from 'react'
import type { EChartsCoreOption } from 'echarts/core'
import * as echarts from '../../lib/echarts-custom'

type EChartsType = ReturnType<typeof echarts.init>
type Dict = Record<string, unknown>

export interface ReactEChartsProps {
  option: EChartsCoreOption
  theme?: string | object
  /** 强制每次 setOption 都清空重建；默认按 series 结构自动判断。 */
  notMerge?: boolean
  lazyUpdate?: boolean
  showLoading?: boolean
  autoResize?: boolean
  opts?: { renderer?: 'canvas' | 'svg'; devicePixelRatio?: number; width?: number; height?: number }
  onEvents?: Record<string, (params: unknown) => void>
  style?: React.CSSProperties
  className?: string
}

/** series 的「结构签名」：数量 + 每个序列的类型与身份；数据更新不改变签名。 */
function seriesShape(option: EChartsCoreOption): string {
  const series = (option as Dict).series
  const list = Array.isArray(series) ? series : series == null ? [] : [series]
  return list
    .map((item) => {
      const s = (item ?? {}) as Dict
      return `${String(s.type ?? '')}:${String(s.id ?? s.name ?? '')}`
    })
    .join('|')
}

/** 事件名集合作为绑定键：handlers 换成新对象但名字没变时不重绑。 */
function eventKeyOf(onEvents: ReactEChartsProps['onEvents']): string {
  return onEvents ? Object.keys(onEvents).sort().join('|') : ''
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

  // 拆成原始值再进依赖：opts 的对象身份每次渲染都可能变（见文件头第 1 条）。
  const renderer = opts?.renderer
  const width = opts?.width
  const height = opts?.height
  const devicePixelRatio = opts?.devicePixelRatio

  // 上次下发的 option 指纹与 series 结构；重建画布时要一并清空，保证新实例拿到首帧。
  const lastOptionRef = useRef<string | null>(null)
  const lastShapeRef = useRef<string | null>(null)

  // 初始化
  useEffect(() => {
    if (!containerRef.current) return
    const chart = echarts.init(containerRef.current, theme, {
      renderer,
      width,
      height,
      devicePixelRatio,
    } as Parameters<typeof echarts.init>[2])
    chartRef.current = chart
    lastOptionRef.current = null
    lastShapeRef.current = null

    return () => {
      chart.dispose()
      chartRef.current = null
    }
  }, [theme, renderer, width, height, devicePixelRatio])

  // 更新 option：内容未变跳过；结构不变走 merge，结构变化才 notMerge。
  useEffect(() => {
    const chart = chartRef.current
    if (!chart) return

    let fingerprint: string
    try {
      fingerprint = JSON.stringify(option)
    } catch {
      // 循环引用等无法序列化的情况退化为每次都下发，不阻断渲染。
      fingerprint = ''
    }
    if (fingerprint !== '' && fingerprint === lastOptionRef.current) return
    lastOptionRef.current = fingerprint

    const shape = seriesShape(option)
    const effectiveNotMerge = notMerge || shape !== lastShapeRef.current
    lastShapeRef.current = shape
    chart.setOption(option, { notMerge: effectiveNotMerge, lazyUpdate })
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

  // 事件绑定：wrapper 读最新的 handlers，因此只随事件名集合重绑。
  const handlersRef = useRef(onEvents)
  handlersRef.current = onEvents
  const eventKey = eventKeyOf(onEvents)
  useEffect(() => {
    const chart = chartRef.current
    if (!chart || eventKey === '') return
    const wrappers = new Map<string, (params: unknown) => void>()
    for (const name of eventKey.split('|')) {
      const wrapper = (params: unknown) => handlersRef.current?.[name]?.(params)
      wrappers.set(name, wrapper)
      chart.on(name, wrapper)
    }
    return () => {
      for (const [name, wrapper] of wrappers) chart.off(name, wrapper)
    }
  }, [eventKey])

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

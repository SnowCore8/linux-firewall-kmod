/**
 * ECharts 按需引入 —— 只注册站点实际使用的 6 种图 + 必需组件。
 *
 * 全站唯一的 ECharts 注册点；BaseChart.tsx 与 charts.ts 都从这里导入 echarts 实例。
 * 体积从全量 ~1.1 MB 砍到 ~380 KB（gzip 前），砍掉 map/scatter/sunburst/parallel 等从未用到的模块。
 *
 * 门禁：新增图表类型时，必须在此处加对应的 use()；否则运行时 ECharts 会报
 * "series type xxx not exists"，构建不会拦截——这是按需引入的固有代价。
 */
import * as echarts from 'echarts/core'

// 6 种实际用到的图类型（charts.ts 的 lineOption/barOption/pieOption/gaugeOption/heatmapOption/radarOption）
import { LineChart, BarChart, PieChart, GaugeChart, HeatmapChart, RadarChart } from 'echarts/charts'

// 坐标轴与组件（grid 撑折线/柱状/热力图布局，tooltip 全站通用，legend 饼图/雷达用，
// visualMap 热力图色阶，radar 雷达图坐标系）
import {
  GridComponent,
  TooltipComponent,
  LegendComponent,
  VisualMapComponent,
  RadarComponent,
  TitleComponent,
} from 'echarts/components'

// Canvas 渲染器（BaseChart 以稳定的 CANVAS_OPTS 传给 ReactECharts）
import { CanvasRenderer } from 'echarts/renderers'

echarts.use([
  LineChart,
  BarChart,
  PieChart,
  GaugeChart,
  HeatmapChart,
  RadarChart,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  VisualMapComponent,
  RadarComponent,
  TitleComponent,
  CanvasRenderer,
])

// 导出兼容层：echarts-for-react 期望一个与 echarts 同形的对象
export default echarts
export * from 'echarts/core'

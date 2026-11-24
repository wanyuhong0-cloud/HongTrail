import * as echarts from 'echarts'

export const PALETTE = ['#4fd1c5', '#63b3ed', '#f6ad55', '#fc8181', '#b794f4', '#68d391', '#f687b3', '#ecc94b']

export function cssColor(name, fallback) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return v || fallback
}

// 已渲染图表的登记表：主题切换后据此重绘，避免浅色轴色压在深色底上。
const registry = new Map() // el -> 原始 option（未做颜色替换）

function resolveColors(obj, dim, border) {
  if (Array.isArray(obj)) {
    obj.forEach(x => resolveColors(x, dim, border))
    return
  }
  if (!obj || typeof obj !== 'object') return
  for (const k of Object.keys(obj)) {
    const v = obj[k]
    if (typeof v === 'string') {
      // 兼容历史写法：视图里硬编码的旧色值统一按当前主题解析
      if (v === '#9fb3c8') obj[k] = dim
      else if (v === '#3b5a7a') obj[k] = border
    } else {
      resolveColors(v, dim, border)
    }
  }
}

function clone(obj) {
  return echarts.util.clone ? echarts.util.clone(obj) : JSON.parse(JSON.stringify(obj))
}

export function renderChart(el, option) {
  if (!el) return
  const dim = cssColor('--text-dim', '#4a5568')
  const border = cssColor('--border-strong', '#9fb3c8')
  const themed = clone(option)
  resolveColors(themed, dim, border)
  let inst = echarts.getInstanceByDom(el)
  if (!inst) {
    inst = echarts.init(el)
    window.addEventListener('resize', () => inst && inst.resize())
    // 所有图表都监听容器尺寸：弹性布局（卡片等高、抽屉、折叠筛选）会让容器长高/变宽，
    // 只挂 window.resize 时图表会停在旧尺寸，出现「卡片很高但图被截断」的空白。
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(() => { try { inst.resize() } catch {} })
      ro.observe(el)
      el.__ht_ro = ro
    }
  }
  inst.setOption({
    backgroundColor: 'transparent',
    color: PALETTE,
    tooltip: { trigger: 'axis' },
    ...themed
  }, true)
  inst.resize()
  registry.set(el, option)
  return inst
}

/** 主题切换后调用：按新的 CSS 变量重算颜色并重绘所有已注册图表。 */
export function rerenderCharts() {
  const dim = cssColor('--text-dim', '#4a5568')
  const border = cssColor('--border-strong', '#9fb3c8')
  for (const [el, option] of registry) {
    const inst = echarts.getInstanceByDom(el)
    if (!inst) { registry.delete(el); continue }
    const themed = clone(option)
    resolveColors(themed, dim, border)
    try { inst.setOption(themed, true) } catch {}
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('ht:themechange', () => {
    // 等一帧，确保 data-theme 已落到 DOM 上再读变量
    requestAnimationFrame(() => { try { rerenderCharts() } catch {} })
  })
}

export function baseAxis() {
  return {
    axisLine: { lineStyle: { color: cssColor('--border-strong', '#9fb3c8') } },
    axisLabel: { color: cssColor('--text-dim', '#4a5568') },
    splitLine: { lineStyle: { color: cssColor('--border', '#d4dce6') } }
  }
}
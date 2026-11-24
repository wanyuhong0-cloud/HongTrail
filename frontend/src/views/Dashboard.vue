<template>
  <div>
    <PageHeader title="分析总览"
      subtitle="当前任务的关键指标、趋势与异常摘要；指标口径与时间范围见下方数据范围说明。">
      <button class="sm" @click="load">刷新</button>
      <router-link class="btn-link" to="/help">指标口径</router-link>
    </PageHeader>
    <ScopeBar @change="load" />
    <div class="hint" v-if="loading">正在加载当前任务数据…</div>
    <EmptyState v-if="!loading && ov.pv == null" icon="◌"
      :title="tasks.length ? '当前任务暂无可展示的统计数据' : '尚未选择分析任务'"
      :text="tasks.length ? '任务可能尚未完成解析/安全分析，或该任务没有成功解析的请求行。' : '请先到「日志导入与任务」创建并启动任务，再回到总览。'">
      <router-link class="btn-link" to="/tasks">去任务列表</router-link>
    </EmptyState>
    <div class="card report-quick">
      <div class="form-row" style="margin:0">
        <div><h3 style="margin:0">分析报告</h3><div class="hint">报告已独立到「分析报告」页，可选择类型与模块、全选或一键恢复默认。</div></div>
        <div class="spacer" style="flex:1"></div>
        <router-link class="btn-link" to="/report">打开报告页 →</router-link>
        <button class="sm" @click="genReport" :disabled="generating">快速生成综合报告</button>
      </div>
    </div>
    <div class="card" v-if="ov.pv != null">
      <div class="grid cols4">
        <div class="stat primary-kpi"><div class="l">总请求数（PV）</div><div class="v">{{ fmtInt(ov.pv) }}</div><div class="s">解析成功行数</div></div>
        <div class="stat primary-kpi"><div class="l">独立 IP（UV）</div><div class="v">{{ fmtInt(ov.uv) }}</div><div class="s">按客户端 IP 去重</div></div>
        <div class="stat primary-kpi clickable" @click="goSearch({status_class:'4'})"><div class="l">4xx 占比</div><div class="v">{{ s4xxPct }}%</div><div class="s">{{ fmtInt(ov.s4xx) }} 次 · 点击查看 4xx</div></div>
        <div class="stat primary-kpi clickable" @click="$router.push('/security')"><div class="l">高风险事件</div><div class="v" style="color:var(--sev-high)">{{ ov.security ? ov.security.high : 0 }}</div><div class="s">来自安全审计</div></div>
      </div>
      <div class="code-bar" v-if="ov.pv != null" style="margin-top:12px">
        <div class="stat clickable" v-for="c in classCards" :key="c.key" @click="goSearch({status_class: c.cls})">
          <div class="l">{{ c.label }}</div>
          <div class="v" :style="{color: c.color}">{{ ov[c.key] != null ? ov[c.key] : 0 }}</div>
          <div class="s">点击筛选原始日志</div>
        </div>
        <div class="stat clickable" @click="goSearch({status: 404})">
          <div class="l">404 数量（占比）</div>
          <div class="v">{{ ov.code404 ? ov.code404.cnt : 0 }}</div>
          <div class="s">{{ ov.code404 ? ov.code404.pct + '%' : '-' }} · 点击筛出 404</div>
        </div>
      </div>
      <div class="risk-overview" v-if="ov.pv != null && ov.security" style="margin-top:10px">
        <div class="stat clickable" @click="$router.push('/security')"><div class="l">安全事件</div><div class="v">{{ ov.security.total }}</div><div class="s">点击进入安全审计</div></div>
        <div class="stat"><div class="l" style="color:var(--sev-high)">高风险</div><div class="v" style="color:var(--sev-high)">{{ ov.security.high }}</div></div>
        <div class="stat"><div class="l" style="color:var(--sev-susp)">可疑</div><div class="v" style="color:var(--sev-susp)">{{ ov.security.suspicious }}</div></div>
        <div class="stat"><div class="l" style="color:var(--sev-undet)">待确认</div><div class="v" style="color:var(--sev-undet)">{{ ov.security.undetermined }}</div></div>
        <div class="stat"><div class="l">解析成功 / 错误行</div><div class="v">{{ ov.task ? ov.task.parsed_lines : '-' }} / {{ ov.task ? ov.task.error_lines : '-' }}</div><div class="s">错误行见检索页错误台账</div></div>
      </div>
      <div class="note" v-if="ov.task">
        时间范围：{{ fmtTs(ov.task.time_min) }} ~ {{ fmtTs(ov.task.time_max) }}（UTC） ·
        解析 {{ ov.task.parsed_lines }} 行 · 解析错误 {{ ov.task.error_lines }} 行
      </div>
    </div>
    <div class="grid cols2" v-if="ov.pv != null">
      <div class="card"><h3>访问趋势（按小时，UTC）</h3><div class="chart tall" ref="trendEl"></div></div>
      <div class="card"><h3>状态码分布</h3><div class="chart tall" ref="statusEl"></div></div>
    </div>
    <div class="grid cols2" v-if="ov.pv != null">
      <div class="card"><h3>请求方法分布</h3><div class="chart" ref="methodEl"></div></div>
      <div class="card">
        <h3>请求量异常时段（Top 8 小时）</h3>
        <table class="tbl" v-if="topHours.length">
          <thead><tr><th>时段（UTC）</th><th class="num">请求数</th><th class="num">4xx</th><th class="num">5xx</th></tr></thead>
          <tbody>
            <tr v-for="h in topHours" :key="h.bucket" class="row-click" @click="goHour(h.bucket)">
              <td>{{ fmtTs(h.bucket) }}</td>
              <td class="num">{{ h.requests }}</td>
              <td class="num">{{ h.s4xx }}</td>
              <td class="num">{{ h.s5xx }}</td>
            </tr>
          </tbody>
        </table>
        <div class="muted" v-else>暂无数据</div>
        <div class="note">点击时段可跳转该小时的原始日志检索</div>
      </div>
    </div>
  </div>
</template>

<script>
import { api, fmtTs, fmtBytes } from '../api'
import { renderChart, cssColor } from '../charts'
import PageHeader from '../components/PageHeader.vue'
import ScopeBar from '../components/ScopeBar.vue'
import EmptyState from '../components/EmptyState.vue'

const MODULES = [
  { id: 'overview', title: '核心指标概览' },
  { id: 'trend', title: '访问趋势' },
  { id: 'status', title: 'HTTP 状态码' },
  { id: 'methods', title: '请求方法' },
  { id: 'top_ip', title: 'IP 排行' },
  { id: 'top_url', title: 'URL 排行' },
  { id: 'top_ua', title: 'User-Agent' },
  { id: 'top_referer', title: 'Referer' },
  { id: 'sec_overview', title: '安全事件统计' },
  { id: 'sec_sources', title: '攻击来源分析' },
  { id: 'sec_details', title: '高风险行为详情' },
  { id: 'sec_evidence', title: '原始日志证据' },
  { id: 'risk_summary', title: '风险总结与建议' },
  { id: 'parse_quality', title: '解析质量与附录' }
]
const TYPE_DEFAULTS = {
  full: MODULES.map(m => m.id),
  security: ['overview', 'sec_overview', 'sec_sources', 'sec_details', 'sec_evidence', 'risk_summary', 'parse_quality'],
  traffic: ['overview', 'trend', 'status', 'methods', 'top_ip', 'top_url', 'top_ua', 'top_referer', 'parse_quality'],
  attack: ['overview', 'sec_overview', 'sec_sources', 'sec_details', 'sec_evidence', 'risk_summary']
}
const TYPE_NAMES = { full: '综合分析', security: '安全审计', traffic: '流量统计', attack: '攻击分析' }

export default {
  components: { PageHeader, ScopeBar, EmptyState },
  inject: ['store'],
  data() {
    return {
      tasks: [], ov: {}, trend: [], topHours: [], loading: true,
      MODULES: MODULES,
      rp: { name: '', project: '', maskMode: 'default', type: 'full', modules: MODULES.map(m => m.id) },
      reports: [], generating: false
    }
  },
  computed: {
    s4xxPct() {
      if (!this.ov || !this.ov.pv) return '0.0'
      return ((this.ov.s4xx || 0) * 100 / this.ov.pv).toFixed(1)
    },
    classCards() {
      return [
        { key: 's1xx', cls: '1', label: '1xx 信息', color: 'var(--sev-info)' },
        { key: 's2xx', cls: '2', label: '2xx 成功', color: 'var(--sev-ok)' },
        { key: 's3xx', cls: '3', label: '3xx 重定向', color: 'var(--sev-info)' },
        { key: 's4xx', cls: '4', label: '4xx 客户端错误', color: 'var(--sev-susp)' },
        { key: 's5xx', cls: '5', label: '5xx 服务端错误', color: 'var(--sev-high)' }
      ]
    }
  },
  mounted() { this.load() },
  watch: {
    'rp.type'() { this.applyTypeDefaults() }
  },
  methods: {
    fmtInt(n) { return Number(n || 0).toLocaleString('en-US') },
    fmtTs,
    fmtBytes,
    goSearch(pre) {
      this.$router.push({ path: '/search', query: pre })
    },
    applyTypeDefaults() {
      this.rp.modules = [...(TYPE_DEFAULTS[this.rp.type] || TYPE_DEFAULTS.full)]
    },
    typeName(t) { return TYPE_NAMES[t] || t || '综合分析' },
    statusText(s) {
      return { done: '已完成', running: '分析中', paused: '已暂停', failed: '失败',
               cancelled: '已取消', pending: '待启动', interrupted: '已中断（可重新启动续析）' }[s] || s
    },
    reportStatusText(r) {
      return { active: '正常', deleted: '已删除', failed: '生成失败' }[r.status || 'active']
    },
    statusCls(r) {
      return { active: 'sev-ok', deleted: 'dim', failed: 'err' }[r.status || 'active']
    },
    rowClass(r) {
      return { active: '', deleted: 'tr-deleted', failed: 'tr-failed' }[r.status || 'active']
    },
    onTask(e) { this.store.setTask(Number(e.target.value)); this.load() },
    async genReport() {
      if (this.store.taskId == null) return
      if (!this.rp.modules.length) { alert('请至少选择一个内容模块'); return }
      this.generating = true
      try {
        const mask = this.rp.maskMode === 'default' ? undefined
          : { ip_mask: this.rp.maskMode === 'full' ? 'full' : 'none' }
        const r = await api(`/tasks/${this.store.taskId}/report`, {}, {
          method: 'POST',
          body: { report_name: this.rp.name || null,
                  project_name: this.rp.project || null,
                  report_type: this.rp.type,
                  modules: this.rp.modules,
                  mask } })
        await this.loadReports()
        alert(`报告已生成：${r.file}\n可在数据目录 reports/ 下找到，或点击「打开」`)
      } catch (e) { alert(e.message) }
      this.generating = false
    },
    async openReport(r) {
      if ((r.status || 'active') === 'deleted') {
        alert('该报告已删除（列表记录保留用于追溯），无法打开。\n如需查看请重新生成报告。')
        return
      }
      if ((r.status || 'active') === 'failed') {
        alert('该报告生成失败，没有可用的报告文件。')
        return
      }
      window.open(`/api/tasks/${this.store.taskId}/reports/${r.id}/download`, '_blank')
    },
    async deleteReport(r) {
      const ok = confirm(`确认删除报告「${r.name}」？\n\n将删除报告 HTML 文件；列表记录保留为「已删除」状态，原始日志与分析数据不受影响。`)
      if (!ok) return
      try {
        await api(`/tasks/${this.store.taskId}/reports/${r.id}`, {}, { method: 'DELETE' })
        await this.loadReports()
      } catch (e) { alert(e.message) }
    },
    async loadReports() {
      if (this.store.taskId == null) return
      try { this.reports = (await api(`/tasks/${this.store.taskId}/reports`)).reports }
      catch {}
    },
    goHour(bucket) {
      this.$router.push({ path: '/search',
        query: { from_ts: bucket, to_ts: bucket + 3600000 } })
    },
    async load() {
      if (this.store.taskId == null) { this.loading = false; return }
      this.loading = true
      const tid = this.store.taskId
      try {
        const t = await api('/tasks')
        this.tasks = t.tasks
        this.ov = await api(`/tasks/${tid}/stats/overview`)
        this.trend = await api(`/tasks/${tid}/stats/trend`, { granularity: 'hour' })
        this.loadReports()
        this.render()
      } catch (e) { console.warn(e) } finally { this.loading = false }
    },
    render() {
      const pts = this.trend.points || []
      this.topHours = [...pts].sort((a, b) => b.requests - a.requests).slice(0, 8)
      renderChart(this.$refs.trendEl, {
        xAxis: { type: 'category', data: pts.map(p => fmtTs(p.bucket).slice(5, 16)) },
        yAxis: { type: 'value' },
        series: [
          { name: '请求', type: 'line', data: pts.map(p => p.requests), smooth: true, showSymbol: false, areaStyle: { opacity: 0.15 } },
          { name: '4xx', type: 'line', data: pts.map(p => p.s4xx), smooth: true, showSymbol: false },
          { name: '5xx', type: 'line', data: pts.map(p => p.s5xx), smooth: true, showSymbol: false }
        ],
        legend: { textStyle: { color: cssColor('--text-dim', '#4a5568') } }
      })
      renderChart(this.$refs.statusEl, {
        tooltip: { trigger: 'item' },
        series: [{
          type: 'pie', radius: ['42%', '70%'],
          label: { color: cssColor('--text-dim', '#4a5568'), formatter: '{b}: {c}' },
          data: (this.ov.status || []).map(s => ({ name: String(s.status), value: s.cnt }))
        }]
      })
      renderChart(this.$refs.methodEl, {
        xAxis: { type: 'category', data: (this.ov.methods || []).map(m => m.method) },
        yAxis: { type: 'value' },
        series: [{ type: 'bar', data: (this.ov.methods || []).map(m => m.cnt), barMaxWidth: 42 }]
      })
    }
  }
}
</script>

<template>
  <div>
    <PageHeader title="IP 行为分析"
      subtitle="查看来源 IP 的请求量、错误与流量；点击行进入行为画像，并可继续下钻原始日志。" />
    <ScopeBar @change="load" />
    <div class="card">
      <h3>TOP IP 行为排行（点击行查看行为画像）</h3>
      <EmptyState v-if="!items.length" icon="◌" title="暂无 IP 排行"
        text="当前任务没有可展示的 IP 数据，可能尚未完成解析或时间范围内没有请求。" />
      <table class="tbl" v-else>
        <thead><tr><th class="num">#</th><th>IP</th><th class="num">请求</th><th class="num">4xx</th><th class="num">5xx</th><th class="num">流量</th><th>活跃区间（UTC）</th></tr></thead>
        <tbody>
          <tr v-for="(it, i) in items" :key="it.dim_id" class="row-click" tabindex="0" role="button"
              @click="open(it)" @keydown.enter="open(it)" @keydown.space.prevent="open(it)">
            <td class="num">{{ i + 1 }}</td>
            <td class="mono">{{ it.label }}</td>
            <td class="num">{{ it.requests }}</td>
            <td class="num">{{ it.s4xx }}</td>
            <td class="num">{{ it.s5xx }}</td>
            <td class="num">{{ fmtBytes(it.bytes_out) }}</td>
            <td style="font-size:11px" class="muted">{{ fmtTs(it.first_ts) }} ~ {{ fmtTs(it.last_ts) }}</td>
          </tr>
        </tbody>
      </table>
      <div class="note">IP 已按脱敏配置展示；原始 IP 仅用于本机分析。</div>
    </div>
    <DetailDrawer :open="!!d" :title="d ? 'IP 行为画像 · ' + d.label : ''" @close="d = null">
      <div v-if="d">
      <div class="grid cols4" v-if="d.agg">
        <div class="stat"><div class="l">总请求</div><div class="v">{{ d.agg.requests }}</div></div>
        <div class="stat"><div class="l">4xx</div><div class="v">{{ d.agg.s4xx }}</div></div>
        <div class="stat"><div class="l">5xx</div><div class="v">{{ d.agg.s5xx }}</div></div>
        <div class="stat"><div class="l">流量</div><div class="v">{{ fmtBytes(d.agg.bytes_out) }}</div></div>
      </div>
      <div class="grid cols2" style="margin-top:10px">
        <div><div class="chart" ref="tlEl"></div></div>
        <div><div class="chart" ref="stEl"></div></div>
      </div>
      <h3 style="margin-top:10px">访问 URL 分布 TOP 20</h3>
      <table class="tbl">
        <thead><tr><th>URL</th><th class="num">次数</th></tr></thead>
        <tbody><tr v-for="o in d.top_others" :key="o.label" @click="drill(o.label)"><td class="mono">{{ o.label }}</td><td class="num">{{ o.cnt }}</td></tr></tbody>
      </table>
      <h3 style="margin-top:10px">UA 使用情况 TOP 20</h3>
      <table class="tbl">
        <thead><tr><th>User-Agent</th><th class="num">次数</th></tr></thead>
        <tbody><tr v-for="u in d.top_uas" :key="u.label"><td class="mono">{{ u.label }}</td><td class="num">{{ u.cnt }}</td></tr></tbody>
      </table>
      <button class="sm" style="margin-top:8px" @click="drill(d.label)">查看该 IP 全部原始日志</button>
      </div>
    </DetailDrawer>
  </div>
</template>

<script>
import { api, fmtTs, fmtBytes } from '../api'
import { renderChart, cssColor } from '../charts'
import PageHeader from '../components/PageHeader.vue'
import ScopeBar from '../components/ScopeBar.vue'
import EmptyState from '../components/EmptyState.vue'
import DetailDrawer from '../components/DetailDrawer.vue'

export default {
  components: { PageHeader, ScopeBar, EmptyState, DetailDrawer },
  inject: ['store'],
  data() { return { items: [], d: null, tasks: [], reqSeq: 0 } },
  mounted() { this.fetchTasks(); this.load() },
  methods: {
    fmtTs, fmtBytes,
    statusText(s) {
      return { done: '已完成', running: '运行中', paused: '已暂停', failed: '失败',
               cancelled: '已停止', pending: '待启动', interrupted: '已中断' }[s] || s
    },
    async fetchTasks() {
      try {
        const t = await api('/tasks')
        this.tasks = t.tasks
        if (this.store.taskId == null && t.tasks.length) {
          this.store.setTask(t.tasks[0].id)
          this.load()
        }
      } catch (e) { console.warn(e) }
    },
    onTaskChange(e) {
      const tid = Number(e.target.value)
      if (tid === this.store.taskId) return
      this.store.setTask(tid)
      this.items = []
      this.d = null
      this.load()
    },
    async load() {
      const tid = this.store.taskId
      if (tid == null) return
      const seq = ++this.reqSeq
      try {
        const r = await api(`/tasks/${tid}/stats/top`, { dim: 'ip', limit: 100 })
        if (seq !== this.reqSeq || tid !== this.store.taskId) return  // 丢弃旧任务/旧请求响应，避免串数据
        this.items = r.items
      } catch (e) { console.warn(e) }
    },
    async open(it) {
      const tid = this.store.taskId
      if (tid == null) return
      const seq = ++this.reqSeq
      const d = await api(`/tasks/${tid}/ip/${it.dim_id}`)
      if (seq !== this.reqSeq || tid !== this.store.taskId) return
      this.d = d
      this.$nextTick(() => {
        renderChart(this.$refs.tlEl, {
          xAxis: { type: 'category', data: d.timeline.map(p => fmtTs(p.bucket).slice(5, 16)) },
          yAxis: { type: 'value' },
          series: [{ type: 'bar', name: '请求', data: d.timeline.map(p => p.cnt), barMaxWidth: 24 }]
        })
        renderChart(this.$refs.stEl, {
          tooltip: { trigger: 'item' },
          series: [{ type: 'pie', radius: ['40%', '68%'], label: { color: cssColor('--text-dim', '#4a5568'), formatter: '{b}: {c}' },
                     data: d.statuses.map(s => ({ name: String(s.status), value: s.cnt })) }]
        })
      })
    },
    drill(label) {
      sessionStorage.setItem('la_search_prefill', JSON.stringify({ ip: label }))
      this.$router.push('/search')
    }
  }
}
</script>

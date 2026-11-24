<template>
  <div>
    <PageHeader title="访问统计分析"
      subtitle="按维度查看请求量、状态码与流量；图表与下方排行使用同一任务和同一时间范围。" />
    <ScopeBar @change="load" />
    <div class="card">
      <div class="form-row">
        <label>时间范围（UTC，可空）</label>
        <input type="datetime-local" v-model="fromLocal" @change="load" />
        <input type="datetime-local" v-model="toLocal" @change="load" />
        <button class="sm" @click="load">应用</button>
      </div>
      <div class="chart" ref="trendEl"></div>
    </div>
    <div class="card">
      <div class="tabs">
        <button v-for="d in dims" :key="d.key" :class="{ active: dim === d.key }" @click="switchDim(d.key)">{{ d.name }}</button>
      </div>
      <div class="hint" v-if="loadingTop">正在加载当前维度…</div>
      <div class="empty-state" v-if="topError">
        <div class="empty-title">该维度数据加载失败</div>
        <p class="empty-text">{{ topError }}</p>
        <button class="sm" @click="loadTop">重试</button>
      </div>
      <table class="tbl" v-if="!loadingTop && !topError && items.length">
        <thead>
          <tr>
            <th class="num">#</th>
            <th>{{ dimLabel }}</th>
            <th class="num">请求数</th><th class="num" v-if="dim === 'ip' || dim === 'url'">4xx</th><th class="num" v-if="dim === 'ip' || dim === 'url'">5xx</th>
            <th class="num" v-if="dim === 'ip' || dim === 'url'">流量</th><th v-if="dim === 'ip' || dim === 'url'">首次</th><th v-if="dim === 'ip' || dim === 'url'">末次</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(it, i) in items" :key="it.dim_id" class="row-click" tabindex="0" role="button"
              @click="openDetail(it)" @keydown.enter="openDetail(it)" @keydown.space.prevent="openDetail(it)">
            <td class="num">{{ offset + i + 1 }}</td>
            <td class="mono" style="max-width:520px">{{ it.label }}</td>
            <td class="num">{{ it.requests }}</td>
            <td class="num" v-if="dim === 'ip' || dim === 'url'">{{ it.s4xx }}</td>
            <td class="num" v-if="dim === 'ip' || dim === 'url'">{{ it.s5xx }}</td>
            <td class="num" v-if="dim === 'ip' || dim === 'url'">{{ fmtBytes(it.bytes_out) }}</td>
            <td style="font-size:11px" class="muted" v-if="dim === 'ip' || dim === 'url'">{{ fmtTs(it.first_ts) }}</td>
            <td style="font-size:11px" class="muted" v-if="dim === 'ip' || dim === 'url'">{{ fmtTs(it.last_ts) }}</td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-if="!loadingTop && !topError && !items.length" icon="◌" title="暂无统计结果"
        text="当前任务没有可展示的数据，或所选时间范围内没有请求。可调整时间范围或切换任务。" />
      <div class="pager">
        <button class="sm" @click="offset = Math.max(0, offset - 50); loadTop()">上一页</button>
        <span>{{ offset + 1 }} ~ {{ offset + items.length }} / {{ total }}</span>
        <button class="sm" @click="offset += 50; loadTop()" :disabled="offset + items.length >= total">下一页</button>
        <span class="muted" style="font-size:11.5px">点击行查看行为详情并下钻原始日志</span>
      </div>
    </div>
    <div class="hint" v-if="detailError">{{ detailError }}</div>
    <DetailDrawer :open="!!detail" :title="detail ? '详情 · ' + detail.label : ''" @close="detail = null">
      <div v-if="detail">
      <h3>详情 · {{ detail.label }}</h3>
      <div class="grid cols2">
        <div><div class="chart" ref="dTimelineEl"></div></div>
        <div>
          <table class="tbl">
            <thead><tr><th>状态码</th><th class="num">次数</th></tr></thead>
            <tbody><tr v-for="s in detail.statuses" :key="s.status"><td>{{ s.status }}</td><td class="num">{{ s.cnt }}</td></tr></tbody>
          </table>
          <div class="note" v-if="detail.agg">
            总请求 {{ detail.agg.requests }} · 首次 {{ fmtTs(detail.agg.first_ts) }} · 末次 {{ fmtTs(detail.agg.last_ts) }}
          </div>
        </div>
      </div>
      <h3 style="margin-top:12px">关联 {{ detail.dim === 'ip' ? 'URL' : 'IP' }} TOP 20（点击下钻检索）</h3>
      <table class="tbl">
        <thead><tr><th>对象</th><th class="num">次数</th></tr></thead>
        <tbody>
          <tr v-for="o in detail.top_others" :key="o.label" @click="searchOther(o.label)">
            <td class="mono">{{ o.label }}</td><td class="num">{{ o.cnt }}</td>
          </tr>
        </tbody>
      </table>
      <button class="sm" style="margin-top:8px" @click="searchDetail()">查看该{{ dimLabel }}的全部原始日志</button>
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

const DIMS = [
  { key: 'ip', name: 'IP 排行' },
  { key: 'url', name: 'URL 排行' },
  { key: 'ua', name: 'UA 排行' },
  { key: 'referer', name: 'Referer 排行' },
  { key: 'host', name: 'Host / 站点' }
]

export default {
  components: { PageHeader, ScopeBar, EmptyState, DetailDrawer },
  inject: ['store'],
  data() { return { tasks: [], dims: DIMS, dim: 'ip', items: [], total: 0, offset: 0, detail: null,
    fromLocal: '', toLocal: '', loadingTop: false, topError: '', detailError: '', reqSeq: 0 } },
  computed: { dimLabel() { return DIMS.find(d => d.key === this.dim).name.replace(' 排行', '').replace(' / 站点', '') } },
  mounted() { this.load() },
  methods: {
    fmtTs, fmtBytes,
    async load() {
      if (this.store.taskId == null) return
      const tid = this.store.taskId
      try {
        this.tasks = (await api('/tasks')).tasks
        const t = await api(`/tasks/${tid}/stats/trend`, { granularity: 'hour', from_ts: this.fromTs, to_ts: this.toTs })
        renderChart(this.$refs.trendEl, {
          xAxis: { type: 'category', data: t.points.map(p => fmtTs(p.bucket).slice(5, 16)) },
          yAxis: { type: 'value' },
          series: [
            { name: '请求', type: 'line', data: t.points.map(p => p.requests), smooth: true, showSymbol: false, areaStyle: { opacity: 0.15 } },
            { name: '4xx', type: 'line', data: t.points.map(p => p.s4xx), smooth: true, showSymbol: false }
          ],
          legend: { textStyle: { color: cssColor('--text-dim', '#4a5568') } }
        })
        await this.loadTop()
      } catch (e) { console.warn(e) }
    },
    async loadTop() {
      if (this.store.taskId == null) return
      const tid = this.store.taskId
      const dim = this.dim
      const seq = ++this.reqSeq
      this.loadingTop = true
      this.topError = ''
      this.items = []
      this.total = 0
      this.detail = null
      try {
        const r = await api(`/tasks/${tid}/stats/top`, { dim, limit: 50, offset: this.offset })
        if (seq !== this.reqSeq || tid !== this.store.taskId || dim !== this.dim) return
        this.items = r.items
        this.total = r.total
      } catch (e) {
        if (seq === this.reqSeq) this.topError = '该维度数据加载失败：' + (e.message || '请稍后重试')
      } finally {
        if (seq === this.reqSeq) this.loadingTop = false
      }
    },
    switchDim(key) {
      if (key === this.dim) return
      this.dim = key
      this.offset = 0
      this.detail = null
      this.detailError = ''
      this.loadTop()
    },
    async openDetail(it) {
      const path = { ip: 'ip', url: 'url', ua: 'ua' }[this.dim]
      if (!path) {
        this.detailError = '该维度暂不支持下钻'
        return
      }
      this.detailError = ''
      const d = await api(`/tasks/${this.store.taskId}/${path}/${it.dim_id}`)
      this.detail = d
      this.$nextTick(() => {
        renderChart(this.$refs.dTimelineEl, {
          xAxis: { type: 'category', data: d.timeline.map(p => fmtTs(p.bucket).slice(5, 16)) },
          yAxis: { type: 'value' },
          series: [{ type: 'bar', data: d.timeline.map(p => p.cnt), barMaxWidth: 24 }]
        })
      })
    },
    searchOther(label) {
      sessionStorage.setItem('la_search_prefill', JSON.stringify(
        this.dim === 'ip' ? { url_kw: '' , keyword: label } : { url_kw: label }))
      this.$router.push('/search')
    },
    searchDetail() {
      const pre = {}
      if (this.dim === 'ip') pre.ip_id = this.detail.dim_id
      if (this.dim === 'url') pre.url_id = this.detail.dim_id
      if (this.dim === 'ua') pre.ua_id = this.detail.dim_id
      sessionStorage.setItem('la_search_prefill', JSON.stringify(pre))
      this.$router.push('/search')
    }
  }
}
</script>

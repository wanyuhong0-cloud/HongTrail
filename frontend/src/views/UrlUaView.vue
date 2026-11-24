<template>
  <div>
    <PageHeader title="URL 与 UA 分析"
      subtitle="按请求路径或客户端特征查看访问排行；UA 为日志原始值，点击行查看关联 IP 与状态码。" />
    <ScopeBar @change="load" />
    <div class="card">
      <div class="tabs">
        <button :class="{ active: tab === 'url' }" @click="tab = 'url'; load()">URL 分析</button>
        <button :class="{ active: tab === 'ua' }" @click="tab = 'ua'; load()">User-Agent 分析</button>
        <div class="spacer" style="flex:1"></div>
        <button class="sm" @click="load">刷新</button>
      </div>
      <table class="tbl" v-if="!loading && !loadError && items.length">
        <thead>
          <tr><th class="num">#</th><th>{{ tab === 'url' ? 'URL' : 'User-Agent' }}</th>
              <th class="num">请求</th><th class="num">4xx</th><th class="num">5xx</th><th class="num">流量</th></tr>
        </thead>
        <tbody>
          <tr v-for="(it, i) in items" :key="it.dim_id" class="row-click" tabindex="0" role="button"
              @click="open(it)" @keydown.enter="open(it)" @keydown.space.prevent="open(it)">
            <td class="num">{{ i + 1 }}</td>
            <td class="mono">{{ it.label }}</td>
            <td class="num">{{ it.requests }}</td><td class="num">{{ it.s4xx }}</td>
            <td class="num">{{ it.s5xx }}</td><td class="num">{{ fmtBytes(it.bytes_out) }}</td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-if="!loading && !loadError && !items.length" icon="◌" :title="tab === 'url' ? '暂无 URL 排行' : '暂无 UA 数据'"
        text="当前任务没有可展示的记录，或尚未完成解析；可切换任务或检查筛选条件。" />
      <div class="hint" v-if="loading">正在加载当前维度…</div>
      <div class="empty-state" v-if="loadError">
        <div class="empty-title">{{ loadError }}</div>
        <button class="sm" @click="load">重试</button>
      </div>
      <div class="note" v-if="tab === 'url'">URL 保留原始值（含查询参数），点击行可查看访问该 URL 的 IP 分布。</div>
      <div class="note" v-else>UA 为日志原始值；安全分析中建议重点关注 python-requests / curl / sqlmap 等非浏览器 UA。</div>
    </div>
    <DetailDrawer :open="!!d" :title="d ? '详情 · ' + short(d.label) : ''" @close="d = null">
      <div v-if="d">
      <h3>详情 · {{ short(d.label) }}</h3>
      <div class="grid cols2">
        <div>
          <h3>关联 IP TOP 20</h3>
          <table class="tbl">
            <thead><tr><th>IP</th><th class="num">次数</th></tr></thead>
            <tbody><tr v-for="o in d.top_others" :key="o.label" @click="drill(o.label)"><td class="mono">{{ o.label }}</td><td class="num">{{ o.cnt }}</td></tr></tbody>
          </table>
        </div>
        <div>
          <h3>状态码分布</h3>
          <table class="tbl">
            <thead><tr><th>状态码</th><th class="num">次数</th></tr></thead>
            <tbody><tr v-for="s in d.statuses" :key="s.status"><td>{{ s.status }}</td><td class="num">{{ s.cnt }}</td></tr></tbody>
          </table>
          <div class="note" v-if="d.agg">首次 {{ fmtTs(d.agg.first_ts) }} · 末次 {{ fmtTs(d.agg.last_ts) }}（UTC）</div>
        </div>
      </div>
      <button class="sm" style="margin-top:8px" @click="drillAll">查看全部原始日志</button>
      </div>
    </DetailDrawer>
  </div>
</template>

<script>
import { api, fmtTs, fmtBytes } from '../api'
import PageHeader from '../components/PageHeader.vue'
import ScopeBar from '../components/ScopeBar.vue'
import EmptyState from '../components/EmptyState.vue'
import DetailDrawer from '../components/DetailDrawer.vue'

export default {
  components: { PageHeader, ScopeBar, EmptyState, DetailDrawer },
  inject: ['store'],
  data() { return { tab: 'url', items: [], d: null, tasks: [], reqSeq: 0, loading: false, loadError: '' } },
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
    short(s) { return s && s.length > 90 ? s.slice(0, 90) + '…' : s },
    async load() {
      const tid = this.store.taskId
      if (tid == null) return
      const tab = this.tab
      const seq = ++this.reqSeq
      this.loading = true
      this.loadError = ''
      this.items = []
      this.d = null
      try {
        const r = await api(`/tasks/${tid}/stats/top`, { dim: tab, limit: 100 })
        if (seq !== this.reqSeq || tid !== this.store.taskId || tab !== this.tab) return
        this.items = r.items
      } catch (e) {
        if (seq === this.reqSeq) this.loadError = '该维度数据加载失败：' + (e.message || '请稍后重试')
      } finally {
        if (seq === this.reqSeq) this.loading = false
      }
    },
    async open(it) {
      const tid = this.store.taskId
      if (tid == null) return
      const tab = this.tab
      const seq = ++this.reqSeq
      const path = tab === 'url' ? 'url' : 'ua'
      const d = await api(`/tasks/${tid}/${path}/${it.dim_id}`)
      if (seq !== this.reqSeq || tid !== this.store.taskId || tab !== this.tab) return
      this.d = d
    },
    drill(label) {
      sessionStorage.setItem('la_search_prefill', JSON.stringify({ ip: label }))
      this.$router.push('/search')
    },
    drillAll() {
      const pre = this.tab === 'url' ? { url_kw: this.d.label } : { ua_kw: this.d.label }
      sessionStorage.setItem('la_search_prefill', JSON.stringify(pre))
      this.$router.push('/search')
    }
  }
}
</script>

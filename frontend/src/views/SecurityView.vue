<template>
  <div>
    <PageHeader title="安全审计"
      subtitle="规则命中与可疑行为汇总；风险等级是检测强度，不等于已确认攻击成功。">
      <button class="sm" @click="load">刷新</button>
      <button class="sm" @click="rerun" :disabled="rerunning">重新安全分析</button>
      <router-link class="btn-link" to="/help">风险口径</router-link>
    </PageHeader>
    <ScopeBar @change="load" />
    <div class="card">
      <div class="grid cols4" v-if="ov.total != null">
        <div class="stat"><div class="l">安全事件</div><div class="v">{{ ov.total }}</div></div>
        <div class="stat"><div class="l" style="color:var(--danger)">高风险</div><div class="v" style="color:var(--danger)">{{ ov.by_severity.high || 0 }}</div></div>
        <div class="stat"><div class="l" style="color:var(--warn)">可疑</div><div class="v" style="color:var(--warn)">{{ ov.by_severity.suspicious || 0 }}</div></div>
        <div class="stat"><div class="l">待确定 / 一般</div><div class="v">{{ (ov.by_severity.undetermined || 0) + (ov.by_severity.info || 0) }}</div></div>
      </div>
    </div>
    <div class="grid cols2">
      <div class="card"><h3>攻击事件时间线（UTC，按小时）</h3><div class="chart" ref="timelineEl"></div></div>
      <div class="card"><h3>攻击类型分布</h3><div class="chart" ref="typeEl"></div></div>
    </div>
    <div class="grid cols2">
      <div class="card">
        <h3>攻击来源 TOP（点击行查看该 IP 原始日志）</h3>
        <table class="tbl">
          <thead><tr><th>IP</th><th class="num">事件</th><th class="num">命中</th><th>最高风险</th></tr></thead>
          <tbody>
            <tr v-for="ip in ov.top_ips" :key="ip.ip_id" @click="drillIp(ip)">
              <td class="mono">{{ ip.ip }}</td>
              <td class="num">{{ ip.events }}</td>
              <td class="num">{{ ip.hits }}</td>
              <td><span class="badge" :class="sevCls(ip.worst)">{{ sevText(ip.worst) }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="card card-graph"><h3>攻击来源 → 行为类型 关系图</h3>
        <div class="chart" v-show="!graphEmpty" ref="graphEl"></div>
        <EmptyState v-if="graphEmpty" icon="◇" title="需至少 2 类行为才展示关系图"
          text="当前筛选/任务下没有足够的来源与行为类型关联；可放宽筛选或查看下方事件明细。" />
      </div>
    </div>
    <div class="card">
      <div class="form-row">
        <label>风险等级</label>
        <select v-model="filterSeverity" @change="loadEvents(1)">
          <option value="">全部</option><option value="high">高风险</option>
          <option value="suspicious">可疑</option><option value="undetermined">待确定</option>
          <option value="info">一般</option>
        </select>
        <label>类型</label>
        <select v-model="filterType" @change="loadEvents(1)">
          <option value="">全部</option>
          <option v-for="(c, k) in ov.by_type" :key="k" :value="k">{{ k }}（{{ c }}）</option>
        </select>
      </div>
      <table class="tbl">
        <thead><tr><th>等级</th><th>类型</th><th>来源 IP</th><th class="num">命中</th><th>首次</th><th>末次</th><th>处置</th></tr></thead>
        <tbody>
          <tr v-for="e in events" :key="e.id" class="row-click" @click="detail(e)">
            <td><span class="badge" :class="sevCls(e.severity)">{{ sevText(e.severity) }}</span></td>
            <td>{{ e.event_type }}</td>
            <td class="mono">{{ e.ip }}</td>
            <td class="num">{{ e.hit_count }}</td>
            <td style="font-size:11px" class="muted">{{ fmtTs(e.first_ts) }}</td>
            <td style="font-size:11px" class="muted">{{ fmtTs(e.last_ts) }}</td>
            <td><span class="badge dim">{{ statusText(e.status) }}</span></td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-if="!events.length" icon="⚠"
        :title="ov.total ? '当前筛选没有匹配事件' : '暂无安全事件'"
        :text="ov.total ? '尝试放宽风险等级或事件类型筛选。' : '当前任务可能尚未执行安全分析；可点击「重新安全分析」后刷新。'">
        <button class="sm" v-if="!ov.total" @click="rerun" :disabled="rerunning">重新安全分析</button>
      </EmptyState>
      <div class="pager" v-if="total">
        <button class="sm" @click="loadEvents(page - 1)" :disabled="page <= 1">上一页</button>
        <span>第 {{ page }} 页 / 共 {{ total }} 个事件</span>
        <button class="sm" @click="loadEvents(page + 1)" :disabled="page * pageSize >= total">下一页</button>
      </div>
    </div>
    <div class="card" v-if="sel">
      <h3>事件详情 · {{ sel.event_type }} · {{ sel.ip }}</h3>
      <p class="muted" style="font-size:12px">{{ selDetail.description }}</p>
      <h3 style="margin-top:8px">触发规则与判断依据</h3>
      <table class="tbl">
        <thead><tr><th>规则</th><th>类别</th><th class="num">命中</th><th class="num">贡献分</th></tr></thead>
        <tbody>
          <tr v-for="r in selDetail.rules" :key="r.rule_key">
            <td>{{ r.name }}</td><td>{{ r.category }}</td>
            <td class="num">{{ r.count }}</td><td class="num">{{ r.contribution }}</td>
          </tr>
        </tbody>
      </table>
      <div class="note" v-if="selDetail.basis">
        综合评分 {{ selDetail.basis.score }}（阈值：高风险≥10 / 可疑≥5 / 记录≥2）·
        多类别关联：{{ selDetail.basis.bonuses.multi_category ? '是' : '否' }} ·
        行为命中：{{ selDetail.basis.bonuses.behavior_hit ? '是' : '否' }} ·
        命中响应 200：{{ selDetail.basis.bonuses.evidence_200 ? '是' : '否' }}<br />
        {{ selDetail.basis.note }}
      </div>
      <h3 style="margin-top:10px">命中证据（可下钻原始日志）</h3>
      <div class="form-row">
        <button class="sm" @click="loadHits(1)">查看全部命中明细（逐条规则命中）</button>
        <span class="muted" style="font-size:11px" v-if="hitsTotal">共 {{ hitsTotal }} 条命中记录</span>
      </div>
      <table class="tbl" v-if="hits.length">
        <thead><tr><th>规则</th><th>URL（已脱敏）</th><th>状态码</th><th>文件:行号</th><th>时间（UTC）</th></tr></thead>
        <tbody>
          <tr v-for="h in hits" :key="h.id">
            <td>{{ h.rule_key }}</td>
            <td class="mono" style="max-width:360px">{{ h.url }}</td>
            <td>{{ h.hit_status != null ? h.hit_status : h.status }}</td>
            <td style="font-size:11px" class="muted" v-if="h.file_name">{{ h.file_name }}:{{ h.line_no }}</td>
            <td style="font-size:11px" class="muted" v-else>-</td>
            <td style="font-size:11px" class="muted">{{ fmtTs(h.hit_ts) }}</td>
          </tr>
        </tbody>
      </table>
      <div class="pager" v-if="hitsTotal > hitsPageSize">
        <button class="sm" @click="loadHits(hitsPage - 1)" :disabled="hitsPage <= 1">上一页</button>
        <span>第 {{ hitsPage }} 页 / 共 {{ Math.ceil(hitsTotal / hitsPageSize) }} 页</span>
        <button class="sm" @click="loadHits(hitsPage + 1)" :disabled="hitsPage * hitsPageSize >= hitsTotal">下一页</button>
      </div>
      <table class="tbl" v-if="evidenceSamples.length">
        <thead><tr><th>规则</th><th>URL（已脱敏）</th><th>状态码</th><th>文件:行号</th></tr></thead>
        <tbody>
          <tr v-for="(s, i) in evidenceSamples" :key="i" @click="drillSample(s)">
            <td>{{ s.rule_name || s.rule_key }}</td>
            <td class="mono" style="max-width:420px">{{ s.url }}</td>
            <td>{{ s.status }}</td>
            <td style="font-size:11px" class="muted" v-if="s.file_name">{{ s.file_name }}:{{ s.line_no }}</td>
            <td style="font-size:11px" class="muted" v-else>-</td>
          </tr>
        </tbody>
      </table>
      <div class="card" style="background:var(--bg); margin-top:10px">
        <h3>风险说明与排查建议</h3>
        <div class="note" style="font-size:12.5px">{{ selDetail.advice || '按规则建议排查对应接口与日志。' }}</div>
      </div>
      <div class="form-row" style="margin-top:8px">
        <button class="sm" @click="mark('confirmed')">确认威胁</button>
        <button class="sm" @click="mark('false_positive')">标记误报</button>
        <button class="sm" @click="mark('ignored')">忽略</button>
        <span class="muted" style="font-size:11px">误报标记会记录在事件处置状态中，用于后续规则调优</span>
      </div>
    </div>
  </div>
</template>

<script>
import { api, fmtTs } from '../api'
import { renderChart, cssColor } from '../charts'
import PageHeader from '../components/PageHeader.vue'
import ScopeBar from '../components/ScopeBar.vue'
import EmptyState from '../components/EmptyState.vue'

export default {
  components: { PageHeader, ScopeBar, EmptyState },
  inject: ['store'],
  data() {
    return { tasks: [], ov: {}, events: [], total: 0, page: 1, pageSize: 20,
      graphEvents: [], graphEmpty: false,
             filterSeverity: '', filterType: '', sel: null, selDetail: null,
             rerunning: false,
             hits: [], hitsTotal: 0, hitsPage: 1, hitsPageSize: 50 }
  },
  computed: {
    evidenceSamples() {
      if (!this.selDetail) return []
      return this.selDetail.evidence.flatMap(g =>
        g.samples.map(s => ({ ...s, rule_key: g.rule_key, rule_name: g.rule_name })))
    }
  },
  mounted() {
    const tid = Number(this.$route.query.tid)
    if (tid && tid !== this.store.taskId) this.store.setTask(tid)
    this.load()
  },
  watch: {
    '$route.query.tid'(v) {
      const tid = Number(v)
      if (tid && tid !== this.store.taskId) {
        this.store.setTask(tid)
        this.load()
      }
    }
  },
  methods: {
    fmtTs,
    async load() {
      if (this.store.taskId == null) return
      const tid = this.store.taskId
      try {
        this.tasks = (await api('/tasks')).tasks
        this.ov = await api(`/tasks/${tid}/security/overview`)
        try {
          this.graphEvents = (await api(`/tasks/${tid}/security/events`,
            { page: 1, page_size: 500 })).items || []
        } catch { this.graphEvents = [] }
        await this.loadEvents(1)
        this.render()
      } catch (e) { console.warn(e) }
    },
    async loadEvents(page = 1) {
      if (this.store.taskId == null) return
      const r = await api(`/tasks/${this.store.taskId}/security/events`,
        { page, page_size: this.pageSize, severity: this.filterSeverity || undefined,
          event_type: this.filterType || undefined })
      this.events = r.items
      this.total = r.total
      this.page = page
      this.sel = null
      this.selDetail = null
    },
    async detail(e) {
      const d = await api(`/tasks/${this.store.taskId}/security/events/${e.id}`)
      this.sel = e
      this.selDetail = d
      this.hits = []
      this.hitsTotal = 0
      this.hitsPage = 1
    },
    async loadHits(page = 1) {
      if (!this.sel) return
      try {
        const r = await api(`/tasks/${this.store.taskId}/security/events/${this.sel.id}/hits`,
          { page, page_size: this.hitsPageSize })
        this.hits = r.items
        this.hitsTotal = r.total
        this.hitsPage = page
      } catch (e) { alert(e.message) }
    },
    async mark(status) {
      if (!this.sel) return
      await api(`/tasks/${this.store.taskId}/security/events/${this.sel.id}/status`,
        {}, { method: 'POST', body: { status } })
      this.sel.status = status
      await this.loadEvents(this.page)
    },
    async rerun() {
      if (!this.store.taskId) return
      this.rerunning = true
      try {
        const r = await api(`/tasks/${this.store.taskId}/security/run`, {}, { method: 'POST' })
        alert(`安全分析完成：事件 ${r.summary.incident_count} 个（高风险 ${r.summary.by_severity.high || 0}）`)
        await this.load()
      } catch (e) { alert(e.message) }
      this.rerunning = false
    },
    drillIp(ip) {
      sessionStorage.setItem('la_search_prefill', JSON.stringify({ ip_id: ip.ip_id }))
      this.$router.push('/search')
    },
    drillSample(s) {
      if (!s.url) return
      sessionStorage.setItem('la_search_prefill', JSON.stringify({ url_kw: s.url }))
      this.$router.push('/search')
    },
    sevCls(s) { return { high: 'sev-high', suspicious: 'sev-susp', info: 'sev-info', undetermined: 'sev-undet' }[s] || 'dim' },
    sevText(s) { return { high: '高风险', suspicious: '可疑', info: '一般', undetermined: '待确定' }[s] || s },
    statusText(s) { return { open: '未处置', confirmed: '已确认', false_positive: '误报', ignored: '已忽略' }[s] || s },
    async render() {
      const tl = this.ov.timeline || []
      renderChart(this.$refs.timelineEl, {
        xAxis: { type: 'category', data: tl.map(p => fmtTs(p.bucket).slice(5, 16)) },
        yAxis: { type: 'value' },
        series: [{ type: 'bar', data: tl.map(p => p.cnt), barMaxWidth: 30,
                   itemStyle: { color: '#fc8181' } }]
      })
      const types = Object.entries(this.ov.by_type || {})
      renderChart(this.$refs.typeEl, {
        tooltip: { trigger: 'item' },
        series: [{ type: 'pie', radius: ['40%', '68%'],
                   label: { color: cssColor('--text', '#24334a'), formatter: '{b}: {c}' },
                   data: types.map(([k, v]) => ({ name: k, value: v })) }]
      })
      // 关系图初版：TOP 攻击 IP → 其事件类型
      const nodes = [], links = [], seen = new Set()
      const cats = new Set()
      const ipNames = new Map()
      for (const ip of (this.ov.top_ips || []).slice(0, 10)) {
        const name = `${ip.ip || 'IP'} #${ip.ip_id}`
        ipNames.set(ip.ip_id, name)
        nodes.push({ name, category: 'ip', symbolSize: 30,
                     itemStyle: { color: cssColor('--danger', '#dc2626') } })
        for (const t of Object.keys(ip.types || {})) {
          if (!cats.has(t)) {
            cats.add(t)
            nodes.push({ name: t, category: 'cat', symbolSize: 18,
                         itemStyle: { color: '#63b3ed' } })
          }
          links.push({ source: name, target: t })
        }
      }
      const graphEvents = (this.graphEvents && this.graphEvents.length)
        ? this.graphEvents : this.events
      for (const e of graphEvents) {
        if (cats.has(e.event_type)) continue
        cats.add(e.event_type)
        nodes.push({ name: e.event_type, category: 'cat', symbolSize: 18,
                     itemStyle: { color: '#63b3ed' } })
      }
      for (const e of graphEvents) {
        const ipName = ipNames.get(e.ip_id)
        if (ipName && !links.find(l => l.source === ipName && l.target === e.event_type)) {
          links.push({ source: ipName, target: e.event_type })
        }
      }
      // 聚合兜底：overview 的 top_ips × by_type（无逐 IP 映射时仍展示来源—类型关系）
      const fallbackTypes = Object.keys(this.ov.by_type || {})
      if (cats.size < 2) {
        for (const t of fallbackTypes) {
          if (cats.has(t)) continue
          cats.add(t)
          nodes.push({ name: t, category: 'cat', symbolSize: 22,
                       itemStyle: { color: cssColor('--accent2', '#2563eb') } })
        }
      }
      if (links.length === 0 && cats.size >= 2) {
        const ips = nodes.filter(n => n.category === 'ip').slice(0, 6)
        for (const ipNode of ips) {
          for (const t of cats) links.push({ source: ipNode.name, target: t })
        }
      }
      const hasIpNode = nodes.some(n => n.category === 'ip')
      this.graphEmpty = !(hasIpNode && (cats.size >= 2 || fallbackTypes.length >= 2))
      if (!this.graphEmpty) {
        const el = this.$refs.graphEl
        const w = (el && el.clientWidth) || 560
        const h = (el && el.clientHeight) || 280
        // 按可用面积开方估算理想间距：节点多要散开，容器小要收紧
        const span = Math.sqrt(w * h)
        const n = Math.max(2, nodes.length)
        const graphOption = {
          tooltip: {},
          grid: { left: 4, right: 4, top: 4, bottom: 4, containLabel: true },
          series: [{
            type: 'graph', layout: 'force', roam: true, draggable: true,
            center: [w / 2, h / 2],
            force: {
              repulsion: Math.max(180, span * 0.42 + n * 6),
              edgeLength: Math.max(56, Math.min(120, span * 0.16)),
              gravity: 0.12,
              friction: 0.22,
              preventOverlap: true,
              layoutAnimation: false
            },
            label: { show: true, color: cssColor('--text', '#24334a'),
                     fontSize: 11, fontWeight: 600, width: 96, overflow: 'break' },
            emphasis: { focus: 'adjacency' },
            data: nodes, links: links,
            lineStyle: { color: cssColor('--border-strong', '#9fb3c8'), width: 1 }
          }]
        }
        this.$nextTick(() => {
          setTimeout(() => {
            try {
              const el2 = this.$refs.graphEl
              const w2 = (el2 && el2.clientWidth) || w
              const h2 = (el2 && el2.clientHeight) || h
              const inst = renderChart(el2, graphOption)
              // 布局稳定后按内容包围盒自动缩放，消除上下/左右空白
              setTimeout(() => {
                try {
                  const w3 = (el2 && el2.clientWidth) || w2
                  const h3 = (el2 && el2.clientHeight) || h2
                  inst && fitGraph(inst, w3, h3)
                } catch {}
              }, 1600)
              // 弹性布局可能延迟确定高度，再做一次
              setTimeout(() => {
                try {
                  const w4 = (el2 && el2.clientWidth) || w2
                  const h4 = (el2 && el2.clientHeight) || h2
                  inst && fitGraph(inst, w4, h4)
                } catch {}
              }, 3200)
            } catch (e) { this.graphEmpty = true }
          }, 40)
        })
      }
    }
  }
}

/** 按图形内容包围盒设置 zoom + center，让关系图铺满可视区。 */
function fitGraph(inst, w, h) {
  if (!inst) return
  const opt = inst.getOption()
  const series = (opt.series || [])[0]
  const data = (series && series.data) || []
  if (!data.length) return
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
  try {
    for (const d of data) {
      const pos = inst.convertToPixel({ seriesIndex: 0 }, [d.name])
      if (!pos || !isFinite(pos[0])) continue
      const r = (d.symbolSize || 20) / 2 + 24
      minX = Math.min(minX, pos[0] - r); maxX = Math.max(maxX, pos[0] + r)
      minY = Math.min(minY, pos[1] - r); maxY = Math.max(maxY, pos[1] + r)
    }
  } catch { return }
  if (!isFinite(minX) || maxX <= minX) return
  const bw = maxX - minX, bh = maxY - minY
  // 留 8px 边距，zoom 上限 3.5 确保小图也能放大铺满
  const zoom = Math.max(0.3, Math.min(3.5, Math.min((w - 16) / bw, (h - 16) / bh)))
  inst.setOption({
    series: [{ zoom, center: [(minX + maxX) / 2, (minY + maxY) / 2] }]
  })
}
</script>

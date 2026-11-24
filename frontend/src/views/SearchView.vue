<template>
  <div>
    <PageHeader title="原始日志检索"
      subtitle="按任务、时间与字段条件查询原始请求，并查看解析错误台账；筛选与分页均由后端执行。" />
    <ScopeBar @change="reset" />
    <div class="card">
      <div class="tabs">
        <button :class="{ active: tab === 'search' }" @click="tab = 'search'">日志检索</button>
        <button :class="{ active: tab === 'errors' }" @click="tab = 'errors'; loadErrors()">解析错误台账</button>
      </div>
      <div v-if="tab === 'search'">
        <div class="form-row">
          <label>IP</label><input style="width:130px" v-model="f.ip" placeholder="完整或前缀" />
          <button class="sm" @click="advanced = !advanced">{{ advanced ? '收起更多筛选' : '更多筛选' }}</button>
          <template v-if="advanced">
            <label>URL 包含</label><input style="width:170px" v-model="f.url_kw" />
            <label>UA 包含</label><input style="width:140px" v-model="f.ua_kw" />
            <label>Referer 包含</label><input style="width:140px" v-model="f.referer_kw" />
            <label>Host</label><input style="width:110px" v-model="f.host" />
          </template>
        </div>
        <div class="form-row">
          <label>状态码分类</label>
          <select style="width:110px" v-model="f.statusClass">
            <option value="">全部</option>
            <option value="1">1xx 信息</option><option value="2">2xx 成功</option>
            <option value="3">3xx 重定向</option><option value="4">4xx 客户端错误</option>
            <option value="5">5xx 服务端错误</option>
          </select>
          <template v-if="advanced">
          <label>具体状态码</label>
          <input style="width:90px" v-model="f.status" placeholder="单个，如 404" />
          <label>方法</label>
          <select style="width:96px" v-model="f.method">
            <option value=""></option>
            <option v-for="m in methodOptions" :key="m" :value="m">{{ m }}</option>
          </select>
          <label>排序</label>
          <select style="width:120px" v-model="f.sort">
            <option value="ts">时间</option><option value="status">状态码</option>
            <option value="bytes_out">响应字节</option><option value="method">方法</option>
          </select>
          <select style="width:80px" v-model="f.order">
            <option value="desc">降序</option><option value="asc">升序</option>
          </select>
          </template>
        </div>
        <div class="form-row search-actions"><input type="datetime-local" v-model="f.fromLocal" />
          <label>至</label><input type="datetime-local" v-model="f.toLocal" />
          <label>安全风险</label>
          <select style="width:110px" v-model="f.risk">
            <option value="">全部</option>
            <option value="high">高风险</option><option value="suspicious">可疑</option>
            <option value="undetermined">待确认</option><option value="info">一般</option>
          </select>
          <label style="display:flex;align-items:center;gap:4px">
            <input type="checkbox" v-model="f.secOnly" /> 仅安全命中记录
          </label>
          <button class="primary" @click="search(1)">查询</button>
          <button @click="reset()">清空筛选</button>
          <button @click="exportCsv()">导出当前筛选 CSV</button>
        </div>
        <div class="form-row" v-if="statusOptions.length">
          <label>按状态码多选</label>
          <div style="flex:1; display:flex; flex-wrap:wrap; gap:4px 12px; max-height:74px; overflow:auto">
            <label v-for="s in (showAllStatuses ? statusOptions : statusOptions.slice(0, 6))" :key="s.status"
                   style="display:flex; align-items:center; gap:3px; font-size:12px">
              <input type="checkbox" :value="s.status" v-model="f.statuses" />
              <span :class="codeCls(s.status)">{{ s.status }}</span>
              <span class="muted" style="font-size:10.5px">({{ s.cnt }})</span>
            </label>
          </div>
          <button class="sm" @click="f.statuses = []">清空多选</button>
          <button class="sm" v-if="statusOptions.length > 6" @click="showAllStatuses = !showAllStatuses">{{ showAllStatuses ? '仅看 Top 6' : '全部状态码' }}</button>
        </div>
        <div class="note">说明：3xx/304 重定向与 HEAD 请求属正常业务场景（如缓存协商、健康检查），不视为异常；仅以 4xx/5xx 判定时需要结合接口语义。</div>
        <div class="note" style="margin-top:4px">筛选与分页均由后端执行；导出上限 20 万行（按当前筛选与排序）。</div>
        <div class="tablebox">
          <table class="tbl" v-if="items.length">
            <thead><tr><th>时间（UTC）</th><th>IP</th><th>方法</th><th>URL</th><th>状态</th><th class="num">响应</th><th>UA</th><th>文件:行</th><th></th></tr></thead>
            <tbody>
              <tr v-for="it in items" :key="it.id" class="row-click" tabindex="0" role="button"
                  @click="detail(it)" @keydown.enter="detail(it)" @keydown.space.prevent="detail(it)">
                <td style="font-size:11.5px">{{ fmtTs(it.ts) }}</td>
                <td class="mono">{{ it.ip }}</td>
                <td>{{ it.method }}</td>
                <td class="mono" :title="it.url">{{ it.url }}</td>
                <td><span :class="codeCls(it.status)">{{ it.status }}</span></td>
                <td class="num">{{ fmtBytes(it.bytes_out) }}</td>
                <td class="mono" style="max-width:180px" :title="it.ua">{{ it.ua }}</td>
                <td style="font-size:11px" class="muted">{{ it.file_name }}:{{ it.line_no }}</td>
                <td><button class="sm" @click.stop="copyRecord(it)">复制</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <EmptyState v-if="!items.length" icon="⌕"
          :title="searched ? '没有匹配的日志' : '尚未查询或筛选条件为空'"
          :text="searched ? '尝试放宽 IP / URL / 状态码 / 时间范围，或清空筛选后重新查询。' : '设置上方条件后点击「查询」；也可以直接查询全部记录。'">
          <button class="sm" v-if="searched" @click="reset()">清空筛选</button>
          <router-link class="btn-link" to="/tasks">任务管理</router-link>
        </EmptyState>
        <div class="pager" v-if="total">
          <button class="sm" @click="search(page - 1)" :disabled="page <= 1">上一页</button>
          <span>第 {{ page }} 页 · 共 {{ total }} 条</span>
          <select v-model.number="pageSize" @change="search(1)"><option :value="50">每页 50</option><option :value="100">每页 100</option><option :value="200">每页 200</option></select>
          <input v-model.number="jumpPage" type="number" min="1" style="width:64px" />
          <button class="sm" @click="search(jumpPage)">跳转</button>
          <button class="sm" @click="search(page + 1)" :disabled="page * pageSize >= total">下一页</button>
        </div>
      </div>
      <div v-else>
        <div class="tablebox">
          <table class="tbl">
            <thead><tr><th>文件</th><th class="num">行号</th><th>原因</th><th>样例（截断）</th></tr></thead>
            <tbody>
              <tr v-for="(e, i) in errItems" :key="i">
                <td>{{ e.file_name }}</td><td class="num">{{ e.line_no }}</td>
                <td><span class="badge warn">{{ e.reason }}</span></td>
                <td class="mono" style="max-width:560px">{{ e.sample }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="pager" v-if="errTotal">
          <button class="sm" @click="loadErrors(errPage - 1)" :disabled="errPage <= 1">上一页</button>
          <span>第 {{ errPage }} 页 · 共 {{ errTotal }} 条</span>
          <button class="sm" @click="loadErrors(errPage + 1)" :disabled="errPage * 50 >= errTotal">下一页</button>
        </div>
        <div class="note">异常行不会中断分析任务；样例已按脱敏规则处理。</div>
      </div>
    </div>
    <DetailDrawer :open="!!sel" :title="sel ? `原始日志 · ${sel.file_name} 第 ${sel.line_no} 行` : ''" @close="sel = null">
      <div v-if="sel">
        <div class="form-row"><button class="sm" @click="copyRaw">复制原始行</button></div>
        <div class="raw-line">{{ raw }}</div>
        <div class="note">原始行为导入时快照内容，按脱敏配置展示；所有内容均按纯文本渲染，不会作为 HTML 执行。</div>
        <div class="form-row" style="margin-top:8px">
          <span class="muted">结构化字段：</span>
          <span class="mono" style="font-size:11px">{{ JSON.stringify(sel.record) }}</span>
        </div>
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

const EMPTY_FILTER = () => ({
  ip: '', ip_id: '', url_kw: '', ua_kw: '', referer_kw: '', host: '',
  status: '', statuses: [], statusClass: '', method: '',
  fromLocal: '', toLocal: '', keyword: '', risk: '', secOnly: false,
  sort: 'ts', order: 'desc'
})

export default {
  components: { PageHeader, ScopeBar, EmptyState, DetailDrawer },
  inject: ['store'],
  data() {
    return {
      tab: 'search', f: EMPTY_FILTER(),
      items: [], total: 0, page: 1, pageSize: 50, sel: null, raw: '', searched: false,
      advanced: false, showAllStatuses: false, jumpPage: 1,
      errItems: [], errTotal: 0, errPage: 1,
      statusOptions: [], methodOptions: ['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']
    }
  },
  mounted() {
    this.loadOptions()
    const pre = sessionStorage.getItem('la_search_prefill')
    if (pre) {
      try {
        const o = JSON.parse(pre)
        const allow = new Set(Object.keys(this.f))
        for (const k of Object.keys(o)) {
          if (allow.has(k)) this.f[k] = o[k]
        }
        // 仪表盘传入 status_class（如 "4" 或 "4xx"），统一为下拉选项值
        if (o.status_class != null && o.status_class !== '') {
          this.f.statusClass = String(o.status_class).replace(/xx$/i, '').charAt(0)
        }
        if (o.status != null && o.status !== '') this.f.status = String(o.status)
        if (o.from_ts != null) this.f.fromLocal = this.toLocalStr(o.from_ts)
        if (o.to_ts != null) this.f.toLocal = this.toLocalStr(o.to_ts)
        sessionStorage.removeItem('la_search_prefill')
        this.search(1)
      } catch {}
    }
    this.applyRouteQuery()
  },
  watch: {
    '$route.query'() { this.applyRouteQuery() },
    'store.taskId'() { this.loadOptions(); this.reset() }
  },
  methods: {
    fmtTs, fmtBytes,
    toLocalStr(ms) {
      const d = new Date(ms)
      const p = n => String(n).padStart(2, '0')
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
    },
    applyRouteQuery() {
      const q = this.$route.query || {}
      if (!q || !Object.keys(q).length) return
      const allow = new Set(Object.keys(this.f))
      for (const k of Object.keys(q)) {
        if (allow.has(k) && q[k] != null && q[k] !== '') this.f[k] = q[k]
      }
      if (q.status_class != null && q.status_class !== '') {
        this.f.statusClass = String(q.status_class).replace(/xx$/i, '').charAt(0)
      }
      if (q.status != null && q.status !== '') this.f.status = String(q.status)
      if (q.from_ts != null && q.from_ts !== '') {
        this.f.fromLocal = this.toLocalStr(Number(q.from_ts))
      }
      if (q.to_ts != null && q.to_ts !== '') {
        this.f.toLocal = this.toLocalStr(Number(q.to_ts))
      }
      this.search(1)
    },
    codeCls(code) {
      const c = Number(code)
      if (!c) return ''
      if (c >= 500) return 'sev-high'
      if (c >= 400) return 'sev-susp'
      if (c >= 300) return 'sev-info'
      if (c >= 200) return 'sev-ok'
      return 'muted'
    },
    async loadOptions() {
      if (this.store.taskId == null) return
      try {
        const ov = await api(`/tasks/${this.store.taskId}/stats/overview`)
        this.statusOptions = (ov.status || []).filter(s => s.status != null)
        const ms = (ov.methods || []).map(m => m.method).filter(Boolean)
        this.methodOptions = Array.from(new Set([...this.methodOptions, ...ms]))
      } catch {}
    },
    reset() {
      this.f = EMPTY_FILTER()
      this.items = []; this.total = 0; this.sel = null; this.page = 1; this.searched = false
    },
    params(page) {
      return {
        ip_id: this.f.ip_id || undefined,
        ip: this.f.ip || undefined, url_kw: this.f.url_kw || undefined,
        ua_kw: this.f.ua_kw || undefined, referer_kw: this.f.referer_kw || undefined,
        host: this.f.host || undefined, keyword: this.f.keyword || undefined,
        status: this.f.status || undefined,
        statuses: this.f.statuses.length ? this.f.statuses.join(',') : undefined,
        status_class: this.f.statusClass || undefined,
        method: this.f.method || undefined,
        risk: this.f.risk || undefined,
        sec_only: this.f.secOnly || undefined,
        sort: this.f.sort, order: this.f.order,
        from_ts: this.f.fromLocal ? Date.parse(this.f.fromLocal + 'Z') : undefined,
        to_ts: this.f.toLocal ? Date.parse(this.f.toLocal + 'Z') : undefined,
        ...(page != null ? { page, page_size: this.pageSize } : {})
      }
    },
    async search(page = 1) {
      if (this.store.taskId == null) { alert('请先创建并选择分析任务'); return }
      // 页码钳制：跳页输入越界时回到最后一页，避免出现「第 999999 页 · 共 25329 条」
      if (!Number.isFinite(page) || page < 1) page = 1
      try {
        const r = await api(`/tasks/${this.store.taskId}/records`, this.params(page))
        this.items = r.items; this.total = r.total
        const maxPage = Math.max(1, Math.ceil((r.total || 0) / this.pageSize))
        this.page = Math.min(page, maxPage)
        this.jumpPage = this.page
        this.sel = null
        this.searched = true
        if (this.page !== page) {
          const r2 = await api(`/tasks/${this.store.taskId}/records`, this.params(this.page))
          this.items = r2.items; this.total = r2.total
        }
      } catch (e) { alert(e.message) }
    },
    exportCsv() {
      if (this.store.taskId == null) { alert('请先创建并选择分析任务'); return }
      const q = new URLSearchParams()
      for (const [k, v] of Object.entries(this.params(null))) {
        if (v !== undefined && v !== null && v !== '') q.append(k, v)
      }
      window.open(`/api/tasks/${this.store.taskId}/records/export?${q.toString()}`, '_blank')
    },
    async copyRecord(it) {
      try { await navigator.clipboard.writeText(JSON.stringify(it)) } catch {}
    },
    async detail(it) {
      this.sel = it
      const r = await api(`/tasks/${this.store.taskId}/records/${it.id}`)
      this.raw = r.raw_line
    },
    async copyRaw() {
      try { await navigator.clipboard.writeText(this.raw) } catch {}
    },
    async loadErrors(page = 1) {
      if (this.store.taskId == null) return
      try {
        const r = await api(`/tasks/${this.store.taskId}/errors`, { page, page_size: 50 })
        this.errItems = r.items; this.errTotal = r.total; this.errPage = page
      } catch (e) { alert(e.message) }
    }
  }
}
</script>

<template>
  <div>
    <PageHeader title="分析报告"
      subtitle="为当前任务生成自包含 HTML 报告；报告可离线打开，模块复用已有分析结果。">
      <button class="sm" @click="loadReports">刷新列表</button>
      <router-link class="btn-link" to="/help">报告口径</router-link>
    </PageHeader>
    <ScopeBar @change="loadReports" />
    <div class="card">
      <h3>生成报告</h3>
      <div class="form-row">
        <label>报告类型</label>
        <select v-model="rp.type" @change="applyTypeDefaults">
          <option value="full">综合访问日志分析</option>
          <option value="security">安全风险审计</option>
          <option value="traffic">访问流量统计</option>
          <option value="attack">攻击行为及异常访问分析</option>
        </select>
        <label>报告名称</label>
        <input style="flex:1;min-width:180px" v-model="rp.name" placeholder="例如：官网日志安全审计报告" />
        <label>项目名称</label>
        <input style="width:150px" v-model="rp.project" placeholder="客户/项目名" />
        <label>脱敏</label>
        <select v-model="rp.maskMode">
          <option value="default">沿用全局配置</option>
          <option value="full">全脱敏</option>
          <option value="none">不脱敏</option>
        </select>
      </div>
      <div class="form-row">
        <label style="padding-top:4px">内容模块</label>
        <div class="module-grid">
          <label v-for="m in MODULES" :key="m.id" class="module-item">
            <input type="checkbox" :value="m.id" v-model="rp.modules" />
            <span>{{ m.title }}</span>
          </label>
        </div>
      </div>
      <div class="form-row module-actions">
        <button class="sm" @click="toggleAll(true)">全选</button>
        <button class="sm" @click="toggleAll(false)">全部取消</button>
        <button class="sm" @click="applyTypeDefaults">恢复类型默认</button>
      </div>
      <div class="form-row">
        <button class="primary" @click="genReport" :disabled="generating">{{ generating ? '生成中…' : '生成报告' }}</button>
        <span class="muted" style="font-size:11.5px">报告默认精简展示，生成后可展开详情；不重复分析。</span>
        <span v-if="notice" class="hint">{{ notice }}</span>
      </div>
    </div>
    <div class="card">
      <h3>历史报告</h3>
      <table class="tbl" v-if="reports.length">
        <thead><tr><th>报告</th><th>类型</th><th>生成时间</th><th>状态</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="r in reports" :key="r.id" :class="rowClass(r)">
            <td :title="r.name">{{ r.name }}</td>
            <td class="muted">{{ typeName(r.report_type) }}</td>
            <td class="muted" style="font-size:11px">{{ new Date(r.created_at).toLocaleString() }}</td>
            <td><span class="badge" :class="statusCls(r)">{{ reportStatusText(r) }}</span></td>
            <td><div class="report-actions">
              <button class="sm" @click="openReport(r)" :disabled="r.status === 'deleted'">打开</button>
              <button class="sm danger" v-if="r.status !== 'deleted'" @click="deleteReport(r)">删除</button>
            </div></td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else title="还没有报告" text="选择类型与模块后生成第一份报告；报告文件保存在数据目录 reports/ 下。" />
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import PageHeader from '../components/PageHeader.vue'
import ScopeBar from '../components/ScopeBar.vue'
import EmptyState from '../components/EmptyState.vue'

const MODULES = [
  ['overview', '核心指标概览'], ['trend', '访问趋势'], ['status', 'HTTP 状态码'],
  ['methods', '请求方法'], ['top_ip', 'IP 排行'], ['top_url', 'URL 排行'],
  ['top_ua', 'User-Agent'], ['top_referer', 'Referer'], ['cross', '交叉分析'],
  ['sec_overview', '安全事件统计'], ['sec_sources', '攻击来源分析'],
  ['sec_details', '高风险行为详情'], ['sec_evidence', '原始日志证据'],
  ['risk_summary', '风险总结与建议'], ['parse_quality', '解析质量与附录']
].map(([id, title]) => ({ id, title }))
const TYPE_DEFAULTS = {
  full: MODULES.map(m => m.id),
  security: ['overview', 'sec_overview', 'sec_sources', 'sec_details', 'sec_evidence',
             'cross', 'risk_summary', 'parse_quality'],
  traffic: ['overview', 'trend', 'status', 'methods', 'top_ip', 'top_url', 'top_ua',
            'top_referer', 'cross', 'parse_quality'],
  attack: ['overview', 'sec_overview', 'sec_sources', 'sec_details', 'sec_evidence',
           'cross', 'risk_summary']
}
const TYPE_NAMES = { full: '综合分析', security: '安全审计', traffic: '流量统计', attack: '攻击分析' }

export default {
  components: { PageHeader, ScopeBar, EmptyState },
  inject: ['store'],
  data() {
    return {
      MODULES, reports: [], generating: false, notice: '',
      rp: { type: 'full', name: '', project: '', maskMode: 'default',
            modules: TYPE_DEFAULTS.full.slice() }
    }
  },
  mounted() { this.loadReports() },
  methods: {
    typeName(t) { return TYPE_NAMES[t] || t || '综合分析' },
    applyTypeDefaults() { this.rp.modules = TYPE_DEFAULTS[this.rp.type].slice() },
    toggleAll(on) { this.rp.modules = on ? MODULES.map(m => m.id) : [] },
    async loadReports() {
      if (this.store.taskId == null) return
      try { this.reports = (await api(`/tasks/${this.store.taskId}/reports`)).reports } catch {}
    },
    async genReport() {
      if (this.store.taskId == null) { this.notice = '请先选择任务'; return }
      if (!this.rp.modules.length) { this.notice = '请至少选择一个内容模块'; return }
      this.generating = true; this.notice = ''
      try {
        const mask = this.rp.maskMode === 'default' ? undefined
          : { ip_mask: this.rp.maskMode === 'full' ? 'full' : 'none' }
        const r = await api(`/tasks/${this.store.taskId}/report`, {}, {
          method: 'POST',
          body: { report_name: this.rp.name || null, project_name: this.rp.project || null,
                  report_type: this.rp.type, modules: this.rp.modules, mask }
        })
        await this.loadReports()
        this.notice = '报告已生成：' + r.file
      } catch (e) { this.notice = '生成失败：' + e.message }
      this.generating = false
    },
    async openReport(r) {
      if ((r.status || 'active') === 'deleted') { this.notice = '该报告已删除'; return }
      if ((r.status || 'active') === 'failed') { this.notice = '该报告生成失败'; return }
      window.open(`/api/tasks/${this.store.taskId}/reports/${r.id}/download`, '_blank')
    },
    async deleteReport(r) {
      if (!confirm(`确认删除报告「${r.name}」？列表记录会保留，原始日志不受影响。`)) return
      try {
        await api(`/tasks/${this.store.taskId}/reports/${r.id}`, {}, { method: 'DELETE' })
        await this.loadReports()
      } catch (e) { this.notice = e.message }
    },
    reportStatusText(r) { return { active: '正常', deleted: '已删除', failed: '生成失败' }[r.status || 'active'] },
    statusCls(r) { return { active: 'sev-ok', deleted: 'dim', failed: 'err' }[r.status || 'active'] },
    rowClass(r) { return { deleted: 'tr-deleted', failed: 'tr-failed' }[r.status || 'active'] || '' }
  }
}
</script>

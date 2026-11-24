<template>
  <div>
    <PageHeader title="日志导入与任务"
      subtitle="第一步：选择日志文件，创建并启动分析任务；任务状态、进度与错误均以后端实际处理为准。">
      <router-link class="btn-link" to="/help">查看使用指南</router-link>
    </PageHeader>
    <div class="grid cols2">
    <div class="card">
      <h3>选择日志文件（支持多选 / .gz / TXT / LOG / CSV）</h3>
      <div class="form-row">
        <input style="flex:1" v-model="path" placeholder="输入或浏览文件夹路径" @keyup.enter="open(path)" />
        <button @click="open(path)">打开</button>
        <button @click="up()" :disabled="!info || !info.parent">上级</button>
        <button @click="open('')">磁盘列表</button>
        <button @click="addDir" :disabled="!info || !info.path">将此目录全部日志加入任务</button>
      </div>
      <div class="filelist" v-if="info">
        <div class="fitem" v-for="d in info.drives" :key="d" @click="open(d)">
          <span>💾 {{ d }}</span>
        </div>
        <div class="fitem" v-for="d in info.dirs" :key="d.path" @click="open(d.path)">
          <span>📁 {{ d.name }}</span>
        </div>
        <label class="fitem" v-for="f in info.files" :key="f.path">
          <input type="checkbox" :value="f.path" v-model="selected" />
          <span class="mono" style="flex:1; overflow:hidden; text-overflow:ellipsis">{{ f.name }}</span>
          <span class="muted">{{ fmtBytes(f.size) }}</span>
        </label>
        <div class="fitem muted" v-if="!info.dirs.length && !info.files.length && !info.drives.length">空目录</div>
      </div>
      <div class="note">已选 {{ selected.length }} 项（含目录时自动递归收集 .log/.txt/.csv/.gz）；原始日志全程只读，不会修改源文件。</div>
    </div>
    <div class="card">
      <h3>创建分析任务</h3>
      <div class="form-row">
        <label>任务名</label>
        <input style="flex:1" v-model="taskName" placeholder="例如：官网日志-11月" />
      </div>
      <div class="form-row">
        <label>格式</label>
        <select v-model="fmt">
          <option value="">自动识别</option>
          <option v-for="f in formats" :key="f.key" :value="f.key">{{ f.name }}</option>
        </select>
        <label>服务器时区（error 日志用）</label>
        <input style="width:150px" v-model="serverTz" placeholder="留空=本机时区" />
      </div>
      <div class="form-row">
        <button @click="create(false)" :disabled="!selected.length || creating">仅创建任务（{{ selected.length }} 个文件）</button>
        <button class="primary" @click="create(true)" :disabled="!selected.length || creating">{{ creating ? '处理中...' : '创建并启动' }}</button>
        <span class="muted" style="font-size:11.5px">仅创建→状态为待启动，由你在列表手动启动；创建并启动→立即开始分析</span>
        <button class="danger" @click="selected = []">清空选择</button>
      </div>
      <div class="filelist" style="max-height:120px" v-if="selected.length">
        <div class="fitem muted mono" v-for="s in selected" :key="s" style="font-size:11px">{{ s }}</div>
      </div>
    </div>
  </div>
  <div class="card">
    <h3>任务列表</h3>
    <EmptyState v-if="!tasks.length" icon="＋" title="还没有分析任务"
      text="从上方选择日志文件，填写任务名后点击「创建并启动」；也可以先「仅创建任务」，稍后在列表中启动。">
      <span class="hint">支持 .log / .txt / .csv / .gz；目录会递归收集日志文件。</span>
    </EmptyState>
    <transition name="tdrop">
      <div v-if="dialog" class="task-dialog" :class="'td-' + (dialog.kind || 'ok')" role="status">
        <div class="td-head">
          <strong>{{ dialog.title }}</strong>
          <button class="sm" @click="dialog = null">关闭</button>
        </div>
        <div class="td-body">{{ dialog.text }}</div>
        <div class="td-foot"><button class="primary sm" @click="dialog = null">知道了</button></div>
      </div>
    </transition>
    <table class="tbl" v-if="tasks.length">
      <thead>
        <tr><th>#</th><th>任务名</th><th>状态</th><th class="num">解析/错误</th>
            <th style="width:180px">进度</th><th>速度</th><th>创建时间</th><th>操作</th></tr>
      </thead>
      <tbody>
        <template v-for="t in tasks" :key="t.id">
          <tr>
            <td>{{ t.id }}</td>
            <td>{{ t.name }}</td>
            <td><span class="badge" :class="badgeCls(t.status)">{{ statusText(t.status) }}</span></td>
            <td class="num">{{ t.parsed_lines }} / {{ t.error_lines }}</td>
            <td style="min-width:210px">
              <template v-if="prog[t.id] && prog[t.id].overall">
                <div class="progress-bar"
                     :class="{ indet: indeterminate(prog[t.id].overall) }">
                  <div :style="{ width: barPercent(prog[t.id].overall) + '%' }"></div>
                </div>
                <div class="muted" style="font-size:10.5px; margin-top:3px">
                  <span v-if="barPercent(prog[t.id].overall) != null">{{ barPercent(prog[t.id].overall) }}%</span>
                  <span v-else-if="['running','paused'].includes(t.status)">处理中（无准确百分比）</span>
                  <span style="margin-left:4px">{{ stageText(prog[t.id].overall) }}</span>
                  <a href="javascript:;" @click="toggleFiles(t.id)" style="color:var(--accent2); margin-left:8px">文件明细</a>
                </div>
                <div v-if="secStage(prog[t.id])" class="sec-line">
                  <div class="sec-label">{{ secLineText(prog[t.id].overall.security) }}</div>
                  <div class="progress-bar slim">
                    <div :style="{ width: secPercent(prog[t.id]) + '%' }"></div>
                  </div>
                </div>
              </template>
              <span v-else class="muted" style="font-size:11px">—</span>
            </td>
            <td class="num" style="font-size:11px">{{ prog[t.id] && prog[t.id].runtime ? prog[t.id].runtime.speed_lps + ' 行/秒' : '-' }}</td>
            <td style="font-size:11px" class="muted">{{ new Date(t.created_at).toLocaleString() }}</td>
            <td class="ops"><div class="op-group">
              <button class="sm" v-if="canStart(t)"
                      :disabled="busy[t.id]" @click="act(t.id, t.status === 'paused' ? 'resume' : 'start')">{{ actionLabel(t) }}</button>
              <button class="sm" v-if="t.status === 'running'" :disabled="busy[t.id]" @click="act(t.id, 'pause')">暂停</button>
              <button class="sm" v-if="t.status === 'running' || t.status === 'paused'" :disabled="busy[t.id]" @click="act(t.id, 'cancel')">停止</button>
              <button class="sm danger" v-if="t.status !== 'running'" @click="del(t.id)">删除</button>
              <span class="op-sep" aria-hidden="true"></span>
              <button class="sm" @click="store.setTask(t.id)" :disabled="store.taskId === t.id">{{ store.taskId === t.id ? '当前' : '设为当前' }}</button>
            </div></td>
          </tr>
          <tr class="file-detail" v-if="expanded[t.id] && prog[t.id]">
            <td colspan="8">
              <div v-if="prog[t.id].overall.stage === 'security'" class="muted" style="font-size:11px; margin-bottom:4px">
                文件解析均已完成，当前为安全分析阶段（文件百分比不再变化）。
              </div>
              <div v-for="f in prog[t.id].files" :key="f.id" class="file-line">
                <span class="nm mono">{{ f.file_name }}</span>
                <span class="muted" style="font-size:10.5px; min-width:70px">{{ fileStateText(f) }}</span>
                <div class="bar">
                  <div class="progress-bar" :class="{ indet: f.percent == null && f.status === 'parsing' }">
                    <div :style="{ width: (f.percent != null ? f.percent : 0) + '%' }"></div>
                  </div>
                </div>
                <span class="muted" style="font-size:10.5px; min-width:96px; text-align:right">{{ fileProgressText(f) }}</span>
              </div>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
    <div class="note">状态以后端实际为准：待启动 / 运行中 / 已完成 / 失败 / 已停止（取消）/ 已暂停 / 已中断（启动即从断点续析）；
      同一任务重复点击启动会被后端拒绝。支持暂停后断点续析；中断（如进程退出）后可重新启动，自动从游标位置恢复，不重复解析。</div>
  </div>
  </div>
</template>

<script>
import { api, fmtBytes } from '../api'
import PageHeader from '../components/PageHeader.vue'
import EmptyState from '../components/EmptyState.vue'

export default {
  components: { PageHeader, EmptyState },
  inject: ['store'],
  data() {
    return { path: '', info: null, selected: [], taskName: '', fmt: '', serverTz: '',
             formats: [], tasks: [], prog: {}, timer: null, creating: false, busy: {},
             expanded: {}, dialog: null, dialogTimer: null }
  },
  mounted() {
    this.open('D:\\')
    this.refresh()
    this.timer = setInterval(this.poll, 2000)
  },
  unmounted() { clearInterval(this.timer); if (this.dialogTimer) clearTimeout(this.dialogTimer) },
  methods: {
    fmtBytes,
    notify(title, text, kind = 'ok', auto = 0) {
      if (this.dialogTimer) { clearTimeout(this.dialogTimer); this.dialogTimer = null }
      this.dialog = { title, text, kind }
      if (auto > 0) this.dialogTimer = setTimeout(() => { this.dialog = null }, auto)
    },
    canStart(t) {
      return ['pending', 'paused', 'failed', 'interrupted', 'cancelled'].includes(t.status)
    },
    actionLabel(t) {
      return { paused: '恢复', cancelled: '重新分析', failed: '重试',
               interrupted: '继续', pending: '启动' }[t.status] || '启动'
    },
    secText(s) {
      if (!s || !s.phase) return ''
      const fmt = n => Number(n || 0).toLocaleString()
      let t = `${s.phase}：${fmt(s.done)}`
      if (s.total) t += ` / ${fmt(s.total)} 行（${Math.min(100, Math.round(s.done * 100 / s.total))}%）`
      if (s.candidates) t += ` · 候选 ${fmt(s.candidates)}`
      return t
    },
    addDir() {
      if (this.info && this.info.path && !this.selected.includes(this.info.path)) {
        this.selected.push(this.info.path)
      }
    },
    async open(p) {
      try {
        this.info = await api('/fs/list', p ? { path: p } : {})
        if (p || p === '') this.path = this.info.path || p
        if (this.info.drives && !p) this.path = ''
      } catch (e) { this.notify('打开目录失败', e.message, 'err') }
    },
    up() { if (this.info && this.info.parent != null) this.open(this.info.parent) },
    async refresh() {
      const f = await api('/formats')
      this.formats = f.formats
      const t = await api('/tasks')
      this.tasks = t.tasks
      if (this.store.taskId == null && t.tasks.length) this.store.setTask(t.tasks[0].id)
      // 刷新页面/重新进入后按后端状态恢复进度（不依赖内存定时器）
      for (const x of t.tasks.filter(y => ['running', 'paused'].includes(y.status))) {
        this.fetchProgress(x.id)
      }
    },
    async create(startAfter) {
      if (this.creating || !this.selected.length) return
      this.creating = true
      const files = this.selected.map(p => ({ path: p, format: this.fmt || undefined }))
      const options = this.serverTz ? { server_tz: this.serverTz.trim() } : {}
      try {
        const r = await api('/tasks', {}, { method: 'POST',
          body: { name: this.taskName || null, files, options } })
        const tid = r.task_id
        this.selected = []
        this.store.setTask(tid)
        await this.refresh()
        if (startAfter) {
          try {
            await api(`/tasks/${tid}/start`, {}, { method: 'POST' })
            await this.refresh()
            const t = this.tasks.find(x => x.id === tid)
            this.notify(`任务 #${tid} 已创建并开始执行`,
              `当前状态：${this.statusText(t && t.status)}（以后端为准）。`, 'ok', 6000)
          } catch (e) {
            await this.refresh()
            this.notify('任务已创建，自动启动失败',
              `任务 #${tid} 当前状态：待启动。\n可在下方列表点击「启动」重试。\n原因：${e.message}`, 'warn')
          }
        } else {
          this.notify('任务已创建',
            `任务 #${tid} 当前状态：待启动。\n下一步：在下方任务列表点击「启动」开始分析。`, 'ok', 8000)
        }
      } catch (e) {
        this.notify('创建任务失败', e.message, 'err')
      } finally {
        this.creating = false
      }
    },
    async act(tid, action) {
      if (this.busy[tid]) return
      this.busy[tid] = true
      const label = { start: '启动', pause: '暂停', resume: '恢复', cancel: '停止' }[action] || action
      try {
        await api(`/tasks/${tid}/${action}`, {}, { method: 'POST' })
        await this.refresh()
        const t = this.tasks.find(x => x.id === tid)
        const st = t ? t.status : 'unknown'
        if (action === 'pause' || action === 'cancel') {
          this.notify(`已提交${label}请求`,
            `任务 #${tid} ${label}请求已提交，当前状态：${this.statusText(st)}。\n` +
            '后端会在当前批次结束后确认，请稍候查看状态。', 'warn')
        } else if (st === 'running') {
          this.notify(`任务已${label}`, `任务 #${tid} 当前状态：${this.statusText(st)}。`,
            'ok', 5000)
        } else {
          this.notify(`${label}指令已提交`,
            `任务 #${tid} 当前状态：${this.statusText(st)}（以后端为准）。`, 'warn')
        }
        this.poll()
      } catch (e) {
        this.notify(`${label}失败`, e.message, 'err')
        await this.refresh()  // 以后端实际状态为准
      } finally {
        this.busy[tid] = false
      }
    },
    async del(tid) {
      if (!confirm(`删除任务 #${tid}？将删除其全部索引与统计数据（源日志不受影响）`)) return
      try { await api(`/tasks/${tid}`, { purge: true }, { method: 'DELETE' }); this.refresh() }
      catch (e) { this.notify('删除任务失败', e.message, 'err') }
    },
    badgeCls(s) {
      return { done: 'ok', running: '', paused: 'warn', failed: 'err', cancelled: 'dim',
               pending: 'dim', interrupted: 'warn' }[s] || 'dim'
    },
    statusText(s) {
      return { done: '已完成', running: '运行中', paused: '已暂停', failed: '失败',
               cancelled: '已停止（取消）', pending: '待启动',
               interrupted: '已中断' }[s] || s
    },
    stageText(o) {
      // 传的是 overall 对象：优先用 stage，安全分析阶段给出细分
      const s = (o && typeof o === 'object') ? o.stage : o
      const base = { parsing: '解析中', security: '安全分析中', done: '已完成', paused: '已暂停',
               cancelled: '已停止', failed: '失败', pending: '待启动',
               interrupted: '已中断' }[s] || (s || '')
      if (s === 'security' && o.security && o.security.phase) return `安全分析 · ${o.security.phase}`
      return base
    },
    /** 总体进度：能算出百分比就用百分比，否则用不确定的流动条。 */
    barPercent(o) {
      if (!o) return null
      if (o.percent != null && !o.unknown_percent) {
        return Math.max(0, Math.min(100, Math.round(o.percent)))
      }
      // 文件解析全部完成、进入安全分析阶段：用安全阶段的真实完成度兜底
      const s = o.security
      if (s && s.total) return Math.max(0, Math.min(100, Math.round(s.done * 100 / s.total)))
      if (o.lines_total && o.lines_done != null) {
        return Math.max(0, Math.min(100, Math.round(o.lines_done * 100 / o.lines_total)))
      }
      return null
    },
    indeterminate(o) {
      if (!o) return false
      if (o.percent != null && !o.unknown_percent) return false
      return !(o.security && o.security.total)
    },
    /** 安全分析阶段的子进度（有 done/total 才显示）。 */
    secStage(p) {
      const s = p && p.overall && p.overall.security
      return !!(s && s.phase && s.total)
    },
    secPercent(p) {
      const s = p && p.overall && p.overall.security
      if (!s || !s.total) return 0
      return Math.max(0, Math.min(100, Math.round(s.done * 100 / s.total)))
    },
    secLineText(s) {
      if (!s || !s.phase) return ''
      const fmt = n => Number(n || 0).toLocaleString()
      let t = `${s.phase}：${fmt(s.done)}`
      if (s.total) t += ` / ${fmt(s.total)} 行（${Math.min(100, Math.round(s.done * 100 / s.total))}%）`
      if (s.candidates) t += ` · 候选 ${fmt(s.candidates)}`
      return t
    },
    fileStateText(f) {
      return { pending: '待处理', parsing: '解析中', parsed: '已完成', partial: '部分完成',
               failed: '失败', changed: '源文件已变更', missing: '文件缺失' }[f.status] || f.status
    },
    fileProgressText(f) {
      if (f.percent != null) return f.percent + '%'
      if (f.status === 'parsing' && f.is_gz) return `已处理 ${f.cursor_line || 0} 行`
      return '-'
    },
    toggleFiles(tid) {
      this.expanded[tid] = !this.expanded[tid]
      if (this.expanded[tid]) this.fetchProgress(tid)
    },
    async fetchProgress(tid) {
      try { this.prog[tid] = await api(`/tasks/${tid}/progress`) } catch {}
    },
    async poll() {
      for (const t of this.tasks.filter(x => ['running', 'paused'].includes(x.status)
               || this.expanded[x.id])) {
        await this.fetchProgress(t.id)
      }
      const running = this.tasks.some(t => t.status === 'running')
      if (!running && this.progDirty) { await this.refresh(); this.progDirty = false }
      if (running) this.progDirty = true
    }
  }
}
</script>

<style scoped>
.task-dialog {
  max-width: 760px;
  margin: 4px auto 14px;
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-left: 4px solid var(--accent);
  border-radius: 10px;
  background: linear-gradient(180deg, rgba(79, 209, 197, 0.10), var(--panel2));
  box-shadow: 0 10px 24px rgba(0, 0, 0, 0.28);
}
.task-dialog.td-warn { border-left-color: var(--susp);
  background: linear-gradient(180deg, rgba(246, 173, 85, 0.12), var(--panel2)); }
.task-dialog.td-err { border-left-color: var(--high);
  background: linear-gradient(180deg, rgba(252, 129, 129, 0.12), var(--panel2)); }
.td-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.td-head strong { font-size: 13px; }
.td-body { margin: 6px 0; font-size: 12.5px; line-height: 1.65;
  color: var(--text); white-space: pre-line; }
.td-foot { text-align: right; }
.sec-line { color: var(--accent2); font-size: 10.5px; margin-top: 2px; }
.tdrop-enter-active, .tdrop-leave-active { transition: opacity .18s ease, transform .18s ease; }
.tdrop-enter-from, .tdrop-leave-to { opacity: 0; transform: translateY(-6px); }
</style>

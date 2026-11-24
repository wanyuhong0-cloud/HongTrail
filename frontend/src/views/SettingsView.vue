<template>
  <div>
    <div class="toast" v-if="toast" :class="toastType">{{ toast }}</div>
    <PageHeader title="系统设置"
      subtitle="运行信息、脱敏、性能、备份与自定义日志格式；修改类操作会明确提示生效范围。">
      <router-link class="btn-link" to="/help">帮助与说明</router-link>
    </PageHeader>
    <div class="settings-layout">
      <aside class="settings-nav">
        <a v-for="s in sections" :key="s.id" :class="{ active: activeSection === s.id }"
           :href="'#settings-' + s.id" @click.prevent="jump(s.id)">{{ s.label }}</a>
      </aside>
      <div class="settings-main">
    <div class="grid cols2">
      <div class="card" id="settings-runtime">
        <h3>运行信息</h3>
        <table class="tbl">
          <tbody>
            <tr><td>程序版本</td><td>{{ s.app_version }}</td></tr>
            <tr><td>程序目录</td><td class="mono" style="font-size:11px">{{ s.program_dir }}</td></tr>
            <tr><td>数据目录</td><td class="mono" style="font-size:11px">{{ s.data_dir }}</td></tr>
            <tr><td>服务地址</td><td class="mono" style="font-size:11px">127.0.0.1:{{ s.port }}（仅本机监听）</td></tr>
            <tr><td>GZ 缓存</td><td>{{ s.gz_cache && s.gz_cache.files }} 个文件 · {{ fmtBytes(s.gz_cache && s.gz_cache.bytes) }} / 上限 {{ s.gz_cache && s.gz_cache.limit_mb }}MB</td></tr>
          </tbody>
        </table>
        <div class="note">程序目录与数据目录分离；数据目录可在 config.json 中修改后重启生效，完整迁移工具在后续版本提供。</div>
        <div class="form-row" style="margin-top:10px">
          <button @click="cleanCache">清理 GZ 缓存</button>
        </div>
      </div>
      <div class="card" id="settings-sensitive">
        <h3>脱敏配置（应用于展示 / 检索 / 报告输出层）</h3>
        <div class="form-row">
          <label>IP 掩码</label>
          <select v-model="sensitive.ip_mask">
            <option value="none">不脱敏</option>
            <option value="partial">部分掩码（保留前两段）</option>
            <option value="full">完全掩码</option>
          </select>
          <label style="margin-left:16px"><input type="checkbox" v-model="sensitive.url_param_mask" /> URL 敏感参数值掩码（token/key/password 等）</label>
        </div>
        <div class="form-row">
          <label>Referer 参数</label>
          <select v-model="sensitive.referer_mask">
            <option value="none">不处理</option>
            <option value="param">敏感参数值掩码</option>
          </select>
        </div>
        <div class="note">分析统计始终使用本机原始数据，脱敏仅影响界面展示与导出内容，不影响检测结果。</div>
        <div class="form-row" style="margin-top:8px">
          <button class="primary" @click="saveSensitive">保存脱敏配置</button>
        </div>
      </div>
    </div>
    <div class="card" id="settings-perf">
      <h3>分析性能</h3>
      <div class="form-row">
        <label>每批解析行数</label>
        <input style="width:100px" v-model.number="batchSize" min="500" max="50000" />
        <label>读取块大小（字节）</label>
        <input style="width:120px" v-model.number="readBlock" />
        <label>GZ 缓存上限（MB）</label>
        <input style="width:100px" v-model.number="gzLimit" />
        <button @click="savePerf">保存</button>
      </div>
      <div class="note">大文件建议保持默认值；分析过程中暂停/取消不会破坏数据一致性（游标与数据同事务提交）。</div>
    </div>
    <div class="card" id="settings-backup">
      <h3>备份与恢复</h3>
      <div class="form-row">
        <button @click="backupNow">立即备份数据库</button>
        <button class="danger" @click="restore()">从备份恢复</button>
        <input style="flex:1" v-model="restorePath" placeholder="备份文件完整路径（backups 目录内）" />
      </div>
      <table class="tbl" v-if="backups.length">
        <thead><tr><th>备份</th><th class="num">大小</th><th></th></tr></thead>
        <tbody>
          <tr v-for="b in backups" :key="b.path">
            <td class="mono" style="font-size:11px">{{ b.name }}</td>
            <td class="num">{{ fmtBytes(b.size) }}</td>
            <td><button class="sm" @click="restorePath = b.path">选用</button></td>
          </tr>
        </tbody>
      </table>
      <div class="note">备份使用 SQLite 在线备份机制，任务运行中也可执行；恢复前自动备份当前数据并做完整性校验。</div>
    </div>
    <div class="card" id="settings-format">
      <h3>自定义日志格式</h3>
      <div class="form-row">
        <label>名称</label>
        <input style="width:160px" v-model="fmtForm.name" placeholder="例如：Nginx自定义格式A" />
        <label>类型</label>
        <select v-model="fmtForm.parser_type">
          <option value="nginx_template">Nginx log_format 模板</option>
          <option value="apache_template">Apache LogFormat 模板</option>
          <option value="iis_fields">IIS 字段列表</option>
        </select>
      </div>
      <div class="form-row" v-if="fmtForm.parser_type !== 'iis_fields'">
        <label>格式模板</label>
        <input style="flex:1" class="mono" v-model="fmtForm.template"
          placeholder='$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"' />
      </div>
      <div class="form-row" v-if="fmtForm.parser_type === 'iis_fields'">
        <label>字段列表（空格分隔）</label>
        <input style="flex:1" class="mono" v-model="fmtForm.fieldsText"
          placeholder="date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs-bytes c-ip cs(User-Agent) cs(Host)" />
      </div>
      <div class="form-row">
        <label>样例行（每行一条，用于验证）</label>
        <textarea style="flex:1; min-height:60px" class="mono" v-model="fmtSample"></textarea>
        <button @click="previewFormat">预览解析</button>
        <button class="primary" @click="saveFormat">保存格式</button>
      </div>
      <div v-if="fmtPreview">
        <div class="note">解析成功 {{ fmtPreview.parsed_count }} 行，失败 {{ fmtPreview.error_count }} 行</div>
        <table class="tbl">
          <thead><tr><th>时间（UTC）</th><th>IP</th><th>方法</th><th>URL</th><th>状态</th></tr></thead>
          <tbody>
            <tr v-for="(p, i) in fmtPreview.parsed" :key="i">
              <td style="font-size:11px">{{ p.ts ? new Date(p.ts).toISOString().replace('T',' ').slice(0,19) : '-' }}</td>
              <td class="mono">{{ p.ip }}</td>
              <td>{{ p.method }}</td>
              <td class="mono">{{ p.url }}</td>
              <td>{{ p.status }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="note" v-if="fmtPreviewErr" style="color:var(--danger)">{{ fmtPreviewErr }}</div>
    </div>
    <div class="card" id="settings-privacy">
      <h3>隐私与安全说明</h3>
      <div class="note" style="font-size:12.5px">
        · 分析全程在本机完成：解析、统计、检索、报告生成均不访问网络，不上传日志，无遥测。<br />
        · 原始日志只读分析，不修改、不移动、不覆盖源文件。<br />
        · 服务仅监听 127.0.0.1，带 Host/Origin 校验与一次性引导令牌，调试接口已关闭。<br />
        · 日志内容在界面与报告中一律按纯文本渲染，攻击载荷不会作为 HTML/JS 执行。<br />
        · 关闭程序窗口即可安全退出：后台任务停止、数据已提交事务、进程无残留。
      </div>
      <div class="form-row" style="margin-top:8px">
        <button class="danger" @click="shutdown">退出程序（停止本地服务）</button>
      </div>
    </div>
    </div>
    </div>
  </div>
</template>

<script>
import { api, fmtBytes } from '../api'
import PageHeader from '../components/PageHeader.vue'

export default {
  components: { PageHeader },
  inject: ['store'],
  data() {
    return { s: {}, sensitive: { ip_mask: 'partial', url_param_mask: true, referer_mask: 'none' },
             batchSize: 5000, readBlock: 1048576, gzLimit: 2048,
             toast: '', toastType: 'ok', toastTimer: null,
             sections: [
               { id: 'runtime', label: '运行信息' }, { id: 'sensitive', label: '脱敏' },
               { id: 'perf', label: '性能' }, { id: 'backup', label: '备份' },
               { id: 'format', label: '自定义格式' }, { id: 'privacy', label: '隐私' }
             ], activeSection: 'runtime',
             backups: [], restorePath: '', fmtSample: '',
             fmtForm: { name: '', parser_type: 'nginx_template', template: '', fieldsText: '' },
             fmtPreview: null, fmtPreviewErr: '' }
  },
  mounted() {
    this.load()
    this.loadBackups()
    this._scroller = document.querySelector('.content')
    this._onScroll = () => this.updateActive()
    if (this._scroller) this._scroller.addEventListener('scroll', this._onScroll, { passive: true })
    else window.addEventListener('scroll', this._onScroll, { passive: true })
  },
  beforeUnmount() {
    if (this._scroller) this._scroller.removeEventListener('scroll', this._onScroll)
    else window.removeEventListener('scroll', this._onScroll)
  },
  methods: {
    fmtBytes,
    notify(msg, type = 'ok') {
      this.toast = msg
      this.toastType = type
      clearTimeout(this.toastTimer)
      this.toastTimer = setTimeout(() => { this.toast = '' }, 2000)
    },
    jump(id) {
      this.activeSection = id
      const scroller = this._scroller || document.querySelector('.content')
      const el = document.getElementById('settings-' + id)
      if (!scroller || !el) return
      // 直接对滚动容器赋值：scrollIntoView 在嵌套滚动容器中不可靠
      const top = el.getBoundingClientRect().top
        - scroller.getBoundingClientRect().top + scroller.scrollTop - 8
      scroller.scrollTo({ top: Math.max(0, top), behavior: 'smooth' })
      try { history.replaceState(null, '', '#/settings' + (id === 'runtime' ? '' : '?sec=' + id)) } catch {}
    },
    updateActive() {
      const scroller = this._scroller || document.querySelector('.content')
      if (!scroller) return
      const base = scroller.getBoundingClientRect().top
      let cur = this.sections[0].id
      for (const s of this.sections) {
        const el = document.getElementById('settings-' + s.id)
        if (el && el.getBoundingClientRect().top - base <= 96) cur = s.id
      }
      this.activeSection = cur
    },
    async load() {
      this.s = await api('/settings')
      this.sensitive = { ...this.s.sensitive }
      this.batchSize = this.s.batch_size
      this.readBlock = this.s.read_block
      this.gzLimit = this.s.gz_cache_limit_mb
    },
    async loadBackups() {
      try { this.backups = (await api('/maintenance/backups')).backups } catch {}
    },
    async backupNow() {
      if (!confirm('确认立即备份数据库？')) return
      try {
        const r = await api('/maintenance/backup', {}, { method: 'POST' })
        this.notify('备份完成：' + r.backup)
        this.loadBackups()
      } catch (e) { this.notify(e.message, 'err') }
    },
    async restore() {
      if (!this.restorePath) { this.notify('请输入备份文件路径', 'err'); return }
      if (!confirm('确认从备份恢复数据库？恢复前会自动备份当前数据。')) return
      try {
        const r = await api('/maintenance/restore', {}, { method: 'POST', body: { backup_path: this.restorePath } })
        this.notify('恢复完成。恢复前数据已备份至：' + r.pre_restore_backup)
      } catch (e) { this.notify(e.message, 'err') }
    },
    async previewFormat() {
      this.fmtPreviewErr = ''
      try {
        const body = { parser_type: this.fmtForm.parser_type,
                       template: this.fmtForm.template || null,
                       fields: this.fmtForm.parser_type === 'iis_fields'
                         ? this.fmtForm.fieldsText.split(/\s+/).filter(Boolean) : null,
                       sample_text: this.fmtSample }
        this.fmtPreview = await api('/formats/preview', {}, { method: 'POST', body })
      } catch (e) { this.fmtPreviewErr = e.message; this.fmtPreview = null }
    },
    async saveFormat() {
      if (!this.fmtForm.name) { this.notify('请填写格式名称', 'err'); return }
      try {
        await api('/formats', {}, { method: 'POST', body: {
          name: this.fmtForm.name, parser_type: this.fmtForm.parser_type,
          template: this.fmtForm.template || null,
          fields: this.fmtForm.parser_type === 'iis_fields'
            ? this.fmtForm.fieldsText.split(/\s+/).filter(Boolean) : null } })
        this.notify('自定义格式已保存，导入日志时可在格式下拉中选择')
      } catch (e) { this.notify(e.message, 'err') }
    },
    async saveSensitive() {
      try {
        await api('/settings', {}, { method: 'PUT', body: { sensitive: this.sensitive } })
        this.notify('已保存：展示与导出即刻按新规则脱敏')
        // 立即重新拉取，让页面上的脱敏效果同步生效（无需手动刷新）
        this.load()
      } catch (e) { this.notify(e.message, 'err') }
    },
    async savePerf() {
      try {
        await api('/settings', {}, { method: 'PUT', body: {
          batch_size: this.batchSize, read_block: this.readBlock, gz_cache_limit_mb: this.gzLimit } })
        this.notify('已保存')
        this.load()
      } catch (e) { this.notify(e.message, 'err') }
    },
    async cleanCache() {
      if (!confirm('清理全部 GZ 解压缓存？下次回读 GZ 原始行时会自动重建。')) return
      await api('/maintenance/clean-cache', {}, { method: 'POST' })
      this.load()
    },
    async shutdown() {
      if (!confirm('确定退出程序？本地服务与后台任务将安全停止。')) return
      try { await api('/maintenance/shutdown', {}, { method: 'POST' }) } catch {}
      document.body.innerHTML = '<div class="locked"><h2>程序已退出</h2><p>可关闭此标签页。</p></div>'
    }
  }
}
</script>

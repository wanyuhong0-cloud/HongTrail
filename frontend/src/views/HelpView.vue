<template>
  <div>
    <PageHeader title="帮助与说明" subtitle="使用流程、常见问题与系统信息；所有说明均基于当前程序实际行为">
      <button class="sm" @click="store.openWelcome()">重新查看欢迎说明</button>
      <router-link class="btn-link" to="/tasks">开始导入日志</router-link>
    </PageHeader>

    <div class="tabs">
      <button :class="{ active: tab === 'guide' }" @click="tab = 'guide'">使用指南</button>
      <button :class="{ active: tab === 'faq' }" @click="tab = 'faq'">常见问题</button>
      <button :class="{ active: tab === 'system' }" @click="tab = 'system'">系统信息</button>
    </div>
    <div class="help-grid" :class="{ single: tab !== 'guide' }">
      <div class="card help-card" id="guide" v-if="tab === 'guide'">
        <h3>使用指南</h3>
        <ol class="help-steps">
          <li><b>导入日志</b>：进入「日志导入与任务」，选择文件或目录，确认格式（默认自动识别），点击「创建并启动」。</li>
          <li><b>等待分析</b>：任务会先解析，再进行安全分析；进度、阶段和文件明细以列表中的后端状态为准，可暂停/恢复/停止。</li>
          <li><b>查看分析</b>：任务完成后，在「分析总览」看整体指标；「访问统计」「IP 行为」「URL 与 UA」「安全审计」按维度查看。</li>
          <li><b>下钻检索</b>：表格行、异常时段和图表都可跳转到「原始日志检索」；支持按状态码/方法/风险/时间筛选，并可导出 CSV。</li>
          <li><b>生成报告</b>：在「分析总览」选择报告类型与模块，生成自包含 HTML；报告可离线打开，包含统计口径说明。</li>
        </ol>
        <div class="hint">任务切换会影响所有分析页；页面顶部「数据范围」会显示当前任务和 UTC 时间范围。</div>
      </div>

      <div class="card help-card" id="metrics" v-if="tab === 'guide'">
        <h3>指标与口径</h3>
        <table class="tbl kv">
          <tbody>
            <tr><td>PV</td><td>成功解析并入库的请求行数；解析失败行不计入。</td></tr>
            <tr><td>UV</td><td>按客户端 IP 去重；同一 IP 多次访问计 1 个。</td></tr>
            <tr><td>2xx–5xx / 404</td><td>按响应状态码计数；占比分母为有状态码的响应总数。</td></tr>
            <tr><td>URL / UA / Referer</td><td>按原始字段值去重；URL 敏感参数按脱敏配置掩码。</td></tr>
            <tr><td>流量</td><td>日志中实际记录的响应字节合计，不等同于网卡流量。</td></tr>
            <tr><td>安全事件</td><td>按「来源 IP + 主导事件类型」合并去重；命中次数为合并后累计。</td></tr>
            <tr><td>风险等级</td><td>高风险 / 可疑 / 待确认 / 一般，由规则特征加权评分；<b>特征命中不等于攻击成功</b>。</td></tr>
            <tr><td>时间与时区</td><td>界面、筛选与报告统一使用 UTC；日志原文中的时区在解析时归一。</td></tr>
          </tbody>
        </table>
      </div>

      <div class="card help-card" id="faq" v-if="tab === 'faq'">
        <h3>常见问题</h3>
        <dl class="faq">
          <dt>页面显示“会话未建立或已失效”</dt>
          <dd>主程序未启动或已重启。重新双击主程序，使用它新打开的地址；会话由服务端 HttpOnly Cookie 维护，前端不保存令牌，旧 localStorage token 会自动清理，无需手动清缓存。</dd>
          <dt>双击 EXE 只看到空白页</dt>
          <dd>先查看程序目录下 <code>data/runtime/startup.log</code>，确认后端健康检查与端口；新版页面在资源缺失时会显示“界面资源加载失败”，不会静默空白。发布包请使用完整的 <code>frontend/dist</code> 目录。</dd>
          <dt>端口被占用</dt>
          <dd>默认端口被占用时程序会自动顺延并在启动窗口/日志提示；显式指定 <code>--port</code> 被占用时会直接报错。关闭占用端口的程序或改用其他端口即可。</dd>
          <dt>任务无法启动：无法自动识别格式</dt>
          <dd>到「系统设置 → 自定义日志格式」配置模板并预览保存；也可以为文件指定格式后重新创建任务。</dd>
          <dt>分析速度慢 / 任务卡住</dt>
          <dd>首次分析包含解析、索引、聚合和安全分析；可暂停查看进度。大文件建议保持默认批大小与读取块大小，确保磁盘空间充足。</dd>
          <dt>原始行显示“源文件已修改/移动”</dt>
          <dd>导入后源文件发生变化，统计仍基于导入快照；出于一致性保护，原始行回读会被拒绝，请重新导入。</dd>
          <dt>误报如何处理</dt>
          <dd>在「安全审计」事件详情中可标记“误报/忽略”，记录用于后续规则调优；不要仅凭单一特征直接判定攻击。</dd>
        </dl>
      </div>

      <div class="card help-card" id="system" v-if="tab === 'system'">
        <h3>系统信息</h3>
        <table class="tbl kv" v-if="s.app_version">
          <tbody>
            <tr><td>产品</td><td>HongTrail LogAnalyzer</td></tr>
            <tr><td>版本</td><td>{{ s.app_version }}</td></tr>
            <tr><td>服务地址</td><td class="mono">127.0.0.1:{{ s.port }}（仅本机监听）</td></tr>
            <tr><td>程序目录</td><td class="mono tiny">{{ s.program_dir }}</td></tr>
            <tr><td>数据目录</td><td class="mono tiny">{{ s.data_dir }}</td></tr>
            <tr><td>GZ 缓存</td><td>{{ s.gz_cache ? s.gz_cache.files : 0 }} 个文件 ·
              {{ fmtBytes(s.gz_cache && s.gz_cache.bytes) }} / 上限 {{ s.gz_cache ? s.gz_cache.limit_mb : '-' }} MB</td></tr>
          </tbody>
        </table>
        <div class="muted" v-else>正在读取系统信息…</div>
        <div class="hint">程序目录与数据目录分离；升级程序时保留 data/ 与 config/ 即可保留任务与历史报告。</div>
        <div class="about-box">
          <h4>关于</h4>
          <p>HongTrail LogAnalyzer {{ s.app_version || '' }} · 本地日志分析与事件追踪工具。</p>
          <p>本工具仅用于本地日志分析与安全排查，分析结果不构成法律意见，使用者需自行核实。</p>
        </div>
      </div>

      <div class="card help-card" id="privacy" v-if="tab === 'system'">
        <h3>隐私、安全与项目信息</h3>
        <ul class="help-list">
          <li>解析、统计、检索、报告生成均在本机完成，不访问网络、不上传日志、无遥测。</li>
          <li>原始日志只读分析，不修改、不移动、不覆盖源文件。</li>
          <li>服务仅监听 127.0.0.1，并带 Host/Origin 校验、一次性引导令牌与 HttpOnly 会话 Cookie；前端不持有会话令牌，调试接口关闭。</li>
          <li>日志内容在界面与报告中按纯文本渲染，攻击载荷不会作为 HTML/JS 执行。</li>
          <li>脱敏仅影响展示与导出，不改变分析统计结果。</li>
        </ul>
        <div class="hint">项目出处/许可证：当前程序界面未声明额外开源许可证；分发与再发布请以实际随包文件为准，不在此处臆测授权条款。</div>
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
  data() { return { s: {}, fmtBytes, tab: 'guide' } },
  async mounted() {
    try { this.s = await api('/settings') } catch {}
  }
}
</script>

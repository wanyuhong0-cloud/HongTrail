<template>
  <div class="modal-mask" @click.self="$emit('close')">
    <div class="welcome-card" role="dialog" aria-modal="true" aria-labelledby="welcome-title">
      <button class="modal-x" @click="$emit('close')" aria-label="关闭">×</button>
      <div class="welcome-kicker">HongTrail · Log Analysis &amp; Trace Intelligence</div>
      <h2 id="welcome-title">欢迎使用 HongTrail LogAnalyzer</h2>
      <p class="welcome-lead">日志分析与事件追踪工具，全程在本机运行，不上传日志。</p>
      <ol class="welcome-list">
        <li><b>先建任务</b>：在「日志导入与任务」选择日志（支持 .log/.txt/.csv/.gz），创建并启动任务。</li>
        <li><b>再看分析</b>：任务完成后到「分析总览」「访问统计」「IP / URL / UA」「安全审计」查看结果。</li>
        <li><b>定位原始日志</b>：列表行、异常时段和图表均可下钻到「原始日志检索」。</li>
        <li><b>导出报告</b>：在「分析总览」生成自包含 HTML 报告，断网也可打开。</li>
      </ol>
      <p class="welcome-note">分析页顶部会显示当前任务与 UTC 时间范围；完整指标口径见「帮助与说明」。</p>
      <p class="welcome-disclaimer">本工具仅用于本地日志分析与安全排查，分析结果不构成法律意见，使用者需自行核实。</p>
      <div class="modal-actions">
        <button @click="$emit('close')">稍后再说</button>
        <button @click="$emit('dnd')">今日不再提示</button>
        <button class="primary" @click="$emit('start')">开始使用</button>
      </div>
      <div class="modal-foot">
        <a href="/help" class="welcome-help-link" @click.stop="$emit('help')">查看使用说明与免责声明 →</a>
      </div>
    </div>
  </div>
</template>

<script>
export default { emits: ['close', 'help', 'start', 'dnd'] }
</script>

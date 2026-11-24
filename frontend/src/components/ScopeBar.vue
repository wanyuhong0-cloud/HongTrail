<template>
  <div class="scope-bar">
    <div class="scope-main">
      <span class="scope-label">数据范围</span>
      <select :value="store.taskId == null ? '' : store.taskId" @change="change">
        <option value="" disabled>请选择分析任务</option>
        <option v-for="t in store.tasks || []" :key="t.id" :value="t.id">
          #{{ t.id }} {{ t.name }}
        </option>
      </select>
      <span class="scope-meta" v-if="active">
        #{{ active.id }} · {{ rangeText }}（UTC）
        <span v-if="active.parsed_lines != null"> · 解析 {{ fmtInt(active.parsed_lines) }} 行</span>
        <span v-if="active.error_lines"> · 错误 {{ fmtInt(active.error_lines) }} 行</span>
      </span>
      <span class="scope-empty" v-else>尚未选择任务，请先到「日志导入与任务」创建并启动任务</span>
    </div>
    <div class="scope-actions">
      <slot />
      <router-link class="text-link" to="/tasks">任务管理</router-link>
      <router-link class="text-link" to="/help">口径说明</router-link>
    </div>
  </div>
</template>

<script>
import { api, fmtTs } from '../api'

export default {
  inject: ['store'],
  computed: {
    active() {
      return this.store.activeTask && this.store.activeTask.task
    },
    rangeText() {
      if (!this.active) return '-'
      return `${fmtTs(this.active.time_min)} ~ ${fmtTs(this.active.time_max)}`
    }
  },
  async mounted() {
    if (!this.store.tasks || !this.store.tasks.length) {
      try { this.store.tasks = (await api('/tasks')).tasks } catch {}
    }
  },
  methods: {
    fmtInt(n) { return Number(n || 0).toLocaleString('en-US') },
    change(e) {
      const id = Number(e.target.value)
      this.store.setTask(id)
      this.$emit('change', id)
    }
  }
}
</script>

<template>
  <div v-if="open" class="drawer-mask" @click.self="$emit('close')">
    <aside class="drawer" role="dialog" aria-modal="true" :aria-label="title">
      <header class="drawer-head">
        <strong>{{ title }}</strong>
        <button class="sm" @click="$emit('close')" aria-label="关闭详情">关闭</button>
      </header>
      <div class="drawer-body"><slot /></div>
    </aside>
  </div>
</template>

<script>
export default {
  props: {
    open: { type: Boolean, default: false },
    title: { type: String, default: '详情' }
  },
  emits: ['close'],
  watch: {
    open(v) {
      if (v) window.addEventListener('keydown', this.onKey)
      else window.removeEventListener('keydown', this.onKey)
    }
  },
  mounted() {
    if (this.open) window.addEventListener('keydown', this.onKey)
  },
  beforeUnmount() { window.removeEventListener('keydown', this.onKey) },
  methods: {
    onKey(e) { if (e.key === 'Escape') this.$emit('close') }
  }
}
</script>

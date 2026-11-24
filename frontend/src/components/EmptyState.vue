<template>
  <div class="empty-state">
    <div class="empty-icon">{{ icon }}</div>
    <div class="empty-title">{{ title }}</div>
    <p class="empty-text">{{ text }}</p>
    <div class="empty-actions"><slot /></div>
  </div>
</template>

<script>
export default {
  props: {
    icon: { type: String, default: '—' },
    title: { type: String, required: true },
    text: { type: String, default: '' }
  }
}
</script>

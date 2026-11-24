import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  base: './',
  server: { proxy: { '/api': 'http://127.0.0.1:8620' } },
  build: {
    outDir: 'dist',
    chunkSizeWarningLimit: 2000,
    target: 'es2015'   // 兼容老内核浏览器（如旧版 360 浏览器 Chromium 60-78）
  }
})

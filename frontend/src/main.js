import { createApp } from 'vue'
import App from './App.vue'
import router from './router'
import './styles.css'
import { bootstrap } from './api'

bootstrap().finally(() => {
  createApp(App).use(router).mount('#app')
  window.__HT_BOOTED = true
})

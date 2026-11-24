import { createRouter, createWebHashHistory } from 'vue-router'

const routes = [
  { path: '/', redirect: '/tasks' },
  { path: '/tasks', component: () => import('./views/Tasks.vue') },
  { path: '/dashboard', component: () => import('./views/Dashboard.vue') },
  { path: '/report', component: () => import('./views/ReportView.vue') },
  { path: '/stats', component: () => import('./views/StatsView.vue') },
  { path: '/ip', component: () => import('./views/IpAnalysis.vue') },
  { path: '/urlua', component: () => import('./views/UrlUaView.vue') },
  { path: '/security', component: () => import('./views/SecurityView.vue') },
  { path: '/search', component: () => import('./views/SearchView.vue') },
  { path: '/settings', component: () => import('./views/SettingsView.vue') },
  { path: '/help', component: () => import('./views/HelpView.vue') },
  { path: '/locked', component: () => import('./views/BootstrapLock.vue') }
]

export default createRouter({ history: createWebHashHistory(), routes })

<template>
  <div v-if="locked" class="locked">
    <h2>会话未建立或已失效</h2>
    <p style="max-width:520px; line-height:1.9; text-align:center">
      请运行（双击）HongTrail 主程序，它会自动打开带引导令牌的页面并完成登录。<br />
      令牌在程序运行期间有效：关闭浏览器再打开同一地址仍可直接进入。<br />
      主程序重启后旧地址失效，请以新自动打开的页面为准。
    </p>
    <button @click="retry">重新检测</button>
  </div>
  <template v-else>
    <aside class="sidebar" :class="{ collapsed: navCollapsed }">
      <div class="sidebar-top">
        <div class="logo">HongTrail LogAnalyzer</div>
        <button class="nav-toggle" @click="toggleNav" :title="navCollapsed ? '展开导航' : '收起导航'" :aria-label="navCollapsed ? '展开导航' : '收起导航'">{{ navCollapsed ? '»' : '«' }}</button>
      </div>
      <nav class="nav">
        <div class="nav-group">工作区</div>
        <router-link to="/tasks" data-ico="▤" title="日志导入与任务">日志导入与任务</router-link>
        <router-link to="/dashboard" data-ico="◉" title="分析总览">分析总览</router-link>
        <router-link to="/report" data-ico="▤" title="分析报告">分析报告</router-link>
        <div class="nav-group">分析</div>
        <router-link to="/stats" data-ico="▦" title="访问统计分析">访问统计分析</router-link>
        <router-link to="/ip" data-ico="◈" title="IP 行为分析">IP 行为分析</router-link>
        <router-link to="/urlua" data-ico="◇" title="URL 与 UA 分析">URL 与 UA 分析</router-link>
        <router-link to="/security" data-ico="⚠" title="安全审计">安全审计</router-link>
        <router-link to="/search" data-ico="⌕" title="原始日志检索">原始日志检索</router-link>
        <div class="nav-group">系统</div>
        <router-link to="/settings" data-ico="⚙" title="系统设置">系统设置</router-link>
        <router-link to="/help" data-ico="?" title="帮助与说明">帮助与说明</router-link>
      </nav>
      <div class="sidebar-foot">
        <div>当前任务：#{{ taskId != null ? taskId : '-' }}</div>
        <div>本地运行 · 数据不出本机</div>
      </div>
    </aside>
    <div class="main">
      <div class="topbar">
        <div class="title">{{ titles[$route.path] || 'HongTrail LogAnalyzer' }}</div>
        <div class="spacer"></div>
        <span class="topbar-scope" v-if="activeTask && activeTask.task">
          <span class="scope-id">#{{ activeTask.task.id }}</span>
          <span class="scope-name">{{ activeTask.task.name }}</span>
          <span class="scope-time">{{ fmtTs(activeTask.task.time_min) }} ~ {{ fmtTs(activeTask.task.time_max) }} UTC</span>
        </span>
        <button class="sm" @click="toggleTheme" :title="theme === 'dark' ? '切换到浅色' : '切换到深色'">{{ theme === 'dark' ? '☀' : '☾' }}</button>
      </div>
      <div class="content">
        <router-view></router-view>
      </div>
    </div>
  </template>
  <WelcomeDialog v-if="showWelcome" @close="closeWelcome(false)"
    @dnd="closeWelcome(false, false, true)"
    @start="closeWelcome(true)" @help="closeWelcome(false, true)" />
</template>

<script>
import { api, fmtTs } from './api'
import WelcomeDialog from './components/WelcomeDialog.vue'

export default {
  components: { WelcomeDialog },
  data() {
    return {
      locked: false,
      theme: localStorage.getItem('la_theme') || 'light',
      taskId: null,
      tasks: [],
      navCollapsed: localStorage.getItem('ht_nav_collapsed') === '1',
      activeTask: null,
      showWelcome: false,
      titles: {
        '/dashboard': '分析总览', '/tasks': '日志导入与任务',
        '/report': '分析报告',
        '/stats': '访问统计分析', '/ip': 'IP 行为分析',
        '/urlua': 'URL 与 UA 分析', '/security': '安全审计 / 攻击事件',
        '/search': '原始日志检索',
        '/settings': '系统设置', '/help': '帮助与说明', '/locked': '未授权'
      }
    }
  },
  provide() { return { store: this } },
  async created() {
    document.documentElement.dataset.theme = this.theme
    try {
      const tasks = await api('/tasks')
      this.tasks = tasks.tasks
      const cur = localStorage.getItem('la_task')
      if (cur && tasks.tasks.some(t => String(t.id) === cur)) {
        this.taskId = Number(cur)
      } else if (tasks.tasks.length) {
        this.taskId = tasks.tasks[0].id
      }
      await this.refreshActive()
      this.locked = false
      this.maybeWelcome()
    } catch (e) {
      this.locked = true
    }
  },
  methods: {
    toggleNav() {
      this.navCollapsed = !this.navCollapsed
      localStorage.setItem('ht_nav_collapsed', this.navCollapsed ? '1' : '0')
    },
    maybeWelcome() {
      const today = this.todayStr()
      if (localStorage.getItem('ht_welcome_dnd') === today) return
      if (!localStorage.getItem('ht_welcome_seen') && !this.locked) {
        this.showWelcome = true
      }
    },
    openWelcome() { this.showWelcome = true },
    closeWelcome(start, help, dnd) {
      const today = this.todayStr()
      if (dnd) {
        // 「今日不再提示」只压当天，明天仍可再提示
        localStorage.setItem('ht_welcome_dnd', today)
      } else if (start) {
        // 只有「开始使用」才算真正看过
        localStorage.setItem('ht_welcome_seen', '1')
      }
      // 「稍后再说」：不写任何键，下次仍会弹
      this.showWelcome = false
      if (help) this.$router.push('/help')
      else if (start && this.$route.path !== '/tasks') this.$router.push('/tasks')
    },
    todayStr() {
      // 用本地日期，避免 UTC 日期在中国时区 00:00–08:00 提前/滞后一天
      const d = new Date()
      const p = n => String(n).padStart(2, '0')
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
    },
    fmtTs,
    toggleTheme() {
      this.theme = this.theme === 'dark' ? 'light' : 'dark'
      document.documentElement.dataset.theme = this.theme
      localStorage.setItem('la_theme', this.theme)
      // 通知所有图表按新主题重算 axis / label / 连线色
      window.dispatchEvent(new Event('ht:themechange'))
    },
    setTask(id) {
      this.taskId = id
      localStorage.setItem('la_task', String(id))
      this.refreshActive()
    },
    async refreshActive() {
      if (this.taskId == null) { this.activeTask = null; return }
      try { this.activeTask = await api(`/tasks/${this.taskId}`) } catch {}
    },
    async retry() {
      const { bootstrap } = await import('./api')
      await bootstrap()
      try {
        await api('/tasks')
        this.locked = false
        location.reload()
      } catch {
        this.locked = true
      }
    }
  }
}
</script>

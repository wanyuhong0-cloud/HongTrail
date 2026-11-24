<template>
  <div class="card" style="max-width: 560px; margin: 40px auto; text-align: center;">
    <h3>会话未建立或已失效</h3>
    <p class="muted" style="line-height: 1.8">
      HongTrail LogAnalyzer 的分析界面通过主程序启动。<br />
      请运行（双击）HongTrail 主程序，它会自动打开带引导令牌的页面并完成登录。<br />
      令牌在程序运行期间有效（会话保存在本机浏览器中，关闭浏览器不失效）；<br />
      主程序重启后旧地址失效，请以新自动打开的页面为准。
    </p>
    <button @click="retry">重新检测会话</button>
  </div>
</template>

<script>
import { bootstrap, api } from '../api'

export default {
  methods: {
    async retry() {
      await bootstrap()
      try {
        await api('/tasks')
        this.$router.replace('/dashboard')
      } catch {
        this.$root.locked = true
      }
    }
  }
}
</script>

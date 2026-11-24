# HongTrail LogAnalyzer

本地日志分析与事件追踪工具。日志全程在本机解析，不上传任何数据。

## 快速开始

**方式一：直接运行（推荐）**
双击 `启动分析平台.bat`，浏览器会自动打开分析平台。

**方式二：直接运行 exe**
```
HongTrail.exe
```

无需安装 Python、无需联网。

## 使用流程

1. **日志导入与任务** — 选择日志文件（支持 `.log` / `.txt` / `.csv` / `.gz`），创建并启动分析任务
2. **分析总览** — 查看关键指标、访问趋势、异常时段
3. **分析报告** — 选择类型与模板，生成自包含 HTML 报告（断网可打开）
4. **访问统计分析 / IP 行为分析 / URL 与 UA 分析** — 多维下钻
5. **安全审计** — 规则命中与攻击事件，可回查原始日志
6. **原始日志检索** — 按条件检索，支持导出 CSV

## 数据目录

```
HongTrail/
├── HongTrail.exe          程序主入口
├── 启动分析平台.bat        启动脚本（优先用 exe，找不到才回退 Python）
├── frontend/dist/         前端静态资源
├── runtime/               打包运行时
└── data/                  数据目录（可整体迁移）
    ├── database/          SQLite 数据库
    ├── reports/           生成的报告
    ├── backups/           数据库备份
    ├── cache/             缓存
    ├── temp/              临时文件
    └── runtime/           运行日志
```

`data/` 目录可以整体拷贝到其他机器继续使用。

## 修改端口

编辑 `config/config.json`（如不存在则新建）：

```json
{
  "port": 8620
}
```

程序默认优先占用 8620；若被占用会按顺序尝试 8621–8670。

## 从源码构建

```bash
# 前端
cd frontend && npm install && npm run build

# 打包发布包（前端 + PyInstaller onedir + 纯净 data + zip）
python build_release.py
```

产物在 `backend/dist/HongTrail/` 与 `backend/dist/HongTrail-Release.zip`。

## 常见问题

**Q：浏览器打不开或功能报错？**
端口可能被其他程序占用。关闭占用端口的程序，或改 `config/config.json` 里的 `port` 后重启。

**Q：打开页面后提示会话失效？**
刷新页面即可。旧链接失效时程序会自动跳到当前有效地址。

**Q：分析结果在哪？**
全部在 `data/database/analyzer.db`（SQLite），可用任意 SQLite 工具查看。

**Q：会修改我的原始日志吗？**
不会。原始日志全程只读。

## 免责说明

本工具仅用于本地日志分析与安全排查，分析结果不构成法律意见，使用者需自行核实。
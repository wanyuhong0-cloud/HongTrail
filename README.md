# HongTrail LogAnalyzer

本地日志分析与事件追踪工具。日志全程在本机解析，不上传任何数据。当前版本 **v1.0.0**。

![分析总览](docs/images/02-dashboard.png)

## 快速开始

**方式一：直接运行（推荐）**
双击 `启动分析平台.bat`，或直接运行 `HongTrail.exe`，浏览器会自动打开分析平台。无需安装 Python、无需联网。

**方式二：源码版（Python 3.11+）**
```bash
cd backend
python run.py
```
编译前端后请重启程序，并确保已执行 `frontend && npm run build`。

## 使用流程

1. **日志导入与任务** — 选择日志文件（`.log/.txt/.csv/.gz`），创建并启动分析任务  
2. **分析总览** — 查看关键指标、访问趋势、异常时段  
3. **分析报告** — 选择类型与模板，生成自包含 HTML 报告（断网可打开）  
4. **访问统计分析 / IP 行为分析 / URL 与 UA 分析** — 多维下钻  
5. **安全审计** — 规则命中与攻击事件，可回查原始日志  
6. **原始日志检索** — 按条件检索，支持导出 CSV  

详细说明请见 [`docs/使用说明.md`](docs/使用说明.md)，页面内也提供「帮助与说明」。

## 界面预览

| 日志导入与任务 | 分析报告 |
|---|---|
| ![任务](docs/images/01-tasks.png) | ![报告](docs/images/03-report.png) |

| 访问统计分析 | IP 行为分析 |
|---|---|
| ![统计](docs/images/04-stats.png) | ![IP](docs/images/05-ip.png) |

| URL 与 UA 分析 | 安全审计 |
|---|---|
| ![URL/UA](docs/images/06-urlua.png) | ![安全](docs/images/07-security.png) |

| 原始日志检索 | 系统设置 |
|---|---|
| ![检索](docs/images/08-search.png) | ![设置](docs/images/09-settings.png) |

![帮助与说明](docs/images/10-help.png)

## 数据目录

```
HongTrail/
├── HongTrail.exe          绿色版主程序
├── 启动分析平台.bat        启动脚本（优先用 exe，找不到才回退 Python）
├── frontend/dist/         前端静态资源
├── runtime/               打包运行时
├── config/config.json     运行配置（端口、数据目录、脱敏默认值）
├── docs/                  使用说明 / 格式配置说明 / 架构文档
└── data/                  数据目录（可整体迁移）
    ├── database/          SQLite 数据库
    ├── reports/           生成的报告
    ├── backups/           数据库备份
    ├── cache/             缓存
    └── temp/              临时文件
```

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

## 免责说明

本工具仅用于本地日志分析与安全排查，分析结果不构成法律意见，使用者需自行核实。
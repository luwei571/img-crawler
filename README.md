# Image Crawler Local

一个轻量级本地图片采集系统：Node.js + Cheerio，自带 Web 管理界面，适合本机临时采集与验证图片站点。

在线演示（纯前端模拟数据，刷新即重置）：https://img-crawler.sceau.de/

> 演示页用于展示界面与交互流程；实际采集请克隆仓库后在本地运行。

## 功能特性

- **页面与图片采集**：支持设置采集深度、并发数、请求间隔；解析 `img`、`srcset`、`source`、`data-*` 懒加载属性、内联 `background-image` 和 `<style>` 中的图片。
- **服务端分页**：`/api/status` 只返回状态与统计，图片列表通过 `/api/images` 按页加载，前端不一次性拉取全部图片。
- **任务管理**：历史任务列表、删除单个任务、导出 ZIP、失败清单、查看采集日志、失败项重试。
- **断点续采**：按任务持久化进度（队列、已完成图片、in-flight 项）；支持手动停止后继续，以及服务崩溃/重启后恢复未完成任务。
- **全局队列与限速**：图片统一进入全局队列下载，支持按域名控制请求间隔，限制并发。
- **重试与退避**：对 429、5xx、超时、连接错误进行有限次数重试与指数退避。
- **去重与过滤**：按 SHA-256 内容去重；支持最小宽高、最小字节、格式过滤、单张图片最大体积限制；流式读取防止大图撑爆内存。
- **URL 规范化**：自动清理 `utm_*`、`fbclid` 等跟踪参数，统一域名大小写并排序参数，减少重复请求。
- **文件类型识别**：结合 `Content-Type`、文件魔数和 `image-size` 判断真实格式，自动补全正确扩展名（避免错误保存为 `.bin`）。
- **采集范围控制**：支持最大页面数、最大图片数、最长运行时间、包含/排除路径规则。
- **同域拆分**：页面同域与图片同域可分别设置，并支持允许的图片域名列表。
- **自定义请求头**：支持 User-Agent、Referer、Cookie；Cookie 仅本次任务内存使用，不写入磁盘。
- **robots.txt**：可开关是否遵守 robots.txt，并记录每个页面的状态、耗时与错误原因到 `crawl.log`。
- **安全防护**：默认禁止访问本机、内网、回环、链路本地地址（含重定向逐跳校验）；移除通配 CORS，增加同源校验和可选 `API_TOKEN`；静态文件路径穿越保护。

## 环境要求

- Node.js **>= 20.18.1**（依赖 `cheerio` 的要求；推荐 Node.js 22）
- npm

## 安装与启动

```bash
cd img-crawler-local
npm install
npm start
```

默认监听 `http://127.0.0.1:8091/`。

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `HOST` | `127.0.0.1` | 监听地址 |
| `PORT` | `8091` | 监听端口 |
| `API_TOKEN` | 空 | 可选；设置后所有 `/api/*` 请求需携带 `X-API-Token: <token>` 或 `Authorization: Bearer <token>` |
| `ALLOW_PRIVATE_NETWORK` | 空 | 设置为 `1` 时允许访问本机/内网地址，仅建议用于本地测试，生产或公网环境不要开启 |

示例：

```bash
API_TOKEN=your-token npm start
```

> 如果启用 `API_TOKEN`，Web 界面会自动读取浏览器 `localStorage` 中的 `imgCrawlerToken` 并附带请求头。

## 使用说明

1. 打开 `http://127.0.0.1:8091/`。
2. 输入目标网址，设置深度、并发、请求间隔以及“页面仅同域 / 图片仅同域 / 遵守 robots.txt”。
3. 在“高级设置”中按需配置：最大页面/图片数、最长运行时间、单图最大体积、最小宽高、最小图片大小、允许格式、允许的图片域名、包含/排除路径、User-Agent、Referer、Cookie。
4. 点击“开始采集”，在结果区按页浏览图片；在左侧历史任务中切换任务、继续采集、重试失败、导出 ZIP 或删除任务。

## 目录结构

```
.
├── crawler.js              # 采集核心：下载、解析、过滤、重试、持久化、SSRF 校验、robots
├── server.js               # HTTP 服务与 API
├── package.json
├── package-lock.json
├── public/
│   ├── index.html          # 管理界面
│   ├── app.js              # 前端逻辑（服务端分页、任务管理）
│   └── style.css
├── downloads/              # 采集结果（运行时生成，已加入 .gitignore）
└── node_modules/           # 依赖（已加入 .gitignore）
```

## API 概览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 健康检查 |
| GET | `/api/status` | 当前全局任务状态与统计（轻量，不返回全部图片） |
| GET | `/api/images?taskId=&page=&pageSize=` | 按任务分页读取图片（`pageSize` 最大 100） |
| GET | `/api/failed?taskId=` | 读取失败记录 |
| GET | `/api/tasks` | 历史任务列表 |
| GET | `/api/task/:id` | 单个任务摘要 |
| GET | `/api/task/:id/log` | 采集日志 `crawl.log` |
| GET | `/api/task/:id/failed.txt` | 导出失败清单 |
| GET | `/api/task/:id/export.zip` | 导出任务 ZIP |
| DELETE | `/api/task/:id` | 删除单个历史任务 |
| POST | `/api/start` | 启动采集任务 |
| POST | `/api/stop` | 停止当前任务（立即取消在途请求） |
| POST | `/api/task/:id/resume` | 从持久化进度继续采集 |
| POST | `/api/task/:id/retry-failed` | 创建新任务重试失败项 |
| POST | `/api/images/delete` | 删除任务中的图片 |
| POST | `/api/clear-all` | 清空全部任务（body 需 `{"confirm":"CLEAR_ALL"}`） |

## 注意事项

- 请遵守目标网站的服务条款、版权声明与 `robots.txt` 规则，仅采集你有权使用的内容。
- 默认禁止访问本机与内网地址；如确需测试本地页面，请仅在可信环境下使用 `ALLOW_PRIVATE_NETWORK=1`。
- 本项目定位为本地临时工具，未内置用户系统；如需暴露到公网，请自行增加反向代理、访问控制和 HTTPS。

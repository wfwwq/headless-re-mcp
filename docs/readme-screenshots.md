# README 截图

`docs/screenshots/` 里的三张图截自真实运行的本机 Web 控制台，不是设计稿、手绘 mockup，也不是图像生成模型产出的素材。

- 环境：Linux x86_64（Ubuntu 24.04），仓库 `c966cffe3`（本版发布为 0.3.0）
- 服务：`python -m headless_re_mcp serve-web --port 8765`，只监听 `127.0.0.1`，访问链接带启动时生成的 token
- 浏览器：Playwright 1.65.2 驱动 Chrome for Testing 159.0.8154.6；视口 1440×900，`deviceScaleFactor=2`，暗色主题
- 输出：PNG，2880×1800（GitHub 按正文宽度缩放显示，点击可看原图）
- 截图时间：2026-11-30；页面里的请求数、脚本数等是当次真实会话的捕获值，重新截会随页面变化

## 可直接粘进 README

建议插在 `## 能力概览` 之后、`## 仓库结构` 之前。路径相对于仓库根目录，所以写作 `docs/screenshots/...`。

```markdown
## 界面

本机 Web 控制台：左侧是对话与会话，中间是 Agent 对话，右侧检查器显示页面预览、工具事件和产物。截图来自 Linux 上的 Web 工作方向；PE 的动态调试面板需要 Windows + IDA/x64dbg。

![工作台：左侧对话和会话列表，中间 Agent 对话，右侧检查器的网页预览与请求列表](docs/screenshots/01-workbench.png)

![会话详情：检查器「事件」标签页，展开后可看到工具调用的参数和返回](docs/screenshots/02-session.png)

![Agent 对话：结构化的分析结论与本轮运行指标](docs/screenshots/03-agent.png)
```

## 每张图是什么

| 文件 | 大小 | 页面与操作 | 图中内容 |
|------|------|------------|----------|
| `01-workbench.png` | 616,310 B（约 602 KiB） | `/?token=…`，左侧选中对话「GitHub 页面请求与脚本清点」，检查器保持「监视」，对话滚到顶部 | 3 个对话、2 个会话（Web / PE）、Agent 对话开头，右侧是页面预览和已捕获请求列表 |
| `02-session.png` | 507,208 B（约 495 KiB） | 同一页面，检查器切到「事件」，展开 `tool.completed`（`web.console`）和 `tool.proposed`（`web.network.list`） | 本次运行的 27 条事件，含 `tool.proposed → tool.started → tool.completed`，展开项显示调用参数与会话 id |
| `03-agent.png` | 659,918 B（约 644 KiB） | 同一页面，检查器回到「监视」，对话滚到最后的分析结论 | 结论正文（请求 / 脚本 / 控制台计数）和底部运行指标 |

三张图都来自同一个正在运行的会话，只是选中了对话的不同滚动位置和检查器的不同标签页。

## 数据从哪里来

- **Web 会话**：`POST /api/sessions`，`{"binary": "https://github.com/wfwwq/headless-re-mcp", "target": "web"}`；随后由产品的 Web 后端（Playwright/CDP）真实打开页面。截图时捕获到 105 条请求、75 个脚本，控制台消息 0 条。
- **Agent 运行**：真实调用 `web.network.list`、`web.scripts`、`web.console` 三个只读工具，图中数字来自这三个工具的实际返回。截图所在机器没有外部模型凭据，因此模型侧由本机一个 OpenAI-compatible stub 端点扮演；界面、工具执行和结果都是产品的真实链路，没有 mock DOM。
- **PE 对话**：左侧「minimal_clr_hint 静态摸排」用 `fixtures/dotnet/minimal_clr_hint.exe` 真实跑了 `detect.scan` 和 `dotnet.inspect`（结果：PE / x64、1 个节、无导入、512 字节 overlay、`clr_directory_hint`、`verified_clr=false`）。Linux 上没有 x64dbg，选中 PE 会话会让监控台尝试打开动态后端并落到 `failed`，所以界面截图展示的是 Web 会话。
- 对话标题、用户提问和会话对象都是截图前通过公开 API 创建的，不涉及数据库手改。

## 复现方式

```bash
cd webui && npm ci && npm run build          # SPA 产物落到 src/headless_re_mcp/web/spa
cd .. && python -m venv .venv && . .venv/bin/activate
pip install -e '.[test,dev,web]' && python -m playwright install chromium
HEADLESS_RE_ARTIFACT_ROOT=$HOME/.capy/work/shots-artifacts \
  python -m headless_re_mcp serve-web --port 8765
```

1. 用启动日志里的 token 链接打开控制台，方向选「全部工具」。
2. 按上面的字段创建 Web 会话和对话；用真实 provider 或本机 OpenAI-compatible 端点跑一次 Agent。
3. 用 Playwright 以 1440×900、`deviceScaleFactor=2`、`color_scheme=dark` 截图；选中对话后分别截「监视」顶部、「事件」（展开指定事件）、「监视」底部。

## 未验证 / 限制

- IDA / x64dbg 的面板没有出现在截图里，因为本机是 Linux，两个后端都不可用；PE 的静态与动态界面未验证。
- Agent 的措辞由本机 stub 模型生成（内容按真实工具返回拼装）。换成真实模型重跑，界面和截图流程不变。
- 图片不含 token：页面截图不包含浏览器地址栏，SPA 也不在界面里显示 token。

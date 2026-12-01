# 安全与供应链审查（2026-11）

- 仓库：`wfwwq/headless-re-mcp`（分支 `main`，被审 commit `c966cffe3cd9165fa72b7b340b768c657bd30ebe`）
- 审查日期：2026-11-30
- 审查分支：`capy/security-audit`
- 范围：Python/npm 依赖漏洞、GitHub Actions 供应链、`SECURITY.md` 承诺与实际的一致性、Web 控制台鉴权（token / CORS / 绑定地址）、Release 依赖包校验
- 性质：只读审查。本次未修改任何生产代码、workflow、`CHANGELOG.md`；仅新增本文件。

## 结论摘要

| 级别 | 条数 | 主题 |
|------|------|------|
| Critical | 1 | Windows 安装包下载源指向**旧账号**，且安装包未签名、校验和与安装包同源发布 |
| High | 5 | 私密漏洞报告渠道失效；发布产物无 CI provenance；Actions 全部浮动 tag；4 个 job 无 `permissions`；release job 的写 token 贯穿 `npm ci`/`choco` |
| Medium | 3 | npm 2×high（仅 dev 依赖，但 CI 门禁今天已红）；Python 无锁无哈希；依赖包走第三方镜像 + 旧账号 |
| Low | 8 | 非 ASCII `Authorization` 得 500；`/assets` 免鉴权；`localhost` 被当回环；`write_allowed` 默认 True；artifact 下载无 `nosniff`；bootstrap session 随机淘汰；启动器打印 token；`.gitignore` 未覆盖 `providers.json` |

**没有发现可远程利用的鉴权绕过或命令注入。** 回环绑定、token 校验、路径包含、错误信封等核心边界在代码与契约测试中都是真实存在的，并且我逐项验证过（见文末「已验证的安全边界」）。

代码层面没有 Critical。唯一的 Critical 是**供应链/文档层面**的：文档把用户导向一个可能不属于本维护者的账号去下载未签名的安装包。

---

## Critical

### C-1 Windows 安装包从旧账号下载，安装包未签名，校验和与安装包同源

**位置**

- `README.md:61-62`（Windows 快速开始）
- `README.md:16`（x64dbg deps Release 链接）
- `src/headless_re_mcp/dependency_release.json:3`、`:10-12`
- `SECURITY.md:20`（详见 H-1）
- `scripts/build_msi.ps1:157-158`（只生成 sha256，不做签名）

**证据**

`README.md:61-62` 让 Windows 用户直接去旧账号取安装包：

```
到 [Releases](https://github.com/kumburovicbranko682-boop/headless-re-mcp/releases/latest) 下载
`headless-re-mcp.msi`（约 33 MB，per-user 安装到 `%LocalAppData%\HeadlessReMcp`，无需管理员）。
```

而本仓库是 `wfwwq/headless-re-mcp`。我用 GitHub API 确认这两者是**两个并存的独立仓库**，不是同一仓库改名后的重定向：

| | repo id | created_at | pushed_at | 默认分支 |
|---|---|---|---|---|
| `kumburovicbranko682-boop/headless-re-mcp` | `1314457166` | 2026-07-28 | 2026-08-29 | `main` |
| `wfwwq/headless-re-mcp` | `1414013873` | 2026-10-11 | 2026-11-30 | `main` |

（GitHub 的 repo id 跨改名保持不变；id 不同即不同仓库。`pushed_at` 是审查当时的读数，`wfwwq` 那个时间戳来自同仓库的并行分支推送，不代表本次审查改动。）

两个仓库的 release 资产内容目前完全一致（说明 2026-10-11 做过迁移，但没有同步改文档）：

```
v0.2.1  headless-re-mcp.msi  size=35033400  digest=sha256:c77f2614ebd17444ad371213080957ada7c823e2daf975223468185e9015bdf9
v0.2.1  headless-re-mcp.msi.sha256  size=87  digest=sha256:a9f268f271ab615c84b736d2f0cab4efdfb41693003337a4e9f76d8b283cd5bd
v0.1.0-deps  headless-re-mcp-deps-win.x64.zip  size=110156652  digest=sha256:b0172b140f...
```
（旧仓库与 `wfwwq` 仓库逐字节相同。）

同时确认：**MSI 没有 Authenticode 签名**。`scripts/build_msi.ps1` 全文没有 `signtool` / `Set-AuthenticodeSignature`，`scripts/verify_msi.ps1` 也不校验签名，唯一产物是 `build_msi.ps1:157-158` 生成的 `.sha256`，与 `.msi` 上传到同一个 release。

**为什么这是 Critical**

MSI 的完整性凭据（`.sha256`）与 MSI 来自**同一个 release、同一个账号**。如果旧账号不归当前维护者所有，它可以把 `headless-re-mcp.msi` 和 `headless-re-mcp.msi.sha256` 一起替换成一个内容恶意但校验和"自洽"的安装包；按 `README.md:61` 操作的用户会装上它，且没有任何独立校验能发现（未签名、无 attestation、无仓库内的哈希钉）。

对比之下，`v0.1.0-deps` 的 zip **不受此影响**：它的哈希钉在 wheel 内的 `dependency_release.json` 里，替换资产只会导致下载失败，不会导致安装恶意内容（见 M-3）。

**建议修法**

1. `README.md:16`、`README.md:61` 全部改成 `wfwwq/headless-re-mcp`，并全仓清理旧账号引用（`CHANGELOG.md:1615-1618` 同样指向旧账号）。
2. 给 MSI 加 Authenticode 签名，在 CI 里用受保护的 secret 取证书；`verify_msi.ps1` 增加签名校验，让"未签名即失败"成为门禁。
3. 把安装包哈希放到可独立校验的渠道（release notes 由 CI 生成、或 `actions/attest-build-provenance` 产出 attestation），不要只放在与产物同源的 `.sha256` 里。
4. 如果旧账号确实是维护者本人的历史账号，也应在 README/SECURITY 明确写"旧账号已迁移，仅 `wfwwq` 为权威源"，并把旧仓库 archive，避免它继续可写。

> 未验证：我无法在无凭据的情况下确认旧账号 `kumburovicbranko682-boop`（user id `295886834`）现在由谁控制。这决定了本条是"文档过期"还是"真实供应链劫持面"——但无论哪种，文档指向非权威源都是必须修的事实。

---

## High

### H-1 私密漏洞报告渠道失效（且指向旧账号）

**位置**：`SECURITY.md:20`

**证据**

```
([私密报告入口](https://github.com/kumburovicbranko682-boop/headless-re-mcp/security/advisories/new))。
```

两个问题叠加：

1. **指向旧账号**（同 C-1）。报告会进入 `kumburovicbranko682-boop/headless-re-mcp` 的 advisory，而不是用户实际安装的 `wfwwq/headless-re-mcp`。
2. **两个仓库都没有开启私密漏洞报告**。GitHub 公开接口 `GET /repos/{owner}/{repo}/private-vulnerability-reporting` 的返回：

```
kumburovicbranko682-boop/headless-re-mcp -> {"enabled":false}
wfwwq/headless-re-mcp                   -> {"enabled":false}
```

即：`SECURITY.md` 说"**不要**用公开 issue 报告安全问题"，却给出了一个打不开的入口。报告的下一步在文档里是空的——研究者要么放弃，要么把 0-day 发到公开 issue，正好是这份文档想避免的结果。对一个"驱动真实调试器、可写文件、可跑目标代码"的工具，这个后果不轻。

**建议修法**

1. 在 `wfwwq/headless-re-mcp` 打开 Settings → Security → Private vulnerability reporting（`enabled` 置 true）。
2. `SECURITY.md:20` 的链接改为当前仓库，并在文中写明"若入口不可用，请邮件 X"作为兜底。
3. 顺手把 `CHANGELOG.md` 的 compare/release 链接一起迁移。

### H-2 发布产物没有 CI provenance：`v0.2.1` 的唯一一次 release run 在 Publish 步骤失败

**位置**：`.github/workflows/release.yml:67-118`

**证据**

- 该 tag 上只有一次 workflow run：`run 38126615345`，`v0.2.1`，`conclusion=failure`。逐 step 结果：

```
 8 Build MSI                 success
 9 Verify MSI round-trip     success
10 upload-artifact@v4        success
11 Publish release           failure      <-- 只有这一步红
```

- 但 release `v0.2.1` 与两个资产**确实存在**，`published_at=2026-10-11T08:58:06Z`；而该 run 的 `created_at=2026-10-11T08:57:03Z`——相隔 63 秒。这个 run 在 63 秒时还停留在 "Set up job"，不可能已经构建出 33 MB 的 MSI 并上传。
- `v0.1.0-deps` 这个 tag 上 **0 次** workflow run，但 release 与资产都在——迁移的 tag 不会触发 `push`，所以它的产物来源同样没有记录。

结论（按证据强弱分三层写）：

1. **确定**：当前对外发布的 MSI 不是由这个仓库的 CI 成功产出的。该 tag 唯一的 run 在 Publish 步骤失败；而 release 在 run 开始后 63 秒就已存在，那个时刻 run 还在 "Set up job"。
2. **高度可能**：新仓库的 release 是 2026-10-11 从旧账号**迁移**过来的（迁移不触发 `push` 事件，所以 `v0.1.0-deps` 上 0 次 run；`v0.2.1` 的那次 run 是 tag push 触发的，Publish 因为 "release 已存在" 而失败——这与 HEAD commit 的信息 "Make CI green again: … stop re-tagging from going red" 完全吻合）。
3. **无法验证**：迁移过来的那个 MSI 最初是谁、在哪台机器上构建的。旧仓库没有留下任何 run，`scripts/release.ps1` 也只构建不发布（`:4` 注释为 "Single guarded release entry point for all distributable artifacts"）。

**后果**：无论走哪条路，消费者都无法从"tag → CI run → 产物"这条链上验证安装包来源，而这个仓库的 CI 从未成功发布过一次。配合 C-1 的未签名，等于没有任何 provenance。

**补充**：HEAD 上的 `release.yml:101-108` 已经加了"release 已存在则 `gh release upload --clobber`"的幂等路径，理论上 re-push 现在能绿。但自 2026-10-11 之后没有任何 `v*` tag push，所以这个修复**从未被真实执行过**（未验证）。

**建议修法**

1. 让 `Publish release` 成为唯一出口，失败即 job 失败（已经是），并禁止任何手工上传；在 release notes 里带本次 run 的 URL。
2. 用 `actions/attest-build-provenance` 为 MSI 生成 attestation，把 `gh attestation verify` 写进 README。
3. 查清 `v0.2.1` / `v0.1.0-deps` 的资产是谁、从哪台机器上传的；补记到 release notes。

> 未验证：失败日志需要仓库读权限（API 返回 401），H-2 的时间线是从 run 与 release 的时间戳推断的，不是日志原文。

### H-3 所有 Actions 都用浮动 major tag，没有一处 SHA 固定

**位置**：12 处 `uses:`，4 个 action，全部是 `@v7` 形式

| 文件:行 | 用法 |
|---|---|
| `ci.yml:31`、`ci.yml:109`、`ci.yml:167`、`release.yml:21`、`windows-integration.yml:21` | `actions/checkout@v7` |
| `ci.yml:33`、`ci.yml:111`、`release.yml:23` | `actions/setup-python@v7` |
| `ci.yml:73`、`release.yml:59` | `actions/upload-artifact@v7` |
| `ci.yml:169`、`release.yml:27` | `actions/setup-node@v7` |

`@v7` 是可变 tag：上游仓库（或其被接管的维护者账号）可以把它指向任意 commit，所有下游在下一次运行时静默执行新代码。`release.yml` 的那个 job 持有 `contents: write`，风险最高。

**建议修法**：改为 commit SHA（v7 当前指向）：

```
actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1
```

并把 `.github/dependabot.yml:22-28` 的 github-actions 分组改成 SHA 升级 PR（Dependabot 会保留注释里的 tag 名，可读性不损失）。

### H-4 4 个 job 没有 `permissions`，继承仓库/组织默认

**位置**

- `.github/workflows/ci.yml:13-14`（`quality`）、`:101-102`（`linux-quality`）、`:160`（`webui`）——整个文件没有 `permissions:` 键
- `.github/workflows/windows-integration.yml:13-15`（`gates`）——没有 `permissions:`
- `.github/workflows/release.yml:15-16`——**有** `permissions: contents: write`（这个是必要的，且范围正确）

**证据/影响**

`ci.yml` 与 `windows-integration.yml` 的 4 个 job 全部使用 `GITHUB_TOKEN` 的仓库默认权限。GitHub 的默认值由仓库/组织设置决定（"read and write" 或 "read repository contents"），我无法读取该设置（`GET /repos/wfwwq/headless-re-mcp/actions/permissions/workflow` → **401**，需 admin）。

具体风险面不是抽象的：`ci.yml:37-40` 的 `pip install -e ".[test,dev,web]"` 会执行依赖树里的构建后端代码，`ci.yml:176-177` 的 `npm ci` 会执行 200+ 个 dev 依赖的 install 脚本。如果仓库默认是读写，这些第三方代码在安装阶段就能拿到写权限的 token。

**建议修法**：两个文件顶部加

```yaml
permissions:
  contents: read
```

`release.yml` 保持 job 级 `contents: write`（已正确）。`windows-integration.yml` 尤其需要——它跑在 self-hosted runner 上（`:15`），那台机器装着 IDA 与调试器。

### H-5 `release.yml` 的写权限 token 被 checkout 持久化，贯穿 `npm ci` 与 `choco install`

**位置**：`.github/workflows/release.yml:15-16`（`contents: write`）、`:21`（checkout）、`:41`（`npm ci`）、`:48`（`choco install wixtoolset`）

**证据**

`actions/checkout` 默认 `persist-credentials: true`，会把 `GITHUB_TOKEN` 写进 runner 的 `.git/config`，供后续所有 step 使用。在这个 job 里，token 是 `contents: write`，而后续 step 包括：

- `release.yml:41` `npm ci`（执行 lockfile 里所有 dev 依赖的 install 脚本）
- `release.yml:48` `choco install wixtoolset --no-progress -y`（安装**未固定版本**的 Chocolatey 包，且其安装脚本以 runner 权限执行）

任何在这两步里执行的代码都能读到写权限 token，并直接对仓库发写操作（推 tag、改 release）。

**建议修法**

1. `release.yml:21` 改 `uses: actions/checkout@<sha>` + `with: persist-credentials: false`。发布步骤已经通过 `release.yml:70` 的 `env: GH_TOKEN: ${{ github.token }}` 显式拿到凭据，不需要 git 凭据。
2. `choco install wixtoolset` 固定版本（`--version=3.14.x`），或改为预装/固定 URL + 哈希校验。
3. `npm ci` 加 `--ignore-scripts`（该项目只做 `vite build`，不需要依赖的 install 脚本）。

---

## Medium

### M-1 `npm audit` 有 2 个 high + 2 个 moderate（全部是 dev 依赖），且 CI 门禁今天已经是红的

**命令**

```
$ cd webui && npm audit
# 或 CI 里的同一句：
$ npm audit --audit-level=high ; echo $?   -> 1
```

**结果**

```
4 vulnerabilities (2 moderate, 2 high)
```

| 包 | 版本 | 级别 | 直接依赖 | 公告 |
|---|---|---|---|---|
| `vite` | 6.4.3（`package.json:24`，`package-lock.json:2746-2749`） | high | 是（dev） | GHSA-698v-4r3x-3vcv、GHSA-r825-w8mm-5pxw、GHSA-587h-7wmj-h5pm（launch-editor，Windows 下任意命令执行）、GHSA-9jrq-w75r-8gcw（Vite custom middleware 跨源脚本执行）、GHSA-rq7h-c2jc-7f22（`server.fs.allow` 绕过） |
| `undici` | 8.11.2（`package-lock.json:2705-2708`） | high | 否（`jsdom:30.0.1` → dev） | GHSA-4w7w-5xrc-9h26（跨源重定向导致缓存投毒/跨用户泄露，CVSS 7.4）、GHSA-2m5v-pch6-74hx（TLS 校验绕过，CVSS 7.4）、GHSA-xjj6-f33q-929c / GHSA-qrxm-fqhp-jwvm（CVSS 7.5）等 8 条 |
| `vitest` / `@vitest/mocker` | 4.1.11（`package.json:25`，lock `2821`） | moderate | 是（dev） | GHSA-qxg6-89mg-rqv8（未认证 mock 注册导致代码注入）、GHSA-xp26-3454-mjgp（Windows 反斜杠穿越绕过 allowlist，CVSS 5.9） |

**实际暴露面**：按 `package-lock.json` 的 `dev` 标记，不带 `dev:true` 的只有 `react@19.1.1`、`react-dom@19.1.1`、`scheduler@0.26.0` 三个，**均无公告**（`npm ls --omit=dev` 因本机未装 `node_modules` 不可用，此处以 lockfile 为准）。上面 4 条全部只在 `npm run dev` / `npm test` / `npm run build` 时可达，不进 SPA 产物。所以这是"开发与构建链风险"，不是"运行时风险"。

**门禁现状（重要）**：`c966cffe3` 的 `webui` job 在 2026-10-11 是 **success**（GitHub check-runs API：`webui completed success`），但今天（2026-11-30）用同一个 lockfile 跑同一条 `npm audit --audit-level=high` **退出码 1**。也就是说这条门禁不是代码状态的函数，而是 advisory 数据库的函数：新公告一发布，历史 commit 就变红。仓库里 `.github/dependabot.yml:36-40` 配了 npm 的 security update（`open-pull-requests-limit: 0` 只关版本更新，不关安全更新），但该仓库**至今 0 个 PR**（`GET /pulls?state=all` 返回空），说明自动修复通道没有实际产出。

**建议修法**

1. `vite` → `6.4.6`、`vitest` → `4.1.12`、`undici` → `8.12.2`（后两个 `npm audit fix` 可直接做；vite 是精确钉版本，需要手改 `package.json:24` 并 `npm install` 重建 lock）。
2. 升完必须 `npm run build` 并把 `src/headless_re_mcp/web/spa` 的新产物一起提交——`ci.yml:195-206` 的 "Committed SPA is not stale" 会强制这一步。
3. 确认仓库级 "Dependabot security updates" 开关已打开（我无法读，见「未验证」）。

### M-2 Python 依赖无锁、无哈希，构建后端浮动

**位置**：`pyproject.toml:2`（`requires = ["hatchling>=1.27"]`）、`pyproject.toml:19-23`（`mcp>=1.26.0,<2`、`pydantic>=2.10`、`platformdirs>=4.3`）、`:26-54`（各 extras 全是下限）

**证据**：仓库内没有任何 `requirements*.txt` / lock 文件 / 哈希清单。`pip install -e ".[test,dev,web]"` 每次解析当前最新版本；`hatchling` 作为构建后端同样不固定。MSI 把解析结果打进包内，但**没有任何记录**说明某个 MSI 对应哪一组版本——`build_msi.ps1` 的 payload 里也没有 `pip freeze` 快照。

**后果**：构建不可复现；上游某个 release 被投毒时（无哈希校验），CI 与用户的安装都会静默接受。这与 `pip-audit` 的"事后发现"是两回事，前者是预防。

**建议修法**

1. 为 release 构建生成带哈希的约束文件（`pip-compile --generate-hashes` 或 `uv pip compile`），CI 用 `pip install --require-hashes`。
2. 固定 `hatchling` 到具体版本 + 哈希。
3. MSI 构建时把 `pip freeze --all` 写进 payload（例如 `deps-frozen.txt`），让每个安装包可追溯。

### M-3 `dependency_release.json` 走第三方镜像，且主 URL 指向旧账号

**位置**：`src/headless_re_mcp/dependency_release.json:3`、`:10-12`

```json
"repository": "kumburovicbranko682-boop/headless-re-mcp",
"download_urls": [
  "https://github.com/kumburovicbranko682-boop/...",
  "https://ghproxy.net/https://github.com/kumburovicbranko682-boop/...",
  "https://gh-proxy.com/https://github.com/kumburovicbranko682-boop/..."
]
```

**先给结论：校验本身是强制的，且不可跳过**（详见文末「已验证的安全边界」第 5 条）。所以第三方镜像**不能**注入恶意内容——内容被 wheel 内的 SHA-256 钉死，镜像换包只会安装失败（`installer.py:175-178` 抛 `SHA-256 mismatch`）。

残留风险：

1. **信任与可用性**：`ghproxy.net` / `gh-proxy.com` 是两个与本项目无关的第三方反代，属于新增的信任面（它们能看到全部下载流量、能选择不回源）。内容完整性由哈希保证，但"这个下载必须经过别人的服务器"本身是不必要的风险。
2. **主源属于旧账号**：与本报告 C-1 同源。旧账号若被弃用/删除，主源 404，只剩两个第三方镜像可用；旧账号若被接管，攻击者可以让主源 404 从而把安装流量驱赶到镜像（仍是 DoS，不是 RCE）。

**建议修法**：`repository` 与三个 URL 全部改成 `wfwwq`；第三方镜像改为显式 opt-in（环境变量开关）而不是默认候选，或直接删掉。顺带把 `upstream.lock.json` 里 `gh.dpik.top` 那条也只留作注释（该 URL 目前没有运行时代码读取，`install_die_portable.ps1` 要求本地已有 zip）。

---

## Low

### L-1 非 ASCII 的 `Authorization` 头把 401 变成 500

**位置**：`src/headless_re_mcp/web/routes/legacy.py:135`、`src/headless_re_mcp/web/routes/agent.py:125`、`src/headless_re_mcp/web/routes/spa.py:25`

```python
if not provided or not secrets.compare_digest(provided, token):
    raise HTTPException(status_code=401, detail="unauthorized")
```

**证据（真实服务器 + 原始 socket，不是 TestClient）**

```
valid token     -> ('HTTP/1.1 200 OK', ...)
wrong token     -> ('HTTP/1.1 401 Unauthorized', '{"detail":"unauthorized"}')
no token        -> ('HTTP/1.1 401 Unauthorized', '{"detail":"unauthorized"}')
latin1 token    -> ('HTTP/1.1 500 Internal Server Error', '{"ok":false,"data":null,"error":{"co...')
```

请求行：`Authorization: Bearer \xe9\xe9\xe9`（curl 之类的客户端可以原样发 Latin-1 字节）。`secrets.compare_digest` 对含非 ASCII 的 `str` 抛 `TypeError: comparing strings with non-ASCII characters is not supported`（已在 venv 里直接调用验证），异常从 handler 冒出，被错误边界转成 500 并写一条 incident（服务器侧只观察到 500 响应，我没有读到 incident 日志里记录的异常类型）。

**影响**：不是鉴权绕过（fail-closed，仍然拒绝），但它是 `SECURITY.md:45` 明确列为在范围内的那类问题——"敌意输入让工具抛出未捕获异常"——而且未持 token 即可触发，每次探测写一条 incident。`?token=%C3%A9` 走 `token_q` 分支同理。

**建议修法**：比较前统一编码成 bytes，或在 `_require_token` 外包一层：

```python
try:
    ok = secrets.compare_digest(provided.encode("utf-8"), token.encode("utf-8"))
except (TypeError, UnicodeError):
    ok = False
```

`legacy.py` / `agent.py` / `spa.py` 三处是同一份逻辑的三份拷贝（见 L-2 的修法），最好一起收敛成一个函数。

### L-2 `/assets/*` 完全免鉴权，而 `SECURITY.md` 声称所有路由都要 token

**位置**：`src/headless_re_mcp/web/routes/legacy.py:261-263`（`app.mount("/assets", StaticFiles(...))`）、`tests/unit/test_web_console.py:1129-1177`（契约测试）

**证据**

```
GET /assets/index-BHTGSNhj.js  -> 200  ct=text/javascript; charset=utf-8  len=269896
GET /assets/index-CW3kRs-t.css -> 200  ct=text/css; charset=utf-8  len=34612
```

`SECURITY.md:74-75` 写"其余全部路由（含 SPA 页面本身）一律要求 token，这条性质由契约测试逐路由强制"。实际上：

- `StaticFiles` 是 `Mount`，不走任何 token 检查；
- 契约测试遍历的是 `app.routes` 里 `isinstance(route, APIRoute)` 的项，`Mount` 被直接跳过（`test_web_console.py:1156-1157`），所以"逐路由强制"对 mount 不成立。

**影响**：泄露的只是已经提交进仓库的 Vite 产物（JS/CSS），不含秘密。但文档的绝对化表述不成立，且这是"新加一个 Mount 就静默绕过门禁"的结构性缺口。

**建议修法**：二选一——(a) 在文档里把 `/assets/*` 列为第四个刻意免 token 的例外，并让契约测试显式断言这一点；(b) 把 `Mount` 也纳入遍历，对静态资源要求 token（SPA 本来就要先带 token 打开 `/`，加 token 不破坏体验）。

### L-3 回环判定把 `"localhost"` 当成本机

**位置**：`src/headless_re_mcp/web/routes/legacy.py:104`

```python
if host in {"testclient", "localhost"}:
    return
```

真实 socket 的 `request.client.host` 永远是 IP 字面量，不会是 `"localhost"`；这个字符串只可能来自测试客户端或某个改写 ASGI scope 的代理。`"testclient"` 是 TestClient 需要的，`"localhost"` 没有任何调用方需要，却把"回环"的定义从"IP 属于 127.0.0.0/8 或 ::1"放宽成"名字叫 localhost"。

**建议修法**：删掉 `"localhost"`；若要在测试里放宽，用独立的设置项而不是字符串集合。

### L-4 `CommandCatalog.write_allowed` 默认 `True`（fail-open）

**位置**：`src/headless_re_mcp/tools/catalog.py:416`（`self.write_allowed = True`）

三个入口都会覆盖它：`mcp/server.py:26`、`tools/assembly.py:76`、`web/app.py:45`，都按 `local_full_access` 赋值。所以当前没有可利用路径。但默认值是"允许写"，意味着任何将来新增的、忘记调用这三个入口的 transport 会**默认全开**；而 `local_full_access: false` 的语义是"只读部署"，最安全的默认应该反过来。

**建议修法**：`self.write_allowed = False`，把 `True` 变成显式赋值。

### L-5 artifact 下载不设 `Content-Type`/`Content-Disposition`/`nosniff`（潜伏的存储型 XSS）

**位置**：`src/headless_re_mcp/web/routes/legacy.py:1007-1030`，关键行 `:1030` `return FileResponse(resolved)`

**证据**：同一文件里 `/web/preview` 是谨慎的（`:682-687` 显式 `media_type="image/png"`、`Content-Disposition`、`X-Content-Type-Options: nosniff`），但 `artifact_file` 只传路径。Starlette 会按扩展名猜类型：

```python
FileResponse(Path("evil.html")).headers
-> {'content-type': 'text/html; charset=utf-8', 'accept-ranges': 'bytes'}
```

若某个 artifact 的扩展名是 `.html`/`.svg`/`.xml`，它会以 `text/html` **内联渲染在控制台同源**下。而 `legacy.py:159-176` 的 `promote_bootstrap_cookie` 会把 HttpOnly 的 `headless_re_bootstrap` 提升成 `Authorization: Bearer <token>`，于是同源脚本就能调用全部 `/api`（含 `/api/write/{action}`）。

**当前不可利用**：我逐个查了会写 artifact 行的生产者，文件名都是服务端生成的固定后缀——`body-*.bin`（`backends/web/client.py:652,665`）、`script-*.js`（`:739`）、`screenshot-*.png`（`service_web.py:210`）、`capture-*.har`（`:224`）、`report-*.md`（`service_ext.py:1047`）、`preview.png`（`service_web.py:69`）。唯一会接受 `.html` 的是 `_safe_pull_suffix`（`core/service_device.py:36-47`，`.html` 合法），但 device pull 不写 artifact 行（`service_device.py:213-227` 只落文件），所以 `/api/artifacts/{id}/file` 取不到它。

**建议修法**：`artifact_file` 也按 `web_preview` 的写法处理——`media_type="application/octet-stream"` + `Content-Disposition: attachment` + `nosniff`。这是零成本的防御，能永久堵住"将来某个 artifact 类型带 HTML 后缀"的升级路径。

### L-6 bootstrap session 用 `set.pop()` 淘汰，踢掉的是随机一个

**位置**：`src/headless_re_mcp/web/routes/legacy.py:247-250`

```python
sessions: set[str] = app.state.bootstrap_sessions
if len(sessions) >= 32:
    sessions.pop()
sessions.add(bootstrap_session)
```

`set.pop()` 移除任意元素。超过 32 个并发会话时，被踢掉的很可能是另一个活跃用户，表现为莫名其妙的 401。不是安全问题（上限逻辑本身是对的），但会让"随机掉登录"这件事难以排查。

**建议修法**：换成 `collections.OrderedDict` / `deque`，明确淘汰最旧的一个。

### L-7 启动器把带 token 的完整 URL 打到 stdout

**位置**：`start_web.py:193`（`query = f"token={token}"`）、`:196`（拼 URL）、`:199`（`_log(f"完整 URL：{url}")`）；`:158-172` 的"复用已有实例"分支同样打印

**证据**：`src/headless_re_mcp/web/app.py:173` 刻意做了遮蔽——`print(f"监控台已启动：http://{bind_host}:{bind_port}/?token=…")`——而 `start_web.py:199` 打印明文 token。两者行为不一致。

**影响**：token 会进入终端回滚缓冲、`python start_web.py > launch.log` 这类重定向、以及录屏/共享屏幕。这与 `SECURITY.md:45` 的"token 不出现在日志"直接冲突。需要说明的是 `README.md:70` 明确写了"首次启动会自检环境并打印带 token 的本地地址"，所以这是**有意的可用性选择**，不是实现疏漏——但文档之间互相矛盾，且默认行为选了对安全不利的那一侧。

**建议修法**：默认只打印 `Token 文件：<path>`（`start_web.py:200` 已经有这一行），把明文 URL 放到 `--print-token` 后面；或者在 `SECURITY.md` 里写明这是有意的例外。

### L-8 `.gitignore` 不覆盖仓库内的 `config.json` / `providers.json`

**位置**：`.gitignore:1-60`（无相关条目）；对比 `build_msi.ps1:137-141` 的 payload 黑名单里恰恰包含这两个文件名

**证据**：`web/auth.py:21` 与 `agent.py:80-85` 把 token 与 provider 凭据放在平台用户目录（`default_config_path().parent`），默认在仓库之外——这点是对的。但 `Settings.load(config_path=...)` 与 `--config` 允许把它们放进仓库目录，而 `.gitignore` 没有兜底条目，`providers.json` 里是 provider API key。

**建议修法**：`.gitignore` 增加 `config.json`、`providers.json`、`web_token.json`（`*.json` 太宽，逐条列即可）。

---

## 附 A：依赖扫描原始结果

### A-1 `pip-audit`（venv 已装 `.[test,dev,web]`，76 个发行版）

```
$ . .venv/bin/activate
$ python -m pip_audit --skip-editable --progress-spinner=off
No known vulnerabilities found
Name            Skip Reason
--------------- -------------------------------
headless-re-mcp distribution marked as editable
```

为了确认不是"没联网所以查不到"，我用同一份 pip-audit 对 `requests==2.19.0` 做了阳性对照，正常报出 PYSEC-2019-132 等 20+ 条：

```
$ printf 'requests==2.19.0\n' > /tmp/sanity-req.txt
$ python -m pip_audit -r /tmp/sanity-req.txt
urllib3  1.23  PYSEC-2026-1995  1.26.19,2.2.2
... (20+ 行)
```

**处置建议**：无需动作。CI 里 `ci.yml:54-55` 的同一命令是硬门禁，保持。

### A-2 `npm audit`

见 M-1 的表格。补充：`npm audit --json` 的 metadata 为 `{"moderate":2,"high":2,"critical":0,"total":4}`，其中 `prod: 4 / dev: 201` 个依赖。

---

## 附 B：已验证的安全边界（本次确认"确实存在"的部分）

审查要求"确认 loopback-only 和 token 校验在代码里真的存在"，逐条给出位置与验证方式：

1. **只绑回环**：`web/app.py:113-122` 用 `ipaddress.ip_address(bind_host)` 解析，`if not addr.is_loopback: print(...); return 2`——非回环直接拒绝启动，不是"警告后继续"。`start_web.py:150` 拿到的 host 也要过这一关。现有测试 `tests/unit/test_web_console.py:981`（`test_run_web_rejects_non_loopback`）覆盖。
2. **非回环来源一律 403**：`web/routes/legacy.py:101-111`（`_require_loopback`）+ `:145-157` 的 `loopback_guard` 中间件，唯一豁免是 `/healthz`（`:147`），与 `SECURITY.md:70-71` 一致。`/readyz` 与 `/metrics` 虽免 token，但**仍受 loopback 保护**（中间件只放行 `/healthz`）。测试 `:267`、`:288` 覆盖。
3. **逐路由 token 校验**：契约测试 `test_every_route_refuses_an_unauthenticated_request_except_the_probe_trio`（`:1129`）会遍历所有 `APIRoute`，无 token 必须 401，并断言 `checked >= 80`。实跑：

   ```
   $ python -m pytest tests/unit/test_web_console.py -q -rs --timeout=120 \
       -k "token or loopback or route or bootstrap or healthz"
   27 passed, 27 deselected in 4.73s
   ```

   我另外手工用 `TestClient` 复核：`/api/meta` 无 token → 401，错 token → 401，对的 → 200；`/`、`/some/deep/link` 无 token → 401。
4. **token 文件本身是硬的**：`web/auth.py:24-42` 拒绝 symlink、读上限 16 KB、`chmod 0600`；`:52-62` 用 `O_EXCL` 临时文件 + `os.replace` 原子落盘；`:84` 创建时即 `0o600`；token 由 `secrets.token_urlsafe(32)` 生成（`:72`）。`web/auth.py:65-102` 对并发创建做了"输者读赢者"的处理。
5. **依赖包校验强制且不可跳过**（对应任务第 6 项）：
   - `installer.py:75-87` 在**读 manifest 时**就要求 `size` 是正整数、`sha256` 必须是 64 位 hex，缺一个字段就 `InstallError`——不存在"没有哈希所以跳过校验"的分支。
   - `installer.py:112-147` 下载时按 `expected_size` 边下边卡：超过即中止（`:139-140`），不足即报错（`:145-146`），`Content-Length` 不一致也报错（`:128-132`）。
   - `installer.py:174-178` 下载完成后算 SHA-256，`!=` 就抛错，且 `.part` 文件被删、不会 `os.replace`。
   - `installer.py:227-230` 解压前**再算一遍** SHA-256——即使调用方直接调 `extract_dependency_release` 也绕不过。
   - `setup.py:85-91` → `run_one_click_setup(download_release=not args.skip_release)`；`--skip-release` 只是不下载，`installer.py:368-376` 里"下载→解压→配置"是连体调用，没有"跳过校验直接用本地包"的路径。
   - `installer.py:196-216` 的 `_safe_extract` 挡住 zip-slip（`:209-215`）、符号链接（`:206-208`）、文件数炸弹（`:200-201`）与解压膨胀（`:202-204`）。
6. **没有 CORS**：全仓 `grep -rn "CORS\|Access-Control\|allow_origins"` 无命中。没有任何 `Access-Control-Allow-Origin`，浏览器跨源读响应默认被拦——这比"配了 `allow_origins=["*"]`"要好，属于正面发现。
7. **请求体上限**：`web/body_limit.py:8` 8 MiB，在 ASGI 层拦截，先于 FastAPI 解析。
8. **写操作需要三样**：`web/routes/legacy.py:1048-1074` 要求 token + `confirm: true` + action 在 `write_methods` 白名单内，`web/commands.py:41-46` 再查 `write_allowed`，`local_full_access: false` 时返回 403 的 `write_disabled` 信封而不是 500（`:1066-1071`）。
9. **bootstrap cookie 是 HttpOnly + SameSite=strict**：`legacy.py:251-258`；伪造 cookie 不通过（测试 `:238`）。
10. **workflow 里没有高危触发器**：`grep -rn "pull_request_target\|workflow_run"` 在 `.github/` 无命中。`ci.yml` 用的是 `pull_request`（fork PR 拿到只读 token），`windows-integration.yml` 是 `workflow_dispatch` 且跑在 self-hosted——这两者没有组合成经典的 pwn-request。
11. **workflow 里没有 secrets 泄露面**：无 `set -x`、无 `echo $TOKEN`、无把 `github.event.*` 插值进 `run:` 的地方（`${{ }}` 只用于 `matrix.python-version`、`github.workflow`、`github.token`）。`GH_TOKEN` 只在一个 step 的 `env:` 里出现（`release.yml:70`）。
12. **工作树里没有提交过密钥**：`grep -E "ghp_/github_pat_/sk-/AKIA/PRIVATE KEY"` 只命中 `tests/unit/test_agent_orchestrator.py:784` 的 `[redacted]` 测试夹具。

---

## 附 C：未验证事项（明确列出，不做推断）

1. **仓库/组织级默认 workflow 权限**：`GET /repos/wfwwq/headless-re-mcp/actions/permissions/workflow` → 401（需 admin）。H-4 的实际影响取决于这个值；工作流本身没写 `permissions` 是确定事实。
2. **`main` 分支保护 / rulesets / tag 保护**：`GET /branches/main/protection` → 401。无法确认"能否直接推 tag 触发 release"是否受审。`release.yml:8-9` 的 `push: tags: ["v*"]` 意味着任何有写权限的人推一个 `v*` tag 就能发布。
3. **旧账号 `kumburovicbranko682-boop` 现在由谁控制**：无法在无凭据下验证。这决定 C-1 是"文档过期"还是"真实劫持面"。
4. **`release` run 失败的具体报错**：`actions/runs/38126615345/jobs` 的日志需要读权限（401）。H-2 的时间线来自 run/release 的时间戳，不是日志原文。
5. **仓库级 Dependabot 开关**：`vulnerability-alerts`、`automated-security-fixes` 两个端点均 401。只能观察到"配置存在、PR 数为 0"。
6. **Windows 专属行为**：Authenticode 缺失、MSI 构建、PowerShell 语义（`Write-Error` + `$ErrorActionPreference=Stop` 是否真的中止 `install_die_portable.ps1` / `install_scyllahide.ps1`）都是**静态阅读**结论，本机是 Linux，没有实际执行。`release.yml` 全程未跑。
7. **pip-audit 的覆盖范围**：审计的是本机 Linux 解析出的 76 个发行版。`ida`（`idapro`）、`native`（`PySide6`）、`android`（`frida`、`androguard`、`adbutils`）等 extras 未安装，其依赖树未被审计；Windows 下解析结果也可能不同。
8. **npm audit 的时间敏感性**：今天（2026-11-30）的结果反映当日 advisory 库；HEAD 上 2026-10-11 的 CI 是绿的。两者不是同一时点，不能据此说"CI 一直是红的"。
9. **`/metrics` 是否含敏感标签**：我只确认了它不含 console token（契约测试断言），没有逐项检查所有 label 是否会带 session id 之类的内容。

---

## 附 D：建议的修复优先级

| 顺序 | 动作 | 对应 |
|---|---|---|
| 1 | 打开私密漏洞报告 + 全仓把旧账号换成 `wfwwq` | C-1、H-1 |
| 2 | 给 MSI 加 Authenticode，并把哈希放到可独立校验的渠道 | C-1 |
| 3 | `permissions: contents: read`（ci.yml、windows-integration.yml）+ `persist-credentials: false` | H-4、H-5 |
| 4 | 12 处 `uses:` 改成 commit SHA | H-3 |
| 5 | 让 release 只从 CI 出（含历史/迁移 release 的处理），加 attestation | H-2 |
| 6 | `vite`/`vitest`/`undici` 升级 + 重建 SPA | M-1 |
| 7 | Python 侧加带哈希的约束文件 | M-2 |
| 8 | 三处 token 比较收敛成一个函数，非 ASCII 返回 401 | L-1 |
| 9 | `artifact_file` 补 `nosniff`/`attachment`；`write_allowed` 默认 False；`/assets` 的例外写进文档 | L-4、L-5、L-2 |

前 5 项都与"别人能替换你发布的东西"有关，建议一起做；第 6 项是当前唯一已经让 CI 变红的项。

---

## 附 E：Low 八项的修复状态（2026-12）

本次只做"代码层面"能改的部分（附 D 的第 8、9 项及其相邻项）。C-1、H-1…H-5、M-1…M-3
以及附 D 第 1–7 项都是仓库设置/发布链/依赖锁的事，位于 Actions、PyPI 与 MSI 签名侧，
不在这一批内。

> 说明：下面引用的行号是**审查当时**的布局。审查之后 `web/routes/legacy.py` 已按域拆成
> `console.py`、`artifacts.py`、`guards.py`、`spa.py`、`agent.py` 等模块，同一份逻辑的
> 多份拷贝也随之消失——L-1 的"三处拷贝"在修复前只剩 `spa.py` 与 `agent.py` 两处。

| 项 | 结论 | 落地 | 钉住它的测试 |
|---|---|---|---|
| L-1 非 ASCII token 变 500 | 已修 | 新增 `web/routes/guards.py::token_matches`（UTF-8 bytes 比较，`UnicodeError`/`TypeError` 一律拒绝），`require_token` 与 `bootstrap_cookie_ok` 统一走它，`spa.py`/`agent.py` 的本地拷贝删除；全仓只剩一处 `compare_digest` | `test_web_token_guards.py`（6 例：非 ASCII bearer、非 ASCII query、非 ASCII cookie、非 ASCII 配置 token 仍能匹配）；`test_web_console.py::test_a_non_ascii_token_is_rejected_with_401_not_500` 用 Latin-1 原始字节走真实 ASGI 栈 |
| L-2 `/assets/*` 免鉴权与文档矛盾 | 已修（选 (a)+结构性门禁） | `SECURITY.md` 把 `/assets/*` 写成第四个、也是唯一的静态例外，并说明它只吐构建产物、无目录索引、不越界；契约测试新增 Mount 断言：`app.routes` 里的 `Mount` 必须恰好是 `/assets` 且为 `StaticFiles`，新加挂载点会直接红 | `test_the_assets_mount_is_the_only_route_that_needs_no_token`、`test_every_route_refuses_an_unauthenticated_request_except_the_probe_trio` |
| L-3 `"localhost"` 当回环 | 已修 | `require_loopback` 只认 `testclient`（测试客户端专用）与真正的回环 IP 字面量；`"localhost"` 与任何非 IP 字符串都是 `403 loopback_only` | `test_web_token_guards.py` 参数化：`127.0.0.1`/`::1`/`testclient` 通过，`localhost`/`LOCALHOST`/`10.0.0.5`/`::ffff:10.0.0.5`/空串/无 client 全部 403 |
| L-4 `write_allowed` fail-open | 已修 | `CommandCatalog.__init__` 默认 `False`；`mcp/server.py`、`tools/assembly.py`、`web/app.py` 三处入口本来就显式赋值，现在"忘记赋值"等于只读而不是全开 | `test_tools_catalog_guards.py::test_a_catalog_nobody_configured_refuses_writes`；原有 `test_invoke_runs_a_bound_write_then_refuses_when_read_only` 改为显式打开 |
| L-5 artifact 下载可内联渲染 | 已修 | `artifact_file` 一律 `application/octet-stream` + `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`，不看扩展名 | `test_artifact_download_serves_only_real_files_under_the_root` 断言三个响应头 |
| L-6 bootstrap session 随机淘汰 | 已修 | `app.state.bootstrap_sessions` 改为 `deque(maxlen=32)`，`console.py` 只 append，最旧的自动出队 | `test_bootstrap_sessions_stay_bounded_and_evict_the_oldest`（连开 41 次，长度恒 32、第一个被淘汰、最新一个仍是当前 cookie） |
| L-7 启动器打印带 token 的 URL | 保留行为，消解文档矛盾 | `README` 与 `SECURITY.md` 现在都写明这是**有意例外**（首次打开控制台只能靠它），并在 URL 下面加一行警告：该地址等同口令，勿粘贴/录屏；token 文件是 0600 | `test_web_launch.py`、`test_web_launch_parsing.py`（启动器输出契约） |
| L-8 `.gitignore` 不覆盖本地凭据 | 已修 | `.gitignore` 增加 `config.json`、`providers.json`、`web_token.json`（逐条列，不用 `*.json`） | 仓库卫生测试 `test_repository_hygiene.py` |

剩余待办（都需要仓库设置或发布凭据，不是代码改动）：私密漏洞报告渠道与旧账号清理
（C-1/H-1）、MSI Authenticode（C-1）、Actions SHA 固定与最小权限（H-3/H-4/H-5）、
release 走 CI provenance（H-2）、前端依赖升级与重建 SPA（M-1）、Python 带哈希约束（M-2）、
第三方镜像换源（M-3）。

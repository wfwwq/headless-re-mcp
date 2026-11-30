# 发布到 PyPI

PyPI 上目前没有 `headless-re-mcp`（`https://pypi.org/pypi/headless-re-mcp/json` 返回 404），
Linux 用户只能 clone 源码。本页记录两件事：**需要人工做一次**的 trusted publisher 配置，
以及配好之后的发布流程。

发布走 `.github/workflows/publish.yml`，认证用 PyPI trusted publishing（OIDC）。
仓库里**没有也不需要** PyPI API token secret。

## 工作流做什么

| 项 | 值 |
|----|----|
| 触发 | `push` tag `v*`；`workflow_dispatch` |
| runner | `ubuntu-latest` |
| 环境 | `pypi`（PyPI trusted publisher 绑定的是这个名字） |
| 权限 | `contents: read`、`id-token: write`（后者是 OIDC 换短期凭据用的） |
| 步骤 | checkout → setup-python 3.12 → `pip install build twine` → `python -m build` → `twine check --strict dist/*` → `pypa/gh-action-pypi-publish@release/v1` |

`workflow_dispatch` 只构建和校验，不上传：发布那一步带 `if: startsWith(github.ref, 'refs/tags/v')`，
所以手动跑一次是安全的预检，不会消耗版本号。

## 一次性人工步骤（不做的话第一次 tag 会卡在上传步骤）

项目还不存在，用 PyPI 的 *pending publisher* 预先授权，首次上传成功后它会自动转成正式 publisher。

1. 打开 <https://pypi.org/manage/account/publishing/>，在 "Add a new pending publisher" 里填：

   | 字段 | 值 |
   |------|-----|
   | PyPI Project Name | `headless-re-mcp` |
   | Owner | `wfwwq` |
   | Repository name | `headless-re-mcp` |
   | Workflow name | `publish.yml` |
   | Environment name | `pypi` |

   四个值都要逐字符匹配：Workflow name 是工作流文件名（含 `.yml`），Environment name 必须与
   workflow 里的 `environment: pypi` 一致。任何一个不匹配，上传会以 `invalid-publisher` 失败。

2. （可选，建议）GitHub 仓库 Settings → Environments 新建名为 `pypi` 的环境。环境不存在时首次
   运行会自动创建，所以这一步不是必须的；但**审批规则只能提前设**，想要"点一下才发"就得先建环境
   并加 required reviewers。

## 首次发布前必须抬版本

`pyproject.toml` 的 `[project] version` 现在是 `0.2.1`，而 PyPI 的版本号**不可重用**：同一个版本
上传过就永久占用，删掉也不回收。所以第一次发布前必须先把它改成 `0.2.2` 或更高。

版本号只有 `pyproject.toml` 一处参与打包；README 顶部那句 `（v0.2.1）` 是文档描述，不影响 wheel 元数据。
tag 也要与版本一致（`v0.2.2`）——工作流不校验这一点，靠人肉纪律。

## 发布

```bash
git tag v0.2.2
git push origin v0.2.2
```

工作流先跑 `python -m build` 和 `twine check --strict`，都通过才上传 sdist + wheel。

失败了怎么重试：在 Actions 里对那次 tag run 点 **Re-run failed jobs**。不要删 tag 重推——重推会
触发一次全新 run，而 PyPI 会以 `File already exists` 拒绝已经上传过的版本。

## 验证发布结果

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/headless-re-mcp/json   # 期望 200
python -m venv /tmp/pypi-check
/tmp/pypi-check/bin/pip install headless-re-mcp
/tmp/pypi-check/bin/python -m headless_re_mcp doctor --json                            # 期望 exit 0、ready: true
```

wheel 里必须带前端静态资源，否则 web 控制台在安装版里是 404：

```bash
unzip -l dist/headless_re_mcp-*.whl | grep 'web/spa'
```

## 本地预检（不发布）

```bash
python -m build
python -m twine check --strict dist/*
```

## 不在本流程内的部分

- Windows MSI 仍由 `release.yml` 发到 GitHub Releases，PyPI 只放 sdist 和 wheel。
- 上传的 wheel 是 `py3-none-any`：不含 x64dbg / Win32 UI 等 Windows 专属能力，Linux 上这些能力
  按 `unsupported_on_platform` 报告，`doctor` 不会因此判失败。
- TestPyPI 演练没有配置。要演练就得在 test.pypi.org 另配一个 pending publisher，并给工作流加一个
  `repository-url` 参数；目前没做，需要时再补。

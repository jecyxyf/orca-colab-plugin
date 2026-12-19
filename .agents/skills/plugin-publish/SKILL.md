---
name: plugin-publish
description: 准备或发布 orca-colab-plugin。核对版本、双语 README、截图和 Orca 安装包。仅在用户明确要求发布时创建 GitHub Release 并核验插件目录。
---

# orca-colab-plugin 版本发布

按项目 AGENTS.md 确认写入范围。区分检查、改版、提交、推送、合并和发布，只执行获准的步骤。

## 每次先核对版本

- 先运行 `git branch --show-current`。版本分支 `X.Y.Z` 或 `vX.Y.Z` 决定目标版本。其他分支按已确认的目标版本核对。目标不明或冲突时停止。未经明确要求，不建分支、不切分支。
- 核对 `orca-plugin.json`、`package.json` 的 `version` 和 `src/panel.html` 的 `.version-chip`。改版时同步为 `X.Y.Z`、`X.Y.Z`、`vX.Y.Z`。
- 运行 `orca plugin list --environment local --json` 查本机版本、来源和状态。已安装时，获准后按来源同步。当前目录安装用 `orca plugin update <plugin-key>`，开发目录用 `orca plugin dev reload <dir>`，均指定 `--environment local`。再查列表并用 `orca plugin shot <plugin-key> --panel colab --environment local` 查看真实面板版本。
- 发布前复核以上版本和精简包内三处版本。任一不符或无法核实，停止发布。未安装则注明。
- 若改动影响 Colab 技能打包内容，按 `skills/colab-skill/src/cli.mjs` 文件头的 esbuild 命令重建 `scripts/colab.mjs`。
- 在完整源码目录运行 `orca plugin test .` 和 `orca plugin validate . --json`。按提交号复用已通过的 CI，等待必需检查，失败则停止发布。无工作流时如实说明。

## 中英文 README 与目录

- 按实际变化同步 `README.md` 和 `README.zh-CN.md`，保留项目描述、界面预览、功能描述、支持的 Harness、原理描述、安装指南、版本更新七章。核对清单简介、主页和配图。
- 用真实面板和示例数据更新 `assets/readme/{en,zh-CN}/` 对应截图，隐藏真实账号、容器和凭据。PNG 原图 1080×1776，Sharp 压缩级别 9。WebP 缩略图 540×888，质量 92，effort 5。检查两种语言、宽窄屏、缩略图及原图链接。
- 参照 TPS 更新 `assets/<version>/` 商店封面 800×500 和三张截图 1280×800。JPG 质量 82，4:4:4，mozjpeg。同步清单引用，核对双语 README 的[目录链接](https://api.onorca.dev/plugins/jecyxyf/orca-colab-plugin)，未收录时勿宣称已上架。

## 精简发布包

保留完整的 `main`。在独立工作目录从已验证的远端 `main` 生成 `release` 提交。后续版本保留上次 `release` 和本次 `main` 两个父提交，只快进推送。

从空目录按以下白名单逐项取文件。运行依赖变动时先核查并更新清单，不整目录复制。

| 目录 | 运行必需文件与许可 |
|---|---|
| 根目录 | `orca-plugin.json`、`package.json`、`LICENSE` |
| `assets/` | `icon.png`、`panel-logo.png` |
| `src/` | `{worker,auto-apply,colab-oauth,colab-runtime,colab-session,loopback,schedule-storage,script-picker}.ts`、`{locales,terminal-client}.mjs`、`panel.html`、`tps-logo.png` |
| `src/locales/` | 只取 `src/locales.mjs` 中语言表对应的 `<语言>.json` 和 `flags/<国家>.png` |
| `skills/colab-skill/` | `deploy.mjs`、`SKILL.md`、`scripts/colab.mjs`、`src/workdir.ts` |
| `assets/<version>/` | 仅清单引用的封面及截图，不含旧版配图 |

- 缺项、多项或含原生模块、可执行二进制、压缩包、测试、类型声明、构建源码时停止。解压后检查后台、终端、语言、文件选择器及技能部署。测试文件仅放在临时副本中。
- 用 `git ls-tree -r -l release` 核对清单、文件数、总字节和最大文件。排除 `references/` 子模块、符号链接、开发技能和 README 截图。`export-ignore` 不改变 Git 文件树。
- 逐项比较保留文件与已测提交的内容和权限。在精简提交目录运行 `orca plugin validate . --json` 和 `orca plugin release-entry . --json`，核对版本、提交和哈希。将结果及更新说明写入 `main` 的 `orca-catalog.json`，来源指向 `release`，保留旧版。运行 `orca plugin validate orca-catalog.json`，通过后提交并推送目录。目录不进入发布包。

## 正式发布与核对

1. 核对远端提交、标签和已有发布。用 GitHub Releases API 或 `gh release create` 创建正式版，指定精简提交完整 SHA，由 GitHub 创建 `vX.Y.Z` 标签。不要移动或重建已有版本。
2. 核对 Release 标签 `vX.Y.Z` 和提交，下载并解压 Source code (zip)，比对文件清单及包内三处版本。与目标不符或未核实，不能报完成。列出新旧正式版链接、实测字节数、KiB、差值和变化率。首发或下载失败时说明缺项，不估算。
3. 分别报告 GitHub 和 [Orca 社区目录](https://github.com/stablyai/orca-community-plugins) 的版本与收录状态，未收录时核对仓库主题 `orca-plugin` 和目录的 `status.json`。

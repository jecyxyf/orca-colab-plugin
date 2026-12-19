| 功能 | 官方 CLI | 我们插件 | 说明 |
| --- | :---: | :---: | --- |
| 登录 / 退出（OAuth） | ✅ | ✅ | 插件另支持自填 OAuth 凭证与连通性检测 |
| `gcloud` ADC 登录 | ✅ | ❌ | 对应 `--auth=adc` |
| 查算力余额 | ✅ | ✅ | 插件每 30 秒自动刷新 |
| 开容器（CPU/GPU/TPU/高内存） | ✅ | ✅ | 规格不符时仅自动释放本次明确新建且未被使用的容器 |
| 列容器 / 看状态 | ✅ | ✅ | 插件每 3 秒看内存/硬盘/显存并支持改名 |
| 释放容器 | ✅ | ✅ | — |
| 重启内核 | ✅ | ✅ | 重启 Python，保留 `/content` 文件与已安装包 |
| 重置容器（释放+重建） | ❌ | 🟡 | 仅保留后端接口，界面已移除 |
| 挂载 Google Drive | ✅ | ✅ | 按需打开浏览器授权，切回后继续挂载。面板可见时每 3 秒检查挂载状态 |
| 交互式远程终端 | ✅ | ✅ | 通过 Orca 打开或复用终端，按凭据有效期自动续期 |
| 网页打开容器链接 | ✅ | ✅ | 点击「打开网页」用系统默认浏览器打开 |
| 远程跑代码 / `.py`（`exec`） | ✅ | ✅ | 面板可立即或定时在已有容器运行本地、远程脚本。技能提供 `python` 和 `run` |
| 远程跑 `.ipynb` 笔记本 | ✅ | ❌ | CLI 可输出 `*_output.ipynb` |
| 自动保存远程图表（PNG/JPEG） | ✅ | ❌ | — |
| 一键“开机→跑完→自动关机”（`run`） | ✅ | ❌ | 跑完无论成败自动释放 |
| 单条远程 shell 命令 | ✅ | ✅ | 技能的 `exec` 通过 Jupyter 运行 Bash，返回输出和退出码，无需 SSH |
| 文件管理（`ls/upload/download/rm/edit`） | ✅ | ✅ | 页签目录树（浏览/上传/下载/新建/重命名/删除/文本编辑/图片预览，统一 30 MB，带加载进度条与取消） |
| 装 Python 包（`install`） | ✅ | ❌ | 支持 `pip` / `requirements.txt` |
| 容器内 GCP 授权（`auth`） | ✅ | ❌ | 用于 BigQuery / GCS（需人工交互） |
| 交互式 Python（`repl`） | ✅ | ❌ | — |
| 操作历史与导出（`log`） | ✅ | ❌ | 可导出 `.ipynb` / `.md` / `.txt` |
| 给 AI 用的技能（`skill`） | ✅ | ✅ | 插件初始化时安装 [colab-skill](../skills/colab-skill/SKILL.md)，点击「复制Harness链接容器提示词」会再次检查安装 |
| 调试小命令（`whoami/pay/version/update`） | ✅ | ❌ | — |
| 中英文侧边栏界面 | ❌ | ✅ | — |
| 定时循环启动 / 定时释放 | ❌ | ✅ | 两路并行申请，重试间隔最短 10 秒。停止时会中断两路请求 |
| 自动校准机型费率与硬件配置 | ❌ | ✅ | — |
| 零 Python 依赖 | ❌ | ✅ | 纯 Node/HTML，开箱即用 |

*(图例：✅ 已有 ｜ 🟡 已有底层但未暴露到界面/命令 ｜ ❌ 没有)*

技能安装到 `~/.orca/orca-colab-plugin/colab-skill/`，只部署 `SKILL.md` 和 `scripts/colab.mjs`。复制失败时可从卡片内的文本框手动复制。提示词不包含授权凭据。

在容器卡片的「Harness工作目录」中填写远程路径，例如 `/content/drive/MyDrive/我的项目`。留空时默认 `/content`。每个容器分别记录当前输入，面板刷新列表时保留。复制的提示词包含 `CWD` 变量。运行 `node ~/.orca/orca-colab-plugin/colab-skill/scripts/colab.mjs "$ID" --cwd "$CWD" status` 可以检查目录是否可访问。后续命令也要带同样的 `--cwd`。目录不存在时停止，不自动创建或切换目录。

插件与技能分别登录和退出。插件通过 Orca 的凭据存储保存授权。技能独立使用系统密钥库，Linux 下需要 `secret-tool`。技能首次使用或授权失效时，运行 `node ~/.orca/orca-colab-plugin/colab-skill/scripts/colab.mjs login`，选择容器所属的 Google 账号。技能可在 Orca 关闭后独立使用。技能的 `logout` 只退出技能，插件内的退出只影响插件。

本地脚本会先上传一份独立副本。取消定时或确认进程退出后，插件会尝试清理内容未变的副本。远程脚本直接在原路径运行。原目标离线时需要重新选择容器。执行结果未知或同一容器仍有其他任务时，插件会跳过脚本结束后的自动释放。

修改技能源文件或共享的 OAuth、运行时模块后，按 [构建入口](../skills/colab-skill/src/cli.mjs) 开头的 esbuild 命令重新打包，再运行 `orca plugin test .`。下次初始化或复制提示词时会检查更新，保留本地手动修改。

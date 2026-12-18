| 功能 | 官方 CLI | 我们插件 | 说明 |
| --- | :---: | :---: | --- |
| 登录 / 退出（OAuth） | ✅ | ✅ | 插件另支持自填 OAuth 凭证与连通性检测 |
| `gcloud` ADC 登录 | ✅ | ❌ | 对应 `--auth=adc` |
| 查算力余额 | ✅ | ✅ | 插件每 30 秒自动刷新 |
| 开容器（CPU/GPU/TPU/高内存） | ✅ | ✅ | 插件支持规格不匹配自动释放 |
| 列容器 / 看状态 | ✅ | ✅ | 插件每 3 秒看内存/硬盘/显存并支持改名 |
| 释放容器 | ✅ | ✅ | — |
| 重启内核 | ✅ | ✅ | 重启 Python，保留 `/content` 文件与已安装包 |
| 重置容器（释放+重建） | ❌ | 🟡 | 仅保留后端接口，界面已移除 |
| 挂载 Google Drive | ✅ | ✅ | 插件自动弹浏览器，切回自动续挂 |
| 交互式远程终端 | ✅ | ✅ | 插件一键打开，令牌提前 5 分钟续期 |
| 网页打开容器链接 | ✅ | ✅ | 点击“网页”按钮用系统默认浏览器打开 |
| 远程跑代码 / `.py`（`exec`） | ✅ | ✅ | 技能提供 `python` 和 `run`，在指定已有容器内运行，每次使用独立进程 |
| 远程跑 `.ipynb` 笔记本 | ✅ | ❌ | CLI 可输出 `*_output.ipynb` |
| 自动保存远程图表（PNG/JPEG） | ✅ | ❌ | — |
| 一键“开机→跑完→自动关机”（`run`） | ✅ | ❌ | 跑完无论成败自动释放 |
| 单条远程 shell 命令 | ✅ | ✅ | 技能的 `exec` 通过 Jupyter 运行 Bash，返回输出和退出码，无需 SSH |
| 文件管理（`ls/upload/download/rm/edit`） | ✅ | ✅ | 页签目录树（浏览/上传/下载/新建/重命名/删除/文本编辑/图片预览，统一 30 MB，带加载进度条与取消） |
| 装 Python 包（`install`） | ✅ | ❌ | 支持 `pip` / `requirements.txt` |
| 容器内 GCP 授权（`auth`） | ✅ | ❌ | 用于 BigQuery / GCS（需人工交互） |
| 交互式 Python（`repl`） | ✅ | ❌ | — |
| 操作历史与导出（`log`） | ✅ | ❌ | 可导出 `.ipynb` / `.md` / `.txt` |
| 给 AI 用的技能（`skill`） | ✅ | ✅ | 在容器卡片点击「复制 Harness 提示词」，部署 [colab-skill](../skills/colab-skill/SKILL.md) 并复制该容器的连接提示词 |
| 调试小命令（`whoami/pay/version/update`） | ✅ | ❌ | — |
| 中英文侧边栏界面 | ❌ | ✅ | — |
| 定时循环启动 / 定时释放 | ❌ | ✅ | 后台自动执行 |
| 自动校准机型费率与硬件配置 | ❌ | ✅ | — |
| 零 Python 依赖 | ❌ | ✅ | 纯 Node/HTML，开箱即用 |

*(图例：✅ 已有 ｜ 🟡 已有底层但未暴露到界面/命令 ｜ ❌ 没有)*

技能安装到 `~/.orca/orca-colab-plugin/colab-skill/`，只部署 `SKILL.md` 和 `scripts/colab.mjs`。复制失败时可从卡片内的文本框手动复制。提示词不包含授权凭据。

在每个容器的「复制 Harness 提示词」按钮上方填写工作目录，例如 `/content/drive/MyDrive/我的项目`。留空时默认 `/content`。每个容器分别记录当前输入，面板刷新列表时保留。复制的提示词包含 `CWD` 变量。命令示例为 `node ~/.orca/orca-colab-plugin/colab-skill/scripts/colab.mjs "$ID" --cwd "$CWD" status`，会检查目录是否可访问。后续命令也要带同样的 `--cwd`，远端相对路径从该目录开始。目录不存在时停止，不自动创建或切换目录。

插件和技能共用当前系统用户密钥库中的 Google 登录，Linux 需安装 `secret-tool`。首次升级会迁移已有的插件授权，写入并核对成功后再删除旧记录。授权有效时无需再登录，技能也能在 Orca 关闭后独立使用并自动刷新授权。插件中退出或执行 `node ~/.orca/orca-colab-plugin/colab-skill/scripts/colab.mjs logout` 都会同时退出两端。

修改技能源文件或共享的 OAuth、运行时模块后，按 [构建入口](../skills/colab-skill/src/cli.mjs) 开头的 esbuild 命令重新打包，再运行 `orca-ide plugin test .`。下次复制时会更新未被本地修改的文件。

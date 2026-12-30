# orca-colab-plugin

**[English](./README.md)** · **简体中文** · **[Orca 插件目录](https://api.onorca.dev/plugins/jecyxyf/orca-colab-plugin)**

[![Orca 1.4.291+](https://img.shields.io/badge/Orca-%3E%3D1.4.291-blue.svg)](https://github.com/stablyai/orca)
[![MIT 许可](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![GitHub Star 数](https://img.shields.io/github/stars/jecyxyf/orca-colab-plugin?style=social)](https://github.com/jecyxyf/orca-colab-plugin)

## 1. 项目描述

**Colab Plugin 是由社区独立开发的非官方 Google Colab 插件。** 本项目与 Google 无隶属关系，也未获 Google 官方认可。

在 [Orca](https://github.com/stablyai/orca) 右侧栏申请 Google Colab GPU 或 TPU。可以同时选中多款 GPU，让插件按选择顺序逐个尝试，拿到一个符合要求的容器就停止。Python 脚本可以立即运行，也可以定时运行。在终端查看输出，训练结束后把结果下载到本地或保存到 Google Drive。

如果容器已在运行，可以直接使用。想让 AI 编程助手（Harness）接手时，选好远端工作目录，复制连接提示词发给它即可。

## 2. 界面预览

点击卡片标题可展开或收起。以下截图使用演示数据，点击可查看高清原图。可用机型和费率以当前 Colab 账号为准。

<table>
  <tr>
    <td width="33%" align="center" valign="top">
      <a href="./assets/readme/zh-CN/request.png"><img src="./assets/readme/zh-CN/request.webp" width="100%" alt="依次选中 H100 和 G4，重试间隔 60 秒，最多共尝试 10 次"></a><br>
      <sub><b>申请容器</b></sub>
    </td>
    <td width="33%" align="center" valign="top">
      <a href="./assets/readme/zh-CN/runtime.png"><img src="./assets/readme/zh-CN/runtime.webp" width="100%" alt="运行中的 T4 容器，GPU 使用率 83%，显存占用率 63%，底部可复制 Harness 连接提示词"></a><br>
      <sub><b>运行中容器</b></sub>
    </td>
    <td width="33%" align="center" valign="top">
      <a href="./assets/readme/zh-CN/scripts.png"><img src="./assets/readme/zh-CN/scripts.webp" width="100%" alt="Python 脚本，远程训练脚本正在运行，本地评估脚本已定时"></a><br>
      <sub><b>Python 脚本</b></sub>
    </td>
  </tr>
</table>

## 3. 功能描述

在 Orca 中打开工作区，进入命令面板，搜索 **Colab**。插件会通过 Orca 命令行工具打开面板。如果工具不可用，按提示在右侧栏手动打开 Colab 面板即可。

| 命令 | 功能 |
| --- | --- |
| Request Colab Runtime | 选择硬件，设置重试次数和开始时间。点击「许愿」即可立即申请或预约容器。 |
| Open Colab Terminal | 打开所选容器的终端，已有终端时直接复用。 |
| Manage Colab Files | 打开容器的文件目录，上传、下载或编辑文件。 |
| Schedule Python Scripts on Colab | 选择本地或远端脚本，设置时间，点击「运行」后才会安排任务。 |
| Monitor Colab Resources | 查看运行中容器的内存、硬盘、GPU 使用率和显存占用率。 |
| Connect Coding Agent to Colab | 定位到 **Harness 工作目录** 输入框。设置目录后，点击 **复制 Harness 连接提示词**。 |

如果有多个容器在运行，打开终端、管理文件或连接编程助手时，会先让你选择容器。

### 3.1 申请容器

1. 点击 **登录 Google**，在浏览器中完成授权。登录按钮会显示当前步骤和倒计时。如果登录超时，查看面板上的报错和各项网络检测结果。
2. 查看剩余算力（CU），选择 CPU、GPU 或 TPU。GPU 可以多选，CPU 和 TPU 只能单选。高内存模式默认关闭，支持该模式的机型可以手动开启。
3. 重试间隔默认 **60 秒**，可设为 **1 到 3600 秒**。最大次数默认 **10 次**，所有机型合计，填 **0** 表示不限次数。插件的间隔设置不改变 Colab 的用量和频率限制。
4. 「开始时间」留空可立即申请，填写未来的本机时间即可预约。点击 **许愿** 后，每次只申请一个容器。先选 H100 再选 G4，遇到可重试的错误时，就按 H100 → G4 → H100 的顺序轮换。获得符合要求的容器后自动停止。

点击 **停止** 可取消后续尝试。用完后，请在「运行中容器」里释放容器。

### 3.2 管理运行中的容器和文件

- **查看用量**　给容器改名，查看运行时间、每小时算力消耗、累计消耗估算值，以及内存和硬盘用量。
- **查看 GPU 和显存**　GPU 使用率表示采样期间 GPU 有多忙，显存占用率表示已用显存占总显存的比例。模型留在显存里时，GPU 也可能处于空闲状态。Colab 没有上报的读数显示为「—」。面板可见时每 3 秒检查一次，编辑工作目录或定时释放时间时也会继续刷新。
- **打开终端**　在 Orca 本地工作区打开或复用远程终端。也可以点击 **打开网页**，在浏览器中访问 Colab。
- **挂载 Drive**　按提示在浏览器中授权。挂载成功后按钮变绿，文件可从 `/content/drive` 访问。
- **文件目录**　每个容器有独立的文件标签页。可以上传、下载、新建、改名、删除、编辑文本和预览图片。单个文件上传、下载或在线编辑的上限为 30 MiB。

<p align="center">
  <a href="./assets/readme/zh-CN/files.png"><img src="./assets/readme/zh-CN/files.webp" width="270" alt="文件目录中展开了 /content/demo，outputs 下有训练曲线、指标和模型文件"></a>
</p>

**重启内核** 会清空 Python 内存中的变量，保留容器内的文件。**释放** 会结束容器，临时文件会丢失。可以立即释放，也可以设置释放时间。请提前下载成果或保存到已挂载的 Drive。

### 3.3 立即或定时运行 Python 脚本

点击「Python 脚本」右侧的 **＋**，选择脚本来源，选择正在运行的目标容器。「计划时间」留空时点击 **运行** 会立即执行，填写未来时间则会创建定时任务。

- **本地脚本**　例如 `python "/home/demo/my job.py" --epochs 3`。插件只上传所选脚本的副本。
- **远程脚本**　例如 `python3 -u /content/demo/train.py`。直接使用容器里的文件，脚本的相对路径从 `/content` 开始。

点击电脑图标选择本地脚本。Linux 使用 Zenity，macOS 使用系统文件对话框，Windows 通过 PowerShell 打开系统文件对话框。如果面板只能获取文件名，输入完整路径后，下次打开面板就能复用脚本。

插件保留输入的 `python` 或 `python3`、`-u` 和脚本参数。路径含空格时加引号。远端进程在脚本所在目录启动。若依赖同目录的模块或数据，请先把项目文件上传到容器，再运行远程脚本。

- 可并行运行多个脚本，在终端查看输出。导入或导出 JSON 可复用配置，导入后需要手动启动任务。点击 **移除任务** 会保留脚本文件。
- **脚本结束后释放容器** 默认关闭。开启后，即使脚本报错退出也可能释放容器。只要容器内还有待执行、运行中或结果未知的脚本，插件就会跳过本次自动释放。

### 3.4 切换界面语言

点击侧栏顶部的国旗，可从 17 种语言中选择。支持用中文名、英文名、语言本名或代码（如 `pt-BR`）搜索。也可以用方向键选择，按 **Enter** 确认，按 **Esc** 关闭菜单。

首次安装默认使用英文，之后会记住你的选择。侧栏立即切换，新开的终端也会使用所选语言显示插件提示。脚本命令和输出保持原样。

<p align="center">
  <a href="./assets/readme/zh-CN/languages.png"><img src="./assets/readme/zh-CN/languages.webp" width="270" alt="语言菜单，包含搜索框、国旗和各语言的本名"></a>
</p>

## 4. 支持的 Harness

本机编程助手只要能读取 [Colab 技能](./skills/colab-skill/SKILL.md) 并运行 Node.js 命令，就可以使用连接提示词。

1. 在容器卡片的 **Harness 工作目录** 填入已有的远端绝对路径，例如 `/content/demo`。留空默认使用 `/content`。
2. 点击黄色的 **复制 Harness 连接提示词**，将提示词粘贴到本地 Harness 的对话框中。如果剪贴板不可用，请从按钮下方的文本框手动复制。
3. 追加具体任务，例如「先检查当前目录，运行 train.py，把输出保存在 outputs 下」。助手会先核对容器和目录。目标不可用时，按提示词要求停止。

提示词包含容器 ID、工作目录和技能路径，不含登录凭据。**技能与插件分别登录和退出**。技能首次要求授权时，请选择拥有该容器的 Google 账号。

## 5. 原理描述

- [侧栏面板](./src/panel.html) 负责显示信息和接收操作。[插件后台](./src/worker.ts) 通过 Orca 保存授权、请求 Colab 资源并处理定时任务。为保证按时执行，请保持 Orca 运行并启用插件。
- [运行时模块](./src/colab-runtime.ts) 通过 Jupyter 接口读写文件和启动脚本。[终端客户端](./src/terminal-client.mjs) 连接交互式终端或显示脚本输出。
- 插件启动和复制提示词时，会检查 `~/.orca/orca-colab-plugin/colab-skill/` 下的技能说明和命令行脚本。技能使用系统密钥库保存自己的授权，关闭 Orca 后仍可独立连接已有容器。

## 6. 安装指南

**环境要求**　Orca 1.4.291 或更新版本，以及可使用 Colab 的 Google 账号。使用终端或运行脚本时，本地工作区需要能执行 Node.js 22+。Harness 技能需要 Node.js 22.18+，Linux 还需要 `secret-tool` 和已解锁的系统密钥库。

**Orca 插件目录**　在 **设置 → 插件** 中搜索 [Colab Plugin](https://api.onorca.dev/plugins/jecyxyf/orca-colab-plugin)，选择发布者为 **jecyxyf** 的插件安装。

**从 GitHub 安装**

1. 打开[最新正式版](https://github.com/jecyxyf/orca-colab-plugin/releases/latest)，在 **Assets** 中下载 **Source code (zip)**，解压并找到包含 `orca-plugin.json` 的目录。
2. 在 **Orca → 设置 → 插件 → 开发目录** 中添加该目录，核对权限并启用。开发目录会跟随本地文件变化重新加载，请使用可信源码。
3. 打开本地工作区，在右侧栏选择 **Colab Plugin**，点击 **登录 Google**，在浏览器中完成授权。返回面板，确认能看到算力余额和容器列表。

也可以用 Orca 命令行安装指定版本。先在 [GitHub 发布页](https://github.com/jecyxyf/orca-colab-plugin/releases) 确认下列版本已发布。核对所需权限后，按终端给出的授权命令继续。

```sh
orca plugin install jecyxyf/orca-colab-plugin@v0.0.8
```

## 7. 版本更新

### v0.0.8

- 每块 GPU 分别显示 GPU 使用率和显存占用率，显存已用容量和总容量以 GiB 显示。
- 缺失的读数显示为「—」。未收到 GPU 使用率时，不再用显存占用率代替。
- 编辑容器设置时，监控数据继续刷新。新增标签已覆盖 17 种语言。

### v0.0.7

- 支持多选 GPU，按选择顺序轮流申请。移除「允许规格不匹配」选项，只接受符合所选规格的容器。
- 重试间隔默认 60 秒，最短 1 秒。最大次数不再限于 100 次，填 0 即可不限次数。
- Google 登录按钮显示当前步骤和倒计时。登录超时会提示卡在哪一步，并可分别查看 Google 和 Colab 的连接情况。
- 工作目录、复制按钮和复制提示都标明了用途。简体和繁体中文保留 **Harness**，其余 15 种语言保留 **Agent**。

### v0.0.6

- 新增 6 个命令。在命令面板搜索 **Colab**，即可申请容器、打开终端、管理文件、安排 Python 脚本、查看资源用量或连接 AI 编程助手。
- 立即申请和定时申请都默认关闭高内存模式。
- 「申请容器」的按钮从「启动」改为「许愿」，17 种语言同步更新。每次仍只申请一个容器。

### v0.0.5

- 修复点击一次 **启动** 却分配两个容器的问题。立即启动和定时启动都只申请一个容器。
- 如果没有收到申请结果，插件会在重试前检查容器是否已经分配。申请成功后立即停止重试。
- 重载插件时，如果旧版的两路申请中已有一路成功，或上次关闭时仍有申请在进行，插件不会再补发申请。

### v0.0.4

- 插件面板和商店配图换用原创虎鲸标志。侧栏标签页使用云朵图标。
- 插件介绍和安装文档已注明，这是社区独立开发的非官方插件，与 Google 无隶属关系。
- 终端列表不完整时，插件不再尝试读取终端输出。找不到匹配的标签页时会打开新标签页。

### v0.0.3

- 本地脚本改用系统文件对话框，换选脚本时保留 Python 命令和参数。安装包已移除原生文件选择模块。
- 新增商店封面和三张截图。Orca 中的显示名称改为 **Colab Plugin**，插件 ID 不变。

### v0.0.2（首个正式版）

- 侧栏支持 17 种语言，提供容器申请与定时释放、资源监控、Drive 挂载、终端和文件管理。
- 支持立即或定时运行本地和远程 Python 脚本。重新选择文件时保留解释器和参数。
- 可为 Harness 指定工作目录，一键复制连接提示词。
- 点击顶部插件名可打开本项目仓库，点击 TPS 图标可打开 TPS 仓库。
- 发布包只包含运行文件和许可证。完整源码、测试和文档保留在 [main 分支](https://github.com/jecyxyf/orca-colab-plugin/tree/main)。

[MIT 许可](./LICENSE)

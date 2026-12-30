# orca-colab-plugin

**English** · **[简体中文](./README.zh-CN.md)** · **[Orca plugin directory](https://api.onorca.dev/plugins/jecyxyf/orca-colab-plugin)**

[![Orca 1.4.291+](https://img.shields.io/badge/Orca-%3E%3D1.4.291-blue.svg)](https://github.com/stablyai/orca)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/jecyxyf/orca-colab-plugin?style=social)](https://github.com/jecyxyf/orca-colab-plugin)

## 1. Project description

**Colab Plugin is an unofficial community plugin for Google Colab.** It is not affiliated with or endorsed by Google.

Request a Google Colab GPU or TPU from the [Orca](https://github.com/stablyai/orca) sidebar. Pick several GPUs to try in order. The plugin stops when it gets one matching runtime. Run a Python script now or on a schedule, follow its output in the terminal, and download the results or save them to Google Drive.

Already have a running Colab session? Select it in the sidebar. To let a coding agent work in the same session, choose a remote directory and paste the connection prompt into the agent’s chat.

## 2. Interface overview

Click a card heading to expand or collapse it. The screenshots show sample data. Click any image for the full resolution. Available hardware and rates depend on your Colab account.

<table>
  <tr>
    <td width="33%" align="center" valign="top">
      <a href="./assets/readme/en/request.png"><img src="./assets/readme/en/request.webp" width="100%" alt="H100 and G4 selected in that order, with a 60-second retry interval and 10 attempts in total"></a><br>
      <sub><b>Request a runtime</b></sub>
    </td>
    <td width="33%" align="center" valign="top">
      <a href="./assets/readme/en/runtime.png"><img src="./assets/readme/en/runtime.webp" width="100%" alt="Running T4 showing 83% GPU utilization and 63% VRAM usage above the Agent working directory and Copy Agent connection prompt button"></a><br>
      <sub><b>Active runtimes</b></sub>
    </td>
    <td width="33%" align="center" valign="top">
      <a href="./assets/readme/en/scripts.png"><img src="./assets/readme/en/scripts.webp" width="100%" alt="A remote training script is running and a local evaluation script is scheduled"></a><br>
      <sub><b>Python scripts</b></sub>
    </td>
  </tr>
</table>

## 3. Features

Open a workspace and search for **Colab** in Orca’s command palette. The plugin uses the Orca CLI to show its panel. If the CLI is unavailable, open the Colab panel in the right sidebar when prompted.

| Command | What it opens |
| --- | --- |
| Request Colab Runtime | Hardware, retry and start time settings. Click **Make a Wish** to request or schedule a runtime. |
| Open Colab Terminal | A new or existing terminal for the selected runtime. |
| Manage Colab Files | The runtime’s file browser, where you can transfer and edit files. |
| Schedule Python Scripts on Colab | A choice of local or remote scripts. Set the time and click **Run** to schedule a job. |
| Monitor Colab Resources | RAM, disk, GPU utilization and VRAM usage for active runtimes. |
| Connect Coding Agent to Colab | The **Agent working directory** field and the **Copy Agent connection prompt** button. |

If several runtimes are active, you choose one before opening a terminal, browsing files or connecting a coding agent.

### 3.1 Request a runtime

1. Click **Sign in** and authorize access in your browser. The button shows the current step and a countdown. If sign-in times out, check the error message and connection results in the panel.
2. Check your compute unit (CU) balance. Choose one or more GPUs, a CPU or a single TPU. High-RAM mode is off by default. You can enable it on supported hardware.
3. The retry interval defaults to **60 seconds** and accepts **1 to 3,600 seconds**. The default limit is **10 attempts** across all selected models. Enter **0** for unlimited attempts. Colab’s usage and rate limits still apply.
4. Leave **Start time** blank to start now, or enter a future time in your local time zone. Click **Make a Wish**. The plugin requests one runtime at a time. If you select H100 and then G4, retries cycle through H100 → G4 → H100 until a matching runtime is assigned or the attempt limit is reached.

Click **Stop** to cancel further attempts. Release runtimes you no longer need under **Active runtimes**.

### 3.2 Manage runtimes and files

- **Monitor usage.** Rename a runtime and check its uptime, hourly CU rate, estimated cost, RAM and disk usage.
- **Read the GPU meters.** GPU utilization shows how busy the GPU was during the sample. VRAM usage shows how much memory is occupied. A model can stay in memory while the GPU is idle. A dash means Colab did not report that reading. The visible panel checks for updates every three seconds, even while you edit the working directory or release time.
- **Open terminal.** Open or reuse a remote terminal in a local Orca workspace. Click **Open in browser** to open Colab in your browser.
- **Mount Drive.** Complete the browser authorization when prompted. The button turns green once your files are available under `/content/drive`.
- **File browser.** Each runtime opens in its own tab. Upload, download, create, rename and delete files, edit text and preview images. Uploads, downloads and in-place edits have a 30 MiB limit per file.

<p align="center">
  <a href="./assets/readme/en/files.png"><img src="./assets/readme/en/files.webp" width="270" alt="The file browser shows training plots, metrics and a model under /content/demo/outputs"></a>
</p>

**Restart kernel** clears Python variables and keeps the runtime’s files. **Release** ends the runtime and discards its temporary files. You can release it now or set a release time. Download your results or save them to a mounted Drive first.

### 3.3 Run or schedule Python scripts

Click **+** beside **Python scripts**, choose the source and select an active runtime. Leave **Schedule** blank and click **Run** to start immediately, or enter a future time to schedule the job.

- **Local script.** For `python "/home/demo/my job.py" --epochs 3`, the plugin uploads a copy of just the selected file to the runtime.
- **Remote script.** For `python3 -u /content/demo/train.py`, the file runs in place. Relative script paths resolve under `/content`.

Click the computer icon to choose a local script. The system picker uses Zenity on Linux, the macOS file dialog or Windows PowerShell and Windows Forms. If only the file name is available, enter its full path to reuse the script after reopening the panel.

The plugin preserves your choice of `python` or `python3`, the optional `-u` flag and script arguments. Quote paths that contain spaces. Each script runs from its own directory. If it imports nearby modules or reads local data files, upload the project files first and run the remote script.

- Run multiple scripts in parallel and follow their output in the terminal. Export and import JSON to reuse configurations. Importing a file leaves the jobs inactive until you start them. **Remove task** keeps the script file.
- **Release runtime when the script exits** is off by default. When enabled, a script can trigger release even if it exits with an error. The plugin keeps the runtime if any script on it is pending, running or has an unknown outcome.

### 3.4 Change the interface language

Open the flag menu at the top of the sidebar to choose from 17 languages. Search by the language’s own name, its English or Chinese name, or a code such as `pt-BR`. Use the arrow keys and **Enter** to select a result. **Esc** closes the menu.

The plugin remembers your selection. New installations start in English. The sidebar switches immediately, and newly opened terminals use the selected language for plugin messages. Script commands and output stay unchanged.

<p align="center">
  <a href="./assets/readme/en/languages.png"><img src="./assets/readme/en/languages.webp" width="270" alt="Language menu with a search field, flags and native language names"></a>
</p>

## 4. Supported Harnesses

The connection prompt works with local coding agents that can read the [Colab skill](./skills/colab-skill/SKILL.md) and run Node.js commands.

1. Enter an existing absolute path such as `/content/demo` in the runtime’s **Agent working directory** field. The default is `/content`.
2. Click the yellow **Copy Agent connection prompt** button and paste the prompt into your agent’s chat. If clipboard access fails, copy the prompt from the text box below the button.
3. Add a task such as “Check the current directory, run train.py and save the results under outputs.” The instructions tell the agent to verify the runtime and directory first and stop if either is unavailable.

The prompt includes the runtime ID, working directory and local skill path. It contains no login credentials. **The skill and plugin have separate sign-in sessions.** When the skill asks you to sign in, select the Google account that owns the runtime.

## 5. How it works

- The [sidebar](./src/panel.html) displays status and controls. The [plugin worker](./src/worker.ts) stores credentials through Orca, requests Colab resources and handles schedules. Keep Orca running and the plugin enabled for scheduled tasks.
- The [runtime module](./src/colab-runtime.ts) uses Jupyter APIs to manage files and launch scripts. The [terminal client](./src/terminal-client.mjs) connects to an interactive terminal or displays script output.
- At startup and when you copy the connection prompt, the plugin checks the skill guide and CLI under `~/.orca/orca-colab-plugin/colab-skill/`. The skill stores its own credentials in the system keyring and can connect to an existing runtime after Orca closes.

## 6. Installation

**Requirements.** Use Orca 1.4.291 or later and a Google account with Colab access. The terminal and script runner need Node.js 22+ in a local workspace. The Harness skill requires Node.js 22.18+ and, on Linux, `secret-tool` with an unlocked system keyring.

**Orca plugin directory** · In **Settings → Plugins**, search for [Colab Plugin](https://api.onorca.dev/plugins/jecyxyf/orca-colab-plugin) and install the entry published by **jecyxyf**.

**Install from GitHub**

1. Open the [latest release](https://github.com/jecyxyf/orca-colab-plugin/releases/latest) and download **Source code (zip)** under **Assets**. Extract the ZIP and locate the folder containing `orca-plugin.json`.
2. Add that folder in **Orca → Settings → Plugins → Development folders**. Review the requested permissions and enable the plugin. Use a trusted copy of the source because Orca reloads the folder when its files change.
3. Open a local workspace, select **Colab Plugin** in the right sidebar and click **Sign in**. Authorize access in your browser, then check the sidebar for your CU balance and runtime list.

To install a specific version with the Orca CLI, first confirm that the tag below is available in [GitHub Releases](https://github.com/jecyxyf/orca-colab-plugin/releases). Review the requested permissions and follow the approval command Orca prints.

```sh
orca plugin install jecyxyf/orca-colab-plugin@v0.0.8
```

## 7. Version history

### v0.0.8

- GPU utilization and VRAM usage now have separate meters for each GPU. Used and total VRAM are shown in GiB.
- Missing readings show a dash. The panel no longer substitutes VRAM usage when GPU activity is unavailable.
- Resource meters keep updating while you edit runtime settings. The new labels are available in all 17 languages.

### v0.0.7

- Select several GPUs and try them in the order you chose. The plugin accepts only matching configurations and no longer offers the option to accept a different one.
- The retry interval defaults to 60 seconds and can be as short as 1 second. The previous 100-attempt cap is gone. Enter 0 for unlimited attempts.
- The Google sign-in button shows the current step and a countdown. Timeout messages identify the affected step, and the panel reports Google and Colab connectivity separately.
- The working directory, copy button and copy messages now name the **Agent** in 15 languages and the **Harness** in Simplified and Traditional Chinese.

### v0.0.6

- Search for **Colab** in the command palette to request a runtime, open a terminal, manage files, schedule Python scripts, monitor resources or connect a coding agent.
- High-RAM mode now defaults to off for both immediate and scheduled requests.
- The request button is now **Make a Wish** in English, with the new label translated into all 17 supported languages. One click still requests one runtime.

### v0.0.5

- Fixed a bug that could allocate two runtimes from one click. **Start** now requests one runtime, whether you start now or schedule it for later.
- If a response is lost, the plugin checks for an existing allocation before retrying. Once a request succeeds, retries stop.
- On reload, the plugin skips old paired requests if either already succeeded or was still in progress when the plugin closed.

### v0.0.4

- The panel and plugin directory now use an original orca logo. Look for the cloud icon on the sidebar tab.
- The plugin description and installation guides now make clear that this is an unofficial community project with no affiliation with Google.
- When the terminal list is incomplete, the plugin no longer tries to read terminal output to find a previous session. If it cannot find a matching tab, it opens a new one.

### v0.0.3

- The local script picker uses system dialogs. Selecting another script preserves your Python command and arguments. The archive no longer ships native file picker binaries.
- Added a directory cover and three screenshots. The plugin is now called **Colab Plugin** in Orca. Its ID is unchanged.

### v0.0.2 · First release

- Added a sidebar in 17 languages, runtime requests, scheduled release, resource monitoring, Drive mounting, terminals and file management.
- Run local and remote Python scripts immediately or on a schedule. Selecting a different file preserves the interpreter and arguments.
- Set a working directory and copy connection instructions for your coding agent.
- Click the plugin name to open this repository or the TPS logo to open the TPS repository.
- The release archive contains the runtime files and licenses. The [main branch](https://github.com/jecyxyf/orca-colab-plugin/tree/main) includes development sources, tests and documentation.

[MIT License](./LICENSE)

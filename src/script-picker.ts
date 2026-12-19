import { execFile } from 'node:child_process';
import { join, posix } from 'node:path';
import { promisify } from 'node:util';

// Keep paths and translated titles out of the script text on both platforms.
const macDialog = `
on run args
  set promptText to item 1 of args
  set startDir to item 2 of args
  try
    if startDir is "" then
      set selectedFile to choose file with prompt promptText of type {"py"}
    else
      set selectedFile to choose file with prompt promptText of type {"py"} default location (POSIX file startDir)
    end if
    return POSIX path of selectedFile
  on error number -128
    return ""
  end try
end run`;

const windowsDialog = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$dialog = New-Object System.Windows.Forms.OpenFileDialog
try {
  $dialog.Title = $env:ORCA_COLAB_TITLE
  $dialog.InitialDirectory = $env:ORCA_COLAB_DIR
  $dialog.Filter = 'Python (*.py)|*.py'
  if ($dialog.ShowDialog() -eq 'OK') { [Console]::Write($dialog.FileName) }
} finally { $dialog.Dispose() }`;

type RunDialog = (file: string, args: string[], env: NodeJS.ProcessEnv) => Promise<string>;
const execute = promisify(execFile);
const runDialog: RunDialog = async (file, args, env) =>
  (await execute(file, args, { env, windowsHide: true, encoding: 'utf8' })).stdout;

// A closed dialog returns null. If the program is missing or fails, the panel
// falls back to its file input, which supplies file contents instead of a path.
export async function openPythonDialog(
  title: string, directory = '', platform = process.platform, run = runDialog,
): Promise<string | null> {
  let output: string;
  if (platform === 'linux') {
    const args = ['--file-selection', '--title=' + title, '--file-filter=Python | *.py *.PY *.Py *.pY'];
    // Zenity 4 opens the parent of --filename, even for a trailing slash.
    if (directory) args.push('--filename=' + posix.join(directory, '*.py'));
    try {
      output = await run('/usr/bin/zenity', args, process.env);
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === 1 && !/cannot open display/i.test(error.message)) return null;
      throw error;
    }
  } else if (platform === 'darwin') {
    output = await run('/usr/bin/osascript', ['-e', macDialog, title, directory], process.env);
  } else if (platform === 'win32') {
    const file = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    output = await run(file, ['-NoProfile', '-NonInteractive', '-STA', '-Command', windowsDialog],
      { ...process.env, ORCA_COLAB_TITLE: title, ORCA_COLAB_DIR: directory });
  } else {
    throw new Error('No system file dialog');
  }
  return output.replace(/\n$/, '') || null;
}

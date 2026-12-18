// Rebuild from the repository root with esbuild 0.25.12:
// esbuild skills/colab-skill/src/cli.mjs --bundle --platform=node --format=esm --target=node22 --outfile=skills/colab-skill/scripts/colab.mjs
import { readFile, stat, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { login } from './auth.mjs';
import { createSessionStore } from './session.ts';
import { normalizeWorkdir } from './workdir.ts';
import {
  FILE_BINARY_MAX_BYTES, deleteColabFile, ensureKernel, executeKernelCode, isTrustedProxyUrl,
  isValidEndpoint, listAssignments, listColabFiles, mkdirColab, readColabFile,
  redactSensitiveText, renameColabFile, sanitizeColabFilePath, writeColabFile,
} from '../../../src/colab-runtime.ts';

const help = `Colab Skill · Node.js 22.18+
node colab.mjs login | logout | list
node colab.mjs ID [--cwd 远端绝对路径] status
node colab.mjs ID [--cwd 目录] exec "Bash 命令" | python "Python 代码" | run 本地脚本.py
node colab.mjs ID [--cwd 目录] ls [目录] | read 文件 | write 文件 文本 | mkdir 目录 | mv 源 目标 | rm 路径
node colab.mjs ID [--cwd 目录] upload 本地文件 远端路径 | download 远端路径 本地文件
--cwd 指定远端工作目录和相对路径的起点，默认 /content。带 --cwd 的 status 会核对目录。
exec、python、write 的内容可用 - 从标准输入读取。
每次仅使用已有 ID，不会创建或释放容器。登录与 Orca 插件共用，logout 会同时退出。`;

function checked(result) {
  if (!result.ok) throw new Error(result.error || 'Colab 请求失败');
  return result;
}

function remotePath(input, cwd) {
  const path = sanitizeColabFilePath(input.startsWith('/') ? input : cwd + '/' + input);
  if (path === null || !input.trim()) throw new Error('无效的远端路径');
  return path;
}

async function localBytes(path) {
  const meta = await stat(path);
  if (!meta.isFile() || meta.size > FILE_BINARY_MAX_BYTES) throw new Error('仅支持不超过 30 MiB 的普通文件');
  return readFile(path);
}

async function readInput(arg, stdin) {
  if (arg !== '-') return arg;
  if (stdin.isTTY) throw new Error('请通过管道或重定向提供标准输入');
  const chunks = [];
  let size = 0;
  for await (const chunk of stdin) {
    size += Buffer.byteLength(chunk);
    if (size > FILE_BINARY_MAX_BYTES) throw new Error('标准输入过大');
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

// Run a child on the VM. No local shell interpolation, changes to the shared
// notebook's working directory, or persistent variables in the notebook.
export function remoteProgram(command, content, cwd = '/content') {
  if (!content.trim() || content.includes('\0') || Buffer.byteLength(content) > 96 * 1024) {
    throw new Error('命令为空、含 NUL 或超过 96 KiB。大脚本请先 upload 再 exec。');
  }
  const executable = command === 'exec' ? "['/bin/bash', '-c', source]" : "[sys.executable, '-u', '-c', source]";
  const program = `import base64, os, subprocess, sys, threading
source = base64.b64decode('${Buffer.from(content).toString('base64')}').decode()
cwd = base64.b64decode('${Buffer.from(cwd).toString('base64')}').decode()
if not os.path.isdir(cwd):
    raise NotADirectoryError('工作目录不存在或不可访问: ' + cwd)
def pump(pipe, stream):
    for line in pipe:
        stream.write(line)
        stream.flush()
with subprocess.Popen(${executable}, cwd=cwd, stdin=subprocess.DEVNULL,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      encoding='utf-8', errors='replace') as proc:
    err = threading.Thread(target=pump, args=(proc.stderr, sys.stderr))
    err.start()
    pump(proc.stdout, sys.stdout)
    err.join()
    rc = proc.wait()
    if rc:
        raise RuntimeError('COLAB_EXIT_' + str(rc if rc > 0 else 128 - rc))`;
  return `exec(${JSON.stringify(program)}, {})`;
}

const argumentsNeeded = new Map(Object.entries({
  status: 0, ls: 1, read: 1, write: 2, mkdir: 1, mv: 2, rm: 1,
  upload: 2, download: 2, exec: 1, python: 1, run: 1,
}));

export async function main(argv, options = {}) {
  const session = createSessionStore(options.store);
  const { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr } = options;
  const output = data => stdout.write(JSON.stringify(data) + '\n');
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h') {
    stdout.write(help + '\n');
    return 0;
  }
  const [id, ...rest] = argv;
  const hasCwd = rest[0] === '--cwd';
  const cwd = normalizeWorkdir(hasCwd ? rest[1] : undefined);
  if (!cwd || (hasCwd && !rest[1]?.trim())) throw new Error('--cwd 需要有效的远端绝对路径。');
  const [cmd, ...args] = hasCwd ? rest.slice(2) : rest;
  if (argv.length === 1 && id === 'login') {
    await login(session, options);
    output({ signedIn: true });
    return 0;
  }
  if (argv.length === 1 && id === 'logout') {
    await session.signOut();
    output({ signedIn: false });
    return 0;
  }
  const listOnly = argv.length === 1 && id === 'list';
  if (cmd === 'ls' && !args.length) args.push(cwd);
  if (!listOnly && (!isValidEndpoint(id) || argumentsNeeded.get(cmd) !== args.length)) {
    throw new Error('请指定完整容器 ID 和正确的参数。运行 --help 查看用法。');
  }

  // Never forward OAuth or proxy headers across redirects.
  const fetchFn = (url, init) => (options.fetchFn ?? fetch)(url, { ...init, redirect: 'error' });
  const existing = await session.read();
  if (!existing) throw new Error('未登录。请在 Orca 插件中登录，或运行 colab.mjs login。');
  let current = await session.valid(existing, fetchFn);
  let bearer = current.accessToken;
  let proxy;
  try {
    const assignments = () => listAssignments({ accessToken: bearer, fetchFn });
    let result = await assignments();
    if (!result.ok && result.status === 401) {
      current = await session.valid(current, fetchFn, Date.now, bearer);
      bearer = current.accessToken;
      result = await assignments();
    }
    const rows = checked(result).assignments;
    const summary = row => ({ id: row.endpoint, accelerator: row.accelerator, highRam: row.highRam });
    if (listOnly) {
      output(rows.map(summary));
      return 0;
    }
    const row = rows.find(item => item.endpoint === id);
    if (!row) throw new Error('指定容器不存在或已释放，请核对账号和容器 ID。未选择其他容器。');
    proxy = row.proxy;
    if (!proxy || proxy.expiresAt <= Date.now() || !isTrustedProxyUrl(proxy.url)) {
      throw new Error('指定容器的代理地址无效或授权已过期。');
    }
    const target = { proxyUrl: proxy.url, proxyToken: proxy.token, fetchFn };
    const [a, b] = args;
    const pathOf = input => remotePath(input, cwd);
    const listDirectory = async input => {
      const result = await listColabFiles({ ...target, path: pathOf(input) });
      if (result.code === 'not_found') throw new Error('远端目录不存在，请检查路径或挂载状态。');
      return checked(result).items;
    };
    if (cmd === 'status') {
      if (hasCwd) await listDirectory(cwd);
      output({ ...summary(row), active: true, ...(hasCwd ? { cwd } : {}) });
    } else if (cmd === 'exec' || cmd === 'python' || cmd === 'run') {
      const source = cmd === 'run' ? (await localBytes(a)).toString('utf8') : await readInput(a, stdin);
      const code = remoteProgram(cmd, source, cwd);
      const { kernelId } = checked(await ensureKernel(target));
      const reply = await executeKernelCode({
        ...target, kernelId, code, WebSocketImpl: options.WebSocketImpl, timeoutMs: 30 * 60_000,
        onStream: (name, chunk) => (name === 'stderr' ? stderr : stdout).write(chunk),
      });
      if (!reply.ok) {
        const match = /^RuntimeError: COLAB_EXIT_(\d+)$/.exec(reply.error || '');
        if (match) return Number(match[1]);
        throw new Error(`${reply.error}。请先核对远端任务状态，避免重复执行。`);
      }
    } else if (cmd === 'ls') {
      output(await listDirectory(a));
    } else if (cmd === 'read' || cmd === 'download') {
      const mode = cmd === 'read' ? 'text' : 'base64';
      const file = checked(await readColabFile({ ...target, path: pathOf(a), mode }));
      if (cmd === 'read') {
        if (file.format !== 'text') throw new Error('二进制文件请使用 download');
        stdout.write(file.content);
      } else {
        const content = Buffer.from(file.content, file.format === 'base64' ? 'base64' : 'utf8');
        await writeFile(b, content, { flag: 'wx', mode: 0o600 });
        output({ bytes: content.length });
      }
    } else if (cmd === 'upload' || cmd === 'write') {
      const upload = cmd === 'upload';
      const path = pathOf(upload ? b : a);
      const content = upload ? (await localBytes(a)).toString('base64') : await readInput(b, stdin);
      output(checked(await writeColabFile({ ...target, path, format: upload ? 'base64' : 'text', content })));
    } else {
      const params = { ...target, path: pathOf(a) };
      if (cmd === 'mkdir') output(checked(await mkdirColab(params)));
      if (cmd === 'mv') output(checked(await renameColabFile({ ...params, newPath: pathOf(b) })));
      if (cmd === 'rm') output(checked(await deleteColabFile(params)));
    }
    return 0;
  } catch (err) {
    throw new Error(redactSensitiveText(err.message, [bearer, proxy?.token]));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; }).catch(err => {
    console.error(redactSensitiveText(err.message));
    process.exitCode = 1;
  });
}

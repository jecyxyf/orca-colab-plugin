import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Readable } from 'node:stream';
import { deploySkill } from './deploy.mjs';
import { main } from './scripts/colab.mjs';
import { BUILTIN_OAUTH_CONFIG } from '../../src/colab-oauth.ts';
import { keyring } from './src/keyring.mjs';
import { createSessionStore, withAuthLock } from './src/session.ts';

const googleToken = 'fake-google-bearer';
const temporary = async t => {
  const home = await mkdtemp(join(tmpdir(), 'colab-skill-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  return home;
};

function fixture() {
  let secret = JSON.stringify({ accessToken: googleToken, clientId: BUILTIN_OAUTH_CONFIG.clientId,
    expiresAt: Date.now() + 900_000, refreshToken: 'fake-refresh' });
  const state = { out: '', err: '', requests: [], assignments: ['other', 'm-id'].map(endpoint => ({
    endpoint, accelerator: 'T4', runtimeProxyInfo: {
      url: 'https://' + endpoint + '.prod.colab.dev', token: 'proxy-' + endpoint, tokenExpiresInSeconds: 500,
    },
  })) };
  const options = {
    store(action, input) {
      if (action === 'get') return secret;
      secret = action === 'delete' ? '' : input;
    },
    stdout: { write(text) { state.out += text; } },
    stderr: { write(text) { state.err += text; } },
    async fetchFn(url, init) {
      const u = new URL(url);
      const headers = new Headers(init.headers);
      state.requests.push({ u, init, headers });
      if (u.pathname === '/tun/m/assignments') {
        return Response.json({ assignments: state.assignments });
      }
      if (u.pathname === '/token') return Response.json({ access_token: 'fresh-token', refresh_token: 'rotated' });
      if (u.pathname === '/api/kernels') return Response.json([{ id: 'kernel', name: 'python3' }]);
      if (state.contents) return state.contents(u, init);
      throw new Error('unexpected request');
    },
  };
  return Object.assign(state, { options, run: (...args) => main(args, options) });
}

test('deployment is self-contained, repeatable and preserves user edits', async t => {
  const home = await temporary(t);
  const previous = await deploySkill({}, home);
  const root = join(home, '.orca/orca-colab-plugin/colab-skill');
  assert.deepEqual((await readdir(root)).sort(), ['SKILL.md', 'scripts']);
  assert.deepEqual(await readdir(join(root, 'scripts')), ['colab.mjs']);
  assert.deepEqual(await deploySkill(previous, home), previous);
  const file = join(root, 'SKILL.md');
  assert.ok((await readFile(file, 'utf8')).match(/\p{Script=Han}/gu).length <= 1000);
  await writeFile(file, 'local edits');
  await assert.rejects(deploySkill(previous, home), /modified/);
  assert.equal(await readFile(file, 'utf8'), 'local edits');
});

test('login reuses a shared session or opens a local PKCE callback, refresh rotates, logout prevents calls', async () => {
  const f = fixture();
  f.options.open = async url => {
    const query = new URL(url).searchParams;
    assert.equal(query.get('code_challenge_method'), 'S256');
    assert.equal(query.get('scope').includes('drive'), false);
    const next = new URL(query.get('redirect_uri'));
    assert.equal(next.hostname, '127.0.0.1');
    next.searchParams.set('state', query.get('state'));
    next.searchParams.set('code', 'demo');
    assert.equal((await fetch(next)).status, 200);
  };
  await f.run('login');
  assert.equal(f.requests.length, 0, 'repeated login should not open OAuth');
  assert.equal(f.err, '');
  await f.run('logout');
  await f.run('login');
  assert.equal(new URLSearchParams(f.requests[0].init.body).get('code'), 'demo');
  assert.ok(new URLSearchParams(f.requests[0].init.body).get('code_verifier'));
  const { store } = f.options;
  store('set', JSON.stringify({ ...JSON.parse(store('get')), expiresAt: 0, refreshToken: 'old' }));
  await f.run('list');
  assert.equal(new URLSearchParams(f.requests[1].init.body).get('refresh_token'), 'old');
  assert.equal(JSON.parse(store('get')).refreshToken, 'rotated');
  assert.equal(f.requests[2].headers.get('authorization'), 'Bearer fresh-token');
  assert.doesNotMatch(f.out + f.err, /rotated|fresh-token|proxy-m-id/);
  await f.run('logout');
  await assert.rejects(f.run('list'), /login/);
  assert.equal(f.requests.length, 3);
});

test('shared refresh rotates once across clients, and logout blocks stale refresh', async t => {
  const home = await temporary(t);
  const f = fixture();
  const client = () => createSessionStore(f.options.store, run => withAuthLock(run, home));
  const plugin = client(), skill = client();
  const initial = await plugin.migrate({
    authMode: 'custom', clientId: 'custom-id', accessToken: 'old', refreshToken: 'abc', expiresAt: 0,
  }, 'fake-secret');
  const [one, two] = await Promise.all([plugin, skill].map(c => c.valid(initial, f.options.fetchFn)));
  assert.equal(f.requests.length, 1);
  assert.equal(new URLSearchParams(f.requests[0].init.body).get('client_secret'), 'fake-secret');
  assert.equal(one.sessionId, initial.sessionId);
  assert.equal(one.refreshToken, 'rotated');
  assert.deepEqual(one, two);
  await plugin.signOut();
  await assert.rejects(skill.valid(initial, f.options.fetchFn), /已变更/);
  await assert.rejects(f.run('list'), /login/);
  assert.equal(await skill.read(), null);
  assert.deepEqual(await readdir(join(home, '.orca/orca-colab-plugin')), []);
});

test('Linux vault uses stdin, and fails closed if unavailable', () => {
  const result = keyring('set', googleToken, 'linux', (cmd, argv, options) => {
    assert.equal(cmd, '/usr/bin/secret-tool');
    assert.equal(options.input, googleToken);
    assert.ok(!argv.includes(googleToken));
    return { status: 0, stdout: '' };
  });
  assert.equal(result, '');
  assert.throws(() => keyring('set', googleToken, 'linux', () => ({ status: 1 })), /密钥库/);
});

test('exact target selection, no automatic provisioning or fallback on stale ID', async () => {
  const f = fixture();
  await assert.rejects(f.run('../wrong', 'status'), /ID/);
  await assert.rejects(f.run('m-id', 'write', 'f'), /参数/);
  assert.equal(f.requests.length, 0);
  await assert.rejects(f.run('gone', 'exec', 'ls'), /指定容器/);
  await assert.rejects(f.run('m-id', 'read', '../x'), /路径/);
  f.assignments[1].runtimeProxyInfo.url = 'https://not-colab.dev';
  await assert.rejects(f.run('m-id', 'exec', 'ls'), /代理地址/);
  assert.ok(f.requests.every(({ u, init }) => u.pathname === '/tun/m/assignments' && init.method === 'GET'));
});

test('--cwd checks directories and resolves file actions without local path expansion', async () => {
  const f = fixture();
  const dir = '/content/drive/MyDrive/中文 空格';
  const run = (...args) => f.run('m-id', '--cwd', dir + '/', ...args);
  for (const invalid of ['', 'local', '../x', '/a/../other', '/a\ncmd', '/a\\b']) {
    await assert.rejects(f.run('m-id', '--cwd', invalid, 'status'), /绝对路径/);
  }
  assert.equal(f.requests.length, 0);
  f.contents = () => Response.json({ type: 'directory', content: [] });
  const lastPath = () => decodeURIComponent(f.requests.at(-1).u.pathname);
  await run('status');
  assert.equal(JSON.parse(f.out).cwd, dir);
  assert.equal(lastPath(), '/api/contents' + dir);
  await run('ls');
  assert.equal(lastPath(), '/api/contents' + dir);
  await run('write', 'a b', 'hello');
  assert.equal(lastPath(), '/api/contents' + dir + '/a b');
  await run('mv', 'a b', '子文件夹/c');
  assert.equal(lastPath(), '/api/contents' + dir + '/a b');
  assert.equal(JSON.parse(f.requests.at(-1).init.body).path, dir.slice(1) + '/子文件夹/c');
  await run('ls', '/tmp');
  assert.equal(lastPath(), '/api/contents/tmp');
  await assert.rejects(run('read', '../other'), /路径/);
  f.contents = () => Response.json({}, { status: 404 });
  await assert.rejects(run('status'), /目录不存在/);
  assert.equal(lastPath(), '/api/contents' + dir);
  assert.equal(f.requests.at(-1).init.method, 'GET');
});

test('remote files, literal stdin, binary transfers and no overwrite on download', async t => {
  const f = fixture();
  const home = await temporary(t);
  const src = join(home, 'src');
  const dest = join(home, 'dest');
  await writeFile(src, Buffer.from([0, 1, 255]));
  let file;
  f.contents = (url, init) => {
    if (init.method === 'PUT') file = JSON.parse(init.body);
    return Response.json(file);
  };
  const text = '中文 $HOSTNAME\nline 2\n';
  f.options.stdin = Readable.from([text]);
  await f.run('m-id', 'write', 'my file', '-');
  assert.equal(file.content, text);
  assert.equal(f.requests[1].u.pathname, '/api/contents/content/my%20file');
  f.out = '';
  await f.run('m-id', 'read', '/content/my file');
  assert.equal(f.out, text);
  await f.run('m-id', 'upload', src, 'binary');
  await f.run('m-id', 'download', 'binary', dest);
  assert.deepEqual(await readFile(dest), await readFile(src));
  await assert.rejects(f.run('m-id', 'download', 'binary', dest), /EEXIST/);
  for (const { u, headers, init } of f.requests.filter(r => r.u.pathname.startsWith('/api/'))) {
    assert.equal(u.hostname, 'm-id.prod.colab.dev');
    assert.equal(headers.get('authorization'), null);
    assert.equal(headers.get('X-Colab-Runtime-Proxy-Token'), 'proxy-m-id');
    assert.equal(init.redirect, 'error');
  }
});

test('kernel stream keeps late output, ignores other messages, and propagates remote exit code', async () => {
  const f = fixture();
  const output = 'o'.repeat(20_000);
  const shell = 'echo "hello"; exit 7';
  let sent;
  f.options.WebSocketImpl = class extends EventTarget {
    readyState = 1;
    constructor(url, config) {
      super();
      this.url = url;
      this.headers = config.headers;
      queueMicrotask(() => this.dispatchEvent(new Event('open')));
    }
    close() { this.readyState = 3; }
    send(raw) {
      const req = JSON.parse(raw);
      sent = { req, url: this.url, headers: this.headers };
      const send = (msg_type, content, msg_id = req.header.msg_id) =>
        this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify({
          header: { msg_type }, parent_header: { msg_id }, content,
        }) }));
      send('stream', { text: 'UNRELATED' }, 'other');
      send('stream', { text: output, name: 'stdout' });
      send('execute_reply', { status: 'error' });
      send('stream', { text: 'late', name: 'stderr' });
      send('error', { ename: 'RuntimeError', evalue: 'COLAB_EXIT_7' });
      send('status', { execution_state: 'idle' });
    }
  };
  assert.equal(await f.run('m-id', 'exec', shell), 7);
  assert.equal(new URL(sent.url).pathname, '/api/kernels/kernel/channels');
  assert.equal(sent.headers['X-Colab-Runtime-Proxy-Token'], 'proxy-m-id');
  assert.ok(sent.req.content.code.includes(Buffer.from(shell).toString('base64')));
  assert.equal(sent.req.content.allow_stdin, false);
  assert.equal(f.out, output);
  assert.equal(f.err, 'late');
  const cwd = "/tmp/中文 工作区 ' $(date)";
  for (const cmd of ['exec', 'python']) {
    assert.equal(await f.run('m-id', '--cwd', cwd, cmd, shell), 7);
    const code = sent.req.content.code;
    assert.ok(code.includes(Buffer.from(cwd).toString('base64')));
    assert.ok(code.includes('cwd=cwd') && !code.includes(cwd));
  }
});

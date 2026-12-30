import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import {
  driveMountCode,
  executeKernelCode,
  fetchRuntimeResourceSnapshot,
  mkdirColab,
  pythonKernelProgram,
  verifyOrReleaseAssignment,
  writeColabFile,
} from './colab-runtime.ts';

const proxy = { proxyUrl: 'https://8080-test.prod.colab.dev', proxyToken: 'test-proxy-token' };

test('GPU telemetry distinguishes missing readings from zero and keeps VRAM separate from GPU activity', async () => {
  const gpus = [
    { name: 'G4', gpuUtilization: 0, memoryUtilization: 0.9, memoryUsedBytes: 45, memoryTotalBytes: 96 },
    { name: 'T4', memoryUsedBytes: 0, memoryTotalBytes: 16 },
    { name: 'L4', gpuUtilization: 0.01, memoryTotalBytes: 24 },
    { name: 'H100', gpuUtilization: 1 },
  ];
  const result = await fetchRuntimeResourceSnapshot({
    ...proxy, accessToken: 'test-token',
    fetchFn: async input => Response.json(String(input).endsWith('/api/colab/resources') ? { gpus } : []),
  });
  assert.ok(result.ok);
  assert.deepEqual(result.snapshot.gpus.map(g => [g.gpuUtilization, g.memoryUsedBytes, g.memoryTotalBytes]), [
    [0, 45, 96], [null, 0, 16], [0.01, null, 24], [1, null, null],
  ]);
});

const script = pythonKernelProgram('content/train.py', { interpreter: 'python', path: 'content/train.py', args: [] });

function start(options: Partial<Parameters<typeof executeKernelCode>[0]>) {
  let socket!: Kernel;
  class Kernel extends EventEmitter {
    readyState = 1;
    addEventListener = this.on;
    sent: Array<{
      header: { session: string; msg_id: string; msg_type: string };
      content: { code?: string; value?: { colab_msg_id: number } };
    }> = [];

    constructor() {
      super();
      socket = this;
    }

    send(raw: string) { this.sent.push(JSON.parse(raw)); }
    close() { this.readyState = 3; }

    receive(type: string, content: object, parent: object = this.sent.at(-1)!.header, metadata?: object) {
      const data = JSON.stringify({ header: { msg_type: type }, parent_header: parent, content, metadata });
      this.emit('message', { data });
    }

    reply(exitCode: number) {
      this.receive('execute_reply', {
        status: 'ok',
        user_expressions: { exitCode: { status: 'ok', data: { 'text/plain': String(exitCode) } } },
      });
    }

    idle() { this.receive('status', { execution_state: 'idle' }); }
  }
  const result = executeKernelCode({ ...proxy, kernelId: 'k', code: 'pass', WebSocketImpl: Kernel, ...options });
  socket.emit('open');
  return { socket, result };
}

test('a lost launch or poll never replays the script or reports an exit code', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const lost of ['launch', 'poll', 'idle', 'reply']) {
    const { socket, result } = start(script);
    if (lost !== 'launch') {
      socket.reply(-2);
      socket.idle();
      t.mock.timers.tick(350);
      if (lost === 'idle') socket.reply(0);
      if (lost === 'reply') socket.idle();
    }
    t.mock.timers.tick(30_000);
    assert.equal(socket.readyState, 3, lost);
    const output = await result;
    assert.equal(output.ok, false);
    assert.equal(output.exitCode, undefined);
    const codes = socket.sent.map(message => message.content.code);
    assert.deepEqual(codes, lost === 'launch' ? [script.code] : [script.code, script.pollCode]);
  }
});

test('each healthy poll gets a new deadline and ignores stale results from a prior request', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { socket, result } = start(script);
  for (let i = 0; i < 5; i++) {
    t.mock.timers.tick(25_000);
    socket.idle();
    socket.reply(-2);
    t.mock.timers.tick(350);
    socket.receive('execute_reply', { status: 'error' }, socket.sent[0].header);
    assert.equal(socket.readyState, 1);
  }
  socket.reply(7);
  socket.idle();
  assert.equal((await result).exitCode, 7);
  assert.equal(new Set(socket.sent.map(message => message.header.msg_id)).size, 6);
});

test('authorization accepts the current session, explicit request, or legacy unaddressed mount only', async () => {
  const calls: string[] = [];
  const mount = start({ code: driveMountCode(), onAuthRequest: async type => { calls.push(type); } });
  const other = start({});
  const { session, msg_id } = mount.socket.sent[0].header;
  const parents = [{ session }, { msg_id }, {}, { session, msg_id: 'other' }, { session: 'other', msg_id }];
  for (const [colab_msg_id, parent] of parents.entries()) {
    for (const { socket } of [mount, other]) {
      socket.receive('colab_request', { request: { authType: 'dfs_ephemeral' } }, parent,
        { colab_request_type: 'request_auth', colab_msg_id });
    }
  }
  await setImmediate();
  assert.deepEqual(calls, ['dfs_ephemeral', 'dfs_ephemeral', 'dfs_ephemeral']);
  assert.deepEqual(mount.socket.sent.slice(1).map(message => message.content.value?.colab_msg_id), [0, 1, 2]);
  assert.equal(other.socket.sent.length, 1);
  for (const { socket, result } of [mount, other]) {
    socket.receive('execute_reply', { status: 'ok' }, socket.sent[0].header);
    assert.equal((await result).ok, true);
  }
});

test('stop closes a pending script and cancels the next poll', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const controller = new AbortController();
  const { socket, result } = start({ ...script, signal: controller.signal });
  socket.reply(-2);
  socket.idle();
  controller.abort();
  t.mock.timers.tick(60_000);
  assert.equal(socket.sent.length, 1);
  assert.equal(socket.readyState, 3);
  assert.equal((await result).exitCode, undefined);
});

test('create-only checks the exact encoded path and only PUTs after a 404', async () => {
  for (const create of [writeColabFile, mkdirColab]) {
    for (const status of [200, 401, 403, 404, 500, 0]) {
      const calls: string[] = [];
      const params = {
        ...proxy,
        path: '/content/a +#?.py',
        content: 'data',
        createOnly: true,
        fetchFn: async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
          const url = new URL(String(input));
          calls.push([init?.method, url.pathname, url.searchParams.get('content')].join(' '));
          if (!status) throw new Error('offline');
          return Response.json({ type: 'file' }, { status: init?.method === 'GET' ? status : 201 });
        },
      };
      const result = await create(params);
      const path = '/api/contents/content/a%20%2B%23%3F.py';
      assert.equal(result.ok, status === 404);
      if (!result.ok && status === 200) assert.equal(result.code, 'already_exists');
      assert.deepEqual(calls, ['GET ' + path + ' 0', ...(status === 404 ? ['PUT ' + path + ' '] : [])]);
    }
  }
});

test('directories do not offer overwrite, while ordinary file saves still go straight to PUT', async () => {
  const methods: string[] = [];
  const target = {
    ...proxy, path: 'content/data', content: 'save',
    fetchFn: async (_input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      methods.push(init?.method ?? '');
      return Response.json({ type: 'directory' });
    },
  };
  const conflict = await writeColabFile({ ...target, createOnly: true });
  assert.equal(!conflict.ok && conflict.code, 'is_directory');
  assert.deepEqual(await writeColabFile(target), { ok: true, path: target.path });
  assert.deepEqual(methods, ['GET', 'PUT']);
});

test('an existing runtime is protected before release and checked again before retrying a 404', async () => {
  for (const allowed of [0, 1]) {
    let releases = 0;
    const result = await verifyOrReleaseAssignment({
      requested: { accelerator: 'A100' },
      assigned: { endpoint: 'm-1', accelerator: 'T4' },
      delayMs: 0,
      listAssignments: async () => [],
      canRelease: () => releases < allowed,
      releaseRuntime: async () => {
        releases++;
        return { ok: false, status: 404 };
      },
    });
    assert.equal(releases, allowed);
    assert.equal(result.matched, false);
    assert.equal(result.released, false);
    assert.match(result.reason, /existing runtime preserved/);
  }
});

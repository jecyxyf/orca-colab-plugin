import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, readdir, readFile, rm, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { JsonValue, OrcaWorkerApi, PanelRequestContext } from 'orca/worker';
import { assert, describe, mockHost, mountWorker, test } from 'orca/testing';
import {
  BUILTIN_OAUTH_CONFIG,
  DRIVE_FILE_SCOPE,
  buildGoogleAuthUrl,
  exchangeCodeForTokens,
  fetchColabAccountInfo,
  fetchUserProfile,
  generatePkcePair,
  getRequestedScopes,
  parseColabJsonSafe,
  parseColabJsonValueSafe,
  probeColabConnectivity,
  refreshOAuthToken,
  startLoopbackAuthServer,
  stripXssiPrefix,
} from './colab-oauth.ts';
import {
  FILE_BINARY_MAX_BYTES,
  FILE_TEXT_MAX_BYTES,
  HIGH_MEM_MACHINES,
  assignRuntime,
  buildColabUrl,
  computeKernelCounts,
  fetchDriveMountStatus,
  generateNotebookHash,
  isTrustedProxyUrl,
  isValidEndpoint,
  listAssignments,
  listKernels,
  localScriptPickerCommand,
  readColabFile,
  restartRuntimeKernels,
  unassignRuntime,
  verifyOrReleaseAssignment,
  type ListedAssignment,
} from './colab-runtime.ts';
import { listenLoopback } from './loopback.ts';
import { autoApplySnapshot, restoreAutoApply, startAutoApply, DEFAULT_RUNTIME } from './auto-apply.ts';
import { createWorkerRuntime as createRuntime, deactivate, type TimerHandle, type WorkerDeps } from './worker.ts';
// @ts-expect-error -- pure JS ESM module loaded directly by Node 24
import { runTerminalClient } from './terminal-client.mjs';

import { createSessionStore } from './colab-session.ts';
// @ts-expect-error -- use the same ESM bundle that is installed on the host.
import { main as runSkill } from '../skills/colab-skill/scripts/colab.mjs';

// A normal activation deploys into the real Orca home. Keep every worker fixture isolated.
const createWorkerRuntime = (deps: WorkerDeps = {}) =>
  createRuntime({ installSkill: async () => ({}), ...deps });

// Orca's test client does not expose the caller's AbortSignal. Keep its
// normal request dispatch, replacing only the signal for the requested method.
function withSignal(runtime: ReturnType<typeof createWorkerRuntime>, method: string, source: { signal?: AbortSignal }) {
  return (orca: OrcaWorkerApi) => {
    const handle = (name: string, fn: (input: JsonValue | undefined, ctx: PanelRequestContext) => unknown) =>
      orca.panels.handle(name, (input, ctx) => fn(input, name === method && source.signal ? { ...ctx, signal: source.signal } : ctx));
    return runtime(Object.create(orca, { panels: { value: { ...orca.panels, handle } } }));
  };
}

function xssiJson(value: unknown, status = 200): Response {
  return new Response(`)]}'\n${JSON.stringify(value)}`, {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeSignedInHost(options: {
  accessToken?: string;
  refreshToken?: string;
  expiresAt?: number;
  scope?: string;
  email?: string;
  includeProfile?: boolean;
  profileScopes?: string[];
  storage?: Record<string, JsonValue>;
} = {}) {
  const scope = options.scope ?? 'openid email https://www.googleapis.com/auth/colaboratory';
  const tokenPayload: Record<string, unknown> = {
    accessToken: options.accessToken ?? 'live-access-token',
    expiresAt: options.expiresAt ?? Date.now() + 3600_000,
    scope,
    authMode: 'builtin',
    clientId: BUILTIN_OAUTH_CONFIG.clientId,
  };
  if (options.refreshToken !== undefined) {
    tokenPayload.refreshToken = options.refreshToken;
  } else {
    tokenPayload.refreshToken = 'live-refresh-token';
  }
  const storage: Record<string, JsonValue> = { ...(options.storage ?? {}) };
  if (options.includeProfile !== false) {
    storage['colab.auth.profile'] = {
      email: options.email ?? 'pro-user@example.com',
      authMode: 'builtin',
      scopes: options.profileScopes ?? scope.split(/\s+/).filter(Boolean),
      updatedAt: Date.now(),
    };
  }
  return mockHost({
    secrets: { 'colab.oauth.tokens': JSON.stringify(tokenPayload) },
    storage,
  });
}

function assertNoUndefinedValues(value: unknown, path = 'root'): void {
  if (value === null || typeof value !== 'object') {
    assert.notEqual(value, undefined, `Unexpected undefined at ${path}`);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoUndefinedValues(value[i], `${path}[${i}]`);
    }
    return;
  }
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    assert.notEqual(val, undefined, `Unexpected undefined property at ${path}.${key}`);
    assertNoUndefinedValues(val, `${path}.${key}`);
  }
}

async function waitForPosts(worker: { readonly posts: readonly unknown[] }, expected: number, maxTicks = 40): Promise<void> {
  for (let i = 0; i < maxTicks && worker.posts.length < expected; i += 1) {
    await new Promise(resolve => setTimeout(resolve, 15));
  }
}

async function waitForAuthChanges(worker: Awaited<ReturnType<typeof mountWorker>>, count = 1) {
  const events = { get posts() { return worker.posts.filter(post => post.event === 'colab.auth.changed'); } };
  await waitForPosts(events, count);
  assert.equal(events.posts.length, count);
  return events.posts;
}

describe('colab-oauth helpers', () => {
  test('scopes include colaboratory always and drive.file only when requested', () => {
    const withDrive = getRequestedScopes(true);
    assert.ok(withDrive.includes('https://www.googleapis.com/auth/colaboratory'));
    assert.ok(withDrive.includes(DRIVE_FILE_SCOPE));

    const withoutDrive = getRequestedScopes(false);
    assert.ok(withoutDrive.includes('https://www.googleapis.com/auth/colaboratory'));
    assert.equal(withoutDrive.includes(DRIVE_FILE_SCOPE), false);
  });

  test('buildGoogleAuthUrl emits PKCE and loopback parameters', () => {
    const pkce = generatePkcePair();
    const url = new URL(
      buildGoogleAuthUrl({
        clientId: BUILTIN_OAUTH_CONFIG.clientId,
        redirectUri: 'http://127.0.0.1:43210',
        state: pkce.state,
        codeChallenge: pkce.codeChallenge,
        scopes: getRequestedScopes(true),
      })
    );
    assert.equal(url.searchParams.get('client_id'), BUILTIN_OAUTH_CONFIG.clientId);
    assert.equal(url.searchParams.get('redirect_uri'), 'http://127.0.0.1:43210');
    assert.equal(url.searchParams.get('code_challenge'), pkce.codeChallenge);
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(url.searchParams.get('access_type'), 'offline');
  });

  test('loopback server accepts callback code and rejects mismatched state', async () => {
    const server = await startLoopbackAuthServer({ expectedState: 'expected-state', timeoutMs: 5000 });
    try {
      const badRes = await fetch(`${server.redirectUri}/?state=wrong&code=abc`);
      assert.equal(badRes.status, 400);

      const okRes = await fetch(`${server.redirectUri}/?state=expected-state&code=auth-code-123`);
      assert.equal(okRes.status, 200);
      const page = await okRes.text();
      assert.match(page, /返回 Orca 查看登录结果/);
      assert.equal(/授权成功|登录成功|auth-code-123/.test(page), false);
      const result = await server.waitForCallback;
      assert.equal(result.code, 'auth-code-123');
    } finally {
      await server.close();
    }
  });

  test('refreshOAuthToken preserves rotated refresh_token and falls back when omitted', async () => {
    const current = {
      accessToken: 'old-access',
      refreshToken: 'old-refresh',
      expiresAt: 1_000,
      scope: 'openid',
      authMode: 'builtin' as const,
      clientId: BUILTIN_OAUTH_CONFIG.clientId,
    };

    const rotated = await refreshOAuthToken({
      config: BUILTIN_OAUTH_CONFIG,
      current,
      nowFn: () => 10_000,
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            access_token: 'new-access-1',
            refresh_token: 'rotated-refresh',
            expires_in: 1800,
            scope: 'openid https://www.googleapis.com/auth/drive.file',
          }),
          { status: 200 }
        ),
    });
    assert.equal(rotated.accessToken, 'new-access-1');
    assert.equal(rotated.refreshToken, 'rotated-refresh');
    assert.equal(rotated.expiresAt, 1_810_000);
    assert.equal(rotated.scope, 'openid https://www.googleapis.com/auth/drive.file');

    const kept = await refreshOAuthToken({
      config: BUILTIN_OAUTH_CONFIG,
      current,
      nowFn: () => 10_000,
      fetchFn: async () =>
        new Response(JSON.stringify({ access_token: 'new-access-2', expires_in: 3600 }), { status: 200 }),
    });
    assert.equal(kept.refreshToken, 'old-refresh');
    assert.equal(kept.scope, 'openid');
  });

  test('interactive token exchange and user profile requests each get a full minute', async () => {
    const original = AbortSignal.timeout;
    const durations: number[] = [];
    AbortSignal.timeout = (ms: number) => {
      durations.push(ms);
      return new AbortController().signal;
    };
    try {
      const fetchFn = async (url: string | URL | Request, init?: RequestInit) => {
        assert.ok(init?.signal);
        return Response.json(String(url).endsWith('/token')
          ? { access_token: 'mock' } : { email: 'mock@example.invalid' });
      };
      const tokens = await exchangeCodeForTokens({
        fetchFn, config: BUILTIN_OAUTH_CONFIG, authMode: 'builtin',
        code: 'fake', codeVerifier: 'fake', redirectUri: 'http://127.0.0.1:43210',
      });
      await fetchUserProfile({ fetchFn, accessToken: tokens.accessToken });
      assert.deepEqual(durations, [60_000, 60_000]);
    } finally { AbortSignal.timeout = original; }
  });

  test('connectivity checks do not send credentials or submit login requests', async () => {
    const result = await probeColabConnectivity({ fetchFn: async (url, init) => {
      assert.equal(init?.method, 'GET');
      assert.equal(init?.credentials, 'omit');
      assert.equal(init?.redirect, 'manual');
      assert.equal(init?.body, undefined);
      assert.equal(new Headers(init?.headers).has('authorization'), false);
      const host = new URL(String(url)).hostname;
      return new Response(null, { status: host === 'oauth2.googleapis.com' ? 404
        : host === 'www.googleapis.com' ? 401 : host === 'accounts.google.com' ? 302 : 200 });
    } });
    assert.equal(result.ok, true);
    assert.deepEqual(result.checks.map(check => check.status), [200, 302, 404, 401]);
    const failed = await probeColabConnectivity({ fetchFn: async url => {
      if (String(url).includes('userinfo')) throw new DOMException('The operation timed out.', 'TimeoutError');
      return new Response(null, { status: 200 });
    } });
    assert.equal(failed.ok, false);
    assert.equal(failed.checks[0].ok, true);
    assert.equal(failed.checks[3].error, 'timeout');
    assertNoUndefinedValues(failed);
  });

  test('probeColabConnectivity accepts 200..399 and rejects 4xx/5xx/network errors', async () => {
    const requested: string[] = [];
    for (const status of [200, 204, 301, 302, 399]) {
      const res = await probeColabConnectivity({
        fetchFn: async input => {
          requested.push(String(input));
          return new Response(null, { status });
        },
      });
      assert.equal(res.ok, true, `Expected status ${status} to be ok`);
      assert.ok(typeof res.pingMs === 'number' && res.pingMs >= 1);
      assertNoUndefinedValues(res);
    }
    assert.equal(requested[0], 'https://colab.research.google.com/');

    for (const status of [400, 401, 403, 404, 407, 500, 503]) {
      const res = await probeColabConnectivity({
        fetchFn: async () => new Response('', { status }),
      });
      assert.equal(res.ok, false, `Expected status ${status} to fail`);
      assert.equal(res.error, `HTTP ${status}`);
      assertNoUndefinedValues(res);
    }

    const errResult = await probeColabConnectivity({
      fetchFn: async () => {
        throw new Error('connect ETIMEDOUT');
      },
    });
    assert.equal(errResult.ok, false);
    assert.equal(errResult.pingMs, null);
    assert.equal(errResult.error, 'timeout');
  });

  test('Colab JSON parsing keeps object-only and array-capable responses distinct', async () => {
    for (const [body, value, object] of [
      [")]}'\n{\"a\":1}", { a: 1 }, { a: 1 }],
      [")]}'\n[1]", [1], null],
      [' false ', false, null],
      ['null', null, null],
      [")]}'\n", null, null],
      ['invalid', null, null],
    ] as const) {
      assert.deepEqual(await parseColabJsonValueSafe(new Response(body)), value);
      assert.deepEqual(await parseColabJsonSafe(new Response(body)), object);
      assert.deepEqual(await parseColabJsonSafe(body), object);
    }
    const consumed = new Response('{}');
    await consumed.text();
    assert.equal(await parseColabJsonValueSafe(consumed), null);
    assert.equal(await parseColabJsonSafe(consumed), null);
  });

  test('fetchColabAccountInfo parses ccu-info with XSSI prefix and burn-rate fields', async () => {
    assert.equal(stripXssiPrefix(")]}'\n{\"a\":1}"), '{"a":1}');

    const okInfo = await fetchColabAccountInfo({
      accessToken: 'tok-1',
      fetchFn: async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        assert.match(url, /tun\/m\/ccu-info\?authuser=0$/);
        assert.equal(headers.get('X-Colab-Client-Agent'), 'colab-cli');
        assert.equal(headers.get('Authorization'), 'Bearer tok-1');
        return xssiJson({
          currentBalance: 88.25,
          consumptionRateHourly: 1.54,
          assignmentsCount: 2,
          eligibleGpus: ['T4', 'L4', 'NVIDIA_TESLA_A100'],
          eligibleTpus: ['v5e-1', 'v6e-1'],
        });
      },
    });
    assert.equal(okInfo.cuBalance, 88.25);
    assert.equal(okInfo.consumptionRateHourly, 1.54);
    assert.equal(okInfo.assignmentsCount, 2);
    assert.deepEqual(okInfo.eligibleModels, ['T4', 'L4', 'A100', 'V5E1', 'V6E1']);
    assert.equal(okInfo.error, undefined);

    for (const [error, fetchFn] of [
      ['HTTP 401', async () => new Response('unauthorized', { status: 401 })],
      ['Invalid JSON', async () => new Response('not JSON')],
      ['offline', async () => { throw new Error('offline'); }],
    ] as const) {
      assert.deepEqual(await fetchColabAccountInfo({ accessToken: 'tok-2', fetchFn }), {
        cuBalance: null, eligibleModels: null, consumptionRateHourly: null, assignmentsCount: null, error,
      });
    }
  });
});

describe('colab-runtime helpers', () => {
  test('the picker preserves Python filenames used as arguments after a clear script path', () => {
    for (const file of ['train.py', '"my job.py"', '"my job.pyy"']) {
      assert.deepEqual(localScriptPickerCommand('python3 -u ' + file + ' other.py --epochs 4'), {
        path: file.replaceAll('"', ''), prefix: 'python3 -u ', suffix: ' other.py --epochs 4',
      });
    }
  });

  test('Drive status requires the exact Drive mount and MyDrive metadata, never a directory listing', async () => {
    const root = 'overlay / overlay rw 0 0\n';
    const drive = 'drive /content/drive fuse.drive rw 0 0\n';
    const calls: URL[] = [];
    const probe = (content: string, dir: Response) => fetchDriveMountStatus({
      proxyUrl: 'https://8080-m-s-drive.prod.colab.dev',
      proxyToken: 'proxy-only',
      fetchFn: async (input, init) => {
        const url = new URL(String(input));
        calls.push(url);
        assert.equal(init?.method, 'GET');
        assert.equal(init?.redirect, 'error');
        assert.equal(new Headers(init?.headers).get('Authorization'), null);
        assert.equal(new Headers(init?.headers).get('X-Colab-Runtime-Proxy-Token'), 'proxy-only');
        if (url.pathname === '/api/contents/proc/mounts') {
          assert.equal(url.searchParams.get('content'), '1');
          return xssiJson({ type: 'file', format: 'text', content });
        }
        assert.equal(url.pathname, '/api/contents/content/drive/MyDrive');
        assert.equal(url.searchParams.get('content'), '0');
        return dir;
      },
    });
    assert.equal(await probe(root, xssiJson({ type: 'directory' })), false);
    assert.equal(await probe(root + 'drive /content/drive2 fuse.drive rw 0 0\n', xssiJson({ type: 'directory' })), false);
    assert.equal(await probe(root + 'tmpfs /content/drive tmpfs rw 0 0\n', xssiJson({ type: 'directory' })), false);
    assert.equal(calls.length, 3);
    assert.equal(await probe(root + drive, xssiJson({ type: 'directory' })), true);
    assert.equal(await probe(root + drive, xssiJson({}, 404)), false);
    assert.equal(await probe(root + drive, xssiJson({ type: 'file' })), false);
    assert.equal(await probe(root + drive, xssiJson({}, 503)), null);
    assert.equal(await probe(root + drive, new Response('bad json')), null);
    assert.equal(await probe('invalid', xssiJson({})), null);
    assert.equal(calls.length, 14);
  });

  test('validates proxy URLs and runtime endpoints strictly', () => {
    assert.equal(isTrustedProxyUrl('https://8080-m-s-abc.prod.colab.dev'), true);
    assert.equal(isTrustedProxyUrl('https://8080-m-s-abc.prod.colab.dev/'), true);
    assert.equal(isTrustedProxyUrl('https://colab.research.google.com'), true);

    assert.equal(isTrustedProxyUrl('http://8080-m-s-abc.prod.colab.dev'), false);
    assert.equal(isTrustedProxyUrl('https://colab.dev'), false);
    assert.equal(isTrustedProxyUrl('https://google.com'), false);
    assert.equal(isTrustedProxyUrl('https://evilcolab.dev'), false);
    assert.equal(isTrustedProxyUrl('https://prod.colab.dev.evil.com'), false);
    assert.equal(isTrustedProxyUrl('https://user:pass@8080-m-s-abc.prod.colab.dev'), false);
    assert.equal(isTrustedProxyUrl('not-a-url'), false);

    assert.equal(isValidEndpoint('m-s-abc123_456'), true);
    assert.equal(isValidEndpoint('m-s-abc:1'), true);
    assert.equal(isValidEndpoint(''), false);
    assert.equal(isValidEndpoint('.'), false);
    assert.equal(isValidEndpoint('..'), false);
    assert.equal(isValidEndpoint('../secret'), false);
    assert.equal(isValidEndpoint('m-s/other'), false);
    assert.equal(isValidEndpoint('m-s?foo=bar'), false);
    assert.equal(isValidEndpoint('m-s#frag'), false);
    assert.equal(isValidEndpoint('m-s space'), false);
  });

  test('buildColabUrl encodes dbu and leaves #datalabBackendUrl raw', () => {
    const url = buildColabUrl('m-s-xyz123');
    assert.equal(
      url,
      'https://colab.research.google.com/notebooks/empty.ipynb?dbu=%2Ftun%2Fm%2Fm-s-xyz123#datalabBackendUrl=https://colab.research.google.com/tun/m/m-s-xyz123'
    );
  });

  test('listAssignments strips XSSI, applies Proto3 zero defaults, and skips invalid endpoints', async () => {
    const res = await listAssignments({
      accessToken: 'tok',
      nowFn: () => 1_000_000,
      fetchFn: async (input, init) => {
        assert.equal(String(input), 'https://colab.research.google.com/tun/m/assignments?authuser=0');
        const headers = new Headers(init?.headers);
        assert.equal(headers.get('Authorization'), 'Bearer tok');
        assert.equal(headers.get('X-Colab-Client-Agent'), 'colab-cli');
        return xssiJson({
          assignments: [
            {
              endpoint: 'm-s-cpu',
              // variant, machineShape, accelerator omitted (Proto3 zeros)
            },
            {
              endpoint: 'm-s-gpu',
              accelerator: 'NVIDIA_TESLA_A100',
              variant: 1,
              machineShape: 1,
              runtimeProxyInfo: {
                url: 'https://8080-m-s-gpu.prod.colab.dev',
                token: 'secret-proxy-tok',
                tokenExpiresInSeconds: 1800,
              },
            },
            {
              endpoint: 'm-s-tpu',
              accelerator: 'V28',
              variant: 'TPU',
              machineShape: 'HIGH_RAM',
            },
            {
              endpoint: '../bad-endpoint',
              accelerator: 'T4',
            },
          ],
        });
      },
    });
    assert.equal(res.ok, true);
    assert.equal(res.assignments.length, 3);
    assert.deepEqual(res.assignments[0], {
      endpoint: 'm-s-cpu',
      accelerator: 'NONE',
      variant: 'DEFAULT',
      machineShape: 0,
      highRam: false,
      proxy: null,
    });
    assert.deepEqual(res.assignments[1], {
      endpoint: 'm-s-gpu',
      accelerator: 'A100',
      variant: 'GPU',
      machineShape: 1,
      highRam: true,
      proxy: {
        url: 'https://8080-m-s-gpu.prod.colab.dev',
        token: 'secret-proxy-tok',
        expiresAt: 2_800_000,
      },
    });
    assert.equal(res.assignments[2].accelerator, 'V28');
    assert.equal(res.assignments[2].variant, 'TPU');
    assert.equal(res.assignments[2].highRam, true);
  });

  test('unassignRuntime performs two-step XSRF GET/POST with "{}" body and handles empty 2xx / missing token / invalid endpoint', async () => {
    const calls: Array<{ url: string; method: string; xsrf: string | null; body: string | null }> = [];
    const okRes = await unassignRuntime({
      accessToken: 'tok-u',
      endpoint: 'm-s-abc:1',
      fetchFn: async (input, init) => {
        const headers = new Headers(init?.headers);
        calls.push({
          url: String(input),
          method: init?.method ?? 'GET',
          xsrf: headers.get('X-Goog-Colab-Token'),
          body: typeof init?.body === 'string' ? init.body : null,
        });
        if ((init?.method ?? 'GET') === 'GET') {
          return xssiJson({ token: 'xsrf-123' });
        }
        return new Response(null, { status: 204 });
      },
    });
    assert.equal(okRes.ok, true);
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, 'https://colab.research.google.com/tun/m/unassign/m-s-abc%3A1?authuser=0');
    assert.equal(calls[0].method, 'GET');
    assert.equal(calls[0].xsrf, null);
    assert.equal(calls[1].method, 'POST');
    assert.equal(calls[1].xsrf, 'xsrf-123');
    assert.equal(calls[1].body, '{}');

    // Missing XSRF token must not POST.
    let postSent = false;
    const noToken = await unassignRuntime({
      accessToken: 'tok-u',
      endpoint: 'm-s-abc',
      fetchFn: async (_input, init) => {
        if (init?.method === 'POST') postSent = true;
        return xssiJson({});
      },
    });
    assert.equal(noToken.ok, false);
    assert.equal(postSent, false);
    assert.match(noToken.error ?? '', /XSRF/i);

    // Invalid endpoint must not call fetch.
    let fetched = false;
    const badEndpoint = await unassignRuntime({
      accessToken: 'tok-u',
      endpoint: '../escape',
      fetchFn: async () => {
        fetched = true;
        return new Response('', { status: 200 });
      },
    });
    assert.equal(badEndpoint.ok, false);
    assert.equal(fetched, false);

    // 200 with XSSI-prefixed JSON object succeeds.
    const jsonOk = await unassignRuntime({
      accessToken: 'tok-u',
      endpoint: 'm-s-ok',
      fetchFn: async (_input, init) =>
        (init?.method ?? 'GET') === 'GET' ? xssiJson({ token: 't' }) : xssiJson({ status: 'ok' }),
    });
    assert.equal(jsonOk.ok, true);
  });

  test('listKernels and restartRuntimeKernels parse array JSON, handle 0 kernels without creating one, retry 411 with "{}", and do not send Bearer', async () => {
    const proxyUrl = 'https://8080-m-s-1.prod.colab.dev';

    // 0 kernels: no POST /api/kernels.
    const zeroCalls: Array<{ method: string; url: string }> = [];
    const zeroRes = await restartRuntimeKernels({
      proxyUrl,
      proxyToken: 'ptok',
      fetchFn: async (input, init) => {
        const headers = new Headers(init?.headers);
        assert.equal(headers.get('Authorization'), null);
        assert.equal(headers.get('X-Colab-Runtime-Proxy-Token'), 'ptok');
        zeroCalls.push({ method: init?.method ?? 'GET', url: String(input) });
        return xssiJson([]);
      },
    });
    assert.equal(zeroRes.ok, true);
    assert.equal(zeroRes.restartedCount, 0);
    assert.equal(zeroRes.failedCount, 0);
    assert.equal(zeroRes.message, 'No active kernel to restart');
    assert.deepEqual(zeroCalls, [{ method: 'GET', url: `${proxyUrl}/api/kernels` }]);

    // Multi-kernel: k1 gets 411 then succeeds with "{}", k2 fails with 404.
    let k1Attempts = 0;
    const multiRes = await restartRuntimeKernels({
      proxyUrl,
      proxyToken: 'ptok',
      fetchFn: async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'GET' && url === `${proxyUrl}/api/kernels`) {
          return new Response(
            JSON.stringify([
              { id: 'k-1', name: 'python3', execution_state: 'idle' },
              { id: 'k-2', name: 'python3', execution_state: 'busy' },
            ]),
            { status: 200 }
          );
        }
        if (method === 'POST' && url === `${proxyUrl}/api/kernels/k-1/restart`) {
          k1Attempts += 1;
          if (k1Attempts === 1) {
            assert.equal(init?.body, undefined);
            return new Response('', { status: 411 });
          }
          assert.equal(init?.body, '{}');
          return new Response(JSON.stringify({ id: 'k-1' }), { status: 200 });
        }
        if (method === 'POST' && url === `${proxyUrl}/api/kernels/k-2/restart`) {
          return new Response('', { status: 404 });
        }
        return new Response('', { status: 500 });
      },
    });
    assert.equal(k1Attempts, 2);
    assert.equal(multiRes.ok, false);
    assert.equal(multiRes.restartedCount, 1);
    assert.equal(multiRes.failedCount, 1);
    assert.match(multiRes.error ?? '', /404/);

    // Invalid (non-array) JSON rejected cleanly.
    const badKernels = await listKernels({
      proxyUrl,
      proxyToken: 'ptok',
      fetchFn: async () => xssiJson({ not: 'an-array' }),
    });
    assert.equal(badKernels.ok, false);
  });

  test('computeKernelCounts counts total and busy/starting kernels', () => {
    assert.deepEqual(computeKernelCounts([]), { kernelCount: 0, activeKernelCount: 0 });

    const idleOnly = computeKernelCounts([
      { id: '1', name: 'python3', executionState: 'idle', connections: 1 },
      { id: '2', name: 'python3', executionState: null, connections: 0 },
    ]);
    assert.deepEqual(idleOnly, { kernelCount: 2, activeKernelCount: 0 });

    for (const activeState of ['busy', 'starting']) {
      const counts = computeKernelCounts([
        { id: '1', name: 'python3', executionState: 'idle', connections: 1 },
        { id: '2', name: 'python3', executionState: activeState, connections: 1 },
      ]);
      assert.deepEqual(counts, { kernelCount: 2, activeKernelCount: 1 });
    }
  });

  test('verifyOrReleaseAssignment covers match, mismatch, single-shape, list fallback retry, unverifiable, 404 release retry, and selected GPU alternatives', async () => {
    assert.deepEqual(Array.from(HIGH_MEM_MACHINES).sort(), ['A100', 'NONE', 'T4']);

    // 1. Direct match skips listAssignments and releaseRuntime.
    let listCalls = 0;
    let releaseCalls = 0;
    const matchRes = await verifyOrReleaseAssignment({
      requested: { accelerator: 'T4', variant: 'GPU', highRam: true },
      assigned: { endpoint: 'm-1', accelerator: 'T4', variant: 1, machineShape: 1 },
      listAssignments: async () => {
        listCalls += 1;
        return [];
      },
      releaseRuntime: async () => {
        releaseCalls += 1;
        return { ok: true };
      },
      delayMs: 0,
    });
    assert.equal(matchRes.matched, true);
    assert.equal(matchRes.released, false);
    assert.equal(listCalls, 0);
    assert.equal(releaseCalls, 0);

    // 2. Single-shape accelerator ignores highRam difference.
    for (const accel of ['L4', 'G4', 'H100', 'V5E1', 'V6E1']) {
      const variant = accel.startsWith('V') ? 'TPU' : 'GPU';
      const singleRes = await verifyOrReleaseAssignment({
        requested: { accelerator: accel, variant, highRam: true },
        assigned: { endpoint: 'm-s', accelerator: accel, variant, machineShape: 0 },
        listAssignments: async () => [],
        releaseRuntime: async () => {
          throw new Error('must not release single-shape');
        },
        delayMs: 0,
      });
      assert.equal(singleRes.matched, true, `Expected ${accel} to ignore highRam`);
      assert.equal(singleRes.released, false);
    }

    // 3. Mismatch on highRam for HIGH_MEM_MACHINES triggers release (with 1 retry on 404).
    let rel404Attempts = 0;
    const mismatchRes = await verifyOrReleaseAssignment({
      requested: { accelerator: 'A100', variant: 'GPU', highRam: true },
      assigned: { endpoint: 'm-2', accelerator: 'A100', variant: 1, machineShape: 0 },
      listAssignments: async () => [],
      releaseRuntime: async ep => {
        assert.equal(ep, 'm-2');
        rel404Attempts += 1;
        return rel404Attempts === 1 ? { ok: false, status: 404, notFound: true, error: 'HTTP 404' } : { ok: true };
      },
      delayMs: 0,
    });
    assert.equal(mismatchRes.matched, false);
    assert.equal(mismatchRes.released, true);
    assert.equal(rel404Attempts, 2);

    // 4. Non-404 release failure does not retry.
    let rel500Attempts = 0;
    const mismatch500 = await verifyOrReleaseAssignment({
      requested: { accelerator: 'A100' },
      assigned: { endpoint: 'm-3', accelerator: 'T4' },
      listAssignments: async () => [],
      releaseRuntime: async () => {
        rel500Attempts += 1;
        return { ok: false, status: 500, error: 'HTTP 500' };
      },
      delayMs: 0,
    });
    assert.equal(mismatch500.matched, false);
    assert.equal(mismatch500.released, false);
    assert.equal(rel500Attempts, 1);
    assert.match(mismatch500.reason, /500/);

    // 5. Missing fields (e.g. GET /assign recovery) fallback to listAssignments with 1 retry.
    let fallbackAttempts = 0;
    const fallbackRes = await verifyOrReleaseAssignment({
      requested: { accelerator: 'T4', variant: 'GPU', highRam: false },
      assigned: { endpoint: 'm-4' },
      listAssignments: async () => {
        fallbackAttempts += 1;
        if (fallbackAttempts === 1) return [];
        const found: ListedAssignment = {
          endpoint: 'm-4',
          accelerator: 'T4',
          variant: 'GPU',
          machineShape: 0,
          highRam: false,
          proxy: null,
        };
        return [found];
      },
      releaseRuntime: async () => ({ ok: true }),
      delayMs: 0,
    });
    assert.equal(fallbackAttempts, 2);
    assert.equal(fallbackRes.matched, true);
    assert.equal(fallbackRes.released, false);

    // 6. Unverifiable after 2 listAssignments calls -> release.
    let unvList = 0;
    let unvRel = 0;
    const unvRes = await verifyOrReleaseAssignment({
      requested: { accelerator: 'T4', highRam: true },
      assigned: { endpoint: 'm-5', accelerator: 'T4', variant: 1 },
      listAssignments: async () => {
        unvList += 1;
        return [];
      },
      releaseRuntime: async () => {
        unvRel += 1;
        return { ok: true };
      },
      delayMs: 0,
    });
    assert.equal(unvList, 2);
    assert.equal(unvRel, 1);
    assert.equal(unvRes.matched, false);
    assert.equal(unvRes.released, true);
    assert.match(unvRes.reason, /verify/i);

    // A selected alternative is valid, even if only the follow-up list identifies it.
    const alternative = await verifyOrReleaseAssignment({
      requested: { accelerator: 'A100', targets: ['A100', 'G4'], highRam: true, variant: 'GPU' },
      assigned: { endpoint: 'm-6' },
      listAssignments: async () => [{ endpoint: 'm-6', accelerator: 'G4', variant: 'GPU' }],
      releaseRuntime: async () => { throw new Error('should not release G4'); },
      delayMs: 0,
    });
    assert.equal(alternative.matched, true);
    assert.equal(alternative.actual.accelerator, 'G4');
    assert.equal(alternative.released, false);

    // A selected model that supports High-RAM must still satisfy the RAM setting.
    const wrongRam = await verifyOrReleaseAssignment({
      requested: { accelerator: 'G4', targets: ['G4', 'A100'], highRam: true, variant: 'GPU' },
      assigned: { endpoint: 'm-7', accelerator: 'A100', variant: 'GPU', highRam: false },
      listAssignments: async () => [],
      releaseRuntime: async () => ({ ok: true }),
    });
    assert.equal(wrongRam.matched, false);
    assert.match(wrongRam.reason, /High-RAM mismatch/);
    assert.equal(wrongRam.released, true);
  });

  test('generateNotebookHash generates unique 44-char Colab notebook hashes', () => {
    const hashes = new Set<string>();
    for (let i = 0; i < 12; i += 1) {
      const nbh = generateNotebookHash();
      assert.equal(nbh.length, 44);
      assert.match(nbh, /^[a-zA-Z0-9\-_.]{44}$/);
      hashes.add(nbh);
    }
    assert.equal(hashes.size, 12);
  });

  test('assignRuntime covers XSRF GET+POST, shape=hm gating, reused GET, and rawSpec null preservation', async () => {
    const calls: Array<{ url: string; method: string; xsrf: string | null; contentType: string | null; body: string | null }> = [];
    const fixedNbh = '12345678_1234_4123_8123_1234567890ab........';

    // 1. GET XSRF + POST '{}' success on HIGH_MEM_MACHINES (T4 + highRam -> shape=hm), rawSpec preserves omitted machineShape.
    const okRes = await assignRuntime({
      accessToken: 'tok-assign',
      nbh: fixedNbh,
      accelerator: 'NVIDIA_TESLA_T4',
      variant: 'GPU',
      highRam: true,
      nowFn: () => 2_000_000,
      fetchFn: async (input, init) => {
        const headers = new Headers(init?.headers);
        calls.push({
          url: String(input),
          method: init?.method ?? 'GET',
          xsrf: headers.get('X-Goog-Colab-Token'),
          contentType: headers.get('Content-Type'),
          body: typeof init?.body === 'string' ? init.body : null,
        });
        assert.equal(headers.get('Authorization'), 'Bearer tok-assign');
        assert.equal(headers.get('X-Colab-Client-Agent'), 'colab-cli');
        if ((init?.method ?? 'GET') === 'GET') {
          return xssiJson({ token: 'xsrf-assign-1', p: false });
        }
        return xssiJson({
          endpoint: 'm-s-new',
          accelerator: 'T4',
          variant: 1,
          // machineShape intentionally omitted (Proto3 zero / omitted field)
          runtimeProxyInfo: {
            url: 'https://8080-m-s-new.prod.colab.dev',
            token: 'proxy-tok-1',
            tokenExpiresInSeconds: 1800,
          },
        });
      },
    });
    assert.equal(okRes.ok, true);
    if (okRes.ok) {
      assert.equal(okRes.reused, undefined);
      assert.deepEqual(okRes.assignment, {
        endpoint: 'm-s-new',
        accelerator: 'T4',
        variant: 'GPU',
        machineShape: 0,
        highRam: false,
        proxy: {
          url: 'https://8080-m-s-new.prod.colab.dev',
          token: 'proxy-tok-1',
          expiresAt: 3_800_000,
        },
      });
      assert.deepEqual(okRes.rawSpec, {
        endpoint: 'm-s-new',
        accelerator: 'T4',
        variant: 1,
        machineShape: null,
      });
    }
    assert.equal(calls.length, 2);
    const parsedGetUrl = new URL(calls[0].url);
    assert.equal(parsedGetUrl.origin + parsedGetUrl.pathname, 'https://colab.research.google.com/tun/m/assign');
    assert.equal(parsedGetUrl.searchParams.get('authuser'), '0');
    assert.equal(parsedGetUrl.searchParams.get('nbh'), fixedNbh);
    assert.equal(parsedGetUrl.searchParams.get('variant'), 'GPU');
    assert.equal(parsedGetUrl.searchParams.get('accelerator'), 'T4');
    assert.equal(parsedGetUrl.searchParams.get('shape'), 'hm');
    assert.equal(calls[0].method, 'GET');
    assert.equal(calls[0].xsrf, null);
    assert.equal(calls[1].url, calls[0].url);
    assert.equal(calls[1].method, 'POST');
    assert.equal(calls[1].xsrf, 'xsrf-assign-1');
    assert.equal(calls[1].contentType, 'application/json');
    assert.equal(calls[1].body, '{}');

    // 2. shape=hm emitted ONLY for HIGH_MEM_MACHINES with highRam=true; never for single-shape or highRam=false.
    for (const [accel, highRam, expectShape] of [
      ['NONE', true, 'hm'],
      ['T4', true, 'hm'],
      ['A100', true, 'hm'],
      ['NONE', false, null],
      ['T4', false, null],
      ['A100', false, null],
      ['L4', true, null],
      ['G4', true, null],
      ['H100', true, null],
      ['V5E1', true, null],
      ['V6E1', true, null],
    ] as const) {
      let seenShape: string | null = 'unset';
      const shapeRes = await assignRuntime({
        accessToken: 'tok-shape',
        accelerator: accel,
        variant: accel === 'NONE' ? 'DEFAULT' : (accel.startsWith('V') ? 'TPU' : 'GPU'),
        highRam,
        fetchFn: async (input, init) => {
          seenShape = new URL(String(input)).searchParams.get('shape');
          if ((init?.method ?? 'GET') === 'GET') return xssiJson({ token: 'xsrf-s' });
          return xssiJson({ endpoint: 'm-s-shape', accelerator: accel });
        },
      });
      assert.equal(shapeRes.ok, true);
      assert.equal(seenShape, expectShape, `Expected shape=${String(expectShape)} for ${accel} highRam=${String(highRam)}`);
    }

    // 3. Reused assignment on GET skips POST and preserves omitted rawSpec fields as null.
    let reusedPostCalls = 0;
    const reusedRes = await assignRuntime({
      accessToken: 'tok-reuse',
      accelerator: 'A100',
      variant: 'GPU',
      fetchFn: async (_input, init) => {
        if ((init?.method ?? 'GET') === 'POST') reusedPostCalls += 1;
        return xssiJson({
          endpoint: 'm-s-reused',
          accelerator: 'A100',
          // variant & machineShape omitted
        });
      },
    });
    assert.equal(reusedPostCalls, 0);
    assert.equal(reusedRes.ok, true);
    if (reusedRes.ok) {
      assert.equal(reusedRes.reused, true);
      assert.equal(reusedRes.assignment.endpoint, 'm-s-reused');
      assert.equal(reusedRes.assignment.variant, 'DEFAULT');
      assert.equal(reusedRes.assignment.highRam, false);
      assert.deepEqual(reusedRes.rawSpec, {
        endpoint: 'm-s-reused',
        accelerator: 'A100',
        variant: null,
        machineShape: null,
      });
    }
  });

  test('assignRuntime handles 502/503/504 recovery GET, tos fallback, captcha p:true, 412 too_many, and outcome 1|2|5', async () => {
    // 1. 502 / 503 / 504 on POST triggers single recovery GET with same nbh and succeeds when assigned.
    for (const status of [502, 503, 504] as const) {
      const seen: Array<{ url: string; method: string; xsrf: string | null }> = [];
      let getCount = 0;
      const recRes = await assignRuntime({
        accessToken: 'tok-rec',
        accelerator: 'T4',
        variant: 'GPU',
        nowFn: () => 5_000_000,
        fetchFn: async (input, init) => {
          const method = init?.method ?? 'GET';
          const headers = new Headers(init?.headers);
          seen.push({ url: String(input), method, xsrf: headers.get('X-Goog-Colab-Token') });
          if (method === 'GET') {
            getCount += 1;
            if (getCount === 1) return xssiJson({ token: 'xsrf-r' });
            return xssiJson({
              endpoint: `m-s-rec-${status}`,
              accelerator: 'T4',
              variant: 1,
              machineShape: 1,
            });
          }
          return new Response('gateway timeout', { status });
        },
      });
      assert.equal(recRes.ok, true, `Expected HTTP ${status} recovery GET to succeed`);
      if (recRes.ok) {
        assert.equal(recRes.reused, true);
        assert.equal(recRes.assignment.endpoint, `m-s-rec-${status}`);
        assert.equal(recRes.assignment.highRam, true);
      }
      assert.equal(seen.length, 3);
      assert.equal(seen[0].method, 'GET');
      assert.equal(seen[1].method, 'POST');
      assert.equal(seen[2].method, 'GET');
      assert.equal(seen[2].xsrf, null);
      assert.equal(seen[2].url, seen[0].url);
      assert.equal(new URL(seen[2].url).searchParams.get('nbh'), new URL(seen[0].url).searchParams.get('nbh'));
    }

    // 2. 502/503/504 recovery failure (and GET 502/503/504) falls back to outcome: 'tos'.
    const tosPostFail = await assignRuntime({
      accessToken: 'tok-tos',
      accelerator: 'T4',
      variant: 'GPU',
      fetchFn: async (_input, init) => {
        if ((init?.method ?? 'GET') === 'GET') return xssiJson({ token: 'xsrf-tos' });
        return new Response('tos', { status: 503 });
      },
    });
    assert.equal(tosPostFail.ok, false);
    if (!tosPostFail.ok) {
      assert.equal(tosPostFail.outcome, 'tos');
      assert.equal(tosPostFail.status, 503);
    }

    const tosGetFail = await assignRuntime({
      accessToken: 'tok-tos',
      accelerator: 'T4',
      variant: 'GPU',
      fetchFn: async () => new Response('tos', { status: 504 }),
    });
    assert.equal(tosGetFail.ok, false);
    if (!tosGetFail.ok) {
      assert.equal(tosGetFail.outcome, 'tos');
      assert.equal(tosGetFail.status, 504);
    }

    // 3. p: true returns outcome: 'captcha' with shouldPromptRecaptcha: true without sending POST or bypass.
    let captchaPosts = 0;
    const captchaRes = await assignRuntime({
      accessToken: 'tok-cap',
      accelerator: 'T4',
      variant: 'GPU',
      fetchFn: async (_input, init) => {
        if ((init?.method ?? 'GET') === 'POST') captchaPosts += 1;
        return xssiJson({ token: 'xsrf-cap', p: true });
      },
    });
    assert.equal(captchaPosts, 0);
    assert.equal(captchaRes.ok, false);
    if (!captchaRes.ok) {
      assert.equal(captchaRes.outcome, 'captcha');
      assert.equal(captchaRes.shouldPromptRecaptcha, true);
    }

    // 4. HTTP 412 -> outcome: 'too_many'.
    const tooManyRes = await assignRuntime({
      accessToken: 'tok-412',
      accelerator: 'T4',
      variant: 'GPU',
      fetchFn: async (_input, init) =>
        (init?.method ?? 'GET') === 'GET' ? xssiJson({ token: 'xsrf-412' }) : new Response('', { status: 412 }),
    });
    assert.equal(tooManyRes.ok, false);
    if (!tooManyRes.ok) {
      assert.equal(tooManyRes.outcome, 'too_many');
      assert.equal(tooManyRes.status, 412);
    }

    // 5. HTTP 200 outcome 1|2 -> 'quota', outcome 5 -> 'denylisted', outcome 4 -> ok.
    for (const [code, expectedOutcome] of [
      [1, 'quota'],
      [2, 'quota'],
      [5, 'denylisted'],
    ] as const) {
      const outcomeRes = await assignRuntime({
        accessToken: 'tok-out',
        accelerator: 'A100',
        variant: 'GPU',
        fetchFn: async (_input, init) =>
          (init?.method ?? 'GET') === 'GET'
            ? xssiJson({ token: 'xsrf-o' })
            : xssiJson({ outcome: code }, 200),
      });
      assert.equal(outcomeRes.ok, false);
      if (!outcomeRes.ok) {
        assert.equal(outcomeRes.outcome, expectedOutcome);
        assert.equal(outcomeRes.status, 200);
      }
    }

    const okOutcome4 = await assignRuntime({
      accessToken: 'tok-o4',
      accelerator: 'T4',
      variant: 'GPU',
      fetchFn: async (_input, init) =>
        (init?.method ?? 'GET') === 'GET'
          ? xssiJson({ token: 'xsrf-o4' })
          : xssiJson({ outcome: 4, endpoint: 'm-s-o4', accelerator: 'T4', variant: 1, machineShape: 0 }),
    });
    assert.equal(okOutcome4.ok, true);
  });

  test('assignRuntime default timeout is 60_000 (GET 20_000, POST 60_000, recovery 15_000) and scales down with smaller timeoutMs', async () => {
    const origTimeout = AbortSignal.timeout;
    const recordedMs: number[] = [];
    AbortSignal.timeout = ((ms: number) => {
      recordedMs.push(ms);
      return new AbortController().signal;
    }) as typeof AbortSignal.timeout;

    try {
      let getCount = 0;
      const defaultRes = await assignRuntime({
        accessToken: 'tok-default-to',
        accelerator: 'T4',
        variant: 'GPU',
        recoveryDelayMs: 0,
        fetchFn: async (_input, init) => {
          const method = init?.method ?? 'GET';
          assert.ok(init?.signal instanceof AbortSignal);
          if (method === 'GET') {
            getCount += 1;
            return getCount === 1
              ? xssiJson({ token: 'xsrf-default-to' })
              : xssiJson({ endpoint: 'm-s-default-to', accelerator: 'T4', variant: 1, machineShape: 0 });
          }
          throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
        },
      });
      assert.equal(defaultRes.ok, true);
      assert.deepEqual(recordedMs, [20_000, 60_000, 15_000]);

      recordedMs.length = 0;
      let smallGetCount = 0;
      const smallRes = await assignRuntime({
        accessToken: 'tok-small-to',
        accelerator: 'T4',
        variant: 'GPU',
        timeoutMs: 5_000,
        recoveryDelayMs: 0,
        fetchFn: async (_input, init) => {
          const method = init?.method ?? 'GET';
          if (method === 'GET') {
            smallGetCount += 1;
            return smallGetCount === 1
              ? xssiJson({ token: 'xsrf-small-to' })
              : xssiJson({ endpoint: 'm-s-small-to', accelerator: 'T4', variant: 1, machineShape: 0 });
          }
          throw new DOMException('timed out', 'TimeoutError');
        },
      });
      assert.equal(smallRes.ok, true);
      assert.deepEqual(recordedMs, [5_000, 5_000, 5_000]);
    } finally {
      AbortSignal.timeout = origTimeout;
    }
  });

  test('assignRuntime POST throw (TimeoutError/AbortError) recovers immediately or on 2nd GET after 404 with same nbh, while GET throw skips recovery and redacts secrets', async () => {
    const fixedNbh = '12345678_1234_4123_8123_1234567890ab........';

    // 1. POST throws TimeoutError / AbortError -> immediate recovery GET with the same nbh succeeds.
    for (const errName of ['TimeoutError', 'AbortError'] as const) {
      const seen: Array<{ url: string; method: string; xsrf: string | null }> = [];
      let getCount = 0;
      const res = await assignRuntime({
        accessToken: 'tok-post-throw',
        nbh: fixedNbh,
        accelerator: 'T4',
        variant: 'GPU',
        recoveryDelayMs: 0,
        fetchFn: async (input, init) => {
          const method = init?.method ?? 'GET';
          const headers = new Headers(init?.headers);
          seen.push({ url: String(input), method, xsrf: headers.get('X-Goog-Colab-Token') });
          if (method === 'GET') {
            getCount += 1;
            if (getCount === 1) return xssiJson({ token: 'xsrf-pt' });
            return xssiJson({ endpoint: `m-s-rec-${errName}`, accelerator: 'T4', variant: 1, machineShape: 0 });
          }
          throw new DOMException('', errName);
        },
      });
      assert.equal(res.ok, true, `Expected recovery for ${errName}`);
      if (res.ok) {
        assert.equal(res.reused, true);
        assert.equal(res.assignment.endpoint, `m-s-rec-${errName}`);
      }
      assert.deepEqual(seen.map(c => c.method), ['GET', 'POST', 'GET']);
      assert.equal(seen[2].url, seen[0].url);
      assert.equal(new URL(seen[2].url).searchParams.get('nbh'), fixedNbh);
      assert.equal(seen[2].xsrf, null);
    }

    // 2. POST throws -> first recovery GET returns 404 -> second follow-up GET succeeds (with recoveryDelayMs: 0).
    const retryCalls: Array<{ url: string; method: string; xsrf: string | null }> = [];
    let retryGetCount = 0;
    const retryRes = await assignRuntime({
      accessToken: 'tok-post-retry',
      nbh: fixedNbh,
      accelerator: 'A100',
      variant: 'GPU',
      highRam: true,
      recoveryDelayMs: 0,
      fetchFn: async (input, init) => {
        const method = init?.method ?? 'GET';
        const headers = new Headers(init?.headers);
        retryCalls.push({ url: String(input), method, xsrf: headers.get('X-Goog-Colab-Token') });
        if (method === 'GET') {
          retryGetCount += 1;
          if (retryGetCount === 1) return xssiJson({ token: 'xsrf-retry' });
          if (retryGetCount === 2) return new Response('not found', { status: 404 });
          return xssiJson({ endpoint: 'm-s-rec-second', accelerator: 'A100', variant: 1, machineShape: 1 });
        }
        throw new DOMException('timed out', 'TimeoutError');
      },
    });
    assert.equal(retryRes.ok, true);
    if (retryRes.ok) {
      assert.equal(retryRes.reused, true);
      assert.equal(retryRes.assignment.endpoint, 'm-s-rec-second');
      assert.equal(retryRes.assignment.highRam, true);
    }
    assert.deepEqual(retryCalls.map(c => c.method), ['GET', 'POST', 'GET', 'GET']);
    assert.equal(retryCalls[2].url, retryCalls[0].url);
    assert.equal(retryCalls[3].url, retryCalls[0].url);
    assert.equal(new URL(retryCalls[3].url).searchParams.get('nbh'), fixedNbh);
    assert.equal(retryCalls[2].xsrf, null);
    assert.equal(retryCalls[3].xsrf, null);

    // 3. POST throws with empty TimeoutError message + non-retryable recovery GET (200 without endpoint) -> stops after 1 probe with clean message.
    let nonRetryCalls = 0;
    const nonRetryRes = await assignRuntime({
      accessToken: 'tok-non-retry',
      accelerator: 'T4',
      variant: 'GPU',
      recoveryDelayMs: 0,
      fetchFn: async (_input, init) => {
        nonRetryCalls += 1;
        if ((init?.method ?? 'GET') === 'GET') return xssiJson({ token: 'xsrf-again' });
        throw new DOMException('', 'TimeoutError');
      },
    });
    assert.equal(nonRetryCalls, 3);
    assert.equal(nonRetryRes.ok, false);
    if (!nonRetryRes.ok) {
      assert.equal(nonRetryRes.outcome, 'error');
      assert.equal(nonRetryRes.error, 'Request timed out');
    }

    // 4. GET XSRF preflight throws (postAttempted === false) -> NO recovery GET, redacted error (no accessToken/Bearer/nbh/query secret).
    const secretAccessToken = 'ya29.assign-preflight-secret-access-token';
    const secretNbh = '12345678_1234_4123_8123_preflightnbh........';
    let preflightCalls = 0;
    const preflightRes = await assignRuntime({
      accessToken: secretAccessToken,
      nbh: secretNbh,
      accelerator: 'T4',
      variant: 'GPU',
      recoveryDelayMs: 0,
      fetchFn: async () => {
        preflightCalls += 1;
        throw new Error(
          `GET failed Authorization: Bearer ${secretAccessToken} raw=${secretAccessToken} ` +
          `https://user:pass@colab.research.google.com/tun/m/assign?nbh=${secretNbh}&token=query-secret-val&access_token=q-at-val ` +
          `X-Goog-Colab-Token: xsrf-preflight-leak`
        );
      },
    });
    assert.equal(preflightCalls, 1);
    assert.equal(preflightRes.ok, false);
    if (!preflightRes.ok) {
      assert.equal(preflightRes.outcome, 'error');
      assert.equal(preflightRes.error.includes(secretAccessToken), false);
      assert.equal(preflightRes.error.includes(secretNbh), false);
      assert.equal(preflightRes.error.includes('query-secret-val'), false);
      assert.equal(preflightRes.error.includes('q-at-val'), false);
      assert.equal(preflightRes.error.includes('xsrf-preflight-leak'), false);
      assert.equal(preflightRes.error.includes('user:pass'), false);
      assert.equal(/Bearer\s+(?!\[redacted\])/i.test(preflightRes.error), false);
      assert.match(preflightRes.error, /\[redacted\]/);
    }

    // 5. POST throws + both recovery GETs 404 -> redacts accessToken, xsrfToken, and nbh.
    const secretXsrf = 'xsrf-post-fail-secret-987654';
    let postFailCalls = 0;
    const postFailRes = await assignRuntime({
      accessToken: secretAccessToken,
      nbh: secretNbh,
      accelerator: 'T4',
      variant: 'GPU',
      recoveryDelayMs: 0,
      fetchFn: async (_input, init) => {
        postFailCalls += 1;
        if ((init?.method ?? 'GET') === 'GET') {
          return postFailCalls === 1 ? xssiJson({ token: secretXsrf }) : new Response('not found', { status: 404 });
        }
        throw new Error(`POST error tok=${secretAccessToken} xsrf=${secretXsrf} nbh=${secretNbh}`);
      },
    });
    assert.equal(postFailCalls, 4);
    assert.equal(postFailRes.ok, false);
    if (!postFailRes.ok) {
      assert.equal(postFailRes.outcome, 'error');
      assert.equal(postFailRes.error.includes(secretAccessToken), false);
      assert.equal(postFailRes.error.includes(secretXsrf), false);
      assert.equal(postFailRes.error.includes(secretNbh), false);
    }
  });

  test('assignRuntime POST 503 with recovery GET 404 issues only 1 recovery GET and returns tos', async () => {
    const methods: string[] = [];
    let getCount = 0;
    const res = await assignRuntime({
      accessToken: 'tok-503-404',
      accelerator: 'T4',
      variant: 'GPU',
      recoveryDelayMs: 0,
      fetchFn: async (_input, init) => {
        const method = init?.method ?? 'GET';
        methods.push(method);
        if (method === 'GET') {
          getCount += 1;
          return getCount === 1 ? xssiJson({ token: 'xsrf-503' }) : new Response('not found', { status: 404 });
        }
        return new Response('unavailable', { status: 503 });
      },
    });
    assert.deepEqual(methods, ['GET', 'POST', 'GET']);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.outcome, 'tos');
      assert.equal(res.status, 503);
    }
  });

  test('assignRuntime real AbortSignal.timeout triggers recovery GET using a fresh non-aborted signal', async () => {
    let getCount = 0;
    let postSignal: AbortSignal | undefined;
    let recoverySignal: AbortSignal | undefined;

    const res = await assignRuntime({
      accessToken: 'tok-real-timeout',
      accelerator: 'T4',
      variant: 'GPU',
      timeoutMs: 25,
      recoveryDelayMs: 0,
      fetchFn: async (_input, init) => {
        const method = init?.method ?? 'GET';
        const signal = init?.signal ?? undefined;
        assert.ok(signal instanceof AbortSignal, `Expected AbortSignal on ${method}`);
        if (method === 'GET') {
          getCount += 1;
          if (getCount === 1) {
            assert.equal(signal.aborted, false);
            return xssiJson({ token: 'xsrf-real-to' });
          }
          recoverySignal = signal;
          assert.equal(signal.aborted, false);
          return xssiJson({ endpoint: 'm-s-real-to', accelerator: 'T4', variant: 1, machineShape: 0 });
        }
        postSignal = signal;
        return await new Promise<Response>((_resolve, reject) => {
          if (signal.aborted) {
            reject(signal.reason);
            return;
          }
          // Unlike a real socket, the mock and AbortSignal.timeout alone cannot keep Node alive.
          const deadline = setTimeout(() => reject(new Error('Missing request timeout')), 1_000);
          signal.addEventListener('abort', () => {
            clearTimeout(deadline);
            reject(signal.reason);
          }, { once: true });
        });
      },
    });

    assert.equal(getCount, 2);
    assert.ok(postSignal);
    assert.equal(postSignal.aborted, true);
    assert.ok(recoverySignal);
    assert.notEqual(recoverySignal, postSignal);
    assert.equal(recoverySignal.aborted, false);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.reused, true);
      assert.equal(res.assignment.endpoint, 'm-s-real-to');
    }
  });
});

describe('colab worker handlers', () => {
  test('every declared command navigates once without starting a Colab request', async () => {
    const manifest = JSON.parse(await readFile(new URL('../orca-plugin.json', import.meta.url), 'utf8'));
    const commands = manifest.contributes.commands.map(({ id }: { id: string }) => id);
    assert.deepEqual(commands, [
      'colab.requestRuntime', 'colab.openTerminal', 'colab.manageFiles',
      'colab.scheduleScript', 'colab.monitorResources', 'colab.connectAgent',
    ]);
    let opens = 0;
    let requests = 0;
    const worker = await mountWorker({
      default: createWorkerRuntime({
        openPanel: async signal => { assert.equal(signal.aborted, false); opens++; },
        fetchFn: async () => { requests++; throw new Error('Unexpected network request'); },
      }), deactivate,
    }, { host: mockHost() });
    const take = (panel = 'colab') => worker.request('colab.command.take', undefined, { panel });
    try {
      assert.equal(await take(), null);
      for (const id of commands) {
        await worker.command(id, { id: 'ignored', run: true });
        assert.equal(worker.posts.at(-1)?.event, 'colab.command.ready');
        assert.equal(await take('other'), null);
        assert.equal(await take(), id);
        assert.equal(await take(), null);
      }
      assert.equal(opens, commands.length);
      assert.equal(requests, 0);
    } finally { await worker.deactivate(); }
  });

  test('only the latest command survives a slow panel open and manual navigation expires', async () => {
    let now = 1_000;
    let finish!: () => void;
    let start!: () => void;
    const started = new Promise<void>(resolve => { start = resolve; });
    const worker = await mountWorker({
      default: createWorkerRuntime({
        nowFn: () => now,
        openPanel: async () => {
          if (now !== 1_000) throw new Error('CLI unavailable');
          start();
          await new Promise<void>(resolve => { finish = resolve; });
        },
      }), deactivate,
    }, { host: mockHost({ storage: { 'panel-language': 'zh-CN' } }) });
    const take = () => worker.request('colab.command.take', undefined, { panel: 'colab' });
    try {
      const first = worker.command('colab.openTerminal');
      await started;
      now++;
      assert.equal(await worker.command('colab.manageFiles'), '请在侧栏打开 Colab 面板继续。');
      finish();
      await first;
      assert.equal(await take(), 'colab.manageFiles');
      assert.equal(await take(), null);
      await worker.command('colab.openTerminal');
      now += 31_000;
      assert.equal(await take(), null);
    } finally { await worker.deactivate(); }
  });

  test('plugin credentials stay in Orca secrets across reload and are independent from CLI logout', async () => {
    const host = makeSignedInHost();
    let raw = String(host.data().secrets['colab.oauth.tokens']);
    const store = (action: string, value?: string) => {
      if (action === 'get') return raw;
      raw = action === 'delete' ? '' : value!;
    };
    const activate = () => mountWorker({
      default: createWorkerRuntime(),
    }, { host });
    const outputs: string[] = [];
    const options = {
      store,
      stdout: { write: (s: string) => outputs.push(s) },
      open: async () => { throw new Error('Unexpected browser prompt'); },
      fetchFn: async (_: string, init: RequestInit) => {
        assert.equal(new Headers(init.headers).get('authorization'), 'Bearer live-access-token');
        return xssiJson({ assignments: [] });
      },
    };
    const worker = await activate();
    try {
      await worker.request('colab.bootstrap', { fast: true });
      assert.ok(JSON.parse(String(host.data().secrets['colab.oauth.session.v2'])).sessionId);
      assert.equal(host.data().secrets['colab.oauth.tokens'], undefined);
      assert.equal(JSON.stringify(host.data().storage).includes('live-'), false);
      assert.equal(await runSkill(['login'], options), 0);
    } finally { await worker.deactivate(); }
    assert.equal(await runSkill(['list'], options), 0);
    assert.equal(outputs.at(-1)?.trim(), '[]');
    const next = await activate();
    try {
      const boot = () => next.request('colab.bootstrap', { fast: true }) as Promise<{ signedIn: boolean }>;
      assert.equal((await boot()).signedIn, true);
      await runSkill(['logout'], options);
      assert.equal((await boot()).signedIn, true);
      assert.ok(host.data().storage['colab.auth.profile']);
      await next.request('colab.auth.signout');
      assert.equal((await boot()).signedIn, false);
      assert.equal(host.data().secrets['colab.oauth.session.v2'], undefined);
    } finally { await next.deactivate(); }
  });

  test('moving from the standalone vault keeps old settings dormant until the same Orca user signs in', async () => {
    for (const email of ['owner@example.com', 'another@example.com']) {
      const host = mockHost({
        storage: {
          'colab.auth.sessionId.v1': 'old-marker',
          'colab.auth.profile': { email: 'owner@example.com', updatedAt: 1, authMode: 'builtin', scopes: [] },
          'colab.scriptTasks.v1': [{
            id: 'saved', command: 'train.py', runtimeId: 'm-test', source: 'remote',
            path: 'content/train.py', startAt: null, release: false, phase: 'done', exitCode: 0,
          }],
        },
      });
      const worker = await mountWorker({
        default: createWorkerRuntime({
          fetchFn: async target => {
            const url = String(target);
            if (url.includes('oauth2.googleapis.com/token')) {
              return Response.json({ access_token: 'orca-only-access', refresh_token: 'orca-only-refresh', expires_in: 3600 });
            }
            if (url.includes('/userinfo')) return Response.json({ email });
            if (url.includes('/assignments')) return xssiJson({ assignments: [] });
            if (url.includes('/ccu-info')) return xssiJson({ currentBalance: 10 });
            throw new Error('unexpected request');
          },
        }), deactivate,
      }, { host });
      try {
        const boot = () => worker.request('colab.bootstrap', { fast: true }) as Promise<{ signedIn: boolean; scriptTasks: unknown[] }>;
        const before = await boot();
        assert.equal(before.signedIn, false);
        assert.deepEqual(before.scriptTasks, []);
        assert.ok(host.data().storage['colab.scriptTasks.v1']);
        const login = await worker.request('colab.auth.start', { lang: 'zh' }) as { authUrl: string; redirectUri: string };
        const nonce = new URL(login.authUrl).searchParams.get('state')!;
        const reply = await fetch(login.redirectUri + '/?state=' + encodeURIComponent(nonce) + '&code=good-code');
        assert.equal(reply.status, 200);
        await waitForAuthChanges(worker);
        const after = await boot();
        assert.equal(after.signedIn, true);
        assert.equal(after.scriptTasks.length, email === 'owner@example.com' ? 1 : 0);
        assert.equal(JSON.stringify(host.data().storage).includes('orca-only-'), false);
        assert.ok(host.data().secrets['colab.oauth.session.v2']);
      } finally { await worker.deactivate(); }
    }
  });

  test('a failed Orca secret write keeps the original plugin login for retry', async () => {
    const host = makeSignedInHost();
    const worker = await mountWorker({
      default: createWorkerRuntime({ sessionStore: () => createSessionStore(() => '') }),
    }, { host });
    try {
      const failed = await worker.request('colab.bootstrap', { fast: true }).then(() => false, () => true);
      assert.equal(failed, true);
      assert.ok(host.data().secrets['colab.oauth.tokens']);
      assert.equal(host.data().storage['colab.auth.sessionId.v2'], undefined);
    } finally { await worker.deactivate(); }
  });

  test('Harness installs at startup, rechecks on demand, selects exact IDs, and never copies names or credentials', async () => {
    const host = makeSignedInHost({
      storage: { 'colab.runtimeAliases.v1': { 'm-a': 'alias injected text' } },
    });
    let installs = 0;
    let fail = false;
    const worker = await mountWorker({
      default: createWorkerRuntime({
        installSkill: async previous => {
          if (fail) throw new Error('private filesystem info');
          if (installs++) assert.equal(previous['SKILL.md'], 'abc');
          return { 'SKILL.md': 'abc' };
        },
        fetchFn: async url => String(url).includes('/assignments')
          ? xssiJson({ assignments: ['m-a', 'm-b'].map(endpoint => ({
              endpoint, runtimeProxyInfo: { url: 'https://private.colab.dev', token: 'private-token' },
            })) })
          : xssiJson({ currentBalance: 2 }),
      }),
    }, { host });
    const request = (id: string, lang = 'zh', cwd?: string) =>
      worker.request('colab.harness.prompt', { id, lang, ...(cwd === undefined ? {} : { cwd }) }) as Promise<{ ok: boolean; prompt?: string; code?: string }>;
    try {
      await worker.request('colab.runtimes.list');
      assert.equal((await request('m-a\nlogin')).code, 'invalid_id');
      assert.equal((await request('m-gone')).code, 'unavailable');
      for (const invalid of ['relative', '/a/../b', '/bad\nlogin', '/x\u2028new', 'C:\\project']) {
        assert.equal((await request('m-a', 'zh', invalid)).code, 'invalid_cwd');
      }
      assert.equal(installs, 1);
      const zh = (await request('m-a')).prompt ?? '';
      const en = (await request('m-b', 'en', '  ')).prompt ?? '';
      assert.ok(zh.includes('m-a') && !zh.includes('m-b') && zh.includes('容器'));
      assert.ok(en.includes('m-b') && !en.includes('m-a') && en.includes('Colab runtime'));
      for (const text of [zh, en]) {
        assert.ok(text.includes('~/.orca/orca-colab-plugin/colab-skill/SKILL.md'));
        assert.ok(text.includes('CWD = "/content"') && text.includes('--cwd'));
        assert.equal(/private|alias|@|live-access|live-refresh|token|https:/i.test(text), false);
      }
      const path = '/work/我的 项目/"quotes" $(date) `name`';
      const { options } = await worker.request('colab.locale') as { options: { code: string }[] };
      assert.equal(options.length, 17);
      for (const { code: lang } of options) {
        const text = (await request('m-a', lang, path + '/')).prompt ?? '';
        assert.ok(text.includes('~/.orca/orca-colab-plugin/colab-skill/SKILL.md'));
        assert.ok(text.includes('`m-a`') && text.includes('--cwd "$CWD"'));
        const literal = text.split('CWD = ')[1].split('\n')[0];
        assert.equal(JSON.parse(literal), path);
        assert.equal(/\$|`|\/content/.test(literal), false);
        assert.equal(text.includes('/content'), false);
      }
      fail = true;
      assert.deepEqual(await request('m-a'), { ok: false, code: 'install_failed' });
      await worker.request('colab.auth.signout');
      assert.equal((await request('m-a')).code, 'unavailable');
    } finally {
      await worker.deactivate();
    }
  });

  test('panel language survives restart and takes precedence over the legacy settings', async () => {
    const host = mockHost({ storage: { 'colab.settings': { lang: 'zh', hw: 'T4' } } });
    const start = () => mountWorker({ default: createWorkerRuntime() }, { host });
    const worker = await start();
    try {
      const initial = await worker.request('colab.locale') as { code: string };
      assert.equal(initial.code, 'zh-CN');
      const result = await worker.request('colab.locale', { code: 'ja' }) as { code: string };
      assert.equal(result.code, 'ja');
      assert.equal(host.data().storage['panel-language'], 'ja');
    } finally {
      await worker.deactivate();
    }
    const restarted = await start();
    try {
      const next = await restarted.request('colab.bootstrap') as { settings: { lang: string; hw: string } };
      assert.equal(next.settings.lang, 'ja');
      assert.equal(next.settings.hw, 'T4');
      const auth = await restarted.request('colab.auth.start') as { redirectUri: string };
      const invalid = await fetch(auth.redirectUri + '/?state=wrong');
      assert.match(await invalid.text(), /<html lang="ja"/);
    } finally {
      await restarted.request('colab.auth.cancel').catch(() => {});
      await restarted.deactivate();
    }
  });

  test('connectivity check and settings persistence; legacy guardrail keys are ignored and never written back', async () => {
    const host = mockHost({
      storage: {
        'colab.settings': {
          allowedGpus: ['A100'],
          allowSpecMismatch: true,
          cuCap: 250,
          idleMinutes: 15,
          hw: 'L4',
        },
      },
    });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async () => new Response('', { status: 200 }),
        }),
      },
      { host }
    );

    try {
      const initialBoot = (await worker.request('colab.bootstrap')) as {
        settings: Record<string, unknown>;
      };
      assert.equal(initialBoot.settings.hw, 'L4');
      assert.equal(initialBoot.settings.highRam, false);
      assert.equal('allowSpecMismatch' in initialBoot.settings, false);
      assert.deepEqual(initialBoot.settings.targets, ['L4']);
      assert.equal('allowedGpus' in initialBoot.settings, false);
      assert.equal('cuCap' in initialBoot.settings, false);
      assert.equal('idleMinutes' in initialBoot.settings, false);
      assertNoUndefinedValues(initialBoot);

      const saved = (await worker.request('colab.settings.save', {
        authMode: 'custom',
        customClientId: 'my-client.apps.googleusercontent.com',
        customClientSecret: 'my-secret',
        allowedGpus: ['NONE', 'T4'],
        targets: ['H100', 'G4', 'nvidia_h100'],
        cuCap: 999,
        idleMinutes: 5,
        allowSpecMismatch: true,
      })) as { ok: boolean; settings: Record<string, unknown> };
      assert.equal(saved.ok, true);
      assert.equal('allowedGpus' in saved.settings, false);
      assert.equal('cuCap' in saved.settings, false);
      assert.equal('idleMinutes' in saved.settings, false);

      const stored = host.data().storage['colab.settings'] as Record<string, unknown>;
      assert.equal('allowedGpus' in stored, false);
      assert.equal('cuCap' in stored, false);
      assert.equal('idleMinutes' in stored, false);
      assert.equal('allowSpecMismatch' in stored, false);
      assert.equal(stored.hw, 'H100');
      assert.deepEqual(stored.targets, ['H100', 'G4']);
      assertNoUndefinedValues(stored);

      await worker.request('colab.settings.save', { highRam: true });
      const boot = (await worker.request('colab.bootstrap')) as {
        signedIn: boolean;
        settings: {
          authMode: string;
          customClientId: string;
          hasCustomSecret: boolean;
          targets: string[];
        };
      };
      assert.equal(boot.signedIn, false);
      assert.equal(boot.settings.authMode, 'custom');
      assert.equal(boot.settings.customClientId, 'my-client.apps.googleusercontent.com');
      assert.equal(boot.settings.hasCustomSecret, true);
      assert.deepEqual(boot.settings.targets, ['H100', 'G4']);
      assert.equal(host.data().secrets['colab.oauth.customSecret'], 'my-secret');

      const conn = (await worker.request('colab.connectivity.check')) as { ok: boolean; pingMs: number };
      assert.equal(conn.ok, true);
      assert.ok(conn.pingMs >= 1);
    } finally {
      await worker.deactivate();
    }
  });

  test('cancelling while the OAuth listener opens closes it and never advertises its URL', async () => {
    let ready!: () => void, start!: () => void, closed = 0;
    const starting = new Promise<void>(resolve => { start = resolve; });
    const worker = await mountWorker({
      default: createWorkerRuntime({
        startLoopback: async () => {
          start();
          await new Promise<void>(resolve => { ready = resolve; });
          let cancel!: (error: Error) => void;
          return {
            port: 43212, redirectUri: 'http://127.0.0.1:43212',
            waitForCallback: new Promise((_, reject) => { cancel = reject; }),
            close: async () => { closed++; cancel(new Error('OAuth sign-in cancelled')); },
          };
        },
      }), deactivate,
    }, { host: mockHost() });
    try {
      const pending = worker.request('colab.auth.start');
      await starting;
      await worker.request('colab.auth.cancel');
      ready();
      assert.deepEqual(await pending, { ok: false, code: 'cancelled' });
      assert.equal(closed, 1);
      const boot = await worker.request('colab.bootstrap', { fast: true }) as { pendingAuthUrl: string | null };
      assert.equal(boot.pendingAuthUrl, null);
      assert.equal(worker.posts.some(p => p.event === 'colab.auth.changed'), false);
    } finally { await worker.deactivate(); }
  });

  test('OAuth errors distinguish callback, token and profile stages without leaking private details', async () => {
    for (const step of ['callback', 'token', 'profile', 'denied']) {
      const logs: string[] = [];
      const runtime = createWorkerRuntime({
        startLoopback: async () => ({
          port: 43212, redirectUri: 'http://127.0.0.1:43212',
          waitForCallback: step === 'callback' ? Promise.reject(new Error('OAuth sign-in timed out'))
            : Promise.resolve({ code: 'private-code' }),
          close: async () => {},
        }),
        fetchFn: async url => {
          if (step === 'denied') return Response.json({
            error: 'invalid_grant', error_description: 'private-error@example.invalid',
          }, { status: 400 });
          if (String(url).endsWith('/token') && step === 'profile') {
            return Response.json({ access_token: 'private-token' });
          }
          throw new DOMException('The operation timed out. private-url', 'TimeoutError');
        },
      });
      const worker = await mountWorker({
        default: (orca: OrcaWorkerApi) => runtime(Object.create(orca, {
          log: { value: (message: string) => logs.push(message) },
        })), deactivate,
      }, { host: mockHost() });
      try {
        await worker.request('colab.auth.start', { lang: 'zh-CN' });
        const [event] = await waitForAuthChanges(worker);
        const message = (event?.payload as { error: string }).error;
        assert.ok(message.includes(step === 'callback' ? '等待浏览器授权'
          : step === 'profile' ? '获取 Google 账号信息' : '换取登录凭证'));
        assert.ok(message.includes(step === 'denied' ? 'invalid_grant' : '超时'));
        const stage = step === 'denied' ? 'token' : step;
        assert.ok(logs.some(line => line.includes('stage=' + stage + ' result=failed') && line.includes('elapsedMs=')));
        assert.equal(/private-|code_verifier|access_token|client_secret/.test(JSON.stringify([message, logs])), false);
      } finally { await worker.deactivate(); }
    }
  });

  test('sign-in countdown follows the active stage across panel reopen and hides the callback URL after consent', async () => {
    let now = 1_700_000_000_000;
    let consent!: (result: { code: string }) => void;
    let finishToken!: (value: Response) => void;
    let finishProfile!: (value: Response) => void;
    const worker = await mountWorker({
      default: createWorkerRuntime({
        nowFn: () => now,
        startLoopback: async () => ({
          port: 43214, redirectUri: 'http://127.0.0.1:43214',
          waitForCallback: new Promise(resolve => { consent = resolve; }), close: async () => {},
        }),
        fetchFn: async url => {
          if (String(url).endsWith('/token')) return new Promise(resolve => { finishToken = resolve; });
          if (String(url).includes('userinfo')) return new Promise(resolve => { finishProfile = resolve; });
          return xssiJson({ assignments: [] });
        },
      }), deactivate,
    }, { host: mockHost() });
    type Progress = { attempt: number; stage: string; deadlineAt: number | null };
    const boot = () => worker.request('colab.bootstrap', { fast: true }) as Promise<{
      pendingAuthUrl: string | null; pendingAuthProgress: Progress | null;
    }>;
    const settle = () => new Promise(resolve => setImmediate(resolve));
    try {
      const start = await worker.request('colab.auth.start') as { authUrl: string; pendingAuthProgress: Progress };
      const { attempt } = start.pendingAuthProgress;
      assert.deepEqual(start.pendingAuthProgress, { attempt, stage: 'callback', deadlineAt: now + 180_000 });
      now += 25_000;
      const waiting = await boot();
      assert.equal(waiting.pendingAuthUrl, start.authUrl);
      assert.deepEqual(waiting.pendingAuthProgress, start.pendingAuthProgress);
      consent({ code: 'private-code' });
      await settle();
      const token = await boot();
      assert.equal(token.pendingAuthUrl, null);
      assert.deepEqual(token.pendingAuthProgress, { attempt, stage: 'token', deadlineAt: now + 60_000 });
      now += 12_000;
      finishToken(Response.json({ access_token: 'private-token' }));
      await settle();
      const profile = await boot();
      assert.deepEqual(profile.pendingAuthProgress, { attempt, stage: 'profile', deadlineAt: now + 60_000 });
      finishProfile(Response.json({ email: 'private-account@example.invalid' }));
      await waitForAuthChanges(worker);
      const updates = worker.posts.filter(p => p.event === 'colab.auth.progress').map(p => p.payload as Progress);
      assert.deepEqual(updates.map(p => p.stage), ['token', 'profile', 'save', 'sync']);
      assert.deepEqual(updates.map(p => p.deadlineAt), [now + 48_000, now + 60_000, null, null]);
      assert.ok(updates.every(p => p.attempt === attempt));
      assert.equal(/private-|https?:|code_verifier/.test(JSON.stringify(updates)), false);
      assert.equal((await boot()).pendingAuthProgress, null);
    } finally { await worker.deactivate(); }
  });

  test('cancelling sign-in aborts a pending Google request without a late error', async () => {
    let pending: AbortSignal | undefined;
    const worker = await mountWorker({
      default: createWorkerRuntime({
        startLoopback: async () => ({
          port: 43213, redirectUri: 'http://127.0.0.1:43213',
          waitForCallback: Promise.resolve({ code: 'test' }), close: async () => {},
        }),
        fetchFn: async (_url, init) => {
          pending = init!.signal!;
          return new Promise<Response>((_, reject) => pending!.addEventListener('abort', () => reject(pending!.reason)));
        },
      }), deactivate,
    }, { host: mockHost() });
    try {
      await worker.request('colab.auth.start');
      await new Promise(resolve => setImmediate(resolve));
      assert.ok(pending);
      await worker.request('colab.auth.cancel');
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(pending.aborted, true);
      assert.equal((worker.posts.at(-1)?.payload as { finished: boolean }).finished, true);
      const boot = await worker.request('colab.bootstrap', { fast: true }) as { pendingAuthProgress: unknown };
      assert.equal(boot.pendingAuthProgress, null);
      assert.equal(worker.posts.some(post => post.event === 'colab.auth.changed'), false);
    } finally { await worker.deactivate(); }
  });

  test('sign-out wins over the delayed runtime lookup of an OAuth callback', async () => {
    let signIn!: (result: { code: string }) => void;
    let finishList!: (response: Response) => void;
    const worker = await mountWorker({
      default: createWorkerRuntime({
        startLoopback: async () => ({
          port: 43212, redirectUri: 'http://127.0.0.1:43212',
          waitForCallback: new Promise(resolve => { signIn = resolve; }), close: async () => {},
        }),
        fetchFn: async input => {
          const url = String(input);
          if (url.includes('/token')) return Response.json({ access_token: 'mock', expires_in: 3600 });
          if (url.includes('userinfo')) return Response.json({ email: 'demo@example.invalid' });
          if (url.includes('/assignments')) return new Promise(resolve => { finishList = resolve; });
          return xssiJson({});
        },
      }), deactivate,
    }, { host: mockHost() });
    try {
      await worker.request('colab.bootstrap', { fast: true });
      await worker.request('colab.auth.start');
      signIn({ code: 'only-for-test' });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(typeof finishList, 'function');
      await worker.request('colab.auth.signout');
      finishList(xssiJson({ assignments: [{ endpoint: 'm-late' }] }));
      await new Promise(resolve => setImmediate(resolve));
      const events = worker.posts.filter(p => p.event === 'colab.auth.changed');
      assert.deepEqual(events.map(p => (p.payload as { signedIn: boolean }).signedIn), [false]);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { signedIn: boolean; runtimes: unknown[] };
      assert.equal(state.signedIn, false);
      assert.deepEqual(state.runtimes, []);
    } finally { await worker.deactivate(); }
  });

  test('a failed startup deployment is retried on demand without exposing the filesystem error', async () => {
    let calls = 0;
    const host = makeSignedInHost();
    const worker = await mountWorker({
      default: createWorkerRuntime({
        installSkill: async () => {
          if (++calls === 1) throw new Error('private path');
          return { 'SKILL.md': 'ok' };
        },
        fetchFn: async input => String(input).includes('/assignments')
          ? xssiJson({ assignments: [{ endpoint: 'm-skill', accelerator: 'NONE' }] }) : xssiJson({}),
      }), deactivate,
    }, { host });
    try {
      await worker.request('colab.runtimes.list');
      assert.equal(calls, 1);
      const result = await worker.request('colab.harness.prompt', { id: 'm-skill', lang: 'zh' }) as { ok: boolean };
      assert.equal(result.ok, true);
      assert.equal(calls, 2);
      assert.equal(JSON.stringify(result).includes('private path'), false);
    } finally { await worker.deactivate(); }
  });

  test('auth flow exchanges code, emits runtimes on auth.changed, and sign-out clears caches', async () => {
    let ccuShouldFail = false;
    let now = 1_700_000_000_000;
    const host = mockHost();
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('oauth2.googleapis.com/token')) {
              return new Response(
                JSON.stringify({
                  access_token: 'access-123',
                  refresh_token: 'refresh-456',
                  expires_in: 3600,
                  scope: 'openid email https://www.googleapis.com/auth/colaboratory',
                }),
                { status: 200, headers: { 'Content-Type': 'application/json' } }
              );
            }
            if (url.includes('googleapis.com/oauth2/v2/userinfo')) {
              return new Response(
                JSON.stringify({ email: 'alice@example.com', name: 'Alice' }),
                { status: 200, headers: { 'Content-Type': 'application/json' } }
              );
            }
            if (url.includes('/tun/m/ccu-info')) {
              if (ccuShouldFail) return new Response('err', { status: 503 });
              return xssiJson({ currentBalance: 55.5, eligibleGpus: ['T4'], consumptionRateHourly: 0, assignmentsCount: 1 });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({
                assignments: [
                  {
                    endpoint: 'm-s-live',
                    accelerator: 'T4',
                    variant: 1,
                    machineShape: 0,
                    runtimeProxyInfo: {
                      url: 'https://8080-m-s-live.prod.colab.dev',
                      token: 'super-secret-proxy-token',
                      tokenExpiresInSeconds: 3600,
                    },
                  },
                ],
              });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      const started = (await worker.request('colab.auth.start', { lang: 'zh' })) as {
        authUrl: string;
        redirectUri: string;
      };
      const stateParam = new URL(started.authUrl).searchParams.get('state');
      assert.ok(stateParam);

      const cbRes = await fetch(`${started.redirectUri}/?state=${encodeURIComponent(stateParam)}&code=good-code`);
      assert.equal(cbRes.status, 200);
      const [signedIn] = await waitForAuthChanges(worker);
      const postPayload = signedIn.payload as {
        signedIn: boolean;
        profile: { email: string };
        runtimes: Array<{ id: string; firstSeenAt: number }>;
        runtimesError: string | null;
      };
      assert.equal(postPayload.signedIn, true);
      assert.equal(postPayload.profile.email, 'alice@example.com');
      assert.equal(postPayload.runtimes.length, 1);
      assert.equal(postPayload.runtimes[0].id, 'm-s-live');
      assert.equal(postPayload.runtimes[0].firstSeenAt, now);
      assert.equal(postPayload.runtimesError, null);
      assert.equal(JSON.stringify(postPayload).includes('super-secret-proxy-token'), false);
      assertNoUndefinedValues(postPayload);

      // Sign out must clear tokens, profile, lastAccountInfo, proxyCache, and firstSeenAt.
      await worker.request('colab.auth.signout');
      assert.equal(host.data().secrets['colab.oauth.session.v2'], undefined);

      const resWhileOut = (await worker.request('colab.runtimes.resources')) as {
        resources: Record<string, unknown>;
        account: unknown;
      };
      assert.deepEqual(resWhileOut.resources, {});
      assert.equal(resWhileOut.account, null);

      // Sign back in at a later timestamp with failing ccu-info: lastAccountInfo and firstSeenAt must be gone.
      now += 60_000;
      ccuShouldFail = true;
      const started2 = (await worker.request('colab.auth.start', { lang: 'en' })) as {
        authUrl: string;
        redirectUri: string;
      };
      const state2 = new URL(started2.authUrl).searchParams.get('state');
      assert.ok(state2);
      await fetch(`${started2.redirectUri}/?state=${encodeURIComponent(state2)}&code=good-code-2`);
      const changes = await waitForAuthChanges(worker, 3);
      const post2 = changes[2].payload as {
        signedIn: boolean;
        account: { cuBalance: number | null; error?: string };
        runtimes: Array<{ id: string; firstSeenAt: number }>;
      };
      assert.equal(post2.signedIn, true);
      assert.equal(post2.account.cuBalance, null);
      assert.match(post2.account.error ?? '', /503/);
      assert.equal(post2.runtimes[0].firstSeenAt, now);
    } finally {
      await worker.request('colab.auth.cancel').catch(() => {});
      await worker.deactivate();
    }
  });

  test('auth.start failure does not emit signedIn:false when valid tokens already exist', async () => {
    const host = makeSignedInHost({ expiresAt: Date.now() + 3600_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async () => xssiJson({ assignments: [] }),
        }),
      },
      { host }
    );
    try {
      const started = (await worker.request('colab.auth.start', { includeDrive: true })) as {
        authUrl: string;
        redirectUri: string;
      };
      const stateParam = new URL(started.authUrl).searchParams.get('state');
      assert.ok(stateParam);
      await fetch(`${started.redirectUri}/?state=${encodeURIComponent(stateParam)}&error=access_denied`);
      await new Promise(resolve => setTimeout(resolve, 60));

      assert.equal(worker.posts.some(post => post.event === 'colab.auth.changed'), false);
      assert.ok(host.data().secrets['colab.oauth.session.v2']);
    } finally {
      await worker.request('colab.auth.cancel').catch(() => {});
      await worker.deactivate();
    }

    // Without existing valid tokens, error emits signedIn:false.
    const anonWorker = await mountWorker({ default: createWorkerRuntime() }, { host: mockHost() });
    try {
      const started = (await anonWorker.request('colab.auth.start')) as {
        authUrl: string;
        redirectUri: string;
      };
      const stateParam = new URL(started.authUrl).searchParams.get('state');
      assert.ok(stateParam);
      await fetch(`${started.redirectUri}/?state=${encodeURIComponent(stateParam)}&error=access_denied`);
      await waitForPosts(anonWorker, 1);

      assert.equal(anonWorker.posts.length, 1);
      const payload = anonWorker.posts[0].payload as { signedIn: boolean; error?: string };
      assert.equal(payload.signedIn, false);
      assert.match(payload.error ?? '', /access_denied/);
    } finally {
      await anonWorker.request('colab.auth.cancel').catch(() => {});
      await anonWorker.deactivate();
    }
  });

  test('OAuth refresh single-flight lock, rotated token persistence, scope sync, and expired-token error handling', async () => {
    const now = 1_700_000_000_000;

    // 1. Single-flight lock + rotation + scope sync.
    let refreshCalls = 0;
    const host1 = makeSignedInHost({
      accessToken: 'expiring-soon',
      refreshToken: 'ref-1',
      expiresAt: now + 60_000,
      scope: 'openid https://www.googleapis.com/auth/colaboratory',
      profileScopes: ['openid', 'https://www.googleapis.com/auth/colaboratory'],
    });
    const w1 = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('oauth2.googleapis.com/token')) {
              refreshCalls += 1;
              await new Promise(resolve => setTimeout(resolve, 30));
              return new Response(
                JSON.stringify({
                  access_token: 'fresh-access',
                  refresh_token: 'ref-rotated',
                  expires_in: 3600,
                  scope: `openid https://www.googleapis.com/auth/colaboratory ${DRIVE_FILE_SCOPE}`,
                }),
                { status: 200 }
              );
            }
            if (url.includes('/tun/m/ccu-info')) return xssiJson({ currentBalance: 10 });
            if (url.includes('/tun/m/assignments')) return xssiJson({ assignments: [] });
            return new Response('', { status: 404 });
          },
        }),
      },
      { host: host1 }
    );
    try {
      const [b1, b2, listRes] = await Promise.all([
        w1.request('colab.bootstrap'),
        w1.request('colab.bootstrap'),
        w1.request('colab.runtimes.list'),
      ]);
      assert.equal(refreshCalls, 1);
      const boot1 = b1 as { signedIn: boolean; profile: { scopes: string[] } };
      const boot2 = b2 as { signedIn: boolean; profile: { scopes: string[] } };
      assert.equal(boot1.signedIn, true);
      assert.equal(boot2.signedIn, true);
      assert.ok(boot1.profile.scopes.includes(DRIVE_FILE_SCOPE));
      assert.equal((listRes as { signedIn: boolean }).signedIn, true);

      const stored = JSON.parse(String(host1.data().secrets['colab.oauth.session.v2']));
      assert.equal(stored.accessToken, 'fresh-access');
      assert.equal(stored.refreshToken, 'ref-rotated');
      const storedProfile = host1.data().storage['colab.auth.profile'] as { scopes: string[] };
      assert.ok(storedProfile.scopes.includes(DRIVE_FILE_SCOPE));
    } finally {
      await w1.deactivate();
    }

    // 2. Already-expired token + transient 503 refresh failure -> error, NOT expired token; secret preserved.
    const host2 = makeSignedInHost({
      accessToken: 'already-expired',
      refreshToken: 'ref-2',
      expiresAt: now - 10_000,
    });
    let usedExpiredToken = false;
    const w2 = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            if (url.includes('oauth2.googleapis.com/token')) {
              return new Response('unavailable', { status: 503 });
            }
            const auth = new Headers(init?.headers).get('Authorization');
            if (auth === 'Bearer already-expired') usedExpiredToken = true;
            return new Response('', { status: 200 });
          },
        }),
      },
      { host: host2 }
    );
    try {
      const boot = (await w2.request('colab.bootstrap')) as { signedIn: boolean; authError: string | null };
      assert.equal(boot.signedIn, false);
      assert.match(boot.authError ?? '', /503/);
      assert.equal(usedExpiredToken, false);
      assert.ok(host2.data().secrets['colab.oauth.session.v2']);
    } finally {
      await w2.deactivate();
    }

    // 2b. Near-expiry (still valid) token + transient 503 refresh failure -> keeps using still-valid token.
    const host2b = makeSignedInHost({
      accessToken: 'still-valid',
      refreshToken: 'ref-2b',
      expiresAt: now + 60_000,
    });
    const w2b = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            if (url.includes('oauth2.googleapis.com/token')) return new Response('unavailable', { status: 503 });
            assert.equal(new Headers(init?.headers).get('Authorization'), 'Bearer still-valid');
            if (url.includes('/tun/m/ccu-info')) return xssiJson({ currentBalance: 9 });
            if (url.includes('/tun/m/assignments')) return xssiJson({ assignments: [] });
            return new Response('', { status: 404 });
          },
        }),
      },
      { host: host2b }
    );
    try {
      const boot2b = (await w2b.request('colab.bootstrap')) as { signedIn: boolean; account: { cuBalance: number } };
      assert.equal(boot2b.signedIn, true);
      assert.equal(boot2b.account.cuBalance, 9);
      assert.ok(host2b.data().secrets['colab.oauth.session.v2']);
    } finally {
      await w2b.deactivate();
    }

    // 3. invalid_grant clears secret.
    const host3 = makeSignedInHost({ expiresAt: now + 60_000 });
    const w3 = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async () => new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 }),
        }),
      },
      { host: host3 }
    );
    try {
      const boot3 = (await w3.request('colab.bootstrap')) as { signedIn: boolean; authError: string | null };
      assert.equal(boot3.signedIn, false);
      assert.match(boot3.authError ?? '', /expired/i);
      assert.equal(host3.data().secrets['colab.oauth.session.v2'], undefined);
    } finally {
      await w3.deactivate();
    }

    // 4. Missing profile + transient userinfo failure returns explicit error (not silent signedIn:false).
    const host4 = makeSignedInHost({ expiresAt: now + 3600_000, includeProfile: false });
    const w4 = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async input => {
            if (String(input).includes('oauth2/v2/userinfo')) {
              return new Response('boom', { status: 502 });
            }
            return xssiJson({ assignments: [] });
          },
        }),
      },
      { host: host4 }
    );
    try {
      const boot4 = (await w4.request('colab.bootstrap')) as { signedIn: boolean; authError: string | null };
      assert.equal(boot4.signedIn, false);
      assert.match(boot4.authError ?? '', /502/);
      assert.ok(host4.data().secrets['colab.oauth.session.v2']);
    } finally {
      await w4.deactivate();
    }
  });

  test('loadAccountInfoSafe preserves cached fields on { error } return', async () => {
    let fail = false;
    const host = makeSignedInHost();
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('/tun/m/ccu-info')) {
              if (fail) return new Response('rate limited', { status: 429 });
              return xssiJson({
                currentBalance: 120.5,
                eligibleGpus: ['T4', 'L4'],
                consumptionRateHourly: 1.19,
                assignmentsCount: 1,
              });
            }
            if (url.includes('/tun/m/assignments')) return xssiJson({ assignments: [] });
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );
    try {
      const first = (await worker.request('colab.runtimes.list')) as {
        account: { cuBalance: number; consumptionRateHourly: number; assignmentsCount: number; eligibleModels: string[] };
      };
      assert.equal(first.account.cuBalance, 120.5);
      assert.equal(first.account.consumptionRateHourly, 1.19);
      assert.equal(first.account.assignmentsCount, 1);

      fail = true;
      const second = (await worker.request('colab.runtimes.list')) as {
        account: {
          cuBalance: number | null;
          consumptionRateHourly: number | null;
          assignmentsCount: number | null;
          eligibleModels: string[] | null;
          error?: string;
        };
      };
      assert.equal(second.account.cuBalance, 120.5);
      assert.equal(second.account.consumptionRateHourly, 1.19);
      assert.equal(second.account.assignmentsCount, 1);
      assert.deepEqual(second.account.eligibleModels, ['T4', 'L4']);
      assert.match(second.account.error ?? '', /429/);
      assertNoUndefinedValues(second);
    } finally {
      await worker.deactivate();
    }
  });

  test('runtimes.list, resources (XSSI, untrusted proxy, 401 single refresh, proactive refresh), and release (incl. 404 sync)', async () => {
    let now = 1_700_000_000_000;
    let assignmentsCalls = 0;
    let proxyVersion = 1;
    let proxyTtl = 3600;
    let proxyUrlHost = '8080-m-1.prod.colab.dev';
    let force401Once = false;
    let force401Always = false;
    let resourceCalls = 0;
    let activeRuntimes = ['m-1'];
    let unassignStatus = 204;

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            const headers = new Headers(init?.headers);

            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 50, eligibleGpus: ['T4'], consumptionRateHourly: 0, assignmentsCount: activeRuntimes.length });
            }
            if (url.includes('/tun/m/assignments')) {
              assignmentsCalls += 1;
              return xssiJson({
                assignments: activeRuntimes.map(ep => ({
                  endpoint: ep,
                  accelerator: 'T4',
                  variant: 1,
                  machineShape: 0,
                  runtimeProxyInfo: {
                    url: `https://${proxyUrlHost}`,
                    token: `ptok-v${proxyVersion}`,
                    tokenExpiresInSeconds: proxyTtl,
                  },
                })),
              });
            }
            if (url === `https://${proxyUrlHost}/api/colab/resources`) {
              resourceCalls += 1;
              assert.equal(headers.get('Authorization'), 'Bearer live-access-token');
              if (force401Always) return new Response('nope', { status: 401 });
              if (force401Once) {
                force401Once = false;
                proxyVersion = 2;
                return new Response('stale', { status: 401 });
              }
              return xssiJson({
                memory: { totalBytes: 16_000_000_000, freeBytes: 4_000_000_000 },
                disks: [
                  { filesystem: { label: 'tmp', totalBytes: 100, usedBytes: 10 } },
                  { filesystem: { label: 'kernel', totalBytes: 100_000_000_000, usedBytes: 25_000_000_000 } },
                ],
                gpus: [
                  {
                    name: 'Tesla T4',
                    memoryUsedBytes: 2_000_000_000,
                    memoryTotalBytes: 16_000_000_000,
                    gpuUtilization: 0.4,
                    memoryUtilization: 0.125,
                  },
                ],
              });
            }
            if (url === `https://${proxyUrlHost}/api/kernels`) {
              assert.equal(headers.get('Authorization'), null);
              return xssiJson([
                { id: 'k-1', name: 'python3', execution_state: 'idle' },
              ]);
            }
            if (url.includes('/tun/m/unassign/')) {
              if (unassignStatus === 404) return new Response('gone', { status: 404 });
              if (method === 'GET') return xssiJson({ token: 'xsrf-rel' });
              assert.equal(headers.get('X-Goog-Colab-Token'), 'xsrf-rel');
              assert.equal(init?.body, '{}');
              activeRuntimes = activeRuntimes.filter(id => !url.includes(`/unassign/${id}`));
              return new Response(null, { status: unassignStatus });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // List runtimes: proxy credentials must never leak.
      const listed = (await worker.request('colab.runtimes.list')) as {
        signedIn: boolean;
        runtimes: Array<{ id: string; colabUrl: string; firstSeenAt: number }>;
      };
      assert.equal(listed.signedIn, true);
      assert.equal(listed.runtimes.length, 1);
      assert.equal(listed.runtimes[0].colabUrl, buildColabUrl('m-1'));
      assert.equal(JSON.stringify(listed).includes('ptok-v1'), false);
      assert.equal(JSON.stringify(listed).includes('prod.colab.dev'), false);
      assert.equal(assignmentsCalls, 1);
      assertNoUndefinedValues(listed);

      // Resources fetch: uses cached proxy creds (no extra assignments call).
      const res1 = (await worker.request('colab.runtimes.resources')) as {
        resources: Record<string, { memoryUsedBytes: number; diskLabel: string; diskUsedBytes: number; kernelCount: number; activeKernelCount: number }>;
      };
      assert.equal(assignmentsCalls, 1);
      assert.equal(res1.resources['m-1'].memoryUsedBytes, 12_000_000_000);
      assert.equal(res1.resources['m-1'].diskLabel, 'kernel');
      assert.equal(res1.resources['m-1'].diskUsedBytes, 25_000_000_000);
      assert.equal(res1.resources['m-1'].kernelCount, 1);
      assert.equal(res1.resources['m-1'].activeKernelCount, 0);
      assert.equal('idleSinceMs' in res1.resources['m-1'], false);
      assert.equal('lastActivityAt' in res1.resources['m-1'], false);
      assertNoUndefinedValues(res1);

      // Proxy 401 triggers exactly one refresh and succeeds.
      force401Once = true;
      const res2 = (await worker.request('colab.runtimes.resources', { ids: ['m-1'] })) as {
        resources: Record<string, { kernelCount?: number }>;
      };
      assert.equal(assignmentsCalls, 2);
      assert.equal(res2.resources['m-1'].kernelCount, 1);

      // Persistent 401 triggers only one refresh (no infinite loop) and returns error.
      const beforeResourceCalls = resourceCalls;
      force401Always = true;
      const res3 = (await worker.request('colab.runtimes.resources', { ids: ['m-1'] })) as {
        resources: Record<string, { error?: string }>;
      };
      assert.equal(assignmentsCalls, 3);
      assert.equal(resourceCalls - beforeResourceCalls, 2);
      assert.match(res3.resources['m-1'].error ?? '', /401/);
      force401Always = false;

      // Untrusted proxy URL is rejected without calling fetch on the host.
      proxyUrlHost = '8080-m-1.prod.colab.dev.evil.com';
      await worker.request('colab.runtimes.list');
      assert.equal(assignmentsCalls, 4);
      const callsBeforeUntrusted = resourceCalls;
      const untrustedRes = (await worker.request('colab.runtimes.resources', { ids: ['m-1'] })) as {
        resources: Record<string, { error?: string }>;
      };
      assert.equal(resourceCalls, callsBeforeUntrusted);
      assert.match(untrustedRes.resources['m-1'].error ?? '', /untrusted/i);

      // A two-minute credential is refreshed at its midpoint, not on every poll.
      proxyUrlHost = '8080-m-1.prod.colab.dev';
      proxyTtl = 120; // 2 min
      await worker.request('colab.runtimes.list');
      assert.equal(assignmentsCalls, 5);
      proxyTtl = 3600;
      now += 59_999;
      await worker.request('colab.runtimes.resources', { ids: ['m-1'] });
      assert.equal(assignmentsCalls, 5);
      now++;
      await worker.request('colab.runtimes.resources', { ids: ['m-1'] });
      assert.equal(assignmentsCalls, 6);

      // Release with 404 prunes and re-syncs runtimes.
      unassignStatus = 404;
      activeRuntimes = [];
      const rel404 = (await worker.request('colab.runtimes.release', { id: 'm-1' })) as {
        ok: boolean;
        runtimes?: unknown[];
        error?: string;
      };
      assert.equal(rel404.ok, false);
      assert.deepEqual(rel404.runtimes, []);
      assert.match(rel404.error ?? '', /404/);

      // Release with 204 succeeds and returns synced runtimes.
      activeRuntimes = ['m-2'];
      await worker.request('colab.runtimes.list');
      unassignStatus = 204;
      const relOk = (await worker.request('colab.runtimes.release', { id: 'm-2' })) as {
        ok: boolean;
        runtimes?: unknown[];
      };
      assert.equal(relOk.ok, true);
      assert.deepEqual(relOk.runtimes, []);
      assertNoUndefinedValues(relOk);
    } finally {
      await worker.deactivate();
    }
  });

  test('a delayed 401 from a resource poll cannot refresh an old account after sign-out', async () => {
    let reply!: (res: Response) => void;
    let lists = 0;
    const host = makeSignedInHost();
    const worker = await mountWorker({
      default: createWorkerRuntime({ fetchFn: async input => {
        const path = new URL(String(input)).pathname;
        if (path.endsWith('/assignments')) {
          lists++;
          return xssiJson({ assignments: [{ endpoint: 'm-old', runtimeProxyInfo: {
            url: 'https://8080-m-old.prod.colab.dev', token: 'mock-proxy', tokenExpiresInSeconds: 3600,
          } }] });
        }
        if (path.endsWith('/api/colab/resources')) return new Promise(resolve => { reply = resolve; });
        return xssiJson([]);
      } }), deactivate,
    }, { host });
    try {
      await worker.request('colab.runtimes.list');
      const pending = worker.request('colab.runtimes.resources', { ids: ['m-old'] });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(typeof reply, 'function');
      await worker.request('colab.auth.signout');
      reply(new Response(null, { status: 401 }));
      assert.deepEqual((await pending as { resources: unknown }).resources, {});
      assert.equal(lists, 1);
      const boot = await worker.request('colab.bootstrap', { fast: true }) as { runtimes: unknown[] };
      assert.deepEqual(boot.runtimes, []);
    } finally { await worker.deactivate(); }
  });

  test('runtimes.restart RPC handles 403 single refresh, vanished endpoint, 0 kernels, and list prunes firstSeenAt', async () => {
    let now = 1_700_000_000_000;
    let active = ['m-1'];
    let proxyVersion = 1;
    let force403Once = true;
    let firstKernelRestarts = 0;
    let kernels: Array<{ id: string; name: string }> = [{ id: 'k-1', name: 'python3' }];
    let assignmentsCalls = 0;

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            const headers = new Headers(init?.headers);
            if (url.includes('/tun/m/ccu-info')) return xssiJson({ currentBalance: 40 });
            if (url.includes('/tun/m/assignments')) {
              assignmentsCalls += 1;
              return xssiJson({
                assignments: active.map(ep => ({
                  endpoint: ep,
                  accelerator: 'T4',
                  variant: 1,
                  runtimeProxyInfo: {
                    url: `https://8080-${ep}.prod.colab.dev`,
                    token: `tok-${proxyVersion}`,
                    tokenExpiresInSeconds: 3600,
                  },
                })),
              });
            }
            if (url.endsWith('/api/kernels') && method === 'GET') {
              if (force403Once && headers.get('X-Colab-Runtime-Proxy-Token') === 'tok-1') {
                force403Once = false;
                proxyVersion = 2;
                return new Response('forbidden', { status: 403 });
              }
              return xssiJson(kernels);
            }
            if (url.endsWith('/api/kernels/k-2/restart')) return new Response(null, { status: 403 });
            if (url.endsWith('/api/kernels/k-1/restart') && method === 'POST') {
              firstKernelRestarts++;
              return new Response(JSON.stringify({ id: 'k-1' }), { status: 200 });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      const list1 = (await worker.request('colab.runtimes.list')) as { runtimes: Array<{ firstSeenAt: number }> };
      const firstSeen = list1.runtimes[0].firstSeenAt;
      assert.equal(firstSeen, now);
      assert.equal(assignmentsCalls, 1);

      // Repeated list preserves firstSeenAt.
      now += 10_000;
      const list2 = (await worker.request('colab.runtimes.list')) as { runtimes: Array<{ firstSeenAt: number }> };
      assert.equal(list2.runtimes[0].firstSeenAt, firstSeen);
      assert.equal(assignmentsCalls, 2);

      // 403 on kernel list refreshes proxy once and succeeds.
      const restartOk = (await worker.request('colab.runtimes.restart', { id: 'm-1' })) as {
        ok: boolean;
        restartedCount: number;
        failedCount: number;
        message: string;
        status?: unknown;
      };
      assert.equal(assignmentsCalls, 3);
      assert.equal(restartOk.ok, true);
      assert.equal(restartOk.restartedCount, 1);
      assert.equal(restartOk.failedCount, 0);
      assert.equal('status' in restartOk, false);
      assertNoUndefinedValues(restartOk);
      // An auth error on the second kernel must not replay the first restart.
      kernels.push({ id: 'k-2', name: 'python3' });
      const partial = await worker.request('colab.runtimes.restart', { id: 'm-1' }) as {
        ok: boolean; restartedCount: number; failedCount: number;
      };
      assert.equal(partial.ok, false);
      assert.equal(partial.restartedCount, 1);
      assert.equal(partial.failedCount, 1);
      assert.equal(firstKernelRestarts, 2);
      assert.equal(assignmentsCalls, 3);

      // 0 kernels succeeds with expected message.
      kernels = [];
      const restartZero = (await worker.request('colab.runtimes.restart', { id: 'm-1' })) as {
        ok: boolean;
        restartedCount: number;
        message: string;
      };
      assert.equal(restartZero.ok, true);
      assert.equal(restartZero.restartedCount, 0);
      assert.equal(restartZero.message, 'No active kernel to restart');

      // Missing ID and invalid release ID fail cleanly.
      const missingId = (await worker.request('colab.runtimes.restart', {})) as { ok: boolean; error?: string };
      assert.equal(missingId.ok, false);
      assert.ok(missingId.error);
      const badRelease = (await worker.request('colab.runtimes.release', { id: '../bad' })) as { ok: boolean; error?: string };
      assert.equal(badRelease.ok, false);
      assert.match(badRelease.error ?? '', /invalid/i);

      // Endpoint vanishes -> pruned from cache; restart reports not found; reappearing gets new firstSeenAt.
      active = [];
      await worker.request('colab.runtimes.list');
      const restartGone = (await worker.request('colab.runtimes.restart', { id: 'm-1' })) as { ok: boolean; error?: string };
      assert.equal(restartGone.ok, false);
      assert.match(restartGone.error ?? '', /not found/i);

      now += 60_000;
      active = ['m-1'];
      const list3 = (await worker.request('colab.runtimes.list')) as { runtimes: Array<{ firstSeenAt: number }> };
      assert.equal(list3.runtimes[0].firstSeenAt, now);
      assert.deepEqual(host.refusals, []);
    } finally {
      await worker.deactivate();
    }
  });

  test('custom auth mode fails with invalid_params when client credentials are missing', async () => {
    const host = mockHost({
      storage: {
        'colab.settings': { authMode: 'custom', customClientId: '' },
      },
    });
    const worker = await mountWorker({ default: createWorkerRuntime() }, { host });
    try {
      await assert.rejects(
        () => worker.request('colab.auth.start'),
        err => Boolean(err && typeof err === 'object' && 'code' in err && err.code === 'invalid_params')
      );
    } finally {
      await worker.request('colab.auth.cancel').catch(() => {});
      await worker.deactivate();
    }
  });

  test('auth.start requests drive.file only when includeDrive is true and persists mountDrive', async () => {
    const host = mockHost();
    const worker = await mountWorker({ default: createWorkerRuntime() }, { host });
    try {
      const withoutDrive = (await worker.request('colab.auth.start', {
        includeDrive: false,
        lang: 'zh',
      })) as { authUrl: string };
      const scopesNoDrive = new URL(withoutDrive.authUrl).searchParams.get('scope')?.split(/\s+/) ?? [];
      assert.equal(scopesNoDrive.includes(DRIVE_FILE_SCOPE), false);
      assert.equal((host.data().storage['colab.settings'] as { mountDrive?: boolean }).mountDrive, false);

      const withDrive = (await worker.request('colab.auth.start', {
        includeDrive: true,
        lang: 'en',
      })) as { authUrl: string };
      const scopesWithDrive = new URL(withDrive.authUrl).searchParams.get('scope')?.split(/\s+/) ?? [];
      assert.equal(scopesWithDrive.includes(DRIVE_FILE_SCOPE), true);
      assert.equal((host.data().storage['colab.settings'] as { mountDrive?: boolean }).mountDrive, true);

      await worker.request('colab.auth.cancel');
    } finally {
      await worker.request('colab.auth.cancel').catch(() => {});
      await worker.deactivate();
    }
  });

  test('bootstrap includes account quota summary when signed in and rejects removed colab.account.info', async () => {
    const anonWorker = await mountWorker({ default: createWorkerRuntime() }, { host: mockHost() });
    try {
      await assert.rejects(() => anonWorker.request('colab.account.info'));
    } finally {
      await anonWorker.deactivate();
    }

    const host = makeSignedInHost();
    const signedWorker = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('tun/m/ccu-info')) {
              return xssiJson({
                currentBalance: 97.5,
                eligibleGpus: ['T4', 'L4', 'A100'],
              });
            }
            if (url.includes('tun/m/assignments')) {
              return xssiJson({ assignments: [] });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );
    try {
      const boot = (await signedWorker.request('colab.bootstrap')) as {
        signedIn: boolean;
        account: { cuBalance: number; eligibleModels: string[] };
        runtimes: unknown[];
        runtimesError: string | null;
      };
      assert.equal(boot.signedIn, true);
      assert.equal(boot.account.cuBalance, 97.5);
      assert.deepEqual(boot.account.eligibleModels, ['T4', 'L4', 'A100']);
      assert.equal('monthlyEstimatedCu' in boot.account, false);
      assert.deepEqual(boot.runtimes, []);
      assert.equal(boot.runtimesError, null);
      assertNoUndefinedValues(boot);
    } finally {
      await signedWorker.deactivate();
    }
  });

  test('runtimes.start normalizes accelerator/variant, clamps highRam (single-shape and 0-CU free), caches proxy in memory, and falls back when /assignments lags', async () => {
    const now = 1_700_000_000_000;

    // 1. Paid account: CPU -> NONE/DEFAULT + shape=hm + /assignments lag fallback + proxy secret stripping & memory cache.
    const assignRequests: URL[] = [];
    let assignmentsCalls = 0;
    let lagAssignments = true;
    const active: Array<{ endpoint: string; accelerator: string; variant: number; machineShape: number }> = [];
    const host1 = makeSignedInHost({
      expiresAt: now + 86_400_000,
      storage: { 'colab.settings': { hw: 'T4', highRam: true } },
    });
    const w1 = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            const headers = new Headers(init?.headers);
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 50, eligibleGpus: ['T4', 'L4', 'A100'], eligibleTpus: ['v5e-1'], assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              assignmentsCalls += 1;
              if (lagAssignments) return xssiJson({ assignments: [] });
              return xssiJson({
                assignments: active.map(item => ({
                  ...item,
                  runtimeProxyInfo: {
                    url: `https://8080-${item.endpoint}.prod.colab.dev`,
                    token: `listed-secret-${item.endpoint}`,
                    tokenExpiresInSeconds: 3600,
                  },
                })),
              });
            }
            if (url.includes('/tun/m/assign')) {
              const parsed = new URL(url);
              if (method === 'GET') {
                assignRequests.push(parsed);
                return xssiJson({ token: 'xsrf-start' });
              }
              const accel = parsed.searchParams.get('accelerator') ?? 'NONE';
              const variantStr = parsed.searchParams.get('variant') ?? 'DEFAULT';
              const shape = parsed.searchParams.get('shape');
              const ep = `m-s-${accel.toLowerCase()}`;
              const variantNum = variantStr === 'GPU' ? 1 : variantStr === 'TPU' ? 2 : 0;
              const machineShape = shape === 'hm' ? 1 : 0;
              active.push({ endpoint: ep, accelerator: accel, variant: variantNum, machineShape });
              return xssiJson({
                endpoint: ep,
                accelerator: accel,
                variant: variantNum,
                machineShape,
                runtimeProxyInfo: {
                  url: `https://8080-${ep}.prod.colab.dev`,
                  token: `assign-secret-${ep}`,
                  tokenExpiresInSeconds: 1800,
                },
              });
            }
            if (url === 'https://8080-m-s-none.prod.colab.dev/api/colab/resources') {
              assert.equal(headers.get('X-Colab-Runtime-Proxy-Token'), 'assign-secret-m-s-none');
              return xssiJson({
                memory: { totalBytes: 51_000_000_000, freeBytes: 40_000_000_000 },
                disks: [{ filesystem: { label: 'kernel', totalBytes: 100_000_000_000, usedBytes: 10_000_000_000 } }],
                gpus: [],
              });
            }
            if (url === 'https://8080-m-s-none.prod.colab.dev/api/kernels') {
              assert.equal(headers.get('X-Colab-Runtime-Proxy-Token'), 'assign-secret-m-s-none');
              return xssiJson([]);
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host: host1 }
    );

    try {
      const cpuStart = (await w1.request('colab.runtimes.start', { hw: 'cpu', highRam: true })) as {
        ok: boolean;
        runtime: { id: string; accelerator: string; variant: string; highRam: boolean; firstSeenAt: number; colabUrl: string };
        runtimes: Array<{ id: string }>;
        account: { cuBalance: number };
      };
      assert.equal(cpuStart.ok, true);
      assert.equal(cpuStart.runtime.id, 'm-s-none');
      assert.equal(cpuStart.runtime.accelerator, 'NONE');
      assert.equal(cpuStart.runtime.variant, 'DEFAULT');
      assert.equal(cpuStart.runtime.highRam, true);
      assert.equal(cpuStart.runtime.firstSeenAt, now);
      assert.equal(cpuStart.runtime.colabUrl, buildColabUrl('m-s-none'));
      assert.deepEqual(cpuStart.runtimes.map(r => r.id), ['m-s-none']);
      assert.equal(cpuStart.account.cuBalance, 50);
      assert.equal(assignRequests[0].searchParams.get('accelerator'), 'NONE');
      assert.equal(assignRequests[0].searchParams.get('variant'), 'DEFAULT');
      assert.equal(assignRequests[0].searchParams.get('shape'), 'hm');
      // Proxy secrets must never leak in start RPC response.
      const serialized = JSON.stringify(cpuStart);
      assert.equal(serialized.includes('assign-secret-m-s-none'), false);
      assert.equal(serialized.includes('prod.colab.dev'), false);
      assertNoUndefinedValues(cpuStart);

      // Proxy from /assign must be cached in memory even though /assignments lagged:
      // calling resources right away must NOT trigger an extra /assignments call.
      const beforeResListCalls = assignmentsCalls;
      const resCached = (await w1.request('colab.runtimes.resources', { ids: ['m-s-none'] })) as {
        resources: Record<string, { memoryUsedBytes: number; kernelCount: number }>;
      };
      assert.equal(assignmentsCalls, beforeResListCalls);
      assert.equal(resCached.resources['m-s-none'].memoryUsedBytes, 11_000_000_000);
      assert.equal(resCached.resources['m-s-none'].kernelCount, 0);

      // Single-shape TPU/GPU (v5e-1 and L4) with highRam: true clamps shape=hm off.
      lagAssignments = false;
      const tpuStart = (await w1.request('colab.runtimes.start', { hw: 'v5e-1', highRam: true })) as {
        ok: boolean;
        runtime: { id: string; accelerator: string; variant: string; highRam: boolean };
      };
      assert.equal(tpuStart.ok, true);
      assert.equal(tpuStart.runtime.accelerator, 'V5E1');
      assert.equal(tpuStart.runtime.variant, 'TPU');
      assert.equal(tpuStart.runtime.highRam, false);
      assert.equal(assignRequests[1].searchParams.get('accelerator'), 'V5E1');
      assert.equal(assignRequests[1].searchParams.get('variant'), 'TPU');
      assert.equal(assignRequests[1].searchParams.has('shape'), false);

      const l4Start = (await w1.request('colab.runtimes.start', { hw: 'nvidia_l4', highRam: true })) as {
        ok: boolean;
        runtime: { accelerator: string; variant: string; highRam: boolean };
      };
      assert.equal(l4Start.ok, true);
      assert.equal(l4Start.runtime.accelerator, 'L4');
      assert.equal(l4Start.runtime.variant, 'GPU');
      assert.equal(l4Start.runtime.highRam, false);
      assert.equal(assignRequests[2].searchParams.has('shape'), false);
    } finally {
      await w1.deactivate();
    }

    // 2. 0-CU free account with settings default highRam: true clamps effective highRam to false unless explicitly overridden.
    const freeAssignUrls: URL[] = [];
    const hostFree = makeSignedInHost({
      expiresAt: now + 86_400_000,
      storage: { 'colab.settings': { hw: 'T4', highRam: true } },
    });
    const wFree = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 0, eligibleGpus: ['T4'], consumptionRateHourly: 0, assignmentsCount: 0 });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({ assignments: [] });
            }
            if (url.includes('/tun/m/assign')) {
              const parsed = new URL(url);
              if (method === 'GET') {
                freeAssignUrls.push(parsed);
                return xssiJson({ token: 'xsrf-free' });
              }
              return xssiJson({
                endpoint: 'm-s-free-t4',
                accelerator: 'T4',
                variant: 1,
                machineShape: parsed.searchParams.get('shape') === 'hm' ? 1 : 0,
              });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host: hostFree }
    );
    try {
      // Uses settings default highRam: true -> clamped to false for 0-CU free account!
      const clampedStart = (await wFree.request('colab.runtimes.start', { hw: 'T4' })) as {
        ok: boolean;
        runtime: { accelerator: string; highRam: boolean };
      };
      assert.equal(clampedStart.ok, true);
      assert.equal(clampedStart.runtime.accelerator, 'T4');
      assert.equal(clampedStart.runtime.highRam, false);
      assert.equal(freeAssignUrls[0].searchParams.has('shape'), false);

      // Explicit highRam: true overrides settings-default clamping.
      const explicitStart = (await wFree.request('colab.runtimes.start', { hw: 'T4', highRam: true })) as {
        ok: boolean;
        runtime: { highRam: boolean };
      };
      assert.equal(explicitStart.ok, true);
      assert.equal(explicitStart.runtime.highRam, true);
      assert.equal(freeAssignUrls[1].searchParams.get('shape'), 'hm');
    } finally {
      await wFree.deactivate();
    }
  });

  test('runtimes.start handles mismatch auto-release, ignores retired settings and propagates failure outcomes', async () => {
    const now = 1_700_000_000_000;
    let mode: 'mismatch_post' | 'mismatch_omitted_shape' | 'captcha' | 'too_many' | 'tos' | 'quota' | 'denylisted' = 'mismatch_post';
    let unassignCount = 0;
    let active: Array<{ endpoint: string; accelerator: string; variant: number; machineShape: number }> = [];

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 80, eligibleGpus: ['T4', 'A100'], assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({ assignments: active });
            }
            if (url.includes('/tun/m/unassign/')) {
              if (method === 'GET') return xssiJson({ token: 'xsrf-unassign' });
              unassignCount += 1;
              active = active.filter(item => !url.includes(`/unassign/${item.endpoint}`));
              return new Response(null, { status: 204 });
            }
            if (url.includes('/tun/m/assign')) {
              if (mode === 'captcha') {
                return xssiJson({ token: 'xsrf-cap', p: true });
              }
              if (method === 'GET') {
                return xssiJson({ token: 'xsrf-assign' });
              }
              if (mode === 'too_many') return new Response('', { status: 412 });
              if (mode === 'tos') return new Response('unavailable', { status: 503 });
              if (mode === 'quota') return xssiJson({ outcome: 1 }, 200);
              if (mode === 'denylisted') return xssiJson({ outcome: 5 }, 200);
              if (mode === 'mismatch_omitted_shape') {
                active = [{ endpoint: 'm-s-omit', accelerator: 'T4', variant: 1, machineShape: 0 }];
                return xssiJson({
                  endpoint: 'm-s-omit',
                  accelerator: 'T4',
                  variant: 1,
                  // machineShape omitted -> verifyOrReleaseAssignment consults /assignments
                });
              }
              active = [{ endpoint: 'm-s-wrong', accelerator: 'T4', variant: 1, machineShape: 0 }];
              return xssiJson({
                endpoint: 'm-s-wrong',
                accelerator: 'T4',
                variant: 1,
                machineShape: 0,
                runtimeProxyInfo: {
                  url: 'https://8080-m-s-wrong.prod.colab.dev',
                  token: 'wrong-proxy-tok',
                  tokenExpiresInSeconds: 3600,
                },
              });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 1. A mismatched allocation is released.
      mode = 'mismatch_post';
      const mismatchRes = (await worker.request('colab.runtimes.start', {
        hw: 'A100',
        highRam: true,
      })) as {
        ok: boolean;
        released: boolean;
        outcome: string;
        mismatchReason: string;
        actualSpec: { endpoint: string; accelerator: string; variant: string; highRam: boolean };
        runtimes: unknown[];
        account: { cuBalance: number };
        error: string;
      };
      assert.equal(unassignCount, 1);
      assert.equal(mismatchRes.ok, false);
      assert.equal(mismatchRes.released, true);
      assert.equal(mismatchRes.outcome, 'mismatch');
      assert.match(mismatchRes.mismatchReason, /Accelerator mismatch/i);
      assert.deepEqual(mismatchRes.actualSpec, {
        endpoint: 'm-s-wrong',
        accelerator: 'T4',
        variant: 'GPU',
        highRam: false,
      });
      assert.deepEqual(mismatchRes.runtimes, []);
      assert.equal(mismatchRes.account.cuBalance, 80);
      assertNoUndefinedValues(mismatchRes);

      // Released runtime must not remain in proxyCache.
      const resAfterRelease = (await worker.request('colab.runtimes.resources')) as {
        resources: Record<string, unknown>;
      };
      assert.deepEqual(resAfterRelease.resources, {});

      // 2. Omitted machineShape on POST /assign falls back to /assignments and auto-releases on highRam mismatch.
      mode = 'mismatch_omitted_shape';
      const omittedMismatch = (await worker.request('colab.runtimes.start', {
        hw: 'T4',
        highRam: true,
      })) as {
        ok: boolean;
        released: boolean;
        outcome: string;
        mismatchReason: string;
        actualSpec: { highRam: boolean };
      };
      assert.equal(unassignCount, 2);
      assert.equal(omittedMismatch.ok, false);
      assert.equal(omittedMismatch.released, true);
      assert.equal(omittedMismatch.outcome, 'mismatch');
      assert.match(omittedMismatch.mismatchReason, /High-RAM mismatch/i);
      assert.equal(omittedMismatch.actualSpec.highRam, false);

      // 3. Old clients cannot bypass a strict match.
      mode = 'mismatch_post';
      const legacy = (await worker.request('colab.runtimes.start', {
        hw: 'A100',
        highRam: true,
        allowSpecMismatch: true,
      })) as { ok: boolean; outcome: string };
      assert.equal(unassignCount, 3);
      assert.equal(legacy.ok, false);
      assert.equal(legacy.outcome, 'mismatch');
      assertNoUndefinedValues(legacy);

      // 4. Error outcomes propagated cleanly.
      mode = 'captcha';
      const cap = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as {
        ok: boolean;
        outcome: string;
        shouldPromptRecaptcha?: boolean;
      };
      assert.equal(cap.ok, false);
      assert.equal(cap.outcome, 'captcha');
      assert.equal(cap.shouldPromptRecaptcha, true);

      mode = 'too_many';
      const tm = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as { ok: boolean; outcome: string; status: number };
      assert.equal(tm.ok, false);
      assert.equal(tm.outcome, 'too_many');
      assert.equal(tm.status, 412);

      mode = 'tos';
      const tos = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as { ok: boolean; outcome: string; status: number };
      assert.equal(tos.ok, false);
      assert.equal(tos.outcome, 'tos');
      assert.equal(tos.status, 503);

      mode = 'quota';
      const quota = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as { ok: boolean; outcome: string; status: number };
      assert.equal(quota.ok, false);
      assert.equal(quota.outcome, 'quota');
      assert.equal(quota.status, 200);

      mode = 'denylisted';
      const deny = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as { ok: boolean; outcome: string; status: number };
      assert.equal(deny.ok, false);
      assert.equal(deny.outcome, 'denylisted');
      assert.equal(deny.status, 200);
    } finally {
      await worker.deactivate();
    }
  });

  test('runtimes.release handles 2xx/404/500, prunes proxyCache & firstSeenAtMap, and syncs runtimes & account', async () => {
    let now = 1_700_000_000_000;
    let active = ['m-1', 'm-2'];
    let cuBalance = 75;
    let unassignMode: '200_json' | '204' | '404' | '500' = '200_json';

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: cuBalance, eligibleGpus: ['T4'], assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({
                assignments: active.map(ep => ({
                  endpoint: ep,
                  accelerator: 'T4',
                  variant: 1,
                  machineShape: 0,
                  runtimeProxyInfo: {
                    url: `https://8080-${ep}.prod.colab.dev`,
                    token: `ptok-${ep}`,
                    tokenExpiresInSeconds: 3600,
                  },
                })),
              });
            }
            if (url.includes('/tun/m/unassign/')) {
              if (unassignMode === '404') return new Response('not found', { status: 404 });
              if (method === 'GET') return xssiJson({ token: 'xsrf-rel' });
              if (unassignMode === '500') return new Response('server error', { status: 500 });
              const target = active.find(ep => url.includes(`/unassign/${ep}`));
              if (target) active = active.filter(ep => ep !== target);
              return unassignMode === '200_json' ? xssiJson({ status: 'ok' }) : new Response(null, { status: 204 });
            }
            if (url.endsWith('/api/colab/resources')) {
              return xssiJson({ memory: { totalBytes: 1000, freeBytes: 400 }, disks: [], gpus: [] });
            }
            if (url.endsWith('/api/kernels')) {
              return xssiJson([]);
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      const initial = (await worker.request('colab.runtimes.list')) as {
        runtimes: Array<{ id: string; firstSeenAt: number }>;
      };
      assert.deepEqual(initial.runtimes.map(r => r.id), ['m-1', 'm-2']);
      assert.equal(initial.runtimes[0].firstSeenAt, now);

      // 1. 200 JSON release prunes m-1 caches and returns synced runtimes + account.
      cuBalance = 74;
      unassignMode = '200_json';
      const rel200 = (await worker.request('colab.runtimes.release', { id: 'm-1' })) as {
        ok: boolean;
        runtimes: Array<{ id: string }>;
        account: { cuBalance: number; assignmentsCount: number };
      };
      assert.equal(rel200.ok, true);
      assert.deepEqual(rel200.runtimes.map(r => r.id), ['m-2']);
      assert.equal(rel200.account.cuBalance, 74);
      assert.equal(rel200.account.assignmentsCount, 1);
      assertNoUndefinedValues(rel200);

      // m-1 was pruned from proxyCache -> resources() without ids queries only m-2, and m-1 reappears with new firstSeenAt.
      const resAfter200 = (await worker.request('colab.runtimes.resources')) as { resources: Record<string, unknown> };
      assert.deepEqual(Object.keys(resAfter200.resources), ['m-2']);

      now += 30_000;
      active = ['m-1', 'm-2'];
      const relisted = (await worker.request('colab.runtimes.list')) as {
        runtimes: Array<{ id: string; firstSeenAt: number }>;
      };
      assert.equal(relisted.runtimes.find(r => r.id === 'm-1')?.firstSeenAt, now);
      assert.equal(relisted.runtimes.find(r => r.id === 'm-2')?.firstSeenAt, now - 30_000);

      // 2. 500 failure does NOT prune proxyCache or firstSeenAtMap.
      unassignMode = '500';
      const rel500 = (await worker.request('colab.runtimes.release', { id: 'm-2' })) as { ok: boolean; error?: string };
      assert.equal(rel500.ok, false);
      assert.match(rel500.error ?? '', /500/);
      const resAfter500 = (await worker.request('colab.runtimes.resources', { ids: ['m-2'] })) as {
        resources: Record<string, { memoryUsedBytes?: number }>;
      };
      assert.equal(resAfter500.resources['m-2'].memoryUsedBytes, 600);

      // 3. 404 release returns ok: false, prunes m-2 caches, and syncs runtimes & account.
      cuBalance = 73;
      unassignMode = '404';
      active = ['m-1'];
      const rel404 = (await worker.request('colab.runtimes.release', { id: 'm-2' })) as {
        ok: boolean;
        runtimes: Array<{ id: string }>;
        account: { cuBalance: number; assignmentsCount: number };
        error?: string;
      };
      assert.equal(rel404.ok, false);
      assert.match(rel404.error ?? '', /404/);
      assert.deepEqual(rel404.runtimes.map(r => r.id), ['m-1']);
      assert.equal(rel404.account.cuBalance, 73);
      assert.equal(rel404.account.assignmentsCount, 1);

      const resAfter404 = (await worker.request('colab.runtimes.resources')) as { resources: Record<string, unknown> };
      assert.deepEqual(Object.keys(resAfter404.resources), ['m-1']);
    } finally {
      await worker.deactivate();
    }
  });

  test('runtimes.restart preserves kernel-only restart and runtimes.restartContainer covers rebuild, release abort, and post-release failure', async () => {
    let now = 1_700_000_000_000;
    let cuBalance = 90;
    let active: Array<{ endpoint: string; accelerator: string; variant: number; machineShape: number; proxyToken: string }> = [
      { endpoint: 'm-old', accelerator: 'A100', variant: 1, machineShape: 1, proxyToken: 'ptok-old' },
    ];
    let unassignCount = 0;
    let assignCount = 0;
    let kernelRestartCount = 0;
    let unassignBehavior: 'ok' | '404' | '500' = 'ok';
    let assignBehavior: 'ok' | '412' | 'mismatch' = 'ok';
    const seenAssignUrls: URL[] = [];
    const seenEvents: string[] = [];

    const host = makeSignedInHost({
      expiresAt: now + 86_400_000,
      // Settings differ from m-old (A100 + highRam:true) to verify restartContainer preserves existing runtime spec.
      storage: { 'colab.settings': { hw: 'T4', highRam: false } },
    });

    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            const headers = new Headers(init?.headers);

            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: cuBalance, eligibleGpus: ['T4', 'A100'], assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({
                assignments: active.map(item => ({
                  endpoint: item.endpoint,
                  accelerator: item.accelerator,
                  variant: item.variant,
                  machineShape: item.machineShape,
                  runtimeProxyInfo: {
                    url: `https://8080-${item.endpoint}.prod.colab.dev`,
                    token: item.proxyToken,
                    tokenExpiresInSeconds: 3600,
                  },
                })),
              });
            }
            if (url.includes('/tun/m/unassign/')) {
              if (unassignBehavior === '404' && url.includes('/unassign/m-ghost')) {
                seenEvents.push('unassign:404');
                active = active.filter(item => !url.includes(`/unassign/${item.endpoint}`));
                return new Response('gone', { status: 404 });
              }
              if (method === 'GET') return xssiJson({ token: 'xsrf-un' });
              if (unassignBehavior === '500') {
                seenEvents.push('unassign:500');
                return new Response('boom', { status: 500 });
              }
              unassignCount += 1;
              seenEvents.push('unassign:ok');
              active = active.filter(item => !url.includes(`/unassign/${item.endpoint}`));
              return new Response(null, { status: 204 });
            }
            if (url.includes('/tun/m/assign')) {
              const parsed = new URL(url);
              if (method === 'GET') {
                seenAssignUrls.push(parsed);
                return xssiJson({ token: 'xsrf-as' });
              }
              assignCount += 1;
              seenEvents.push('assign');
              if (assignBehavior === '412') return new Response('', { status: 412 });
              if (assignBehavior === 'mismatch') {
                active.push({ endpoint: 'm-bad', accelerator: 'T4', variant: 1, machineShape: 0, proxyToken: 'ptok-bad' });
                return xssiJson({ endpoint: 'm-bad', accelerator: 'T4', variant: 1, machineShape: 0 });
              }
              const accel = parsed.searchParams.get('accelerator') ?? 'NONE';
              const variantNum = parsed.searchParams.get('variant') === 'GPU' ? 1 : (parsed.searchParams.get('variant') === 'TPU' ? 2 : 0);
              const machineShape = parsed.searchParams.get('shape') === 'hm' ? 1 : 0;
              const newId = `m-new-${assignCount}`;
              const newToken = `ptok-new-${assignCount}`;
              active.push({ endpoint: newId, accelerator: accel, variant: variantNum, machineShape, proxyToken: newToken });
              return xssiJson({
                endpoint: newId,
                accelerator: accel,
                variant: variantNum,
                machineShape,
                runtimeProxyInfo: {
                  url: `https://8080-${newId}.prod.colab.dev`,
                  token: newToken,
                  tokenExpiresInSeconds: 3600,
                },
              });
            }
            if (url.endsWith('/api/kernels') && method === 'GET') {
              return xssiJson([{ id: 'k-1', name: 'python3', execution_state: 'idle' }]);
            }
            if (url.endsWith('/api/kernels/k-1/restart') && method === 'POST') {
              kernelRestartCount += 1;
              return new Response(JSON.stringify({ id: 'k-1' }), { status: 200 });
            }
            if (url.endsWith('/api/colab/resources')) {
              const tok = headers.get('X-Colab-Runtime-Proxy-Token') ?? '';
              return xssiJson({
                memory: { totalBytes: 80_000_000_000, freeBytes: tok === 'ptok-new-1' ? 70_000_000_000 : 50_000_000_000 },
                disks: [],
                gpus: [],
              });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      const firstSeenT0 = now;
      const list0 = (await worker.request('colab.runtimes.list')) as {
        runtimes: Array<{ id: string; firstSeenAt: number }>;
      };
      assert.equal(list0.runtimes[0].id, 'm-old');
      assert.equal(list0.runtimes[0].firstSeenAt, firstSeenT0);

      // 1. colab.runtimes.restart preserves kernel-only restart (no unassign/assign, keeps endpoint & firstSeenAt).
      now += 20_000;
      const kernelRes = (await worker.request('colab.runtimes.restart', { id: 'm-old' })) as {
        ok: boolean;
        restartedCount: number;
      };
      assert.equal(kernelRes.ok, true);
      assert.equal(kernelRes.restartedCount, 1);
      assert.equal(kernelRestartCount, 1);
      assert.equal(unassignCount, 0);
      assert.equal(assignCount, 0);
      const listAfterKernel = (await worker.request('colab.runtimes.list')) as {
        runtimes: Array<{ id: string; firstSeenAt: number }>;
      };
      assert.equal(listAfterKernel.runtimes[0].id, 'm-old');
      assert.equal(listAfterKernel.runtimes[0].firstSeenAt, firstSeenT0);

      // 2. Invalid ID rejected cleanly without network calls.
      const invalidReq = (await worker.request('colab.runtimes.restartContainer', { id: '../bad' })) as {
        ok: boolean;
        error?: string;
      };
      assert.equal(invalidReq.ok, false);
      assert.match(invalidReq.error ?? '', /invalid/i);

      // 3. Release failure aborts with step: 'release', skips assign, and keeps existing proxy/firstSeenAt caches.
      unassignBehavior = '500';
      const releaseAbort = (await worker.request('colab.runtimes.restartContainer', { id: 'm-old' })) as {
        ok: boolean;
        step?: string;
        error?: string;
      };
      assert.equal(releaseAbort.ok, false);
      assert.equal(releaseAbort.step, 'release');
      assert.match(releaseAbort.error ?? '', /500/);
      assert.equal(assignCount, 0);
      const resStillCached = (await worker.request('colab.runtimes.resources', { ids: ['m-old'] })) as {
        resources: Record<string, { memoryUsedBytes?: number }>;
      };
      assert.equal(resStillCached.resources['m-old'].memoryUsedBytes, 30_000_000_000);

      // 4. Successful full container rebuild: unassign -> assign preserving A100 + highRam:true, new firstSeenAt, new proxy cached.
      unassignBehavior = 'ok';
      assignBehavior = 'ok';
      seenEvents.length = 0;
      now += 40_000;
      const rebuiltAt = now;
      const rebuildOk = (await worker.request('colab.runtimes.restartContainer', { id: 'm-old' })) as {
        ok: boolean;
        oldId: string;
        runtime: { id: string; accelerator: string; variant: string; highRam: boolean; firstSeenAt: number };
        runtimes: Array<{ id: string; firstSeenAt: number }>;
        account: { cuBalance: number };
      };
      assert.equal(rebuildOk.ok, true);
      assert.equal(rebuildOk.oldId, 'm-old');
      assert.deepEqual(seenEvents, ['unassign:ok', 'assign']);
      assert.equal(seenAssignUrls[0].searchParams.get('accelerator'), 'A100');
      assert.equal(seenAssignUrls[0].searchParams.get('variant'), 'GPU');
      assert.equal(seenAssignUrls[0].searchParams.get('shape'), 'hm');
      assert.equal(rebuildOk.runtime.id, 'm-new-1');
      assert.equal(rebuildOk.runtime.accelerator, 'A100');
      assert.equal(rebuildOk.runtime.variant, 'GPU');
      assert.equal(rebuildOk.runtime.highRam, true);
      assert.equal(rebuildOk.runtime.firstSeenAt, rebuiltAt);
      assert.deepEqual(rebuildOk.runtimes.map(r => r.id), ['m-new-1']);
      assert.equal(JSON.stringify(rebuildOk).includes('ptok-new-1'), false);
      assert.equal(JSON.stringify(rebuildOk).includes('prod.colab.dev'), false);
      assertNoUndefinedValues(rebuildOk);

      // New runtime proxy credentials cached; old runtime removed from proxyCache.
      const resNew = (await worker.request('colab.runtimes.resources')) as {
        resources: Record<string, { memoryUsedBytes: number }>;
      };
      assert.deepEqual(Object.keys(resNew.resources), ['m-new-1']);
      assert.equal(resNew.resources['m-new-1'].memoryUsedBytes, 10_000_000_000);

      // 5. Post-release assign failure (412 too_many) returns releasedOld: true + refreshed runtimes & account.
      cuBalance = 85;
      assignBehavior = '412';
      const postFail412 = (await worker.request('colab.runtimes.restartContainer', { id: 'm-new-1' })) as {
        ok: boolean;
        releasedOld: boolean;
        oldId: string;
        outcome: string;
        status: number;
        runtimes: unknown[];
        account: { cuBalance: number; assignmentsCount: number };
        error: string;
      };
      assert.equal(postFail412.ok, false);
      assert.equal(postFail412.releasedOld, true);
      assert.equal(postFail412.oldId, 'm-new-1');
      assert.equal(postFail412.outcome, 'too_many');
      assert.equal(postFail412.status, 412);
      assert.deepEqual(postFail412.runtimes, []);
      assert.equal(postFail412.account.cuBalance, 85);
      assert.equal(postFail412.account.assignmentsCount, 0);
      assertNoUndefinedValues(postFail412);

      // 6. 404 on unassign still rebuilds; post-release mismatch releases candidate and returns releasedOld: true, outcome: 'mismatch'.
      active = [{ endpoint: 'm-ghost', accelerator: 'A100', variant: 1, machineShape: 1, proxyToken: 'ptok-ghost' }];
      unassignBehavior = '404';
      assignBehavior = 'mismatch';
      cuBalance = 84;
      const postMismatch = (await worker.request('colab.runtimes.restartContainer', { id: 'm-ghost' })) as {
        ok: boolean;
        releasedOld: boolean;
        oldId: string;
        outcome: string;
        released: boolean;
        mismatchReason: string;
        runtimes: unknown[];
        account: { cuBalance: number };
      };
      assert.equal(postMismatch.ok, false);
      assert.equal(postMismatch.releasedOld, true);
      assert.equal(postMismatch.oldId, 'm-ghost');
      assert.equal(postMismatch.outcome, 'mismatch');
      assert.equal(postMismatch.released, true);
      assert.match(postMismatch.mismatchReason, /Accelerator mismatch/i);
      assert.deepEqual(postMismatch.runtimes, []);
      assert.equal(postMismatch.account.cuBalance, 84);
      assertNoUndefinedValues(postMismatch);
    } finally {
      await worker.deactivate();
    }
  });

  test('runtimes.start syncs runtimes & account on assign failure, and omits runtimes when listAssignments fails during start or release', async () => {
    const now = 1_700_000_000_000;
    let assignMode: 'get_timeout' | 'post_timeout' | '412' | 'mismatch' = 'post_timeout';
    let listShouldFail = false;
    let unassignStatus = 204;
    let active = [
      {
        endpoint: 'm-created-1',
        accelerator: 'T4',
        variant: 1,
        machineShape: 0,
        runtimeProxyInfo: {
          url: 'https://8080-m-created-1.prod.colab.dev',
          token: 'secret-proxy-created-1',
          tokenExpiresInSeconds: 3600,
        },
      },
    ];

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 42.5, eligibleGpus: ['T4', 'A100'], consumptionRateHourly: 1.2, assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              if (listShouldFail) return new Response('unavailable', { status: 503 });
              return xssiJson({ assignments: active });
            }
            if (url.includes('/tun/m/unassign/')) {
              if (unassignStatus === 404) return new Response('gone', { status: 404 });
              if (method === 'GET') return xssiJson({ token: 'xsrf-un' });
              return new Response(null, { status: unassignStatus });
            }
            if (url.includes('/tun/m/assign')) {
              if (assignMode === 'get_timeout') {
                throw new DOMException('timed out', 'TimeoutError');
              }
              if (method === 'GET') {
                // Returns token without endpoint: serves XSRF preflight AND acts as non-retryable recovery GET.
                return xssiJson({ token: 'xsrf-start-fail' });
              }
              if (assignMode === 'post_timeout') {
                throw new DOMException('', 'TimeoutError');
              }
              if (assignMode === '412') {
                return new Response('', { status: 412 });
              }
              return xssiJson({ endpoint: 'm-wrong', accelerator: 'T4', variant: 1, machineShape: 0 });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 1. assignRuntime fails (POST timeout + 412 + GET timeout) -> ok: false + synced runtimes (Container #1) & account, zero undefined values.
      for (const [mode, expectedOutcome] of [
        ['post_timeout', 'error'],
        ['412', 'too_many'],
        ['get_timeout', 'error'],
      ] as const) {
        assignMode = mode;
        listShouldFail = false;
        const res = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as {
          ok: boolean;
          outcome: string;
          runtimes?: Array<{ id: string; colabUrl: string }>;
          account?: { cuBalance: number; assignmentsCount: number };
          error: string;
        };
        assert.equal(res.ok, false, `Expected failure for mode=${mode}`);
        assert.equal(res.outcome, expectedOutcome);
        assert.ok(Array.isArray(res.runtimes));
        assert.deepEqual(res.runtimes?.map(r => r.id), ['m-created-1']);
        assert.equal(res.runtimes?.[0].colabUrl, buildColabUrl('m-created-1'));
        assert.equal(res.account?.cuBalance, 42.5);
        assert.equal(res.account?.assignmentsCount, 1);
        assert.equal(JSON.stringify(res).includes('secret-proxy-created-1'), false);
        assert.equal(JSON.stringify(res).includes('prod.colab.dev'), false);
        assertNoUndefinedValues(res);
      }

      // 2. When listAssignments fails during !assignRes.ok, runtimes is omitted (never wipes panel with []).
      assignMode = '412';
      listShouldFail = true;
      const startListFail = (await worker.request('colab.runtimes.start', { hw: 'T4' })) as Record<string, unknown>;
      assert.equal(startListFail.ok, false);
      assert.equal(startListFail.outcome, 'too_many');
      assert.equal('runtimes' in startListFail, false);
      assert.equal((startListFail.account as { cuBalance: number }).cuBalance, 42.5);
      assertNoUndefinedValues(startListFail);

      // 3. When listAssignments fails during mismatch auto-release, runtimes is omitted.
      assignMode = 'mismatch';
      listShouldFail = true;
      unassignStatus = 204;
      const mismatchListFail = (await worker.request('colab.runtimes.start', {
        hw: 'A100',
        highRam: true,
      })) as Record<string, unknown>;
      assert.equal(mismatchListFail.ok, false);
      assert.equal(mismatchListFail.outcome, 'mismatch');
      assert.equal(mismatchListFail.released, true);
      assert.equal('runtimes' in mismatchListFail, false);
      assertNoUndefinedValues(mismatchListFail);

      // 4. When listAssignments fails during release (204 and 404), runtimes is omitted.
      listShouldFail = true;
      unassignStatus = 204;
      const relOkListFail = (await worker.request('colab.runtimes.release', { id: 'm-created-1' })) as Record<string, unknown>;
      assert.equal(relOkListFail.ok, true);
      assert.equal('runtimes' in relOkListFail, false);
      assert.equal((relOkListFail.account as { cuBalance: number }).cuBalance, 42.5);
      assertNoUndefinedValues(relOkListFail);

      unassignStatus = 404;
      const rel404ListFail = (await worker.request('colab.runtimes.release', { id: 'm-created-1' })) as Record<string, unknown>;
      assert.equal(rel404ListFail.ok, false);
      assert.equal('runtimes' in rel404ListFail, false);
      assert.match(String(rel404ListFail.error ?? ''), /404/);
      assertNoUndefinedValues(rel404ListFail);

      // 5. colab.runtimes.list still preserves its shape with error when loadRuntimesSafe fails.
      const listedFail = (await worker.request('colab.runtimes.list')) as {
        signedIn: boolean;
        runtimes: unknown[];
        error?: string;
      };
      assert.equal(listedFail.signedIn, true);
      assert.deepEqual(listedFail.runtimes, []);
      assert.match(listedFail.error ?? '', /503/);
      assertNoUndefinedValues(listedFail);
    } finally {
      await worker.deactivate();
    }
  });

  test('runtimes.restartContainer preserves synced runtimes/account on post-release failure and omits runtimes when listAssignments fails', async () => {
    const now = 1_700_000_000_000;
    let listShouldFail = false;
    let listCalls = 0;
    let active = [
      { endpoint: 'm-old', accelerator: 'A100', variant: 1, machineShape: 1 },
      { endpoint: 'm-surviving', accelerator: 'T4', variant: 1, machineShape: 0 },
    ];

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 66, eligibleGpus: ['T4', 'A100'], assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              listCalls += 1;
              if (listShouldFail) return new Response('unavailable', { status: 503 });
              return xssiJson({ assignments: active });
            }
            if (url.includes('/tun/m/unassign/')) {
              if (method === 'GET') return xssiJson({ token: 'xsrf-un' });
              active = active.filter(item => !url.includes(`/unassign/${item.endpoint}`));
              return new Response(null, { status: 204 });
            }
            if (url.includes('/tun/m/assign')) {
              if (method === 'GET') return xssiJson({ token: 'xsrf-as' });
              throw new DOMException('', 'TimeoutError');
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 1. Rebuild fails after release succeeded -> releasedOld: true, synced runtimes (m-surviving) & account preserved without duplicate /assignments fetch.
      listCalls = 0;
      const failSynced = (await worker.request('colab.runtimes.restartContainer', {
        id: 'm-old',
        hw: 'A100',
        highRam: true,
      })) as {
        ok: boolean;
        releasedOld: boolean;
        oldId: string;
        outcome: string;
        runtimes?: Array<{ id: string }>;
        account?: { cuBalance: number; assignmentsCount: number };
        error: string;
      };
      assert.equal(failSynced.ok, false);
      assert.equal(failSynced.releasedOld, true);
      assert.equal(failSynced.oldId, 'm-old');
      assert.equal(failSynced.outcome, 'error');
      assert.deepEqual(failSynced.runtimes?.map(r => r.id), ['m-surviving']);
      assert.equal(failSynced.account?.cuBalance, 66);
      assert.equal(failSynced.account?.assignmentsCount, 1);
      // Explicit hw/highRam skips pre-list; provisionRuntime fetches /assignments exactly once (no duplicate fetch in restartContainer).
      assert.equal(listCalls, 1);
      assertNoUndefinedValues(failSynced);

      // 2. Rebuild fails after release succeeded AND listAssignments fails -> runtimes omitted (never wipes panel with []).
      listShouldFail = true;
      listCalls = 0;
      const failListErr = (await worker.request('colab.runtimes.restartContainer', {
        id: 'm-surviving',
        hw: 'T4',
        highRam: false,
      })) as Record<string, unknown>;
      assert.equal(failListErr.ok, false);
      assert.equal(failListErr.releasedOld, true);
      assert.equal(failListErr.oldId, 'm-surviving');
      assert.equal('runtimes' in failListErr, false);
      assert.equal((failListErr.account as { cuBalance: number }).cuBalance, 66);
      assert.equal(listCalls, 1);
      assertNoUndefinedValues(failListErr);
    } finally {
      await worker.deactivate();
    }
  });

  test('structured [colab-plugin] logs are emitted for start, release, restart, restartContainer, and loadRuntimesSafe failures without leaking secrets', async () => {
    const now = 1_700_000_000_000;
    const secretAccessToken = 'ya29.a0AfSecretAccessTokenValue123456';
    const secretRefreshToken = '1//0gSecretRefreshTokenValue789012';
    const secretClientSecret = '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8';
    const secretProxyHost = '8080-m-sec-1.prod.colab.dev';
    const secretProxyUrl = `https://${secretProxyHost}`;
    const secretProxyToken = 'proxy-secret-token-999999';
    const secretXsrf = 'xsrf-super-secret-value-555555';
    const secretNbh = '12345678_1234_4123_8123_secretnbh999........';

    const secretLeakError = () =>
      new Error(
        `Upstream failed Authorization: Bearer ${secretAccessToken} ` +
        `url=https://colab.research.google.com/tun/m/assign?nbh=${secretNbh}&token=${secretXsrf} ` +
        `proxy=${secretProxyUrl}/api/kernels?token=${secretProxyToken} ` +
        `X-Colab-Runtime-Proxy-Token: ${secretProxyToken} ` +
        `refresh_token=${secretRefreshToken} client_secret=${secretClientSecret}`
      );

    let failList = false;
    let failStart = false;
    let failRestart = false;
    let failRelease = false;
    let active = ['m-sec-1'];

    const host = makeSignedInHost({
      accessToken: secretAccessToken,
      refreshToken: secretRefreshToken,
      expiresAt: now + 86_400_000,
    });
    host.data().secrets['colab.oauth.customSecret'] = secretClientSecret;

    const infoLogs: string[] = [];
    const warnLogs: string[] = [];
    const origInfo = console.info;
    const origWarn = console.warn;
    console.info = (...args: unknown[]) => {
      infoLogs.push(args.map(String).join(' '));
    };
    console.warn = (...args: unknown[]) => {
      warnLogs.push(args.map(String).join(' '));
    };

    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 50, eligibleGpus: ['T4'], assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              if (failList) throw secretLeakError();
              return xssiJson({
                assignments: active.map(ep => ({
                  endpoint: ep,
                  accelerator: 'T4',
                  variant: 1,
                  machineShape: 0,
                  runtimeProxyInfo: {
                    url: `https://8080-${ep}.prod.colab.dev`,
                    token: secretProxyToken,
                    tokenExpiresInSeconds: 3600,
                  },
                })),
              });
            }
            if (url.includes('/tun/m/assign')) {
              if (failStart) throw secretLeakError();
              if (method === 'GET') return xssiJson({ token: secretXsrf });
              const ep = 'm-sec-2';
              if (!active.includes(ep)) active.push(ep);
              return xssiJson({
                endpoint: ep,
                accelerator: 'T4',
                variant: 1,
                machineShape: 0,
                runtimeProxyInfo: {
                  url: `https://8080-${ep}.prod.colab.dev`,
                  token: secretProxyToken,
                  tokenExpiresInSeconds: 3600,
                },
              });
            }
            if (url.includes('/tun/m/unassign/')) {
              if (failRelease) throw secretLeakError();
              if (method === 'GET') return xssiJson({ token: secretXsrf });
              active = active.filter(ep => !url.includes(`/unassign/${ep}`));
              return new Response(null, { status: 204 });
            }
            if (url.endsWith('/api/kernels') && method === 'GET') {
              if (failRestart) throw secretLeakError();
              return xssiJson([{ id: 'k-1', name: 'python3', execution_state: 'idle' }]);
            }
            if (url.endsWith('/api/kernels/k-1/restart') && method === 'POST') {
              return new Response(JSON.stringify({ id: 'k-1' }), { status: 200 });
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // Seed proxy cache & run success paths.
      await worker.request('colab.runtimes.list');
      await worker.request('colab.runtimes.start', { hw: 'T4', highRam: false });
      await worker.request('colab.runtimes.restart', { id: 'm-sec-1' });
      await worker.request('colab.runtimes.restartContainer', { id: 'm-sec-1', hw: 'T4', highRam: false });
      await worker.request('colab.runtimes.release', { id: 'm-sec-2' });

      // Run failure paths with secret-bearing upstream errors.
      failStart = true;
      await worker.request('colab.runtimes.start', { hw: 'T4', highRam: false });
      failStart = false;

      failRestart = true;
      active = ['m-sec-1'];
      await worker.request('colab.runtimes.list');
      await worker.request('colab.runtimes.restart', { id: 'm-sec-1' });
      failRestart = false;

      failRelease = true;
      await worker.request('colab.runtimes.release', { id: 'm-sec-1' });
      await worker.request('colab.runtimes.restartContainer', { id: 'm-sec-1', hw: 'T4', highRam: false });
      failRelease = false;

      failList = true;
      await worker.request('colab.runtimes.list');
      failList = false;

      const allLogs = [...infoLogs, ...warnLogs];
      assert.ok(infoLogs.length > 0, 'Expected structured info logs');
      assert.ok(warnLogs.length > 0, 'Expected structured warn logs');

      for (const line of allLogs) {
        assert.match(line, /^\[colab-plugin\] \d{4}-\d{2}-\d{2}T\S+ \[(INFO|WARN)\] [a-zA-Z0-9._-]+/);
      }

      const expectedEvents = [
        'runtimes.provision.start',
        'runtimes.provision.ok',
        'runtimes.provision.failed',
        'runtimes.restart.ok',
        'runtimes.restart.failed',
        'runtimes.restartContainer.start',
        'runtimes.restartContainer.released',
        'runtimes.restartContainer.ok',
        'runtimes.restartContainer.failed',
        'runtimes.release.ok',
        'runtimes.release.failed',
        'runtimes.list.failed',
      ];
      for (const eventName of expectedEvents) {
        assert.ok(
          allLogs.some(line => line.includes(` ${eventName}`)),
          `Expected structured log for event ${eventName}`
        );
      }

      const forbiddenSubstrings = [
        secretAccessToken,
        secretRefreshToken,
        secretClientSecret,
        secretProxyUrl,
        secretProxyHost,
        'prod.colab.dev',
        secretProxyToken,
        'ya29.',
        'GOCSPX-',
        '1//',
        'Bearer',
        secretXsrf,
        secretNbh,
      ];
      for (const line of allLogs) {
        for (const forbidden of forbiddenSubstrings) {
          assert.equal(
            line.includes(forbidden),
            false,
            `Secret substring "${forbidden}" leaked into log line: ${line}`
          );
        }
      }
    } finally {
      console.info = origInfo;
      console.warn = origWarn;
      await worker.deactivate();
    }
  });

  test('hardwareProfiles auto-calibrates burn rates (single, +1/-1 delta, identical group) and skips lagging counts or 0-CU rates', async () => {
    let now = 1_700_000_000_000;
    let active: Array<{
      endpoint: string;
      accelerator: string;
      variant: number;
      machineShape: number;
      runtimeProxyInfo: { url: string; token: string; tokenExpiresInSeconds: number };
    }> = [];
    let burnRate = 0;
    let reportedCount: number | null = null;

    const mk = (id: string, accelerator: string, variant: number, machineShape = 0) => ({
      endpoint: id,
      accelerator,
      variant,
      machineShape,
      runtimeProxyInfo: {
        url: `https://8080-${id}.prod.colab.dev`,
        token: `secret-${id}`,
        tokenExpiresInSeconds: 3600,
      },
    });

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({
                currentBalance: 500,
                eligibleGpus: ['T4', 'L4', 'H100', 'B200'],
                consumptionRateHourly: burnRate,
                assignmentsCount: reportedCount ?? active.length,
              });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({ assignments: active });
            }
            return new Response('not found', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 1. Free 0-CU single container must NOT write rateHourly: 0.
      active = [mk('m-cpu-free', 'NONE', 0, 0)];
      burnRate = 0;
      const rFree = (await worker.request('colab.runtimes.list')) as { hardwareProfiles: Record<string, Record<string, unknown>> };
      assert.equal(rFree.hardwareProfiles['NONE:std'], undefined);
      assertNoUndefinedValues(rFree);

      // 2. Single paid CPU container -> records exact 0.08.
      now += 1000;
      active = [mk('m-cpu-1', 'NONE', 0, 0)];
      burnRate = 0.08;
      const rCpu = (await worker.request('colab.runtimes.list')) as { hardwareProfiles: Record<string, Record<string, unknown>> };
      assert.equal(rCpu.hardwareProfiles['NONE:std']?.rateHourly, 0.08);
      assert.equal(rCpu.hardwareProfiles['NONE:std']?.rateUpdatedAt, now);

      // 3. Lagging assignmentsCount !== runtimes.length -> must skip (no false learning).
      now += 1000;
      active = [mk('m-cpu-1', 'NONE', 0, 0), mk('m-t4-1', 'T4', 1, 0)];
      reportedCount = 1;
      burnRate = 9.99;
      const rLag = (await worker.request('colab.runtimes.list')) as { hardwareProfiles: Record<string, Record<string, unknown>> };
      assert.equal(rLag.hardwareProfiles['T4:std'], undefined);
      assert.equal(rLag.hardwareProfiles['NONE:std']?.rateHourly, 0.08);

      // 4. Added +1 container (CPU + T4) with matching count -> delta = 1.62 - 0.08 = 1.54.
      now += 1000;
      reportedCount = null;
      burnRate = 1.62;
      const rAdd = (await worker.request('colab.runtimes.list')) as { hardwareProfiles: Record<string, Record<string, unknown>> };
      assert.equal(rAdd.hardwareProfiles['T4:std']?.rateHourly, 1.54);

      // 5. Two identical L4 containers -> split evenly 3.08 / 2 = 1.54.
      now += 1000;
      active = [mk('m-l4-1', 'L4', 1, 0), mk('m-l4-2', 'L4', 1, 0)];
      burnRate = 3.08;
      const rPair = (await worker.request('colab.runtimes.list')) as { hardwareProfiles: Record<string, Record<string, unknown>> };
      assert.equal(rPair.hardwareProfiles['L4:std']?.rateHourly, 1.54);

      // 6. Add H100 then remove H100 (-1 delta): 21.13 - 3.08 = 18.05.
      now += 1000;
      active = [mk('m-l4-1', 'L4', 1, 0), mk('m-h100-1', 'H100', 1, 0)];
      burnRate = 19.59;
      await worker.request('colab.runtimes.list'); // mixed swap, updates baseline
      now += 1000;
      active = [mk('m-l4-1', 'L4', 1, 0)];
      burnRate = 1.54;
      const rRem = (await worker.request('colab.runtimes.list')) as { hardwareProfiles: Record<string, Record<string, unknown>> };
      assert.equal(rRem.hardwareProfiles['H100:std']?.rateHourly, 18.05);

      const serialized = JSON.stringify(rRem.hardwareProfiles);
      assert.equal(serialized.includes('secret-'), false);
      assert.equal(serialized.includes('prod.colab.dev'), false);
      assertNoUndefinedValues(rRem);
    } finally {
      await worker.deactivate();
    }
  });

  test('hardwareProfiles learns real resource specs and persists across worker reload', async () => {
    const now = 1_700_000_100_000;
    const active = [
      {
        endpoint: 'm-t4-hm',
        accelerator: 'T4',
        variant: 1,
        machineShape: 1,
        runtimeProxyInfo: {
          url: 'https://8080-m-t4-hm.prod.colab.dev',
          token: 'secret-proxy-t4-hm',
          tokenExpiresInSeconds: 3600,
        },
      },
    ];
    const fetchFn: typeof fetch = async input => {
      const url = String(input);
      if (url.includes('/tun/m/ccu-info')) {
        return xssiJson({ currentBalance: 200, eligibleGpus: ['T4'], consumptionRateHourly: 1.96, assignmentsCount: 1 });
      }
      if (url.includes('/tun/m/assignments')) {
        return xssiJson({ assignments: active });
      }
      if (url.includes('/api/colab/resources')) {
        return xssiJson({
          memory: { totalBytes: 54_760_833_024, freeBytes: 40_000_000_000 },
          disks: [{ filesystem: { label: 'kernel', totalBytes: 253_403_070_464, usedBytes: 1_000_000_000 } }],
          gpus: [{ name: 'Tesla T4', memoryTotalBytes: 16_106_127_360, memoryUsedBytes: 500_000_000, gpuUtilization: 0.1 }],
        });
      }
      if (url.includes('/api/kernels')) {
        return new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('not found', { status: 404 });
    };

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const w1 = await mountWorker({ default: createWorkerRuntime({ nowFn: () => now, fetchFn }) }, { host });
    try {
      await w1.request('colab.runtimes.list');
      const res = (await w1.request('colab.runtimes.resources', { ids: ['m-t4-hm'] })) as {
        hardwareProfiles: Record<string, Record<string, unknown>>;
      };
      const t4hm = res.hardwareProfiles['T4:hm'];
      assert.ok(t4hm, 'Expected T4:hm profile');
      assert.equal(t4hm.rateHourly, 1.96);
      assert.equal(t4hm.memoryTotalBytes, 54_760_833_024);
      assert.equal(t4hm.diskTotalBytes, 253_403_070_464);
      assert.equal(t4hm.gpuName, 'Tesla T4');
      assert.equal(t4hm.gpuMemoryTotalBytes, 16_106_127_360);
      assert.equal(t4hm.gpuCount, 1);
      assert.equal(JSON.stringify(res.hardwareProfiles).includes('secret-proxy-t4-hm'), false);
      assertNoUndefinedValues(res);
    } finally {
      await w1.deactivate();
    }

    // Re-mount fresh worker sharing the same host storage -> profile restored on bootstrap.
    const w2 = await mountWorker({ default: createWorkerRuntime({ nowFn: () => now + 5000, fetchFn }) }, { host });
    try {
      const boot = (await w2.request('colab.bootstrap')) as {
        hardwareProfiles: Record<string, Record<string, unknown>>;
      };
      assert.equal(boot.hardwareProfiles['T4:hm']?.rateHourly, 1.96);
      assert.equal(boot.hardwareProfiles['T4:hm']?.memoryTotalBytes, 54_760_833_024);
      assert.equal(boot.hardwareProfiles['T4:hm']?.gpuName, 'Tesla T4');
      assertNoUndefinedValues(boot);
    } finally {
      await w2.deactivate();
    }
  });

  test('runtimes.rename persists custom aliases, inherits across restartContainer, prunes on disappear, and persists firstSeenAt', async () => {
    let now = 1_700_000_200_000;
    let active = [
      {
        endpoint: 'm-old-1',
        accelerator: 'NONE',
        variant: 0,
        machineShape: 0,
        runtimeProxyInfo: {
          url: 'https://8080-m-old-1.prod.colab.dev',
          token: 'secret-old-1',
          tokenExpiresInSeconds: 3600,
        },
      },
    ];
    let nextAssigned = 'm-new-2';

    const fetchFn: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/tun/m/ccu-info')) {
        return xssiJson({ currentBalance: 200, eligibleGpus: ['T4'], consumptionRateHourly: active.length * 0.08, assignmentsCount: active.length });
      }
      if (url.includes('/tun/m/assignments')) {
        return xssiJson({ assignments: active });
      }
      if (url.includes('/tun/m/unassign/')) {
        if (method === 'GET') return xssiJson({ token: 'xsrf-un' });
        const id = url.split('/tun/m/unassign/')[1]?.split('?')[0];
        active = active.filter(a => a.endpoint !== id);
        return new Response(null, { status: 204 });
      }
      if (url.includes('/tun/m/assign')) {
        if (method === 'GET') return xssiJson({ token: 'xsrf-as' });
        const created = {
          endpoint: nextAssigned,
          accelerator: 'NONE',
          variant: 0,
          machineShape: 0,
          runtimeProxyInfo: {
            url: `https://8080-${nextAssigned}.prod.colab.dev`,
            token: `secret-${nextAssigned}`,
            tokenExpiresInSeconds: 3600,
          },
        };
        active = [created];
        return xssiJson(created);
      }
      return new Response('not found', { status: 404 });
    };

    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const w1 = await mountWorker({ default: createWorkerRuntime({ nowFn: () => now, fetchFn }) }, { host });
    try {
      const l1 = (await w1.request('colab.runtimes.list')) as { runtimes: Array<{ id: string; firstSeenAt: number }>; runtimeAliases: Record<string, string> };
      assert.equal(l1.runtimes[0].firstSeenAt, 1_700_000_200_000);
      assert.deepEqual(l1.runtimeAliases, {});

      // Rename with control chars + whitespace trimmed
      const rn = (await w1.request('colab.runtimes.rename', { id: 'm-old-1', name: '  训练机\x00A  ' })) as { ok: boolean; name?: string; runtimeAliases: Record<string, string> };
      assert.equal(rn.ok, true);
      assert.equal(rn.name, '训练机A');
      assert.equal(rn.runtimeAliases['m-old-1'], '训练机A');
      assertNoUndefinedValues(rn);

      // Invalid ID rejected
      const bad = (await w1.request('colab.runtimes.rename', { id: '../bad', name: 'x' })) as { ok: boolean };
      assert.equal(bad.ok, false);
    } finally {
      await w1.deactivate();
    }

    // Reload worker 10 minutes later -> firstSeenAt and alias survive!
    now += 600_000;
    const w2 = await mountWorker({ default: createWorkerRuntime({ nowFn: () => now, fetchFn }) }, { host });
    try {
      const boot = (await w2.request('colab.bootstrap')) as { runtimes: Array<{ id: string; firstSeenAt: number }>; runtimeAliases: Record<string, string> };
      assert.equal(boot.runtimes[0].firstSeenAt, 1_700_000_200_000);
      assert.equal(boot.runtimeAliases['m-old-1'], '训练机A');

      // Reset container -> alias inherits from m-old-1 to m-new-2, new firstSeenAt resets to now!
      const rst = (await w2.request('colab.runtimes.restartContainer', { id: 'm-old-1', hw: 'NONE', highRam: false })) as {
        ok: boolean;
        runtime: { id: string; firstSeenAt: number };
        runtimeAliases: Record<string, string>;
      };
      assert.equal(rst.ok, true);
      assert.equal(rst.runtime.id, 'm-new-2');
      assert.equal(rst.runtime.firstSeenAt, now);
      assert.equal(rst.runtimeAliases['m-new-2'], '训练机A');
      assert.equal(rst.runtimeAliases['m-old-1'], undefined);
      assertNoUndefinedValues(rst);

      // Clear alias with empty string
      const clr = (await w2.request('colab.runtimes.rename', { id: 'm-new-2', name: '   ' })) as { ok: boolean; runtimeAliases: Record<string, string> };
      assert.equal(clr.ok, true);
      assert.equal(clr.runtimeAliases['m-new-2'], undefined);
      assertNoUndefinedValues(clr);

      // Re-set alias then disappear -> pruned on next list
      await w2.request('colab.runtimes.rename', { id: 'm-new-2', name: '临时' });
      active = [];
      const lEmpty = (await w2.request('colab.runtimes.list')) as { runtimeAliases: Record<string, string> };
      assert.deepEqual(lEmpty.runtimeAliases, {});
    } finally {
      await w2.deactivate();
    }
  });

  test('colab.bootstrap({ fast: true }) returns cached snapshot with zero network calls and clears on sign-out', async () => {
    const now = 1_700_000_500_000;
    let fetchCalls = 0;
    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async input => {
            fetchCalls += 1;
            const url = String(input);
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 321, eligibleGpus: ['T4'], consumptionRateHourly: 0.08, assignmentsCount: 1 });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({
                assignments: [
                  {
                    endpoint: 'm-fast-1',
                    accelerator: 'NONE',
                    variant: 0,
                    machineShape: 0,
                    runtimeProxyInfo: {
                      url: 'https://8080-m-fast-1.prod.colab.dev',
                      token: 'secret-fast-proxy-token',
                      tokenExpiresInSeconds: 3600,
                    },
                  },
                ],
              });
            }
            if (url.includes('/api/colab/resources')) {
              return xssiJson({
                memory: { totalBytes: 13_636_521_164, freeBytes: 12_000_000_000 },
                disks: [{ filesystem: { label: 'kernel', totalBytes: 242_450_907_136, usedBytes: 100_000_000 } }],
                gpus: [],
              });
            }
            if (url.includes('/api/kernels')) {
              return new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } });
            }
            return new Response('ok', { status: 200 });
          },
        }),
      },
      { host }
    );

    try {
      // Warm caches via full bootstrap + resources + rename + connectivity.
      await worker.request('colab.bootstrap');
      await worker.request('colab.runtimes.resources', { ids: ['m-fast-1'] });
      await worker.request('colab.runtimes.rename', { id: 'm-fast-1', name: '秒开测试' });
      await worker.request('colab.connectivity.check');

      const beforeFast = fetchCalls;
      const fastBoot = (await worker.request('colab.bootstrap', { fast: true })) as {
        signedIn: boolean;
        stale: boolean;
        account: { cuBalance: number } | null;
        runtimes: Array<{ id: string }>;
        resources: Record<string, { memoryTotalBytes: number }>;
        hardwareProfiles: Record<string, { rateHourly?: number }>;
        runtimeAliases: Record<string, string>;
        lastConnectivity: { ok: boolean } | null;
      };
      assert.equal(fetchCalls, beforeFast, 'fast bootstrap must not make remote network calls');
      assert.equal(fastBoot.signedIn, true);
      assert.equal(fastBoot.stale, true);
      assert.equal(fastBoot.account?.cuBalance, 321);
      assert.deepEqual(fastBoot.runtimes.map(r => r.id), ['m-fast-1']);
      assert.equal(fastBoot.resources['m-fast-1']?.memoryTotalBytes, 13_636_521_164);
      assert.equal(fastBoot.hardwareProfiles['NONE:std']?.rateHourly, 0.08);
      assert.equal(fastBoot.runtimeAliases['m-fast-1'], '秒开测试');
      assert.equal(fastBoot.lastConnectivity?.ok, true);
      assert.equal(JSON.stringify(fastBoot).includes('secret-fast-proxy-token'), false);
      assert.equal(JSON.stringify(fastBoot).includes('prod.colab.dev'), false);
      assertNoUndefinedValues(fastBoot);

      // Sign-out clears in-memory caches and fast bootstrap reports signed out with 0 fetches.
      await worker.request('colab.auth.signout');
      const beforeOut = fetchCalls;
      const outBoot = (await worker.request('colab.bootstrap', { fast: true })) as {
        signedIn: boolean;
        stale: boolean;
        account: unknown;
        runtimes: unknown[];
        resources: Record<string, unknown>;
      };
      assert.equal(fetchCalls, beforeOut);
      assert.equal(outBoot.signedIn, false);
      assert.equal(outBoot.stale, false);
      assert.equal(outBoot.account, null);
      assert.deepEqual(outBoot.runtimes, []);
      assert.deepEqual(outBoot.resources, {});
      assertNoUndefinedValues(outBoot);
    } finally {
      await worker.deactivate();
    }
  });

  function makeFakeClock(initialNow: number) {
    let now = initialNow;
    let nextId = 1;
    const timers = new Map<number, { dueAt: number; ms: number; fn: () => void }>();
    return {
      nowFn: () => now,
      setTimeoutFn: (fn: () => void, ms: number) => {
        const id = nextId++;
        timers.set(id, { dueAt: now + Math.max(0, ms), ms, fn });
        return id as unknown as TimerHandle;
      },
      clearTimeoutFn: (handle: TimerHandle) => {
        timers.delete(handle as unknown as number);
      },
      setNow(next: number) { now = next; },
      activeDelays() { return Array.from(timers.values()).map(t => t.ms); },
      async flushDue(limit = 20) {
        for (let i = 0; i < limit; i += 1) {
          let dueEntry: [number, { dueAt: number; fn: () => void }] | null = null;
          for (const entry of timers.entries()) {
            if (entry[1].dueAt <= now) {
              if (!dueEntry || entry[1].dueAt < dueEntry[1].dueAt) dueEntry = entry;
            }
          }
          if (!dueEntry) break;
          timers.delete(dueEntry[0]);
          dueEntry[1].fn();
          await new Promise(r => setImmediate(r));
          await new Promise(r => setImmediate(r));
        }
      },
    };
  }

  test('scheduled release sets, caps timer at 60s, cancels, persists, catches up overdue, and handles failures', async () => {
    const baseNow = 1_700_000_000_000;
    const clock = makeFakeClock(baseNow);
    const storage: Record<string, JsonValue> = {};
    const host = makeSignedInHost({ expiresAt: baseNow + 3_600_000, storage });
    let unassignMode: 'ok' | '404' | '500' = 'ok';
    const unassigned: string[] = [];
    let activeEndpoints = ['m-sched-1', 'm-sched-2'];

    const makeFetch = () => async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/tun/m/ccu-info')) {
        return xssiJson({ currentBalance: 50, eligibleAccelerators: [{ models: ['T4'] }], consumptionRateHourly: 0, assignmentsCount: activeEndpoints.length });
      }
      if (url.includes('/tun/m/assignments')) {
        return xssiJson({
          assignments: activeEndpoints.map(ep => ({
            endpoint: ep,
            accelerator: 'NONE',
            variant: 0,
            machineShape: 0,
            runtimeProxyInfo: { url: `https://8080-${ep}.prod.colab.dev`, token: 'tok', tokenExpiresInSeconds: 3600 },
          })),
        });
      }
      if (url.includes('/tun/m/unassign/')) {
        if ((init?.method ?? 'GET') === 'GET') {
          return xssiJson({ token: 'xsrf-unassign' });
        }
        const ep = decodeURIComponent(url.split('/tun/m/unassign/')[1].split('?')[0]);
        unassigned.push(ep);
        if (unassignMode === 'ok') {
          activeEndpoints = activeEndpoints.filter(x => x !== ep);
          return new Response('', { status: 200 });
        }
        if (unassignMode === '404') {
          activeEndpoints = activeEndpoints.filter(x => x !== ep);
          return new Response('not found', { status: 404 });
        }
        return new Response('boom', { status: 500 });
      }
      return new Response('ok', { status: 200 });
    };

    const worker = await mountWorker(
      { default: createWorkerRuntime({ fetchFn: makeFetch(), nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker.request('colab.bootstrap');

      // Past time rejected.
      const pastRes = (await worker.request('colab.schedule.release.set', { id: 'm-sched-1', releaseAt: baseNow - 1000 })) as { ok: boolean; code?: string };
      assert.equal(pastRes.ok, false);
      assert.equal(pastRes.code, 'past_time');

      // Future time (+120s) capped at 60_000ms timer.
      const setRes = (await worker.request('colab.schedule.release.set', { id: 'm-sched-1', releaseAt: baseNow + 120_000 })) as { ok: boolean; scheduledReleases: Record<string, number> };
      assert.equal(setRes.ok, true);
      assert.equal(setRes.scheduledReleases['m-sched-1'], baseNow + 120_000);
      assertNoUndefinedValues(setRes);
      assert.deepEqual(clock.activeDelays(), [60_000]);

      // At +60s still not due; re-arms for remaining 60s.
      clock.setNow(baseNow + 60_000);
      await clock.flushDue();
      assert.equal(unassigned.length, 0);
      assert.deepEqual(clock.activeDelays(), [60_000]);

      // Cancel prevents release (proxy refresh timer may remain armed while runtimes are active).
      await worker.request('colab.schedule.release.clear', { id: 'm-sched-1' });
      clock.setNow(baseNow + 120_000);
      await clock.flushDue();
      assert.equal(unassigned.length, 0);

      // Schedule +90s and fire on time.
      const fireAt = baseNow + 210_000;
      await worker.request('colab.schedule.release.set', { id: 'm-sched-1', releaseAt: fireAt });
      clock.setNow(fireAt);
      await clock.flushDue();
      assert.deepEqual(unassigned, ['m-sched-1']);
      const okPost = [...worker.posts].reverse().find(p => p.event === 'colab.schedule.changed' && (p.payload as { notice?: { kind?: string } }).notice?.kind === 'release-ok');
      assert.ok(okPost, 'expected release-ok schedule event');
      assertNoUndefinedValues(okPost.payload);

      // Failure (500) emits release-failed and clears schedule so it does not loop.
      unassignMode = '500';
      await worker.request('colab.schedule.release.set', { id: 'm-sched-2', releaseAt: fireAt + 10_000 });
      clock.setNow(fireAt + 10_000);
      await clock.flushDue();
      const failPost = [...worker.posts].reverse().find(p => p.event === 'colab.schedule.changed' && (p.payload as { notice?: { kind?: string } }).notice?.kind === 'release-failed');
      assert.ok(failPost, 'expected release-failed schedule event');
      const bootAfterFail = (await worker.request('colab.bootstrap', { fast: true })) as { scheduledReleases: Record<string, number> };
      assert.deepEqual(bootAfterFail.scheduledReleases, {});

      // Persist before deactivate for overdue catch-up test.
      await worker.request('colab.schedule.release.set', { id: 'm-sched-2', releaseAt: fireAt + 30_000 });
    } finally {
      await worker.deactivate();
    }

    // Restart worker after releaseAt passed -> overdue catch-up releases m-sched-2.
    unassignMode = 'ok';
    clock.setNow(baseNow + 210_000 + 600_000);
    const worker2 = await mountWorker(
      { default: createWorkerRuntime({ fetchFn: makeFetch(), nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker2.request('colab.bootstrap', { fast: true });
      await clock.flushDue();
      assert.equal(activeEndpoints.includes('m-sched-2'), false, 'overdue scheduled release should catch up');
      const post2 = [...worker2.posts].reverse().find(p => p.event === 'colab.schedule.changed' && (p.payload as { notice?: { kind?: string } }).notice?.kind === 'release-ok');
      assert.ok(post2);
    } finally {
      await worker2.deactivate();
    }
  });

  test('a restored application keeps its limits and private notebook ID', () => {
    const input = { intervalSec: '1', maxAttempts: 300, hw: 'CPU', highRam: false };
    const task = startAutoApply(input, DEFAULT_RUNTIME, 10_000);
    assert.ok(task);
    const state = autoApplySnapshot(task);
    assert.equal(state.hw, 'NONE');
    assert.equal(state.intervalSec, 1);
    assert.equal(state.maxAttempts, 300);
    assert.equal('nbh' in state, false);
    assert.deepEqual(autoApplySnapshot(restoreAutoApply({ ...state, ...input })), state);
    const waiting = { ...task.job, phase: 'waiting', attempt: 1, nextAttemptAt: 30_000 };
    const resumed = restoreAutoApply(waiting);
    assert.equal(resumed?.job.startAt, null);
    assert.equal(resumed?.job.nbh, task.job.nbh);
    assert.equal(restoreAutoApply({ ...waiting, attempt: 299 })?.job.attempt, 299);
    assert.equal(restoreAutoApply({ ...waiting, attempt: 300 }), null);
    assert.equal(restoreAutoApply({ ...waiting, phase: 'requesting' }), null);
    const legacy = restoreAutoApply({
      ...waiting, targets: undefined, hw: 'H100', allowSpecMismatch: true, intervalSec: 180,
    });
    assert.deepEqual(legacy?.job.targets, ['H100']);
    assert.equal(legacy?.job.intervalSec, 180);
    assert.equal('allowSpecMismatch' in autoApplySnapshot(legacy), false);
  });

  test('retry defaults stay finite and only explicit zero enables unlimited attempts', () => {
    const job = (input: Record<string, unknown>) => startAutoApply(input, DEFAULT_RUNTIME, 10_000)!.job;
    assert.equal(job({}).intervalSec, 60);
    assert.equal(job({ intervalSec: 0 }).intervalSec, 1);
    assert.equal(job({ intervalSec: 3601 }).intervalSec, 3600);
    for (const maxAttempts of [null, undefined, '', ' ', 'bad', '0bad', 0.5, NaN, Infinity]) {
      assert.equal(job({ maxAttempts }).maxAttempts, 10);
    }
    assert.equal(job({ maxAttempts: -1 }).maxAttempts, 1);
    assert.equal(job({ maxAttempts: '0' }).maxAttempts, 0);
    assert.equal(job({ maxAttempts: 1_000_000 }).maxAttempts, 1_000_000);
  });

  test('scheduled auto-apply supports immediate retry, scheduled start, grace catch-up, expiry >5m, stop, and signout clear', async () => {
    const baseNow = 1_700_000_000_000;
    const clock = makeFakeClock(baseNow);
    const host = makeSignedInHost({ expiresAt: baseNow + 7_200_000 });
    let assignAttempts = 0;
    let assignMode: '503-then-ok' | 'hang' | 'ok' = '503-then-ok';
    const pending: AbortSignal[] = [];
    let activeEndpoints: string[] = [];

    const makeFetch = () => async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/tun/m/ccu-info')) {
        return xssiJson({ currentBalance: 100, eligibleAccelerators: [{ models: ['T4'] }], consumptionRateHourly: 0, assignmentsCount: activeEndpoints.length });
      }
      if (url.includes('/tun/m/assignments')) {
        return xssiJson({
          assignments: activeEndpoints.map(ep => ({
            endpoint: ep,
            accelerator: 'T4',
            variant: 1,
            machineShape: 0,
            runtimeProxyInfo: { url: `https://8080-${ep}.prod.colab.dev`, token: 'tok', tokenExpiresInSeconds: 3600 },
          })),
        });
      }
      if (url.includes('/tun/m/assign')) {
        if ((init?.method ?? 'GET') === 'GET') {
          return xssiJson({ token: 'xsrf-1' });
        }
        assignAttempts += 1;
        if (assignMode === 'hang') {
          const signal = init!.signal!;
          pending.push(signal);
          return await new Promise<Response>((_, reject) => {
            signal.addEventListener('abort', () => reject(signal.reason), { once: true });
          });
        }
        if (assignMode === '503-then-ok' && assignAttempts === 1) {
          return new Response('unavailable', { status: 503 });
        }
        const ep = `m-aa-${assignAttempts}`;
        activeEndpoints.push(ep);
        return xssiJson({
          endpoint: ep,
          accelerator: 'T4',
          variant: 1,
          machineShape: 0,
          outcome: 4,
          runtimeProxyInfo: { url: `https://8080-${ep}.prod.colab.dev`, token: 'tok', tokenExpiresInSeconds: 3600 },
        });
      }
      return new Response('ok', { status: 200 });
    };

    const worker = await mountWorker(
      { default: createWorkerRuntime({ fetchFn: makeFetch(), nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker.request('colab.bootstrap');

      // Past startAt rejected.
      const past = (await worker.request('colab.schedule.autoApply.start', { hw: 'T4', startAt: baseNow - 10 })) as { ok: boolean; code?: string };
      assert.equal(past.ok, false);
      assert.equal(past.code, 'past_time');

      // A scheduled job keeps a sub-10s interval and a limit above 100 attempts.
      const sched = (await worker.request('colab.schedule.autoApply.start', {
        hw: 'T4',
        highRam: false,
        intervalSec: 9,
        maxAttempts: 200,
        startAt: baseNow + 300_000,
      })) as { ok: boolean; autoApply: { phase: string; intervalSec: number; maxAttempts: number } };
      assert.equal(sched.ok, true);
      assert.equal(sched.autoApply.phase, 'scheduled');
      assert.equal(sched.autoApply.intervalSec, 9);
      assert.equal(sched.autoApply.maxAttempts, 200);
      assertNoUndefinedValues(sched);

      // Stop while scheduled stops immediately.
      const stopSched = (await worker.request('colab.schedule.autoApply.stop')) as { ok: boolean; stoppedImmediately: boolean };
      assert.equal(stopSched.ok, true);
      assert.equal(stopSched.stoppedImmediately, true);

      // A temporary failure permits one retry after ten seconds.
      const postCountBefore = worker.posts.length;
      const startNow = (await worker.request('colab.schedule.autoApply.start', {
        hw: 'T4',
        highRam: false,
        intervalSec: 10,
        maxAttempts: 3,
        startAt: null,
      })) as { ok: boolean; autoApply: { phase: string } };
      assert.equal(startNow.ok, true);
      await new Promise(r => setImmediate(r));
      await new Promise(r => setImmediate(r));
      await new Promise(r => setImmediate(r));
      assert.equal(assignAttempts, 1);
      const midBoot = (await worker.request('colab.bootstrap', { fast: true })) as { autoApply: { phase: string; attempt: number } };
      assert.equal(midBoot.autoApply.phase, 'waiting');
      assert.equal(midBoot.autoApply.attempt, 1);
      const midErrorNotice = worker.posts.slice(postCountBefore).find(p => p.event === 'colab.schedule.changed' && (p.payload as { notice?: unknown }).notice);
      assert.equal(midErrorNotice, undefined, 'mid-loop failure must stay silent');

      clock.setNow(baseNow + 9_999);
      await clock.flushDue();
      assert.equal(assignAttempts, 1, 'must wait the full 10 seconds before retrying');
      clock.setNow(baseNow + 10_000);
      await clock.flushDue();
      await new Promise(r => setImmediate(r));
      assert.equal(assignAttempts, 2);
      assert.equal(activeEndpoints.length, 1);
      const okNotice = [...worker.posts].reverse().find(p => p.event === 'colab.schedule.changed' && (p.payload as { notice?: { kind?: string } }).notice?.kind === 'auto-apply-ok');
      assert.ok(okNotice, 'expected auto-apply-ok');

      // Stop cancels the pending POST without waiting for the server.
      assignMode = 'hang';
      await worker.request('colab.schedule.autoApply.start', { hw: 'T4', highRam: false, intervalSec: 60, maxAttempts: 5, startAt: null });
      await new Promise(r => setImmediate(r));
      await new Promise(r => setImmediate(r));
      const stopMid = (await worker.request('colab.schedule.autoApply.stop')) as { ok: boolean; stoppedImmediately: boolean };
      assert.equal(stopMid.stoppedImmediately, true);
      assert.equal(pending.length, 1);
      assert.ok(pending.every(signal => signal.aborted));
      const stopped = await worker.request('colab.bootstrap', { fast: true }) as { autoApply: { active: boolean } };
      assert.equal(stopped.autoApply.active, false);

      // Persist scheduled start for >5 min expiry test across restart.
      await worker.request('colab.schedule.autoApply.start', { hw: 'T4', highRam: false, intervalSec: 60, maxAttempts: 2, startAt: clock.nowFn() + 10_000 });
    } finally {
      await worker.deactivate();
    }

    // 6 minutes late -> expired, 0 new assign attempts.
    assignMode = 'ok';
    const beforeExpireAttempts = assignAttempts;
    clock.setNow(clock.nowFn() + 10_000 + 6 * 60_000);
    const worker2 = await mountWorker(
      { default: createWorkerRuntime({ fetchFn: makeFetch(), nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker2.request('colab.bootstrap', { fast: true });
      await clock.flushDue();
      assert.equal(assignAttempts, beforeExpireAttempts, 'expired auto-apply must not assign');
      const expNotice = [...worker2.posts].reverse().find(p => p.event === 'colab.schedule.changed' && (p.payload as { notice?: { kind?: string } }).notice?.kind === 'auto-apply-expired');
      assert.ok(expNotice, 'expected auto-apply-expired');

      // Persist scheduled start for <=5 min grace catch-up (2 min late).
      await worker2.request('colab.schedule.autoApply.start', { hw: 'T4', highRam: false, intervalSec: 60, maxAttempts: 2, startAt: clock.nowFn() + 10_000 });
    } finally {
      await worker2.deactivate();
    }

    clock.setNow(clock.nowFn() + 10_000 + 2 * 60_000);
    const worker3 = await mountWorker(
      { default: createWorkerRuntime({ fetchFn: makeFetch(), nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker3.request('colab.bootstrap', { fast: true });
      await clock.flushDue();
      await new Promise(r => setImmediate(r));
      assert.equal(assignAttempts, beforeExpireAttempts + 1, 'within-grace auto-apply should catch up once');

      // Sign-out clears schedules.
      await worker3.request('colab.schedule.autoApply.start', { hw: 'T4', highRam: false, intervalSec: 60, maxAttempts: 2, startAt: clock.nowFn() + 60_000 });
      await worker3.request('colab.auth.signout');
      const bootOut = (await worker3.request('colab.bootstrap', { fast: true })) as { autoApply: { active: boolean }; scheduledReleases: Record<string, number> };
      assert.equal(bootOut.autoApply.active, false);
      assert.deepEqual(bootOut.scheduledReleases, {});
    } finally {
      await worker3.deactivate();
    }
  });

  test('failed persistence blocks execution and retries cancellation across restart', async () => {
    const now = 1_700_000_000_000;
    const clock = makeFakeClock(now);
    const script = { id: 'stop', runtimeId: 'm-persist', source: 'remote', command: 'train.py',
      path: 'content/train.py', startAt: now + 5_000, release: true, phase: 'scheduled' };
    const host = makeSignedInHost({ expiresAt: now + 3_600_000, storage: { 'colab.scriptTasks.v1': [script] } });
    let mode = 'ok', requests = 0;
    const mount = () => mountWorker({
      default: orca => {
        const storage = { ...orca.storage };
        storage.set = async (key, value) => {
          if (mode === 'blocked') throw new Error('write unavailable');
          return orca.storage.set(key, value);
        };
        storage.delete = async key => {
          if (mode !== 'ok') throw new Error('delete unavailable');
          return orca.storage.delete(key);
        };
        return createWorkerRuntime({ ...clock, fetchFn: async () => {
          requests++;
          return new Response(null, { status: 503 });
        } })(Object.create(orca, { storage: { value: storage } }));
      },
      deactivate,
    }, { host });
    let worker = await mount();
    const id = 'm-persist';
    const check = async (expected: boolean) => {
      const state = await worker.request('colab.bootstrap', { fast: true }) as {
        scheduledReleases: Record<string, number>; autoApply: { active: boolean };
      };
      assert.equal(!!state.scheduledReleases[id], expected);
      assert.equal(state.autoApply.active, expected);
    };
    const configure = async (delay: number, expected: boolean) => {
      const when = clock.nowFn() + delay;
      const release = await worker.request('colab.schedule.release.set', { id, releaseAt: when });
      const start = await worker.request('colab.schedule.autoApply.start', { hw: 'T4', startAt: when });
      for (const result of [release, start]) assert.equal((result as { ok: boolean }).ok, expected);
    };
    try {
      await check(false);
      mode = 'blocked';
      const tasks = async () => (await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: unknown[] }).scriptTasks;
      assert.equal((await tasks()).length, 1);
      const cancelled = await worker.request('colab.scripts.cancel', { id: script.id }) as { ok: boolean; code: string };
      assert.equal(cancelled.ok, false);
      assert.equal(cancelled.code, 'storage_failed');
      assert.deepEqual(await tasks(), []);
      await configure(50_000, false);
      const immediate = await worker.request('colab.schedule.autoApply.start', { hw: 'T4' }) as { ok: boolean };
      assert.equal(immediate.ok, false);
      await check(false);
      mode = 'ok';
      await configure(50_000, true);
      await check(true);
      mode = 'blocked';
      for (const op of ['release.clear', 'autoApply.stop']) {
        const result = await worker.request('colab.schedule.' + op, { id }) as { ok: boolean; code: string };
        assert.equal(result.ok, false);
        assert.equal(result.code, 'storage_failed');
      }
      await check(false);
      mode = 'delete-only-failure';
      clock.setNow(now + 10_000);
      await clock.flushDue();
      await worker.deactivate();
      worker = await mount();
      await check(false);
      assert.deepEqual(await tasks(), []);
      mode = 'ok';
      await configure(1_000, true);
      mode = 'blocked';
      clock.setNow(now + 11_000);
      await clock.flushDue();
      await check(false);
      assert.equal(requests, 0, 'no assignment or release until the in-flight state is durable');
    } finally { await worker.deactivate(); }
  });

  async function applyFixture(maxAttempts = 3, stored?: JsonValue) {
    const now = 1_700_000_000_000;
    const clock = makeFakeClock(now);
    const host = makeSignedInHost({
      expiresAt: now + 3_600_000,
      storage: stored === undefined ? {} : { 'colab.scheduledAutoApply.v1': stored },
    });
    type Pending = { nbh: string; accelerator: string | null; shape: string | null; signal: AbortSignal; reply: (response: Response) => void };
    const posts: Pending[] = [];
    const checks: Pending[] = [];
    const releases: string[] = [], releaseChecks: Pending[] = [];
    const spec = (endpoint: string) => ({ endpoint, accelerator: 'T4', variant: 1, machineShape: 0 });
    const control = {
      holdList: false, holdRelease: false, listed: [] as string[], preflights: 0,
      recovered: null as ReturnType<typeof spec> | null,
    };
    const fetchFn = async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      // Deliberately let replies arrive after cancellation to test stale-result guards.
      const hold = (requests: Pending[]) => new Promise<Response>(reply => {
        requests.push({
          accelerator: url.searchParams.get('accelerator'),
          nbh: url.searchParams.get('nbh') ?? '', shape: url.searchParams.get('shape'), signal: init!.signal!, reply,
        });
      });
      if (url.pathname.endsWith('/assign')) {
        if (init?.method === 'POST') return hold(posts);
        control.preflights++;
        if (control.recovered && url.searchParams.get('nbh') === posts[0]?.nbh) {
          return xssiJson(control.recovered);
        }
        return xssiJson({ token: 'xsrf' });
      }
      if (url.pathname.endsWith('/assignments')) {
        if (control.holdList) return hold(checks);
        return xssiJson({ assignments: control.listed.map(spec) });
      }
      if (url.pathname.includes('/unassign/')) {
        releases.push(init?.method ?? 'GET');
        if (init?.method === 'POST') return new Response(null, { status: 204 });
        return control.holdRelease ? hold(releaseChecks) : xssiJson({ token: 'xsrf' });
      }
      return xssiJson({ currentBalance: 10, assignmentsCount: control.listed.length });
    };
    const mount = () => mountWorker({
      default: createWorkerRuntime({ fetchFn, nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }),
      deactivate,
    }, { host });
    let worker = await mount();
    const snapshot = () => worker.request('colab.bootstrap', { fast: true }) as Promise<{
      autoApply: { active: boolean; phase: string; attempt: number; maxAttempts: number; nextAttemptAt: number | null; targets: string[] };
      runtimes: { id: string }[];
      scheduledReleases: Record<string, number>;
      scheduleNotice?: { kind: string; outcome: string; released?: boolean };
    }>;
    const settle = () => new Promise<void>(resolve => setImmediate(resolve));
    const start = async (startAt: number | null = null) => {
      const res = await worker.request('colab.schedule.autoApply.start', {
        hw: 'T4', intervalSec: 10, maxAttempts, startAt,
      }) as { ok: boolean };
      await settle();
      return res.ok;
    };
    const stop = () => worker.request('colab.schedule.autoApply.stop') as Promise<{ stoppedImmediately: boolean }>;
    const tick = async (delta: number) => {
      clock.setNow(now + delta);
      await clock.flushDue();
      await settle();
    };
    const restart = async () => {
      await worker.deactivate();
      worker = await mount();
      await snapshot();
      await settle();
    };
    await snapshot();
    return { get worker() { return worker; }, now, control, posts, checks, releaseChecks, releases, spec, start, stop, tick, settle, snapshot, restart, close: () => worker.deactivate() };
  }

  test('unlimited attempts wait a full second, survive reload past 100 and stop on request', async () => {
    const f = await applyFixture();
    try {
      await f.worker.request('colab.schedule.autoApply.start', {
        targets: ['H100', 'G4'], intervalSec: 1, maxAttempts: 0,
      });
      await f.settle();
      for (let i = 0; i < 101; i++) {
        assert.equal(f.posts.length, i + 1);
        assert.equal(f.posts[i].accelerator, i % 2 === 0 ? 'H100' : 'G4');
        f.posts[i].reply(new Response('busy', { status: 503 }));
        await f.settle();
        if (i === 0) {
          await f.tick(999);
          assert.equal(f.posts.length, 1);
        }
        if (i < 100) await f.tick((i + 1) * 1000);
      }
      await f.restart();
      const { autoApply } = await f.snapshot();
      assert.equal(autoApply.maxAttempts, 0);
      assert.equal(autoApply.attempt, 101);
      assert.equal(autoApply.phase, 'waiting');
      await f.tick(101_000);
      assert.equal(f.posts[101].accelerator, 'G4');
      assert.equal(f.posts[101].nbh, f.posts[0].nbh);
      f.posts[101].reply(new Response('busy', { status: 503 }));
      await f.settle();
      await f.stop();
      await f.restart();
      await f.tick(110_000);
      assert.equal((await f.snapshot()).autoApply.active, false);
      assert.equal(f.posts.length, 102);
    } finally { await f.close(); }
  });

  test('a finite limit above 100 still ends exactly at that limit and fatal errors stop unlimited mode', async () => {
    for (const maxAttempts of [101, 0]) {
      const f = await applyFixture(maxAttempts);
      try {
        await f.start();
        const count = maxAttempts || 1;
        for (let i = 0; i < count; i++) {
          f.posts[i].reply(new Response('error', { status: maxAttempts ? 503 : 412 }));
          await f.settle();
          await f.tick((i + 1) * 10_000);
        }
        assert.equal(f.posts.length, count);
        const done = await f.snapshot();
        assert.equal(done.autoApply.active, false);
        assert.equal(done.scheduleNotice?.kind, maxAttempts ? 'auto-apply-exhausted' : 'auto-apply-fatal');
      } finally { await f.close(); }
    }
  });

  test('ordered GPUs share one attempt limit and a 60s interval across reload', async () => {
    const f = await applyFixture();
    try {
      const started = await f.worker.request('colab.schedule.autoApply.start', {
        targets: ['H100', 'G4', 'nvidia_h100'], maxAttempts: 3,
      }) as { ok: boolean };
      assert.equal(started.ok, true);
      await f.settle();
      assert.deepEqual(f.posts.map(p => p.accelerator), ['H100']);
      await f.tick(5_000);
      f.posts[0].reply(new Response('busy', { status: 503 }));
      await f.settle();
      await f.restart();
      const waiting = (await f.snapshot()).autoApply;
      assert.deepEqual(waiting.targets, ['H100', 'G4']);
      assert.equal(waiting.nextAttemptAt, f.now + 65_000);
      await f.tick(64_999);
      assert.equal(f.posts.length, 1);
      await f.tick(65_000);
      assert.equal(f.posts[1].accelerator, 'G4');
      f.posts[1].reply(new Response('busy', { status: 503 }));
      await f.settle();
      await f.tick(125_000);
      assert.deepEqual(f.posts.map(p => p.accelerator), ['H100', 'G4', 'H100']);
      assert.equal(new Set(f.posts.map(p => p.nbh)).size, 1);
      f.posts[2].reply(new Response('busy', { status: 503 }));
      await f.settle();
      await f.tick(185_000);
      assert.equal(f.posts.length, 3);
      assert.equal((await f.snapshot()).autoApply.active, false);
    } finally { await f.close(); }
  });

  test('scheduled GPU rotation honors custom timing, per-model RAM and stops on any selected GPU', async () => {
    const f = await applyFixture();
    try {
      await f.worker.request('colab.schedule.autoApply.start', {
        targets: ['A100', 'G4'], startAt: f.now + 1_000, intervalSec: 17, highRam: true,
      });
      await f.restart();
      assert.equal(f.posts.length, 0);
      await f.tick(1_000);
      assert.equal(f.posts[0].accelerator, 'A100');
      assert.equal(f.posts[0].shape, 'hm');
      f.posts[0].reply(new Response('busy', { status: 503 }));
      await f.settle();
      await f.tick(17_999);
      assert.equal(f.posts.length, 1);
      await f.tick(18_000);
      assert.equal(f.posts[1].accelerator, 'G4');
      assert.equal(f.posts[1].shape, null);
      f.posts[1].reply(xssiJson({ ...f.spec('m-selected'), accelerator: 'A100', machineShape: 1 }));
      await f.settle();
      await f.tick(100_000);
      assert.equal(f.posts.length, 2);
      assert.deepEqual(f.releases, []);
      const done = await f.snapshot();
      assert.equal(done.autoApply.active, false);
      assert.equal(done.runtimes[0].id, 'm-selected');
    } finally { await f.close(); }
  });

  test('GPU selection rejects mixed types and cannot accept an unselected GPU via legacy settings', async () => {
    const f = await applyFixture();
    try {
      for (const targets of [[], ['H100', 'cpu'], ['G4', 'v5e-1'], ['G4', '']]) {
        const invalid = await f.worker.request('colab.schedule.autoApply.start', { targets }) as { ok: boolean };
        assert.equal(invalid.ok, false);
      }
      assert.equal(f.posts.length, 0);
      await f.worker.request('colab.schedule.autoApply.start', { targets: ['H100', 'G4'], allowSpecMismatch: true });
      await f.settle();
      f.posts[0].reply(xssiJson(f.spec('m-other-gpu')));
      await f.settle();
      assert.deepEqual(f.releases, ['GET', 'POST']);
      const done = await f.snapshot();
      assert.equal(done.scheduleNotice?.outcome, 'mismatch');
      assert.equal(done.autoApply.active, false);
    } finally { await f.close(); }
  });

  test('a pending release timer cannot reappear after its runtime vanished during a write', async () => {
    let unblock!: () => void;
    let listed = true;
    const id = 'm-disappearing', key = 'colab.scheduledReleases.v1';
    const host = makeSignedInHost();
    const worker = await mountWorker({
      default: orca => {
        const storage = { ...orca.storage };
        storage.set = async (name, value) => {
          if (name === key && value) await new Promise<void>(resolve => { unblock = resolve; });
          await orca.storage.set(name, value);
        };
        return createWorkerRuntime({ fetchFn: async url => String(url).includes('/assignments')
          ? xssiJson({ assignments: listed ? [{ endpoint: id }] : [] }) : xssiJson({}) })(
          Object.create(orca, { storage: { value: storage } }));
      }, deactivate,
    }, { host });
    try {
      await worker.request('colab.runtimes.list');
      const pending = worker.request('colab.schedule.release.set', { id, releaseAt: Date.now() + 60_000 });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(typeof unblock, 'function');
      listed = false;
      await worker.request('colab.runtimes.list');
      unblock();
      assert.equal((await pending as { ok: boolean }).ok, false);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scheduledReleases: unknown };
      assert.deepEqual(state.scheduledReleases, {});
      assert.ok(!host.data().storage[key]);
    } finally { await worker.deactivate(); }
  });

  test('a delayed full bootstrap does not return the old profile or runtimes after sign-out', async () => {
    const f = await applyFixture(1);
    try {
      f.control.holdList = true;
      const pending = f.worker.request('colab.bootstrap');
      await f.settle();
      assert.equal(f.checks.length, 1);
      await f.worker.request('colab.auth.signout');
      f.checks[0].reply(xssiJson({ assignments: [f.spec('m-old')] }));
      const boot = await pending as {
        signedIn: boolean; profile: unknown; account: unknown; runtimes: unknown[]; scriptTasks: unknown[];
      };
      assert.equal(boot.signedIn, false);
      assert.equal(boot.profile, null);
      assert.equal(boot.account, null);
      assert.deepEqual(boot.runtimes, []);
      assert.deepEqual(boot.scriptTasks, []);
    } finally { await f.close(); }
  });

  test('a late list response cannot remove newly assigned runtimes or their timers', async () => {
    const f = await applyFixture(1);
    try {
      f.control.holdList = true;
      const stale = f.worker.request('colab.runtimes.list');
      await f.settle();
      assert.equal(f.checks.length, 1);
      f.control.holdList = false;
      await f.start();
      const id = 'm-new';
      f.control.listed = [id];
      f.posts[0].reply(xssiJson(f.spec(id)));
      await f.settle();
      const releaseAt = f.now + 60_000;
      await f.worker.request('colab.schedule.release.set', { id, releaseAt });
      f.checks[0].reply(xssiJson({ assignments: [] }));
      const reply = await stale as { runtimes: { id: string }[] };
      assert.deepEqual(reply.runtimes.map(item => item.id), [id]);
      assert.deepEqual((await f.snapshot()).scheduledReleases, { [id]: releaseAt });
      await f.restart();
      assert.deepEqual((await f.snapshot()).scheduledReleases, { [id]: releaseAt });
    } finally { await f.close(); }
  });

  test('retrying an ambiguous assignment never releases an already visible runtime on mismatch', async () => {
    const f = await applyFixture(2);
    try {
      await f.start();
      const id = 'm-already-used';
      f.control.listed = [id];
      f.posts[0].reply(new Response(null, { status: 503 }));
      await f.settle();
      assert.equal((await f.snapshot()).autoApply.phase, 'waiting');
      f.control.recovered = { ...f.spec(id), accelerator: 'NONE', variant: 0 };
      await f.worker.request('colab.schedule.release.set', { id, releaseAt: f.now + 60_000 });
      await f.tick(10_000);
      assert.equal((await f.snapshot()).autoApply.active, false);
      assert.equal(f.posts.length, 1);
      assert.deepEqual(f.releases, []);
      assert.equal((await f.snapshot()).scheduledReleases[id], f.now + 60_000);
      assert.equal((await f.snapshot()).scheduleNotice?.released, false);
    } finally { await f.close(); }
  });

  test('mismatch cleanup rechecks runtime use after its preflight and reports the actual release outcome', async () => {
    for (const taken of [false, true]) {
      const f = await applyFixture(1);
      try {
        f.control.holdRelease = true;
        await f.start();
        const id = 'm-candidate';
        f.posts[0].reply(xssiJson({ ...f.spec(id), accelerator: 'A100' }));
        await f.settle();
        assert.deepEqual(f.releases, ['GET']);
        if (taken) {
          f.control.listed = [id];
          await f.worker.request('colab.runtimes.list');
        }
        f.releaseChecks[0].reply(xssiJson({ token: 'xsrf' }));
        await f.settle();
        assert.deepEqual(f.releases, taken ? ['GET'] : ['GET', 'POST']);
        const state = await f.snapshot();
        assert.equal(state.scheduleNotice?.outcome, 'mismatch');
        assert.equal(state.scheduleNotice?.released, !taken);
      } finally { await f.close(); }
    }
  });

  test('high RAM defaults off for immediate and scheduled starts and stays on after an explicit choice', async () => {
    const f = await applyFixture();
    try {
      assert.equal(autoApplySnapshot(null).highRam, false);
      assert.equal(await f.start(), true);
      assert.equal(f.posts[0].shape, null);
      await f.stop();

      assert.equal(await f.start(f.now + 10_000), true);
      await f.worker.request('colab.settings.save', { highRam: true });
      await f.restart();
      await f.tick(10_000);
      assert.equal(f.posts[1].shape, null, 'the queued request keeps its original setting');
      await f.stop();

      assert.equal(await f.start(), true);
      assert.equal(f.posts[2].shape, 'hm');
      await f.stop();
    } finally { await f.close(); }
  });

  test('one Start sends one assignment, rejects duplicate starts and stops on success', async () => {
    for (const maxAttempts of [0, 1, 10]) {
      const f = await applyFixture(maxAttempts);
      try {
        assert.equal(await f.start(), true);
        assert.equal(f.posts.length, 1);
        assert.equal(await f.start(), false);
        assert.equal(f.posts.length, 1);
        assert.match(f.posts[0].nbh, /^[\w.-]{44}$/);
        await f.tick(10_000);
        assert.equal(f.posts.length, 1, 'no retry while waiting for the server');
        f.posts[0].reply(xssiJson(f.spec('m-first')));
        await f.settle();
        const done = await f.snapshot();
        assert.equal(done.autoApply.active, false);
        assert.deepEqual(done.runtimes.map(r => r.id), ['m-first']);
        await f.restart();
        await f.tick(60_000);
        assert.equal(f.posts.length, 1);
        assert.equal(f.control.preflights, 1);
      } finally { await f.close(); }
    }
  });

  test('a scheduled start survives reload and sends one assignment only when due', async () => {
    const f = await applyFixture();
    try {
      assert.equal(await f.start(f.now + 10_000), true);
      await f.restart();
      await f.tick(9_999);
      assert.equal(f.posts.length, 0);
      await f.tick(10_000);
      assert.equal(f.posts.length, 1);
      f.posts[0].reply(xssiJson(f.spec('m-scheduled')));
      await f.settle();
      await f.tick(60_000);
      assert.equal(f.posts.length, 1);
      assert.equal((await f.snapshot()).autoApply.active, false);
    } finally { await f.close(); }
  });

  test('old paired jobs resume at most one request and never follow a successful or interrupted one', async () => {
    const startAt = 1_700_000_010_000;
    const task = startAutoApply({ highRam: false }, DEFAULT_RUNTIME, startAt);
    assert.ok(task);
    const first = task.job;
    const second = { ...first, nbh: 'b'.repeat(44) };
    const waiting = { ...second, phase: 'waiting', attempt: 1, nextAttemptAt: startAt, startAt: null };
    const cases: [JsonValue, string | null][] = [
      [{ jobs: [first, second], claimed: [] }, first.nbh],
      [{ jobs: [{ ...first, phase: 'waiting', nextAttemptAt: startAt + 1000, attempt: 1 }, waiting] }, second.nbh],
      [{ jobs: [waiting], claimed: ['m-already-assigned'] }, null],
      [{ jobs: [waiting, { ...first, phase: 'requesting' }] }, null],
    ];
    for (const [stored, expected] of cases) {
      const f = await applyFixture(3, stored);
      try {
        await f.tick(10_000);
        assert.deepEqual(f.posts.map(p => p.nbh), expected ? [expected] : []);
        if (expected) f.posts[0].reply(xssiJson(f.spec('m-restored')));
        await f.settle();
        await f.restart();
        await f.tick(60_000);
        assert.equal(f.posts.length, expected ? 1 : 0);
        assert.equal((await f.snapshot()).autoApply.active, false);
      } finally { await f.close(); }
    }
  });

  test('a retry after reload reuses the original allocation if the first response was lost', async () => {
    const f = await applyFixture();
    try {
      await f.start();
      f.posts[0].reply(new Response('busy', { status: 503 }));
      await f.settle();
      assert.equal((await f.snapshot()).autoApply.phase, 'waiting');
      await f.restart();
      f.control.recovered = f.spec('m-found');
      await f.tick(10_000);
      const done = await f.snapshot();
      assert.equal(done.autoApply.active, false);
      assert.deepEqual(done.runtimes.map(r => r.id), ['m-found']);
      await f.tick(60_000);
      assert.equal(f.posts.length, 1);
      assert.deepEqual(f.releases, []);
    } finally { await f.close(); }
  });

  test('a failed attempt retries the same notebook after reload and obeys the total limit', async () => {
    const f = await applyFixture(2);
    try {
      await f.start();
      f.posts[0].reply(new Response('busy', { status: 503 }));
      await f.settle();
      assert.equal((await f.snapshot()).autoApply.nextAttemptAt, f.now + 10_000);
      await f.restart();
      await f.tick(9_999);
      assert.equal(f.posts.length, 1);
      await f.tick(10_000);
      assert.equal(f.posts.length, 2);
      assert.equal(f.posts[1].nbh, f.posts[0].nbh);
      f.posts[1].reply(new Response('busy', { status: 503 }));
      await f.settle();
      assert.equal((await f.snapshot()).autoApply.active, false);
      await f.tick(100_000);
      assert.equal(f.posts.length, 2);
    } finally { await f.close(); }
  });

  test('Stop interrupts verification and POST immediately, and late replies cannot affect a new request', async () => {
    const f = await applyFixture();
    try {
      await f.start();
      f.control.holdList = true;
      f.posts[0].reply(xssiJson({ endpoint: 'm-verifying' }));
      await f.settle();
      assert.equal(f.checks.length, 1);
      assert.equal((await f.stop()).stoppedImmediately, true);
      assert.equal(f.checks[0].signal.aborted, true);
      f.control.holdList = false;
      assert.equal(await f.start(), true);
      assert.equal((await f.stop()).stoppedImmediately, true);
      assert.equal(f.posts[1].signal.aborted, true);
      assert.equal((await f.snapshot()).autoApply.active, false);
      assert.equal(await f.start(), true);
      f.checks[0].reply(xssiJson({ assignments: [] }));
      f.posts[1].reply(xssiJson(f.spec('m-late')));
      await f.settle();
      assert.equal((await f.snapshot()).autoApply.phase, 'requesting');
      f.posts[2].reply(xssiJson(f.spec('m-new')));
      await f.tick(10_000);
      const done = await f.snapshot();
      assert.equal(done.autoApply.active, false);
      assert.deepEqual(done.runtimes.map(r => r.id), ['m-new']);
      assert.equal(f.control.preflights, 3, 'Stop must not trigger recovery GETs');
      assert.deepEqual(f.releases, []);
    } finally { await f.close(); }
  });

  test('Stop clears a pending retry through restart without releasing existing runtimes', async () => {
    const f = await applyFixture();
    try {
      f.control.listed = ['m-keep'];
      await f.start();
      f.posts[0].reply(new Response('busy', { status: 503 }));
      await f.settle();
      assert.equal((await f.snapshot()).autoApply.phase, 'waiting');
      await f.stop();
      assert.deepEqual((await f.snapshot()).runtimes.map(r => r.id), ['m-keep']);
      await f.restart();
      await f.tick(60_000);
      assert.equal(f.posts.length, 1);
      assert.equal((await f.snapshot()).autoApply.active, false);
      assert.deepEqual(f.releases, []);
    } finally { await f.close(); }
  });

  function scriptFixture(uploadMs = 0, workspacePath = '/tmp', pickLocalScript?: WorkerDeps['pickLocalScript']) {
    const now = 1_700_000_000_000;
    const clock = makeFakeClock(now);
    const host = makeSignedInHost({ expiresAt: now + 3600_000 });
    const terminals: string[] = [];
    const uploads: Array<{ path: string; content: string }> = [];
    const copies = new Map<string, string>();
    const deleted: string[] = [];
    const released: string[] = [];
    const starts: string[] = [];
    const sockets: ScriptKernel[] = [];
    class ScriptKernel extends EventEmitter {
      readyState = 1;
      request!: { header: { msg_id: string }; content: { code: string; user_expressions: { exitCode: string } } };
      launches = 0;
      polls = 0;
      constructor(readonly url: string) {
        super();
        queueMicrotask(() => this.emit('open'));
      }
      addEventListener = this.on;
      send(raw: string) {
        const next: typeof this.request = JSON.parse(raw);
        if (!this.request) {
          assert.match(next.content.code, /subprocess\.Popen/);
          this.launches++;
          sockets.push(this);
        } else {
          assert.notEqual(next.header.msg_id, this.request.header.msg_id);
          assert.equal(next.content.user_expressions.exitCode, this.request.content.user_expressions.exitCode);
          assert.ok(!next.content.code.includes('Popen'), 'A status check cannot launch the script again');
          assert.ok(this.request.content.code.endsWith(next.content.code));
          this.polls++;
        }
        this.request = next;
      }
      close(code = 1000) {
        this.readyState = 3;
        this.emit('close', { code });
      }
      frame(type: string, content: object, parent = this.request.header.msg_id) {
        this.emit('message', { data: JSON.stringify({
          header: { msg_type: type }, parent_header: { msg_id: parent }, content,
        }) });
      }
      idle() { this.frame('status', { execution_state: 'idle' }); }
      reply(code: number | string, parent?: string) {
        this.frame('execute_reply', {
          status: 'ok', user_expressions: { exitCode: { status: 'ok', data: { 'text/plain': String(code) } } },
        }, parent);
      }
    }
    const waitForKernel = async (index: number, childProcess = false) => {
      for (let i = 0; i < 300 && !sockets[index]; i++) {
        await new Promise(resolve => childProcess ? setTimeout(resolve, 10) : setImmediate(resolve));
      }
      const socket = sockets[index];
      assert.ok(socket);
      assert.match(socket.url, /\/api\/kernels\/python-kernel\/channels\?/);
      const { code, user_expressions } = socket.request.content;
      const id = /^def _orca_job_([a-f0-9]+)\(\):/.exec(code)?.[1];
      assert.ok(id);
      assert.equal(user_expressions.exitCode, 'globals().pop("_orca_exit_' + id + '")');
      assert.match(code, /threading\.Thread\(target=read_output, daemon=True\)\.start\(\)/);
      assert.match(code, /proc\.wait\(\)/);
      assert.match(code, /events\.get_nowait\(\)/);
      return socket;
    };
    host.respond('workspace.list', {
      workspaces: [{ id: 'local-ws', kind: 'folder', name: 'Project', path: workspacePath, branch: null, hostId: 'local' }],
      truncated: false,
    });
    const live = new Map<string, string>();
    const commands: string[] = [];
    const sent: Array<{ terminalId: string; text: string; enter?: boolean }> = [];
    const focused: string[] = [];
    const lists: string[] = [];
    const controls: { reject: boolean; signal?: AbortSignal; uploading?: (signal?: AbortSignal | null) => void } = { reject: false };
    host.respond('terminal.list', ({ workspaceId }: { workspaceId: string }) => {
      lists.push(workspaceId);
      return { terminals: [...live].map(([id, title]) => ({ id, title })), truncated: false };
    });
    host.respond('terminal.create', (p: { command: string; title: string }) => {
      terminals.push(p.command);
      commands.push(p.command);
      const terminalId = 'tty-' + terminals.length;
      live.set(terminalId, p.title);
      return { terminalId };
    });
    host.respond('terminal.sendText', (p: { terminalId: string; text: string; enter?: boolean }) => {
      assert.ok(live.has(p.terminalId));
      sent.push(p);
      if (controls.reject) return { accepted: false };
      commands.push(p.text);
      return { accepted: true };
    });
    host.respond('terminal.focus', ({ terminalId }: { terminalId: string }) => {
      focused.push(terminalId);
      return { focused: true };
    });
    const fetchFn = async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      const path = decodeURIComponent(url.pathname);
      if (path.endsWith('/assignments')) {
        return xssiJson({ assignments: ['m-python', 'm-other'].filter(id => !released.includes(id)).map(endpoint => ({
          endpoint, accelerator: 'NONE', variant: 0, machineShape: 0,
          runtimeProxyInfo: { url: 'https://8080-' + endpoint + '.prod.colab.dev', token: 'script-proxy-secret', tokenExpiresInSeconds: 3600 },
        })) });
      }
      if (path.includes('/unassign/')) {
        if (init?.method !== 'POST') return xssiJson({ token: 'xsrf' });
        released.push(path.split('/').pop()!);
        return new Response(null, { status: 204 });
      }
      if (path === '/api/kernels') return Response.json([{ id: 'python-kernel', execution_state: 'idle' }]);
      if (path.includes('/api/contents/')) {
        const name = path.slice('/api/contents/'.length);
        if (init?.method === 'PUT') {
          const file = JSON.parse(String(init.body));
          uploads.push(file);
          copies.set(name, file.content);
          controls.uploading?.(init.signal);
          if (uploadMs) clock.setNow(clock.nowFn() + uploadMs);
          return new Response('{}');
        }
        if (name.startsWith('content/orca-')) {
          if (init?.method === 'DELETE') {
            deleted.push(name);
            copies.delete(name);
            return new Response(null, { status: 204 });
          }
          const content = copies.get(name);
          if (!content) return new Response(null, { status: 404 });
          return Response.json({ type: 'file', format: 'base64', name: name.split('/').at(-1), path: name,
            size: Buffer.byteLength(content, 'base64'), content: url.searchParams.get('content') === '0' ? null : content });
        }
        if (path === '/api/contents/content/drive/MyDrive') {
          return Response.json({ type: 'directory', content: [
            { name: 'test_drive.py', type: 'file', path: 'content/drive/MyDrive/test_drive.py' },
          ] });
        }
        return Response.json({ type: 'directory', content: [{ name: 'train.py', type: 'file', path: 'content/train.py' }] });
      }
      if (path.includes('/assign')) starts.push(path);
      if (path.endsWith('/ccu-info')) return xssiJson({ currentBalance: 50, assignmentsCount: 2 });
      return new Response('ok');
    };
    const mount = (terminalExitDir?: string) => mountWorker({
      default: withSignal(createWorkerRuntime({
        ...clock, fetchFn, pickLocalScript, terminalExitDir, WebSocketImpl: ScriptKernel,
      }), 'colab.scripts.schedule', controls),
      deactivate,
    }, { host });
    const advance = async (delta: number) => {
      clock.setNow(now + delta);
      await clock.flushDue();
    };
    const ticketFor = (index: number) => {
      const match = /--port\s+(\d+)\s+--ticket\s+([\w-]+)/.exec(commands[index]);
      assert.ok(match);
      return { port: Number(match[1]), ticket: match[2] };
    };
    const claim = async (index: number) => {
      const { port, ticket } = ticketFor(index);
      const base = 'http://127.0.0.1:' + port;
      const response = await fetch(base + '/claim', { method: 'POST', body: JSON.stringify({ ticket }) });
      assert.equal(response.status, 200);
      assert.match(response.headers.get('content-type')!, /^application\/x-ndjson/);
      const socket = await waitForKernel(index);
      const argv = JSON.parse(/    argv = (.+)/.exec(socket.request.content.code)![1]);
      const output: string[] = [];
      const events: Array<{ run: number; exitCode?: number | null; text?: string; started?: boolean }> = [];
      const finish = async () => {
        const body = await response.text();
        assert.ok(!body.includes('script-proxy-secret'));
        for (const line of body.trim().split('\n')) {
          if (!line) continue;
          const record = JSON.parse(line);
          events.push(record);
          if (typeof record.text === 'string') output.push(record.text);
        }
        await new Promise(r => setImmediate(r));
        return { exitCode: events.at(-1)?.exitCode };
      };
      const report = async (exitCode: number | null) => {
        if (exitCode === null) socket.close(1006);
        else {
          socket.reply(exitCode);
          socket.idle();
        }
        assert.deepEqual(await finish(), { exitCode });
      };
      return { base, ticket, socket, argv, events, output, wsUrl: socket.url, report, finish, closeDisplay: () => response.body!.cancel() };
    };
    const remote = { id: 'one', runtimeId: 'm-python', source: 'remote', command: 'python /content/train.py', startAt: now + 10_000, release: true };
    return { host, mount, advance, now, ticketFor, waitForKernel, claim, remote, uploads, deleted, copies, released, starts, terminals, commands, live, sent, lists, focused, controls };
  }

  test('explicit local paths are checked on each run and timers use only the uploaded copy', async () => {
    const root = await mkdtemp(join(tmpdir(), 'orca-script-'));
    const folder = join(root, '训练 数据');
    const file = join(folder, 'my job.py');
    const f = scriptFixture(0, root);
    let worker = await f.mount();
    try {
      await mkdir(folder);
      await writeFile(file, 'print(1)');
      await worker.request('colab.bootstrap');
      const command = 'python "' + file + '"';
      const run = { ...f.remote, command, source: 'local', startAt: null, release: false };
      const pickAgain = { ok: false, code: 'needs_local_script' };
      for (const bad of ['', '   ', 'python -c "bad"', 'missing.py', 'ignore.txt', command + ' && echo bad']) {
        assert.deepEqual(await worker.request('colab.scripts.schedule', { ...run, command: bad }), pickAgain);
      }
      assert.equal(f.uploads.length, 0);
      assert.equal(f.terminals.length, 0);
      const result = await worker.request('colab.scripts.schedule', run) as { scriptTasks: { command: string }[] };
      assert.equal(result.scriptTasks[0].command, command);
      assert.equal(f.uploads.length, 1);
      assert.equal(Buffer.from(f.uploads[0].content, 'base64').toString(), 'print(1)');
      assert.match(f.uploads[0].path, /^content\/orca-[a-f0-9]{16}-my job\.py$/);
      const first = await f.claim(0);
      assert.deepEqual(first.argv, ['python', '/' + f.uploads[0].path]);
      await first.report(0);
      await writeFile(file, '');
      assert.deepEqual(await worker.request('colab.scripts.schedule', run), pickAgain);
      await writeFile(file, 'print(2)');
      await worker.request('colab.scripts.schedule', { ...run, startAt: f.now + 10_000 });
      assert.equal(Buffer.from(f.uploads[1].content, 'base64').toString(), 'print(2)');
      await unlink(file);
      await worker.deactivate();
      worker = await f.mount();
      await worker.request('colab.bootstrap', { fast: true });
      await f.advance(10_000);
      const scheduled = await f.claim(1);
      assert.deepEqual(scheduled.argv, ['python', '/' + f.uploads[1].path]);
      await scheduled.report(0);
      assert.deepEqual(await worker.request('colab.scripts.schedule', run), pickAgain);
      assert.equal(f.uploads.length, 2);
      assert.equal(f.commands.length, 2);
      assert.equal(f.terminals.length, 1);
      assert.deepEqual(f.released, []);
      await writeFile(file, 'print(3)');
      const relative = 'python "' + join('训练 数据', 'my job.py') + '"';
      await worker.request('colab.scripts.schedule', { ...run, command: relative });
      assert.equal(Buffer.from(f.uploads[2].content, 'base64').toString(), 'print(3)');
      await (await f.claim(2)).report(0);
    } finally {
      await worker.deactivate();
      await rm(file, { force: true });
      await rmdir(folder);
      await rmdir(root);
    }
  });

  test('native selection repairs a mistyped path, preserves arguments and rereads edits after restart', async () => {
    const root = await mkdtemp(join(tmpdir(), 'orca-picker-'));
    const folder = join(root, '训练 项目');
    const file = join(folder, 'my training.py');
    const picked: Array<string | undefined> = [];
    const f = scriptFixture(0, root, async (_title, directory) => {
      picked.push(directory);
      return file;
    });
    let worker = await f.mount();
    try {
      await mkdir(folder);
      await writeFile(file, 'print("initial")');
      await writeFile(join(root, 'my training.py'), 'print("wrong file")');
      await worker.request('colab.bootstrap');
      const previousCommand = '  python3  -u  "my training.pyy" --name="run 2"  ';
      assert.deepEqual(await worker.request('colab.scripts.schedule', {
        ...f.remote, source: 'local', startAt: null, command: previousCommand,
      }), { ok: false, code: 'needs_local_script' });
      const before = worker.posts.length;
      const reply = await worker.request('colab.scripts.pickLocal',
        { requestId: 'pick-1', command: previousCommand, lang: 'zh' });
      assert.deepEqual(reply, { ok: true });
      await waitForPosts(worker, before + 1);
      const event = worker.posts.find(post => post.event === 'colab.scripts.picked');
      const command = '  python3  -u  "' + file + '" --name="run 2"  ';
      // Orca's test harness assigns this id to the requesting panel instance.
      assert.equal(event?.panel, 'test-panel');
      assert.deepEqual(event?.payload, { requestId: 'pick-1', status: 'selected', command });
      assert.equal(f.uploads.length, 0);
      const run = { ...f.remote, source: 'local', startAt: null, release: false, command };
      await worker.request('colab.scripts.schedule', run);
      assert.equal(Buffer.from(f.uploads[0].content, 'base64').toString(), 'print("initial")');
      const first = await f.claim(0);
      assert.deepEqual(first.argv, ['python3', '-u', '/' + f.uploads[0].path, '--name=run 2']);
      await first.report(0);
      await worker.deactivate();
      worker = await f.mount();
      const restored = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: { command: string }[] };
      assert.equal(restored.scriptTasks[0].command, command);
      await writeFile(file, 'print("edited")');
      await worker.request('colab.scripts.schedule', { ...run, command: restored.scriptTasks[0].command });
      assert.equal(Buffer.from(f.uploads[1].content, 'base64').toString(), 'print("edited")');
      await (await f.claim(1)).report(0);
      assert.deepEqual(picked, [root], 'only one picker was opened');
      assert.equal(f.terminals.length, 1);
      assert.ok(f.commands.every(cmd => !cmd.includes(root)));
    } finally {
      await worker.deactivate();
      await rm(file, { force: true });
      await rm(join(root, 'my training.py'), { force: true });
      await rmdir(folder);
      await rmdir(root);
    }
  });

  test('picker handles double clicks, cancellation and invalid selections without running', async () => {
    let close!: (path: string | null) => void;
    const f = scriptFixture(0, tmpdir(), () => new Promise(resolve => { close = resolve; }));
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const pick = (requestId: string) => worker.request('colab.scripts.pickLocal', { requestId });
      for (const command of [
        'python -c "print(1)"', '/opt/venv/bin/python3 /work/train.py --epochs 4', '/opt/venv/bin/python3',
        'python3 /tmp/my job.py --epochs 4', 'python -u C:\\My Project\\train.py', '/tmp/my job.py',
        'python3 /tmp/my.python project/train.py --epochs 4',
      ]) {
        assert.deepEqual(await worker.request('colab.scripts.pickLocal', {
          requestId: 'bad-command', command,
        }), { ok: false, code: 'invalid_command' }, command);
      }
      for (const [index, value] of [null, 'train.py', join(tmpdir(), 'test.txt'), join(tmpdir(), 'orca-file-does-not-exist.py')].entries()) {
        const requestId = 'pick-' + index;
        const before = worker.posts.length;
        assert.deepEqual(await pick(requestId), { ok: true });
        assert.deepEqual(await pick('second'), { ok: false, code: 'busy' });
        await new Promise(r => setImmediate(r));
        close(value);
        await waitForPosts(worker, before + 1);
        const event = worker.posts.slice(before).find(post => post.event === 'colab.scripts.picked');
        assert.deepEqual(event?.payload, { requestId, status: value ? 'invalid' : 'cancelled' });
      }
      assert.deepEqual(await pick('signout'), { ok: true });
      await new Promise(r => setImmediate(r));
      await worker.request('colab.auth.signout');
      const before = worker.posts.length;
      close(join(tmpdir(), 'old-session.py'));
      await waitForPosts(worker, before + 1);
      const event = worker.posts.slice(before).find(post => post.event === 'colab.scripts.picked');
      assert.deepEqual(event?.payload, { requestId: 'signout', status: 'cancelled' });
      assert.equal(f.uploads.length, 0);
      assert.equal(f.commands.length, 0);
    } finally { await worker.deactivate(); }
  });

  test('a browser fallback selection uploads its own bytes and never falls back to a same-named workspace file', async () => {
    const root = await mkdtemp(join(tmpdir(), 'orca-picker-'));
    const fileName = '本地 训练.py';
    const file = join(root, fileName);
    const f = scriptFixture(0, root, async () => { throw new Error('Native picker unavailable'); });
    const worker = await f.mount();
    try {
      await writeFile(file, 'print("wrong file")');
      await worker.request('colab.bootstrap');
      const before = worker.posts.length;
      const requestId = 'browser-picker';
      assert.deepEqual(await worker.request('colab.scripts.pickLocal', {
        requestId, command: 'python3 "old name.pyy" --name="run 2"',
      }), { ok: true });
      await waitForPosts(worker, before + 1);
      const event = worker.posts.slice(before).find(post => post.event === 'colab.scripts.picked');
      assert.deepEqual(event?.payload, {
        requestId, status: 'unavailable', commandParts: { prefix: 'python3 ', suffix: ' --name="run 2"' },
      });
      const run = { ...f.remote, source: 'local', command: 'python3 "' + fileName + '" --name="run 2"',
        startAt: null, release: false };
      const content = Buffer.from('print("chosen file")').toString('base64');
      const invalidSelections: Array<Record<string, string>> = [
        {}, { fileName }, { content }, { fileName, content: '' },
        { fileName: 'other.py', content }, { fileName, content, command: 'python "' + file + '"' },
      ];
      for (const fields of invalidSelections) {
        const result = await worker.request('colab.scripts.schedule', { ...run, ...fields });
        assert.deepEqual(result, { ok: false, code: 'needs_local_script' });
      }
      assert.equal(f.uploads.length, 0);
      assert.equal(f.commands.length, 0);
      const result = await worker.request('colab.scripts.schedule', { ...run, fileName, content }) as { ok: boolean };
      assert.equal(result.ok, true);
      assert.equal(f.uploads.length, 1);
      assert.equal(f.uploads[0].content, content);
      assert.ok(f.uploads[0].path.endsWith('-' + fileName));
      assert.equal(JSON.stringify(result).includes(content), false);
      const script = await f.claim(0);
      assert.deepEqual(script.argv, ['python3', '/' + f.uploads[0].path, '--name=run 2']);
      await script.report(0);
      assert.equal(f.commands.length, 1);
    } finally {
      await worker.deactivate();
      await rm(file, { force: true });
      await rmdir(root);
    }
  });

  test('concurrent first launches reserve different numbers and keep them on later runs', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const run = { ...f.remote, startAt: null, release: false };
      const ids = ['a', 'b', 'c'];
      await Promise.all(ids.map(id => worker.request('colab.scripts.schedule', { ...run, id })));
      assert.deepEqual([...f.live.values()].sort(), ['orca-colab-plugin-1', 'orca-colab-plugin-2', 'orca-colab-plugin-3']);
      for (let i = 0; i < ids.length; i++) await (await f.claim(i)).report(0);
      for (const id of ids.reverse()) await worker.request('colab.scripts.schedule', { ...run, id });
      assert.equal(f.terminals.length, 3);
      assert.equal(new Set(f.sent.map(item => item.terminalId)).size, 3);
      for (let i = 3; i < 6; i++) await (await f.claim(i)).report(0);
    } finally { await worker.deactivate(); }
  });

  test('reuses the numbered terminal when the shell overwrites its title after restart and retargeting, and recreates a closed terminal', async () => {
    const f = scriptFixture();
    const id = '550e8400-e29b-41d4-a716-446655440000';
    const title = 'orca-colab-plugin-1';
    const run = { ...f.remote, id, startAt: null, release: false };
    let worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      f.live.set('prefix', title.slice(0, -1));
      f.live.set('suffix', title + '-old');
      await worker.request('colab.scripts.schedule', run);
      assert.equal(f.live.get('tty-1'), title);
      assert.equal(f.terminals.length, 1);
      await (await f.claim(0)).report(0);
      f.live.set('tty-1', 'shell name replaces the displayed title');
      await worker.deactivate();
      worker = await f.mount();
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', {
        ...run, runtimeId: 'm-other', command: 'python /content/drive/MyDrive/test_drive.py', startAt: f.now + 10_000,
      });
      await f.advance(10_000);
      assert.equal(f.terminals.length, 1);
      assert.equal(f.sent.length, 1);
      assert.equal(f.sent[0].terminalId, 'tty-1');
      assert.equal(f.sent[0].enter, true);
      assert.notEqual(f.ticketFor(0).ticket, f.ticketFor(1).ticket);
      assert.equal(/script-proxy-secret|test_drive\.py/.test(f.sent[0].text), false);
      const second = await f.claim(1);
      assert.match(second.wsUrl, /^wss:\/\/8080-m-other\./);
      assert.deepEqual(second.argv, ['python', '/content/drive/MyDrive/test_drive.py']);
      await second.report(0);
      f.live.delete('tty-1');
      await worker.request('colab.scripts.schedule', run);
      assert.equal(f.live.get('tty-2'), title);
      assert.deepEqual(f.focused, ['tty-1', 'tty-1', 'tty-2']);
      assert.equal(f.terminals.length, 2);
      assert.deepEqual(f.lists, ['local-ws', 'local-ws', 'local-ws']);
      await (await f.claim(2)).report(0);
      const otherId = '550e8400-e29b-41d4-a716-446655440001';
      await worker.request('colab.scripts.schedule', { ...run, id: otherId });
      assert.equal(f.live.get('tty-3'), 'orca-colab-plugin-2');
      await (await f.claim(3)).report(0);
      // Open the second script first after a restart, without any surviving tabs.
      await worker.deactivate();
      f.live.clear();
      worker = await f.mount();
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', { ...run, id: otherId });
      assert.equal(f.live.get('tty-4'), 'orca-colab-plugin-2');
      await (await f.claim(4)).report(0);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('two clicks before terminal startup share one ticket and show each parallel run and exit separately', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const run = { ...f.remote, id: '1bdfbcdd-95bb-414b-b0a2-6c2c1e2f6329', startAt: null, release: false };
      await worker.request('colab.scripts.schedule', run);
      await worker.request('colab.scripts.schedule', { ...run, command: 'train.py --other' });
      assert.equal(f.terminals.length, 1);
      assert.equal(f.sent.length, 0);
      let output = '';
      const exits: number[] = [];
      const client = runTerminalClient({
        ...f.ticketFor(0), lang: 'zh-CN', stdin: new EventEmitter(),
        stdout: Object.assign(new EventEmitter(), { write(data: string) { output += data; } }),
        registerSignals: false, onExit(code: number) { exits.push(code); },
      });
      const sockets = await Promise.all([f.waitForKernel(0, true), f.waitForKernel(1, true)]);
      const a = sockets.find(s => !s.request.content.code.includes('--other'))!;
      const b = sockets.find(s => s.request.content.code.includes('--other'))!;
      a.frame('stream', { text: 'first\nnext\n' });
      b.frame('stream', { name: 'stderr', text: 'sec' });
      b.frame('stream', { name: 'stderr', text: 'ond\n' });
      b.reply(7);
      b.idle();
      for (let i = 0; i < 100 && !output.includes('退出码 7'); i++) await new Promise(r => setImmediate(r));
      assert.match(output, /\[运行 1\] first\n\[运行 1\] next/);
      assert.match(output, /\[运行 2\] second/);
      assert.match(output, /\[运行 2\] 脚本已结束，退出码 7/);
      assert.deepEqual(exits, []);
      a.reply(0);
      a.idle();
      await client;
      assert.match(output, /\[运行 1\] 脚本已结束，退出码 0/);
      assert.deepEqual(exits, [0]);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('a refused send never duplicates the terminal or leaves a usable ticket', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const run = { ...f.remote, startAt: null };
      f.live.set('existing', 'orca-colab-plugin-1');
      f.controls.reject = true;
      const result = await worker.request('colab.scripts.schedule', run) as { scriptTasks: Array<{ phase: string }> };
      assert.equal(result.scriptTasks[0].phase, 'failed');
      assert.equal(f.terminals.length, 0);
      assert.equal(f.sent.length, 1);
      const match = /--port\s+(\d+)\s+--ticket\s+([\w-]+)/.exec(f.sent[0].text)!;
      const stale = await fetch('http://127.0.0.1:' + match[1] + '/claim', {
        method: 'POST', body: JSON.stringify({ ticket: match[2] }),
      });
      assert.equal(stale.status, 404);
      assert.deepEqual(f.released, []);
      f.controls.reject = false;
      await worker.request('colab.scripts.schedule', { ...run, release: false });
      assert.equal(f.terminals.length, 0);
      assert.equal(f.sent.length, 2);
      await (await f.claim(0)).report(0);
    } finally { await worker.deactivate(); }
  });

  test('blank Python time launches remote, Drive and uploaded scripts immediately, exactly once per click', async () => {
    const f = scriptFixture(2500);
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const remote = { ...f.remote, startAt: null, release: false };
      const content = Buffer.from('print("local")').toString('base64');
      const jobs = [
        remote,
        { ...remote, command: 'python /content/drive/MyDrive/test_drive.py' },
        { ...remote, source: 'local', fileName: 'test_local.py', command: 'test_local.py', content, release: true },
      ];
      for (const [i, job] of jobs.entries()) {
        const res = await worker.request('colab.scripts.schedule', job) as {
          ok: boolean; scriptTasks: Array<{ phase: string; startAt: number | null }>;
        };
        assert.equal(res.ok, true);
        assert.equal(res.scriptTasks[0].phase, 'running');
        assert.equal(res.scriptTasks[0].startAt, null);
        assert.equal(f.commands.length, i + 1);
        assert.equal(f.terminals.length, 1);
        const { argv, report } = await f.claim(i);
        const path = i === 2 ? '/' + f.uploads[0].path : job.command.slice('python '.length);
        assert.deepEqual(argv, ['python', path]);
        assert.deepEqual(f.released, []);
        await report(0);
      }
      assert.equal(f.uploads.length, 1);
      assert.equal(f.uploads[0].content, content);
      assert.deepEqual(f.released, ['m-python']);
      await f.advance(60_000);
      assert.equal(f.terminals.length, 1);
      assert.equal(f.sent.length, 2);
      assert.deepEqual(f.starts, []);
    } finally { await worker.deactivate(); }
  });

  test('a late successful upload after the panel cancels cannot schedule, launch, or release anything', async () => {
    const f = scriptFixture(31_000);
    const worker = await f.mount();
    try {
      const controller = new AbortController();
      f.controls.signal = controller.signal;
      let linked = false;
      f.controls.uploading = signal => {
        controller.abort();
        linked = signal?.aborted === true;
      };
      await worker.request('colab.bootstrap');
      const result = await worker.request('colab.scripts.schedule', {
        ...f.remote, startAt: f.now + 60_000, source: 'local', fileName: 'test.py', content: 'YWJj', command: 'python test.py',
      }) as { ok: boolean; code: string };
      assert.equal(result.ok, false);
      assert.equal(result.code, 'cancelled');
      assert.equal(linked, true);
      await new Promise(resolve => setImmediate(resolve));
      await f.advance(80_000);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: unknown[] };
      assert.deepEqual(state.scriptTasks, []);
      assert.deepEqual(f.deleted, [f.uploads[0].path]);
      assert.deepEqual(f.terminals, []);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('past Python times are silently skipped, including a deadline passed during upload', async () => {
    const f = scriptFixture(2000);
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const local = { ...f.remote, source: 'local', command: 'train.py', fileName: 'train.py', content: 'YWJj' };
      for (const startAt of [f.now - 1000, f.now, f.now + 1000]) {
        const result = await worker.request('colab.scripts.schedule', { ...local, startAt });
        assert.deepEqual(result, { ok: false, code: 'past_time' });
      }
      assert.equal(f.uploads.length, 1);
      await f.advance(30_000);
      await new Promise(resolve => setImmediate(resolve));
      assert.deepEqual(f.deleted, [f.uploads[0].path]);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: unknown[] };
      assert.deepEqual(state.scriptTasks, []);
      assert.deepEqual(f.terminals, []);
      assert.deepEqual(f.released, []);
      assert.deepEqual(f.starts, []);
    } finally { await worker.deactivate(); }
  });

  test('only owned, unchanged local copies are cleaned after cancellation or a confirmed exit', async () => {
    const f = scriptFixture();
    let worker = await f.mount();
    const local = { ...f.remote, source: 'local', release: false, command: 'python train.py', fileName: 'train.py', content: 'YWJj' };
    try {
      await worker.request('colab.bootstrap');
      const response = await worker.request('colab.scripts.schedule', local);
      assert.equal(JSON.stringify(response).includes('uploadHash'), false);
      await worker.deactivate();
      worker = await f.mount();
      await worker.request('colab.bootstrap', { fast: true });
      await worker.request('colab.scripts.cancel', { id: local.id });
      await new Promise(resolve => setImmediate(resolve));
      assert.deepEqual(f.deleted, [f.uploads[0].path]);

      for (const [index, code] of [0, 1, 0, null].entries()) {
        await worker.request('colab.scripts.schedule', { ...local, startAt: null });
        const run = await f.claim(index);
        const path = f.uploads[index + 1].path;
        assert.ok(f.copies.has(path));
        if (index === 2) f.copies.set(path, 'ZGVm');
        await run.report(code);
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(f.copies.has(path), index >= 2);
      }
      assert.deepEqual(f.deleted, f.uploads.slice(0, 3).map(item => item.path));
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('interrupted immediate Python runs never become schedules on restart', async () => {
    const f = scriptFixture();
    let worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null });
      await f.claim(0);
      await worker.deactivate();
      worker = await f.mount();
      const boot = await worker.request('colab.bootstrap', { fast: true }) as {
        scriptTasks: Array<{ phase: string; startAt: number | null }>;
      };
      assert.equal(boot.scriptTasks[0].phase, 'unknown');
      assert.equal(boot.scriptTasks[0].startAt, null);
      await f.advance(20_000);
      assert.equal(f.terminals.length, 1);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('Python scheduling validates the command and target, cancels without running, and never allocates a runtime', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const invalidInputs: Array<Record<string, string | number>> = [
        { command: '' }, { command: '  ' }, { command: 'train.py && echo unsafe' },
        { command: 'train.py --name="unclosed' }, { command: 'train.py\npwd' },
        { startAt: f.now }, { runtimeId: 'missing' }, { command: 'python /content/missing.py' },
        { command: 'python ../train.py' }, { command: 'python train.py; echo unsafe' },
        { command: 'python -c "print(1)"' }, { command: 'python train.py\npwd' },
        { source: 'local', fileName: 'different.py', content: 'YWJj' },
      ];
      for (const bad of invalidInputs) {
        const res = await worker.request('colab.scripts.schedule', { ...f.remote, ...bad }) as { ok: boolean };
        assert.equal(res.ok, false, JSON.stringify(bad));
      }
      const first = await worker.request('colab.scripts.schedule', f.remote) as { ok: boolean };
      assert.equal(first.ok, true, JSON.stringify(first));
      const duplicate = await worker.request('colab.scripts.schedule', f.remote) as { ok: boolean };
      assert.equal(duplicate.ok, false);
      await worker.request('colab.scripts.cancel', { id: f.remote.id });
      await f.advance(20_000);
      assert.deepEqual(f.terminals, []);
      assert.deepEqual(f.uploads, []);
      assert.deepEqual(f.starts, []);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('local Python uploads one uniquely named copy, survives restart, and releases only its pinned target on a verified exit', async () => {
    const f = scriptFixture();
    let worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const content = Buffer.from('print("training")').toString('base64');
      const res = await worker.request('colab.scripts.schedule', {
        ...f.remote, source: 'local', fileName: 'my job.py', command: '"my job.py" "x; echo $HOME"', content,
      }) as { ok: boolean };
      assert.equal(res.ok, true, JSON.stringify(res));
      assert.equal(f.uploads.length, 1);
      assert.match(f.uploads[0].path, /^content\/orca-[a-f0-9]{16}-my job\.py$/);
      assert.equal(f.uploads[0].content, content);
      assert.equal(JSON.stringify(res).includes(content), false);
      assert.equal(JSON.stringify(res).includes('script-proxy-secret'), false);
      await worker.deactivate();
      worker = await f.mount();
      await worker.request('colab.bootstrap', { fast: true });
      await f.advance(9_999);
      assert.equal(f.terminals.length, 0);
      await f.advance(10_000);
      assert.equal(f.terminals.length, 1);
      assert.equal(f.terminals[0].includes('my job.py'), false);
      const { argv, base, ticket, report } = await f.claim(0);
      assert.deepEqual(argv, ['python', '/' + f.uploads[0].path, 'x; echo $HOME']);
      assert.equal((await worker.request('colab.scripts.cancel', { id: 'one' }) as { ok: boolean }).ok, false);
      const replay = await fetch(base + '/claim', { method: 'POST', body: JSON.stringify({ ticket }) });
      assert.equal(replay.status, 404);
      const forged = await fetch(base + '/script-result', { method: 'POST', body: JSON.stringify({ exitCode: 0 }) });
      assert.equal(forged.status, 404);
      assert.deepEqual(f.released, []);
      await report(0);
      assert.deepEqual(f.released, ['m-python']);
      await f.advance(60_000);
      assert.equal(f.terminals.length, 1);
      assert.equal(f.uploads.length, 1);
      assert.deepEqual(f.starts, []);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: Array<{ phase: string }> };
      assert.equal(state.scriptTasks[0].phase, 'done');
    } finally { await worker.deactivate(); }
  });

  test('independent remote Python jobs protect shared runtimes, skip missed jobs and never release on disconnect or missing file', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      for (const [index, id] of ['one', 'two', 'three', 'four', 'five'].entries()) {
        const result = await worker.request('colab.scripts.schedule', {
          ...f.remote, id, startAt: f.remote.startAt + index * 1000,
          runtimeId: index === 2 ? 'm-other' : 'm-python',
        }) as { ok: boolean };
        assert.equal(result.ok, true, JSON.stringify(result));
      }
      await f.advance(10_000);
      const first = await f.claim(0);
      assert.deepEqual(first.argv, ['python', '/content/train.py']);
      await first.report(0);
      assert.deepEqual(f.released, []);
      await f.advance(11_000);
      await (await f.claim(1)).report(null);
      await f.advance(12_000);
      await (await f.claim(2)).report(-1);
      await f.advance(13_000);
      await f.advance(400_000);
      const state = await worker.request('colab.bootstrap', { fast: true }) as {
        scriptTasks: Array<{ phase: string; releaseSkipped?: boolean }>;
      };
      assert.equal(state.scriptTasks[0].releaseSkipped, true);
      assert.deepEqual(state.scriptTasks.map(job => job.phase), ['done', 'unknown', 'failed', 'failed', 'expired']);
      assert.equal(f.terminals.length, 4);
      assert.deepEqual(f.uploads, []);
      assert.deepEqual(f.released, []);
      assert.deepEqual(f.starts, []);
      await worker.request('colab.auth.signout');
      const out = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: unknown[] };
      assert.deepEqual(out.scriptTasks, []);
    } finally { await worker.deactivate(); }
  });

  test('prefix-free local and remote commands keep independent targets through restart, launch and release', async () => {
    const f = scriptFixture();
    let worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const jobs = [
        { ...f.remote, id: 'local', source: 'local', fileName: 'train.py',
          content: Buffer.from('print(42)').toString('base64'), command: 'train.py --epochs 100', release: false },
        { ...f.remote, id: 'remote', runtimeId: 'm-other', command: '/content/train.py --name="run 2"', startAt: f.now + 20_000 },
      ];
      for (const job of jobs) {
        const result = await worker.request('colab.scripts.schedule', job) as { ok: boolean };
        assert.equal(result.ok, true, JSON.stringify(result));
      }
      assert.equal(f.uploads.length, 1);
      await worker.deactivate();
      worker = await f.mount();
      const boot = await worker.request('colab.bootstrap', { fast: true }) as {
        scriptTasks: Array<{ runtimeId: string; command: string }>;
      };
      assert.deepEqual(boot.scriptTasks.map(t => [t.runtimeId, t.command]), jobs.map(t => [t.runtimeId, t.command]));
      await f.advance(10_000);
      assert.equal(f.terminals.length, 1);
      const first = await f.claim(0);
      assert.match(first.wsUrl, /^wss:\/\/8080-m-python\./);
      assert.deepEqual(first.argv, ['python', '/' + f.uploads[0].path, '--epochs', '100']);
      await f.advance(20_000);
      const second = await f.claim(1);
      assert.match(second.wsUrl, /^wss:\/\/8080-m-other\./);
      assert.deepEqual(second.argv, ['python', '/content/train.py', '--name=run 2']);
      await second.report(0);
      assert.deepEqual(f.released, ['m-other']);
      await first.report(0);
      assert.deepEqual(f.released, ['m-other']);
      assert.deepEqual(f.starts, []);
    } finally { await worker.deactivate(); }
  });

  test('Python 3 uses the selected interpreter and release is opt-in even on normal exit', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', {
        ...f.remote, command: 'python3 -u train.py', release: false,
      });
      await f.advance(10_000);
      const session = await f.claim(0);
      assert.deepEqual(session.argv, ['python3', '-u', '/content/train.py']);
      await session.report(0);
      const listed = await worker.request('colab.runtimes.list') as { scriptTasks: Array<{ phase: string }> };
      assert.equal(listed.scriptTasks[0].phase, 'done');
      assert.deepEqual(f.released, []);
      assert.deepEqual(f.starts, []);
    } finally { await worker.deactivate(); }
  });

  test('standalone Python terminal drains its output and exits naturally with the script status', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null, release: false });
      const { port, ticket } = f.ticketFor(0);
      const client = fileURLToPath(new URL('./terminal-client.mjs', import.meta.url));
      const child = spawn('node', ['--trace-exit', client, '--port', String(port), '--ticket', ticket], {
        windowsHide: true, timeout: 10_000, stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '', stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk; });
      child.stderr.on('data', chunk => { stderr += chunk; });
      const closed = new Promise<number | null>(resolve => child.once('close', resolve));
      child.on('error', err => { stderr += err.message; });
      const socket = await f.waitForKernel(0, true);
      socket.frame('stream', { name: 'stdout', text: 'finished last batch\n' });
      socket.reply(7);
      socket.idle();
      assert.equal(await closed, 7);
      assert.match(stdout, /finished last batch/);
      assert.equal(/UV_HANDLE_CLOSING|Exited the environment|process\.exit\(/.test(stderr), false, stderr);
    } finally { await worker.deactivate(); }
  });

  test('Python terminal shows live output, but only the matching reply and idle can release after an error exit', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null });
      let output = '';
      const exits: number[] = [];
      const client = runTerminalClient({
        ...f.ticketFor(0), lang: 'zh-CN', stdin: new EventEmitter(),
        stdout: Object.assign(new EventEmitter(), { write(data: string) { output += data; } }),
        registerSignals: false, onExit(code: number) { exits.push(code); },
      });
      const socket = await f.waitForKernel(0);
      socket.frame('stream', { text: 'other output' }, 'different');
      socket.frame('stream', { name: 'stdout', text: '进度 50%\n\x1eold:0\x1f\n{"exitCode":0}\n' });
      socket.frame('stream', { name: 'stderr', text: 'training failed\n' });
      for (let i = 0; i < 100 && !output.includes('training failed'); i++) await new Promise(r => setImmediate(r));
      assert.match(output, /进度 50%/);
      assert.match(output, /training failed/);
      assert.equal(/other output|script-proxy-secret/.test(output), false);
      socket.reply(0, 'different');
      socket.frame('status', { execution_state: 'idle' }, 'different');
      socket.idle();
      await new Promise(r => setImmediate(r));
      assert.deepEqual(exits, []);
      assert.deepEqual(f.released, []);
      socket.reply(7);
      await client;
      assert.deepEqual(exits, [7]);
      assert.match(output, /退出码 7/);
      assert.deepEqual(f.released, ['m-python']);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: Array<{ phase: string; exitCode: number }> };
      assert.equal(state.scriptTasks[0].phase, 'failed');
      assert.equal(state.scriptTasks[0].exitCode, 7);
    } finally { await worker.deactivate(); }
  });

  test('two clicks during a long script submit independent requests and protect a shared container until the last exit', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const run = { ...f.remote, startAt: null };
      await worker.request('colab.scripts.schedule', run);
      const a = await f.claim(0);
      await worker.request('colab.scripts.schedule', { ...run, command: 'python train.py --second' });
      const b = { socket: await f.waitForKernel(1) };
      assert.equal(f.terminals.length, 1);
      assert.equal(f.sent.length, 0);
      a.socket.frame('stream', { text: 'first run' });
      b.socket.frame('stream', { text: 'second run' });
      assert.notEqual(a.socket.request.header.msg_id, b.socket.request.header.msg_id);
      assert.notEqual(a.socket.request.content.user_expressions.exitCode, b.socket.request.content.user_expressions.exitCode);
      await f.advance(180_000);
      a.socket.reply(7);
      await new Promise(r => setImmediate(r));
      assert.equal(a.socket.readyState, 1);
      a.socket.idle();
      await new Promise(r => setImmediate(r));
      assert.deepEqual(f.released, []);
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: Array<{ phase: string; command: string }> };
      assert.equal(state.scriptTasks.length, 1);
      assert.equal(state.scriptTasks[0].phase, 'running');
      assert.equal(state.scriptTasks[0].command, 'python train.py --second');
      b.socket.reply(0);
      b.socket.idle();
      assert.deepEqual(await a.finish(), { exitCode: 0 });
      assert.deepEqual(a.events.filter(e => e.text).map(e => [e.run, e.text]), [[1, 'first run'], [2, 'second run']]);
      assert.deepEqual(a.events.filter(e => e.exitCode !== undefined).map(e => [e.run, e.exitCode]), [[1, 7], [2, 0]]);
      assert.deepEqual(f.released, ['m-python']);
      assert.deepEqual(f.starts, []);
    } finally { await worker.deactivate(); }
  });

  test('two scripts on one kernel poll independently without replay, mixed output or premature release', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const run = { ...f.remote, startAt: null };
      await worker.request('colab.scripts.schedule', run);
      const first = await f.claim(0);
      const a = first.socket;
      const oldId = a.request.header.msg_id;
      a.frame('stream', { name: 'stdout', text: 'A-start' });
      a.reply(-2);
      a.idle();
      await worker.request('colab.scripts.schedule', { ...run, id: 'two' });
      const second = await f.claim(1);
      const b = second.socket;
      assert.equal(new URL(a.url).pathname, new URL(b.url).pathname);
      assert.notEqual(a.request.content.user_expressions.exitCode, b.request.content.user_expressions.exitCode);
      b.idle();
      b.reply(-2);
      for (let i = 0; i < 100 && (!a.polls || !b.polls); i++) await new Promise(r => setTimeout(r, 10));
      assert.equal(a.polls, 1);
      assert.equal(b.polls, 1);
      assert.equal(a.launches + b.launches, 2);
      assert.deepEqual(f.released, []);
      a.reply(0, oldId);
      a.frame('status', { execution_state: 'idle' }, oldId);
      a.frame('stream', { text: 'stale' }, oldId);
      a.frame('stream', { text: 'B' }, b.request.header.msg_id);
      b.frame('stream', { text: 'A' }, a.request.header.msg_id);
      b.frame('stream', { name: 'stderr', text: 'B-error' });
      a.frame('stream', { name: 'stdout', text: 'A-end' });
      b.reply(7);
      b.idle();
      assert.deepEqual(await second.finish(), { exitCode: 7 });
      assert.deepEqual(f.released, []);
      assert.equal(a.readyState, 1);
      await first.report(0);
      assert.deepEqual(first.output, ['A-start', 'A-end']);
      assert.deepEqual(second.output, ['B-error']);
      assert.deepEqual(f.released, ['m-python']);
      const state = await worker.request('colab.bootstrap', { fast: true }) as {
        scriptTasks: Array<{ phase: string; exitCode: number }>;
      };
      assert.deepEqual(state.scriptTasks.map(t => [t.phase, t.exitCode]), [['done', 0], ['failed', 7]]);
    } finally { await worker.deactivate(); }
  });

  test('disconnect between status checks never submits another command or releases the container', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null });
      const run = await f.claim(0);
      run.socket.reply(-2);
      run.socket.idle();
      run.socket.close(1006);
      assert.deepEqual(await run.finish(), { exitCode: null });
      await new Promise(r => setTimeout(r, 400));
      assert.equal(run.socket.launches, 1);
      assert.equal(run.socket.polls, 0);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('missing or invalid kernel results and network errors never release or replay', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const cases = ['missing', 'garbage', '256', 'error', 'disconnect', 'lost idle'];
      for (const [index, id] of cases.entries()) {
        await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null, id: 'job-' + index });
        const run = await f.claim(index);
        if (id === 'missing') run.socket.frame('execute_reply', { status: 'ok' });
        else if (id === 'error') run.socket.frame('execute_reply', { status: 'error', evalue: 'interrupted' });
        else if (id === 'disconnect') run.socket.emit('error', { message: 'connection lost' });
        else if (id === 'lost idle') { run.socket.reply(0); run.socket.close(1006); }
        else run.socket.reply(id);
        assert.deepEqual(await run.finish(), { exitCode: null });
      }
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: Array<{ phase: string }> };
      assert.deepEqual(state.scriptTasks.map(task => task.phase), cases.map(() => 'unknown'));
      assert.equal(f.terminals.length, cases.length);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('closing the display keeps the kernel result, but sign-out stops observing and prevents release', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null, release: false });
      const first = await f.claim(0);
      await first.closeDisplay();
      await new Promise(r => setImmediate(r));
      assert.equal(first.socket.readyState, 1);
      first.socket.reply(0);
      first.socket.idle();
      await new Promise(r => setImmediate(r));
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: Array<{ phase: string }> };
      assert.equal(state.scriptTasks[0].phase, 'done');
      await worker.request('colab.scripts.schedule', { ...f.remote, startAt: null });
      const second = await f.claim(1);
      await worker.request('colab.auth.signout');
      assert.deepEqual(await second.finish(), { exitCode: null });
      assert.equal(second.socket.readyState, 3);
      second.socket.reply(0);
      second.socket.idle();
      await new Promise(r => setImmediate(r));
      assert.deepEqual(f.released, []);
      assert.deepEqual(f.starts, []);
    } finally { await worker.deactivate(); }
  });

  test('a previous unknown result still protects a container after a new run on the same card', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      const run = { ...f.remote, startAt: null };
      await worker.request('colab.scripts.schedule', run);
      await (await f.claim(0)).report(null);
      await worker.request('colab.scripts.schedule', run);
      await (await f.claim(1)).report(0);
      const state = await worker.request('colab.bootstrap', { fast: true }) as {
        scriptTasks: Array<{ phase: string; releaseSkipped: boolean }>;
      };
      assert.equal(state.scriptTasks.length, 1);
      assert.equal(state.scriptTasks[0].phase, 'done');
      assert.equal(state.scriptTasks[0].releaseSkipped, true);
      assert.deepEqual(f.released, []);
      await worker.request('colab.scripts.cancel', { id: f.remote.id });
      const reset = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: unknown[] };
      assert.deepEqual(reset.scriptTasks, []);
    } finally { await worker.deactivate(); }
  });

  test('a worker restart does not replay an interrupted Python script or release its runtime', async () => {
    const f = scriptFixture();
    let worker = await f.mount();
    try {
      await worker.request('colab.bootstrap');
      await worker.request('colab.scripts.schedule', f.remote);
      await f.advance(10_000);
      await f.claim(0);
      await worker.deactivate();
      worker = await f.mount();
      const state = await worker.request('colab.bootstrap', { fast: true }) as { scriptTasks: Array<{ phase: string }> };
      assert.equal(state.scriptTasks[0].phase, 'unknown');
      await f.advance(20_000);
      assert.equal(f.terminals.length, 1);
      assert.deepEqual(f.released, []);
    } finally { await worker.deactivate(); }
  });

  test('interactive terminal handles survive a shell title change, concurrent clicks and worker reload', async () => {
    const f = scriptFixture();
    let worker = await f.mount();
    const open = () => worker.request('colab.runtimes.openTerminal', { id: 'm-python' }) as Promise<{
      ok: boolean; reused: boolean; terminalId: string;
    }>;
    try {
      await worker.request('colab.bootstrap');
      const [one, two] = await Promise.all([open(), open()]);
      assert.equal(one.terminalId, two.terminalId);
      assert.equal(f.terminals.length, 1);
      const { port, ticket } = f.ticketFor(0);
      const base = 'http://127.0.0.1:' + port;
      const claim = await fetch(base + '/claim', { method: 'POST', body: JSON.stringify({ ticket }) });
      const { refreshSecret } = await claim.json() as { refreshSecret: string };
      f.live.set(one.terminalId, 'new shell title');
      assert.equal((await open()).reused, true);
      assert.equal(f.sent.length, 0);
      const ended = (secret: string) => fetch(base + '/terminal-ended', {
        method: 'POST', headers: { Authorization: 'Bearer ' + secret },
      });
      assert.equal((await ended('unrelated')).status, 401);
      assert.equal((await ended(refreshSecret)).status, 200);
      assert.equal((await ended(refreshSecret)).status, 401);
      assert.equal((await open()).terminalId, one.terminalId);
      assert.equal(f.sent.length, 1);
      assert.equal(f.sent[0].terminalId, one.terminalId);
      assert.equal(JSON.stringify(f.sent).includes(refreshSecret), false);
      await worker.deactivate();
      worker = await f.mount();
      await worker.request('colab.bootstrap');
      assert.equal((await open()).terminalId, one.terminalId);
      assert.equal(f.sent.length, 1);
      assert.equal(f.terminals.length, 1);
      f.live.clear();
      assert.notEqual((await open()).terminalId, one.terminalId);
      assert.equal(f.terminals.length, 2);
    } finally { await worker.deactivate(); }
  });

  test('a truncated terminal list never triggers an output read or reuse of an unverified tab', async () => {
    const f = scriptFixture();
    const worker = await f.mount();
    const open = () => worker.request('colab.runtimes.openTerminal', { id: 'm-python' });
    try {
      await worker.request('colab.bootstrap');
      await open();
      f.host.respond('terminal.list', {
        terminals: Array.from({ length: 50 }, (_, i) => ({ id: 'other-' + i })),
        truncated: true,
      });
      await open();
      assert.deepEqual(f.host.callsOf('terminal.read'), []);
      assert.deepEqual(f.focused, ['tty-1', 'tty-2']);
      assert.equal(f.sent.length, 0);
    } finally { await worker.deactivate(); }
  });

  test('the terminal and OAuth listener retries ports rejected by fetch and stops after bounded failures', async () => {
    const server = createServer();
    const ports = [6000, 6667, 10080, 49001];
    server.address = () => ({ address: '127.0.0.1', family: 'IPv4', port: ports.shift() ?? 6000 });
    try {
      assert.equal(await listenLoopback(server), 49001);
      await new Promise<void>(done => server.close(() => done()));
      await assert.rejects(listenLoopback(server), /fetch-compatible/);
      assert.equal(server.listening, false);
    } finally {
      if (server.listening) server.close();
    }
  });

  class IdleTerminalSocket extends EventEmitter {
    addEventListener = this.on;
    readyState = 1;
    close() { this.readyState = 3; }
  }

  test('a reloaded worker only reconnects after its own client returns stdin, consuming the exit marker once', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'orca-terminal-test-'));
    const f = scriptFixture();
    let worker = await f.mount(dir);
    const open = () => worker.request('colab.runtimes.openTerminal', { id: 'm-python' });
    const stdin = new EventEmitter();
    let readersAtExit: number | undefined;
    try {
      await worker.request('colab.bootstrap');
      await open();
      await runTerminalClient({
        ...f.ticketFor(0), terminalExitDir: dir, stdin, stdout: { write() {} },
        nowFn: () => f.now, registerSignals: false, onExit() {}, WebSocketImpl: IdleTerminalSocket,
        fetchFn: async (url: string, init: RequestInit) => {
          if (url.endsWith('/claim')) return fetch(url, init);
          readersAtExit = stdin.listenerCount('data');
          throw new Error('worker stopped');
        },
      });
      await worker.deactivate();
      worker = await f.mount(dir);
      await worker.request('colab.bootstrap');
      await open();
      assert.equal(stdin.listenerCount('data'), 1);
      assert.equal(f.sent.length, 0);
      stdin.emit('end');
      assert.equal(readersAtExit, 0);
      let files: string[] = [];
      for (let i = 0; !files.length && i < 30; i++) files = await readdir(dir);
      assert.equal(files.length, 1);
      assert.match(files[0], /^orca-colab-plugin-[\w-]{32}\.exit$/);
      const marker = join(dir, files[0]);
      assert.equal((await readFile(marker)).length, 0);
      await Promise.all([open(), open()]);
      assert.equal(f.sent.length, 1);
      assert.equal(f.terminals.length, 1);
      assert.deepEqual(await readdir(dir), []);
      await writeFile(marker, '');
      await open();
      assert.equal(f.sent.length, 1, 'a previous launch cannot authorize another send');
    } finally {
      stdin.emit('end');
      await worker.deactivate();
      await rm(dir, { recursive: true, force: true });
    }
  });

  test('openTerminal picks local workspace, reuses terminal, hides secrets from CLI, and handles /claim & /refresh', async () => {
    const baseNow = 1_700_000_000_000;
    const clock = makeFakeClock(baseNow);
    let currentProxyToken = 'proxy-tok-1-secret';
    let runtimePresent = true;
    let workspaces: Array<{ id: string; hostId: string | null }> = [{ id: 'ws-ssh', hostId: 'ssh:box' }];
    let focusedWsId: string | undefined = 'ws-ssh';
    const createdTerminals: Array<{ id: string; workspaceId: string; title?: string; command?: string }> = [];
    const focusedTerminals: string[] = [];

    const host = mockHost({
      secrets: {
        'colab.oauth.tokens': JSON.stringify({
          accessToken: 'live-access-token-secret',
          refreshToken: 'live-refresh-token-secret',
          expiresAt: baseNow + 3_600_000,
          scope: 'openid email https://www.googleapis.com/auth/colaboratory',
          authMode: 'builtin',
          clientId: BUILTIN_OAUTH_CONFIG.clientId,
        }),
      },
      storage: {
        'colab.auth.profile': {
          email: 'u@example.com',
          authMode: 'builtin',
          scopes: ['openid', 'email', 'https://www.googleapis.com/auth/colaboratory'],
          updatedAt: baseNow,
        },
        'colab.runtimeAliases.v1': { 'm-term-1': '训练机T' },
      },
      results: {
        'statusBar.update': { ok: true },
        'workspace.list': () => ({
          workspaces: workspaces.map(w => ({ id: w.id, kind: 'folder', name: w.id, path: '/tmp', branch: null, hostId: w.hostId })),
          truncated: false,
        }),
        'workspace.readContext': () => (focusedWsId ? { workspaceId: focusedWsId, branch: 'main', displayName: focusedWsId, terminals: [] } : null),
        'terminal.list': (p: { workspaceId: string }) => ({
          terminals: createdTerminals.filter(t => t.workspaceId === p.workspaceId).map(t => ({ id: t.id, title: t.title })),
          truncated: false,
        }),
        'terminal.create': (p: { workspaceId: string; title?: string; command?: string }) => {
          const id = `term-${createdTerminals.length + 1}`;
          createdTerminals.push({ id, ...p });
          return { terminalId: id };
        },
        'terminal.focus': (p: { terminalId: string }) => {
          focusedTerminals.push(p.terminalId);
          return { focused: true };
        },
      },
    });

    const fetchFn = async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/tun/m/ccu-info')) {
        return xssiJson({ currentBalance: 50, eligibleAccelerators: [{ models: ['T4'] }], consumptionRateHourly: 0, assignmentsCount: runtimePresent ? 1 : 0 });
      }
      if (url.includes('/tun/m/assignments')) {
        return xssiJson({
          assignments: runtimePresent ? [{
            endpoint: 'm-term-1',
            accelerator: 'NONE',
            variant: 0,
            machineShape: 0,
            runtimeProxyInfo: { url: 'https://8080-m-term-1.prod.colab.dev', token: currentProxyToken, tokenExpiresInSeconds: 3600 },
          }] : [],
        });
      }
      return new Response('ok', { status: 200 });
    };

    const worker = await mountWorker(
      { default: createWorkerRuntime({ fetchFn, nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker.request('colab.bootstrap');

      // Only SSH workspace -> rejected with no_local_workspace.
      const noLocal = (await worker.request('colab.runtimes.openTerminal', { id: 'm-term-1' })) as { ok: boolean; code?: string };
      assert.equal(noLocal.ok, false);
      assert.equal(noLocal.code, 'no_local_workspace');

      // SSH focused, local available -> falls back to local workspace.
      workspaces = [{ id: 'ws-ssh', hostId: 'ssh:box' }, { id: 'ws-local', hostId: 'local' }];
      const opened = (await worker.request('colab.runtimes.openTerminal', { id: 'm-term-1' })) as { ok: boolean; reused: boolean; terminalId: string; workspaceId: string };
      assert.equal(opened.ok, true);
      assert.equal(opened.reused, false);
      assert.equal(opened.workspaceId, 'ws-local');
      assert.equal(createdTerminals.length, 1);
      assert.equal(createdTerminals[0].title, 'orca-colab-plugin');
      const cmd = createdTerminals[0].command ?? '';
      assert.equal(cmd.includes(currentProxyToken), false, 'command must not leak proxy token');
      assert.equal(cmd.includes('live-access-token-secret'), false, 'command must not leak oauth token');
      assert.equal(cmd.includes('live-refresh-token-secret'), false, 'command must not leak refresh token');

      const match = /--port\s+(\d+)\s+--ticket\s+([A-Za-z0-9_-]+)/.exec(cmd);
      assert.ok(match, `expected --port and --ticket in command: ${cmd}`);
      const port = Number(match[1]);
      const ticket = match[2];

      // One-time claim succeeds once, second claim returns 404.
      const claimRes = await fetch(`http://127.0.0.1:${port}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket }),
      });
      assert.equal(claimRes.status, 200);
      const claimed = (await claimRes.json()) as { wsUrl: string; proxyToken: string; refreshSecret: string; clientAgent: string; label: string };
      assert.equal(claimed.wsUrl, 'wss://8080-m-term-1.prod.colab.dev/colab/tty');
      assert.equal(claimed.proxyToken, 'proxy-tok-1-secret');
      assert.equal(claimed.clientAgent, 'vscode');
      assert.equal(claimed.label, '训练机T');
      assert.equal(cmd.includes(claimed.refreshSecret), false, 'command must not leak refreshSecret');

      const replayRes = await fetch(`http://127.0.0.1:${port}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket }),
      });
      assert.equal(replayRes.status, 404);

      // Second openTerminal focuses and reuses existing terminal.
      const reused = (await worker.request('colab.runtimes.openTerminal', { id: 'm-term-1' })) as { ok: boolean; reused: boolean; terminalId: string };
      assert.equal(reused.ok, true);
      assert.equal(reused.reused, true);
      assert.equal(reused.terminalId, opened.terminalId);
      assert.equal(createdTerminals.length, 1);
      assert.equal(focusedTerminals.length, 2);

      // Bad bearer rejected with 401.
      const badRef = await fetch(`http://127.0.0.1:${port}/refresh`, {
        method: 'POST',
        headers: { Authorization: 'Bearer wrong', 'Content-Type': 'application/json' },
        body: JSON.stringify({ force: true }),
      });
      assert.equal(badRef.status, 401);

      // Force refresh returns updated proxy token.
      currentProxyToken = 'proxy-tok-2-secret';
      const goodRef = await fetch(`http://127.0.0.1:${port}/refresh`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${claimed.refreshSecret}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ force: true }),
      });
      assert.equal(goodRef.status, 200);
      const refBody = (await goodRef.json()) as { proxyToken: string };
      assert.equal(refBody.proxyToken, 'proxy-tok-2-secret');

      // Runtime removed -> 404 gone.
      runtimePresent = false;
      const goneRef = await fetch(`http://127.0.0.1:${port}/refresh`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${claimed.refreshSecret}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ force: true }),
      });
      assert.equal(goneRef.status, 404);
      const goneBody = (await goneRef.json()) as { gone?: boolean };
      assert.equal(goneBody.gone, true);

      assert.deepEqual(host.refusals, [], `unexpected host refusals: ${JSON.stringify(host.refusals)}`);
    } finally {
      await worker.deactivate();
    }
  });

  test('proactive proxy token refresh triggers 5 minutes before expiry and retries every 30s on failure', async () => {
    const baseNow = 1_700_000_000_000;
    const clock = makeFakeClock(baseNow);
    const host = makeSignedInHost({ expiresAt: baseNow + 7_200_000 });
    host.respond('statusBar.update', { ok: true });
    let assignmentCalls = 0;

    const fetchFn = async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/tun/m/ccu-info')) {
        return xssiJson({ currentBalance: 50, eligibleAccelerators: [{ models: ['T4'] }], consumptionRateHourly: 0, assignmentsCount: 1 });
      }
      if (url.includes('/tun/m/assignments')) {
        assignmentCalls += 1;
        if (assignmentCalls === 2) {
          return new Response('unavailable', { status: 503 });
        }
        const ttl = assignmentCalls === 1 ? 600 : assignmentCalls === 3 ? 120 : 0;
        const tok = assignmentCalls === 1 ? 'tok-initial' : 'tok-renewed';
        return xssiJson({
          assignments: [{
            endpoint: 'm-ref-1',
            accelerator: 'NONE',
            variant: 0,
            machineShape: 0,
            runtimeProxyInfo: { url: 'https://8080-m-ref-1.prod.colab.dev', token: tok, tokenExpiresInSeconds: ttl },
          }],
        });
      }
      if (url.endsWith('/api/colab/resources')) return new Response('', { status: 401 });
      return new Response('ok', { status: 200 });
    };

    const worker = await mountWorker(
      { default: createWorkerRuntime({ fetchFn, nowFn: clock.nowFn, setTimeoutFn: clock.setTimeoutFn, clearTimeoutFn: clock.clearTimeoutFn }), deactivate },
      { host }
    );
    try {
      await worker.request('colab.bootstrap');
      assert.equal(assignmentCalls, 1);

      // +4 min (6 min left): no refresh yet.
      clock.setNow(baseNow + 4 * 60_000);
      await clock.flushDue();
      assert.equal(assignmentCalls, 1);

      // +5 min (5 min left): proactive refresh runs and gets 503.
      clock.setNow(baseNow + 5 * 60_000);
      await clock.flushDue();
      assert.equal(assignmentCalls, 2);

      // +5 min 29s: still waiting for 30s retry.
      clock.setNow(baseNow + 5 * 60_000 + 29_000);
      await clock.flushDue();
      await worker.request('colab.runtimes.resources', { ids: ['m-ref-1'] });
      assert.equal(assignmentCalls, 2);

      // +5 min 30s: retry succeeds with renewed token.
      clock.setNow(baseNow + 5 * 60_000 + 30_000);
      await clock.flushDue();
      assert.equal(assignmentCalls, 3);
      assert.deepEqual(clock.activeDelays(), [60_000]);

      // Even a provider repeatedly returning an expired token must not spin.
      clock.setNow(baseNow + 390_000);
      await clock.flushDue();
      assert.equal(assignmentCalls, 4);
      assert.deepEqual(clock.activeDelays(), [10_000]);
      await worker.request('colab.runtimes.resources', { ids: ['m-ref-1'] });
      assert.equal(assignmentCalls, 4);
    } finally {
      await worker.deactivate();
    }
  });

  test('terminal client waits before refreshing short, expired and failed credentials', async () => {
    const clock = makeFakeClock(0);
    const stdin = new EventEmitter();
    let refreshes = 0;
    await runTerminalClient({
      ...clock, port: 34567, ticket: 'test', registerSignals: false, stdin,
      stdout: { write() {} }, onExit() {}, WebSocketImpl: IdleTerminalSocket,
      fetchFn: async (url: string) => {
        if (url.endsWith('/claim')) return Response.json({
          wsUrl: 'wss://example.invalid', expiresAt: 120_000, refreshSecret: 'fake', proxyToken: 'fake',
        });
        if (url.endsWith('/terminal-ended')) return Response.json({ ok: true });
        return ++refreshes === 1 ? Response.json({ expiresAt: 0 }) : new Response('', { status: 503 });
      },
    });
    assert.deepEqual(clock.activeDelays(), [60_000]);
    clock.setNow(60_000);
    await clock.flushDue();
    assert.equal(refreshes, 1);
    assert.deepEqual(clock.activeDelays(), [10_000]);
    clock.setNow(70_000);
    await clock.flushDue();
    assert.equal(refreshes, 2);
    assert.deepEqual(clock.activeDelays(), [30_000]);
    stdin.emit('end');
    assert.deepEqual(clock.activeDelays(), []);
  });

  test('terminal-client sends colab/tty JSON frames, refreshes early, reconnects with new token, and exits cleanly', async () => {
    const baseNow = 1_700_000_000_000;
    const clock = makeFakeClock(baseNow);
    const sockets: FakeWs[] = [];
    class FakeWs {
      url: string;
      opts: { headers?: Record<string, string> };
      readyState = 0;
      sent: string[] = [];
      listeners = new Map<string, Array<(ev: unknown) => void>>();
      constructor(url: string, opts: { headers?: Record<string, string> } = {}) {
        this.url = url;
        this.opts = opts;
        sockets.push(this);
      }
      addEventListener(type: string, fn: (ev: unknown) => void) {
        const arr = this.listeners.get(type) ?? [];
        arr.push(fn);
        this.listeners.set(type, arr);
      }
      emit(type: string, ev: unknown = {}) {
        for (const fn of (this.listeners.get(type) ?? [])) fn(ev);
      }
      send(data: string) { this.sent.push(data); }
      close(code = 1000) {
        this.readyState = 3;
        this.emit('close', { code });
      }
    }

    const stdin = Object.assign(new EventEmitter(), {
      isTTY: true,
      rawMode: false,
      setRawMode(v: boolean) { this.rawMode = v; },
      resume() {},
    });
    let stdoutBuf = '';
    const stdout = Object.assign(new EventEmitter(), {
      columns: 120,
      rows: 40,
      write(chunk: string) { stdoutBuf += chunk; },
    });

    let endedCount = 0;
    let refreshCount = 0;
    const fetchFn = async (url: string) => {
      if (url.endsWith('/terminal-ended')) {
        endedCount++;
        return Response.json({ ok: true });
      }
      if (url.endsWith('/claim')) {
        return new Response(JSON.stringify({
          wsUrl: 'wss://8080-m-t.prod.colab.dev/colab/tty',
          proxyToken: 'tok-v1-secret',
          expiresAt: baseNow + 600_000,
          refreshSecret: 'ref-secret-xyz',
          clientAgent: 'vscode',
          label: 'T4机',
        }), { status: 200 });
      }
      if (url.endsWith('/refresh')) {
        refreshCount += 1;
        return new Response(JSON.stringify({
          ok: true,
          wsUrl: 'wss://8080-m-t.prod.colab.dev/colab/tty',
          proxyToken: 'tok-v2-secret',
          expiresAt: baseNow + 4_200_000,
          clientAgent: 'vscode',
        }), { status: 200 });
      }
      return new Response('', { status: 404 });
    };

    let exitCode: number | null = null;
    await runTerminalClient({
      port: 43210,
      ticket: 'tkt-1',
      stdin,
      stdout,
      fetchFn,
      WebSocketImpl: FakeWs,
      nowFn: clock.nowFn,
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      onExit: (code: number) => { exitCode = code; },
      registerSignals: false,
    });

    assert.equal(sockets.length, 1);
    assert.equal(stdin.rawMode, true);
    assert.equal(sockets[0].url, 'wss://8080-m-t.prod.colab.dev/colab/tty');
    assert.equal(sockets[0].opts.headers?.['X-Colab-Runtime-Proxy-Token'], 'tok-v1-secret');
    assert.equal(sockets[0].opts.headers?.['X-Colab-Client-Agent'], 'vscode');

    sockets[0].readyState = 1;
    sockets[0].emit('open');
    assert.deepEqual(sockets[0].sent, [JSON.stringify({ cols: 120, rows: 40 })]);

    stdin.emit('data', Buffer.from('ls\n'));
    assert.equal(sockets[0].sent[1], JSON.stringify({ data: 'ls\n' }));

    sockets[0].emit('message', { data: JSON.stringify({ data: 'ok-output\r\n' }) });
    await new Promise(r => setImmediate(r));
    assert.equal(stdoutBuf.includes('ok-output\r\n'), true);

    stdout.columns = 100;
    stdout.rows = 30;
    stdout.emit('resize');
    assert.equal(sockets[0].sent[2], JSON.stringify({ cols: 100, rows: 30 }));

    // Advance to 5 min before expiry -> proactive refresh.
    clock.setNow(baseNow + 300_000);
    await clock.flushDue();
    assert.equal(refreshCount, 1);

    // Abnormal close (1006) -> reconnects with renewed token after 1s.
    sockets[0].readyState = 3;
    sockets[0].emit('close', { code: 1006 });
    clock.setNow(baseNow + 301_000);
    await clock.flushDue();
    assert.equal(sockets.length, 2);
    assert.equal(sockets[1].opts.headers?.['X-Colab-Runtime-Proxy-Token'], 'tok-v2-secret');

    // Normal close (1000) -> exits cleanly and restores raw mode.
    sockets[1].readyState = 3;
    sockets[1].emit('close', { code: 1000 });
    assert.equal(exitCode, 0);
    assert.equal(endedCount, 1);
    assert.equal(stdin.rawMode, false);
    assert.equal(stdoutBuf.includes('tok-v1-secret'), false);
    assert.equal(stdoutBuf.includes('tok-v2-secret'), false);
    assert.equal(stdoutBuf.includes('ref-secret-xyz'), false);
  });

  test('Drive polling checks only requested active proxies, isolates errors and never starts kernels or authorization', async () => {
    let now = 1_700_002_000_000;
    const ids = ['m-on', 'm-off', 'm-timeout', 'm-skip'];
    const calls: string[] = [];
    const host = makeSignedInHost({ expiresAt: now + 86_400_000 });
    const worker = await mountWorker({
      default: createWorkerRuntime({
        nowFn: () => now,
        fetchFn: async input => {
          const url = new URL(String(input));
          calls.push(url.hostname + url.pathname);
          if (url.pathname === '/tun/m/ccu-info') return xssiJson({ currentBalance: 10 });
          if (url.pathname === '/tun/m/assignments') {
            return xssiJson({ assignments: ids.map(endpoint => ({
              endpoint, accelerator: 'NONE', variant: 0, machineShape: 0,
              runtimeProxyInfo: {
                url: `https://8080-${endpoint}.prod.colab.dev`, token: 'private-proxy', tokenExpiresInSeconds: 3600,
              },
            })) });
          }
          if (url.pathname === '/api/contents/proc/mounts') {
            if (url.hostname.includes('m-timeout')) throw new Error('timeout');
            const drive = url.hostname.includes('m-on') ? 'drive /content/drive fuse.drive rw 0 0\n' : '';
            return xssiJson({ type: 'file', format: 'text', content: 'overlay / overlay rw 0 0\n' + drive });
          }
          if (url.pathname === '/api/contents/content/drive/MyDrive') return xssiJson({ type: 'directory' });
          return new Response('', { status: 404 });
        },
      }),
    }, { host });
    try {
      await worker.request('colab.runtimes.list');
      calls.length = 0;
      const poll = () => worker.request('colab.runtimes.driveStatus', {
        ids: ['m-on', 'm-off', 'm-timeout', 'm-missing', 'm-on'],
      });
      assert.deepEqual(await poll(), { 'm-on': true, 'm-off': false });
      assert.deepEqual(calls.sort(), [
        '8080-m-off.prod.colab.dev/api/contents/proc/mounts',
        '8080-m-on.prod.colab.dev/api/contents/content/drive/MyDrive',
        '8080-m-on.prod.colab.dev/api/contents/proc/mounts',
        '8080-m-timeout.prod.colab.dev/api/contents/proc/mounts',
      ]);
      now += 3601_000;
      assert.deepEqual(await poll(), {});
      assert.equal(calls.length, 4);
    } finally {
      await worker.deactivate();
    }
  });

  test('on-demand Drive mount uses dryrun=true GET / actual dryrun POST, skipDryRun, alreadyMounted, consent_incomplete, and never auto-triggers', async () => {
    const now = 1_700_002_000_000;
    const consentUrl = 'https://accounts.google.com/o/oauth2/v2/auth?client_id=test&scope=drive';
    let postMode: 'consent' | 'ok' = 'consent';
    let remoteAlreadyMounted = false;
    const propCalls: Array<{ method: string; dryRun: boolean }> = [];
    const executedCodes: string[] = [];
    const inputReplies: Array<Record<string, unknown>> = [];
    let kernelListEmpty = true;
    let postKernelCount = 0;

    class FakeKernelWs {
      readyState = 0;
      private listeners = new Map<string, Array<(ev: unknown) => void>>();
      private _pendingMountParentId?: string;
      constructor(_url: string, _opts?: { headers?: Record<string, string> }) {
        queueMicrotask(() => {
          this.readyState = 1;
          this.emit('open', {});
        });
      }
      addEventListener(type: string, fn: (ev: unknown) => void) {
        const arr = this.listeners.get(type) ?? [];
        arr.push(fn);
        this.listeners.set(type, arr);
      }
      emit(type: string, ev: unknown) {
        for (const fn of this.listeners.get(type) ?? []) fn(ev);
      }
      send(raw: string) {
        const msg = JSON.parse(raw) as {
          header?: { msg_id?: string; msg_type?: string };
          channel?: string;
          content?: Record<string, unknown>;
        };
        if (msg.header?.msg_type === 'execute_request') {
          const code = String(msg.content?.code ?? '');
          const parentId = msg.header.msg_id ?? '';
          executedCodes.push(code);
          if (remoteAlreadyMounted) {
            queueMicrotask(() => {
              this.emit('message', {
                data: JSON.stringify({
                  header: { msg_type: 'stream' },
                  parent_header: { msg_id: parentId },
                  content: { name: 'stdout', text: '__ORCA_DRV__:already_mounted\n' },
                }),
              });
              this.emit('message', {
                data: JSON.stringify({
                  header: { msg_type: 'execute_reply' },
                  parent_header: { msg_id: parentId },
                  content: { status: 'ok' },
                }),
              });
            });
            return;
          }
          this._pendingMountParentId = parentId;
          queueMicrotask(() => {
            this.emit('message', {
              data: JSON.stringify({
                header: { msg_type: 'colab_request' },
                metadata: { colab_request_type: 'request_auth', colab_msg_id: 7 },
                content: { request: { authType: 'dfs_ephemeral' } },
              }),
            });
          });
        } else if (msg.header?.msg_type === 'input_reply') {
          inputReplies.push(msg as unknown as Record<string, unknown>);
          const parentId = this._pendingMountParentId ?? '';
          const replyErr = (msg.content?.value as { error?: string } | undefined)?.error;
          queueMicrotask(() => {
            if (!replyErr) {
              this.emit('message', {
                data: JSON.stringify({
                  header: { msg_type: 'stream' },
                  parent_header: { msg_id: parentId },
                  content: { name: 'stdout', text: '__ORCA_DRV__:mounted_now\n' },
                }),
              });
            }
            this.emit('message', {
              data: JSON.stringify({
                header: { msg_type: 'execute_reply' },
                parent_header: { msg_id: parentId },
                content: { status: replyErr ? 'error' : 'ok' },
              }),
            });
          });
        }
      }
      close() {
        this.readyState = 3;
      }
    }

    const active = [
      {
        endpoint: 'm-drv-1',
        accelerator: 'NONE',
        variant: 0,
        machineShape: 0,
        runtimeProxyInfo: {
          url: 'https://8080-m-drv-1.prod.colab.dev',
          token: 'secret-proxy-drv-1',
          tokenExpiresInSeconds: 3600,
        },
      },
    ];
    const host = mockHost({
      secrets: {
        'colab.oauth.tokens': JSON.stringify({
          accessToken: 'ya29.secret-access-token',
          refreshToken: 'refresh-drv-secret',
          expiresAt: now + 86_400_000,
          scope: 'openid email https://www.googleapis.com/auth/colaboratory',
          authMode: 'builtin',
          clientId: BUILTIN_OAUTH_CONFIG.clientId,
        }),
      },
      storage: {
        'colab.auth.profile': {
          email: 'u@example.com',
          authMode: 'builtin',
          scopes: ['openid', 'email', 'https://www.googleapis.com/auth/colaboratory'],
          updatedAt: now,
        },
      },
      results: {
        'statusBar.update': { ok: true },
        'workspace.list': () => ({ workspaces: [{ id: 'ws-local', kind: 'folder', name: 'local', path: '/tmp', branch: null, hostId: 'local' }], truncated: false }),
        'terminal.list': () => ({ terminals: [], truncated: false }),
        'terminal.create': () => ({ terminalId: 'term-drv-1' }),
        'terminal.focus': () => ({ focused: true }),
      },
    });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          WebSocketImpl: FakeKernelWs,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            if (url.includes('/tun/m/ccu-info')) {
              return xssiJson({ currentBalance: 100, eligibleGpus: ['T4'], consumptionRateHourly: 0.08, assignmentsCount: active.length });
            }
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({ assignments: active });
            }
            if (url.includes('/tun/m/credentials-propagation/')) {
              const parsed = new URL(url);
              assert.equal(parsed.pathname, '/tun/m/credentials-propagation/m-drv-1');
              const dryRun = parsed.searchParams.get('dryrun') === 'true';
              propCalls.push({ method, dryRun });
              if (method === 'GET') {
                // XSRF preflight GET must always use dryrun=true.
                assert.equal(dryRun, true);
                return xssiJson({ token: 'xsrf-prop-1' });
              }
              const hdrs = new Headers(init?.headers);
              assert.equal(hdrs.get('x-goog-colab-token'), 'xsrf-prop-1');
              assert.ok(init?.body instanceof FormData);
              assert.equal(init.body.get('file_id'), 'empty.ipynb');
              if (postMode === 'consent') {
                return xssiJson({ success: false, unauthorized_redirect_uri: consentUrl });
              }
              // Some Drive responses have a non-XSSI status line before the JSON.
              return dryRun ? xssiJson({ success: true }) : new Response('status\n{"success":true}');
            }
            if (url.endsWith('/api/kernels') && method === 'GET') {
              return new Response(JSON.stringify(kernelListEmpty ? [] : [{ id: 'k-drive-1', name: 'python3', execution_state: 'idle' }]), {
                status: 200,
                headers: { 'Content-Type': 'application/json' },
              });
            }
            if (url.endsWith('/api/kernels') && method === 'POST') {
              postKernelCount += 1;
              kernelListEmpty = false;
              return new Response(JSON.stringify({ id: 'k-drive-1', name: 'python3', execution_state: 'starting' }), {
                status: 201,
                headers: { 'Content-Type': 'application/json' },
              });
            }
            if (url.includes('/tun/m/assign')) {
              if (method === 'GET') return xssiJson({ token: 'xsrf-drv' });
              return xssiJson(active[0]);
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 1. Bootstrap does not expose initScriptPath or autoRunInitScript.
      const boot = (await worker.request('colab.bootstrap')) as { settings: Record<string, unknown> };
      assert.equal('initScriptPath' in boot.settings, false);
      assert.equal('autoRunInitScript' in boot.settings, false);

      // 2. Neither runtimes.start nor runtimes.openTerminal auto-triggers Drive mount.
      await worker.request('colab.runtimes.start', { hw: 'NONE', highRam: false });
      const openRes = (await worker.request('colab.runtimes.openTerminal', { id: 'm-drv-1' })) as { ok: boolean };
      assert.equal(openRes.ok, true);
      await new Promise(r => setTimeout(r, 30));
      assert.equal(propCalls.length, 0);
      assert.equal(executedCodes.length, 0);

      // 3. First mountDrive runs GET(dryrun=true) + POST(dryrun=true) and returns consentRequired.
      postMode = 'consent';
      const consentRes = (await worker.request('colab.runtimes.mountDrive', { id: 'm-drv-1' })) as {
        ok: boolean;
        consentRequired?: boolean;
        redirectUri?: string;
      };
      assert.equal(consentRes.ok, false);
      assert.equal(consentRes.consentRequired, true);
      assert.equal(consentRes.redirectUri, consentUrl);
      assert.deepEqual(propCalls, [
        { method: 'GET', dryRun: true },
        { method: 'POST', dryRun: true },
      ]);
      assertNoUndefinedValues(consentRes);

      // 4. Returning from browser without approving (skipDryRun=true, dryrun=false still returns redirect) returns consent_incomplete error.
      propCalls.length = 0;
      const incomplete = (await worker.request('colab.runtimes.mountDrive', { id: 'm-drv-1', skipDryRun: true })) as {
        ok: boolean;
        code?: string;
        consentRequired?: boolean;
        error?: string;
      };
      assert.equal(incomplete.ok, false);
      assert.equal(incomplete.code, 'consent_incomplete');
      assert.equal(incomplete.consentRequired, undefined);
      assert.deepEqual(propCalls, [
        { method: 'GET', dryRun: true },
        { method: 'POST', dryRun: false },
      ]);
      assertNoUndefinedValues(incomplete);

      // 5. After approving in browser, skipDryRun=true skips dryrun=true POST and mounts via dryrun=false + input_reply.
      propCalls.length = 0;
      inputReplies.length = 0;
      postMode = 'ok';
      remoteAlreadyMounted = false;
      const mountOk = (await worker.request('colab.runtimes.mountDrive', { id: 'm-drv-1', skipDryRun: true })) as {
        ok: boolean;
        mounted?: boolean;
        alreadyMounted?: boolean;
      };
      assert.deepEqual(mountOk, { ok: true, mounted: true, alreadyMounted: false });
      assert.equal(postKernelCount, 1);
      assert.deepEqual(propCalls, [
        { method: 'GET', dryRun: true },
        { method: 'POST', dryRun: false },
      ]);
      assert.equal(inputReplies.length, 1);
      assert.equal(inputReplies[0].channel, 'stdin');
      assert.deepEqual(inputReplies[0].parent_header, { msg_type: 'colab_request' });
      assert.deepEqual(inputReplies[0].content, { value: { type: 'colab_reply', colab_msg_id: 7 } });

      // 6. Already mounted container returns alreadyMounted: true without extra dryrun=false propagation.
      propCalls.length = 0;
      remoteAlreadyMounted = true;
      const alreadyRes = (await worker.request('colab.runtimes.mountDrive', { id: 'm-drv-1' })) as {
        ok: boolean;
        mounted?: boolean;
        alreadyMounted?: boolean;
      };
      assert.deepEqual(alreadyRes, { ok: true, mounted: true, alreadyMounted: true });
      assert.equal(propCalls.filter(c => !c.dryRun).length, 0);

      for (const p of worker.posts.filter(x => x.event === 'colab.drive.status')) {
        assertNoUndefinedValues(p.payload);
        const s = JSON.stringify(p.payload);
        assert.equal(s.includes('secret-proxy-drv-1'), false);
        assert.equal(s.includes('ya29.secret-access-token'), false);
      }
    } finally {
      await worker.deactivate();
    }
  });

  test('colab.files list, read, write, mkdir, rename, and delete match Contents API contract and limits', async () => {
    const now = 1_700_003_000_000;
    const runtimeId = 'm-files-1';
    const proxyBase = `https://8080-${runtimeId}.prod.colab.dev`;
    const proxyToken = 'proxy-files-secret-tok-1';
    const accessToken = 'ya29.files-access-secret-1';
    const refreshToken = '1//files-refresh-secret-1';
    const secrets = [proxyToken, accessToken, refreshToken] as const;

    type RecordedCall = {
      method: string;
      url: string;
      parsed: URL;
      headers: Headers;
      bodyText: string | null;
      bodyJson: unknown;
    };
    const contentsCalls: RecordedCall[] = [];
    let assignmentCalls = 0;

    const jsonRes = (value: unknown, status = 200): Response =>
      new Response(JSON.stringify(value), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    const checkResponse = (res: unknown): void => {
      assertNoUndefinedValues(res);
      const serialized = JSON.stringify(res);
      for (const secret of secrets) {
        assert.equal(serialized.includes(secret), false, 'RPC response leaked a secret token');
      }
    };

    const assertProxyHeadersAndUrl = (call: RecordedCall): void => {
      assert.equal(call.parsed.origin, proxyBase);
      assert.equal(call.headers.get('X-Colab-Runtime-Proxy-Token'), proxyToken);
      assert.equal(call.headers.get('Authorization'), null);
      assert.equal(call.url.includes(proxyToken), false, 'Proxy token must not appear in URL');
      assert.equal(call.parsed.searchParams.has('colab-runtime-proxy-token'), false);
      assert.equal(call.parsed.searchParams.has('token'), false);
      assert.equal(call.parsed.searchParams.get('authuser'), '0');
    };

    const textMaxBytes = 30 * 1024 * 1024;
    const binaryMaxBytes = 30 * 1024 * 1024;
    assert.equal(FILE_TEXT_MAX_BYTES, textMaxBytes);
    assert.equal(FILE_BINARY_MAX_BYTES, binaryMaxBytes);
    let nextContentsHandler: (call: RecordedCall) => Response = () => new Response('', { status: 404 });

    const host = makeSignedInHost({
      accessToken,
      refreshToken,
      expiresAt: now + 86_400_000,
    });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            const method = init?.method ?? 'GET';
            const parsed = new URL(url);
            if (url.includes('/tun/m/assignments')) {
              assignmentCalls += 1;
              return xssiJson({
                assignments: [
                  {
                    endpoint: runtimeId,
                    accelerator: 'T4',
                    variant: 1,
                    machineShape: 0,
                    runtimeProxyInfo: {
                      url: proxyBase,
                      token: proxyToken,
                      tokenExpiresInSeconds: 3600,
                    },
                  },
                ],
              });
            }
            if (parsed.origin === proxyBase && parsed.pathname.startsWith('/api/contents/')) {
              const bodyText = typeof init?.body === 'string' ? init.body : null;
              let bodyJson: unknown = null;
              if (bodyText !== null && bodyText.length > 0) {
                bodyJson = JSON.parse(bodyText) as unknown;
              }
              const call: RecordedCall = {
                method,
                url,
                parsed,
                headers: new Headers(init?.headers),
                bodyText,
                bodyJson,
              };
              assertProxyHeadersAndUrl(call);
              contentsCalls.push(call);
              return nextContentsHandler(call);
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 1. colab.files.list: omitted, "", and "/" hit /api/contents/?authuser=0&content=1, sort & normalize entries.
      const rootPayload = {
        name: '',
        path: '',
        type: 'directory',
        format: 'json',
        content: [
          { name: 'zebra.txt', path: 'zebra.txt', type: 'file', size: 12, last_modified: '2026-01-02T00:00:00Z' },
          { name: 'notes.ipynb', path: 'notes.ipynb', type: 'notebook', size: null },
          { name: 'Alpha.py', path: 'Alpha.py', type: 'file' },
          { name: 'work', path: 'work', type: 'directory' },
          { name: 'Data', path: 'Data', type: 'directory', size: null, last_modified: '2026-01-01T00:00:00Z' },
        ],
      };
      nextContentsHandler = () => jsonRes(rootPayload);

      const roots: Record<string, string>[] = [{ id: runtimeId }, { id: runtimeId, path: '' }, { id: runtimeId, path: '/' }];
      for (const payload of roots) {
        contentsCalls.length = 0;
        const res = (await worker.request('colab.files.list', payload)) as {
          ok: boolean;
          path: string;
          items: Array<{ name: string; path: string; type: string; size: number | null; lastModified: string | null }>;
        };
        checkResponse(res);
        assert.equal(res.ok, true);
        assert.equal(res.path, '');
        assert.equal(contentsCalls.length, 1);
        assert.equal(contentsCalls[0].method, 'GET');
        assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/');
        assert.deepEqual(Array.from(contentsCalls[0].parsed.searchParams.keys()).sort(), ['authuser', 'content']);
        assert.equal(contentsCalls[0].parsed.searchParams.get('content'), '1');
        assert.deepEqual(res.items, [
          { name: 'Data', path: 'Data', type: 'directory', size: null, lastModified: '2026-01-01T00:00:00Z' },
          { name: 'work', path: 'work', type: 'directory', size: null, lastModified: null },
          { name: 'Alpha.py', path: 'Alpha.py', type: 'file', size: null, lastModified: null },
          { name: 'notes.ipynb', path: 'notes.ipynb', type: 'file', size: null, lastModified: null },
          { name: 'zebra.txt', path: 'zebra.txt', type: 'file', size: 12, lastModified: '2026-01-02T00:00:00Z' },
        ]);
      }
      assert.equal(assignmentCalls, 1);

      // Subdirectory path encodes each segment without encoding '/'.
      contentsCalls.length = 0;
      nextContentsHandler = () =>
        jsonRes({
          name: 'sub dir',
          path: 'content/sub dir',
          type: 'directory',
          format: 'json',
          content: [{ name: 'a.txt', path: 'content/sub dir/a.txt', type: 'file', size: 3 }],
        });
      const subRes = (await worker.request('colab.files.list', { id: runtimeId, path: 'content/sub dir' })) as {
        ok: boolean;
        path: string;
        items: Array<{ name: string; path: string; type: string; size: number | null; lastModified: string | null }>;
      };
      checkResponse(subRes);
      assert.equal(subRes.ok, true);
      assert.equal(subRes.path, 'content/sub dir');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/sub%20dir');
      assert.equal(contentsCalls[0].url.includes('/api/contents/content/sub%20dir'), true);
      assert.equal(subRes.items.length, 1);
      assert.equal(subRes.items[0].lastModified, null);

      // Rejects non-directory response.
      nextContentsHandler = () =>
        jsonRes({ name: 'plain.txt', path: 'plain.txt', type: 'file', format: 'text', content: 'hi' });
      const notDirRes = (await worker.request('colab.files.list', { id: runtimeId, path: 'plain.txt' })) as {
        ok: boolean;
        error?: string;
      };
      checkResponse(notDirRes);
      assert.equal(notDirRes.ok, false);
      assert.match(notDirRes.error ?? '', /not a directory/i);

      // 2. colab.files.read (mode 'text' / default): checks content=0 first, then content=1.
      contentsCalls.length = 0;
      nextContentsHandler = call =>
        call.parsed.searchParams.get('content') === '0'
          ? jsonRes({
              name: 'hello.txt',
              path: 'content/hello.txt',
              type: 'file',
              format: null,
              mimetype: 'text/plain',
              size: 11,
              content: null,
            })
          : jsonRes({
              name: 'hello.txt',
              path: 'content/hello.txt',
              type: 'file',
              format: 'text',
              mimetype: 'text/plain',
              size: 11,
              content: 'hello world',
            });
      const readTextRes = (await worker.request('colab.files.read', { id: runtimeId, path: 'content/hello.txt' })) as {
        ok: boolean;
        path: string;
        name: string;
        format: string;
        mimeType: string | null;
        size: number;
        content: string;
        isNotebook?: boolean;
      };
      checkResponse(readTextRes);
      assert.equal(readTextRes.ok, true);
      assert.equal(readTextRes.path, 'content/hello.txt');
      assert.equal(readTextRes.name, 'hello.txt');
      assert.equal(readTextRes.format, 'text');
      assert.equal(readTextRes.mimeType, 'text/plain');
      assert.equal(readTextRes.size, 11);
      assert.equal(readTextRes.content, 'hello world');
      assert.equal(readTextRes.isNotebook, false);
      assert.equal(contentsCalls.length, 2);
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/hello.txt');
      assert.equal(contentsCalls[0].parsed.searchParams.get('content'), '0');
      assert.equal(contentsCalls[1].parsed.pathname, '/api/contents/content/hello.txt');
      assert.equal(contentsCalls[1].parsed.searchParams.get('content'), '1');

      // JSON/notebook file is formatted with JSON.stringify(..., null, 2) and isNotebook: true.
      const notebookObj = { cells: [{ cell_type: 'code', source: ['print(1)'] }], nbformat: 4, metadata: {} };
      nextContentsHandler = () =>
        jsonRes({
          name: 'demo.ipynb',
          path: 'content/demo.ipynb',
          type: 'notebook',
          format: 'json',
          mimetype: null,
          size: 99,
          content: notebookObj,
        });
      const readNbRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'content/demo.ipynb',
        mode: 'text',
      })) as {
        ok: boolean;
        format: string;
        mimeType: string | null;
        size: number;
        content: string;
        isNotebook?: boolean;
      };
      checkResponse(readNbRes);
      assert.equal(readNbRes.ok, true);
      assert.equal(readNbRes.format, 'text');
      assert.equal(readNbRes.mimeType, null);
      assert.equal(readNbRes.isNotebook, true);
      assert.equal(readNbRes.content, JSON.stringify(notebookObj, null, 2));
      assert.equal(typeof readNbRes.size, 'number');

      // Binary format: 'base64' rejected with code 'binary'.
      nextContentsHandler = () =>
        jsonRes({ name: 'img.png', path: 'img.png', type: 'file', format: 'base64', size: 4, content: 'AQIDBA==' });
      const binFmtRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'img.png',
        mode: 'text',
      })) as { ok: boolean; code?: string };
      checkResponse(binFmtRes);
      assert.equal(binFmtRes.ok, false);
      assert.equal(binFmtRes.code, 'binary');

      // NUL byte in text content rejected with code 'binary'.
      nextContentsHandler = () =>
        jsonRes({ name: 'raw.dat', path: 'raw.dat', type: 'file', format: 'text', size: 5, content: 'ab\0cd' });
      const nulRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'raw.dat',
        mode: 'text',
      })) as { ok: boolean; code?: string };
      checkResponse(nulRes);
      assert.equal(nulRes.ok, false);
      assert.equal(nulRes.code, 'binary');

      // Text > 30 MiB rejected with code 'too_large' (short-circuits on content=0 meta, and checks content=1).
      contentsCalls.length = 0;
      nextContentsHandler = () =>
        jsonRes({ name: 'big.txt', path: 'big.txt', type: 'file', format: null, size: textMaxBytes + 1, content: null });
      const bigSizeRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'big.txt',
        mode: 'text',
      })) as { ok: boolean; code?: string };
      checkResponse(bigSizeRes);
      assert.equal(bigSizeRes.ok, false);
      assert.equal(bigSizeRes.code, 'too_large');
      assert.equal(contentsCalls.length, 1);

      contentsCalls.length = 0;
      nextContentsHandler = call =>
        call.parsed.searchParams.get('content') === '0'
          ? jsonRes({ name: 'big2.txt', path: 'big2.txt', type: 'file', format: null, content: null })
          : jsonRes({ name: 'big2.txt', path: 'big2.txt', type: 'file', format: 'text', content: 'x'.repeat(textMaxBytes + 1) });
      const bigBodyRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'big2.txt',
        mode: 'text',
      })) as { ok: boolean; code?: string };
      checkResponse(bigBodyRes);
      assert.equal(bigBodyRes.ok, false);
      assert.equal(bigBodyRes.code, 'too_large');
      assert.equal(contentsCalls.length, 2);

      // Directory rejected with code 'is_directory' without issuing content=1.
      contentsCalls.length = 0;
      nextContentsHandler = () =>
        jsonRes({ name: 'dir', path: 'dir', type: 'directory', format: 'json', content: [] });
      const readDirRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'dir',
        mode: 'text',
      })) as { ok: boolean; code?: string };
      checkResponse(readDirRes);
      assert.equal(readDirRes.ok, false);
      assert.equal(readDirRes.code, 'is_directory');
      assert.equal(contentsCalls.length, 1);

      // 404 mapped to code 'not_found'.
      nextContentsHandler = () => jsonRes({ message: 'No such file or directory' }, 404);
      const read404Res = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'missing.txt',
        mode: 'text',
      })) as { ok: boolean; code?: string };
      checkResponse(read404Res);
      assert.equal(read404Res.ok, false);
      assert.equal(read404Res.code, 'not_found');

      // 2b. colab.files.read (mode 'base64'): checks content=0 first, then type=file&format=base64&content=1.
      contentsCalls.length = 0;
      let b64Step = 0;
      nextContentsHandler = () => {
        b64Step += 1;
        if (b64Step === 1) {
          return jsonRes({
            name: 'bin.dat',
            path: 'content/bin.dat',
            type: 'file',
            format: null,
            mimetype: 'application/octet-stream',
            size: 4,
            content: null,
          });
        }
        return jsonRes({
          name: 'bin.dat',
          path: 'content/bin.dat',
          type: 'file',
          format: 'base64',
          mimetype: 'application/octet-stream',
          size: 4,
          content: 'AQIDBA==',
        });
      };
      const readB64Res = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'content/bin.dat',
        mode: 'base64',
      })) as {
        ok: boolean;
        path: string;
        name: string;
        format: string;
        mimeType: string | null;
        size: number;
        content: string;
      };
      checkResponse(readB64Res);
      assert.equal(readB64Res.ok, true);
      assert.equal(readB64Res.path, 'content/bin.dat');
      assert.equal(readB64Res.name, 'bin.dat');
      assert.equal(readB64Res.format, 'base64');
      assert.equal(readB64Res.mimeType, 'application/octet-stream');
      assert.equal(readB64Res.size, 4);
      assert.equal(readB64Res.content, 'AQIDBA==');
      assert.equal(contentsCalls.length, 2);
      assert.equal(contentsCalls[0].method, 'GET');
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/bin.dat');
      assert.deepEqual(Array.from(contentsCalls[0].parsed.searchParams.keys()).sort(), ['authuser', 'content']);
      assert.equal(contentsCalls[0].parsed.searchParams.get('content'), '0');
      assert.equal(contentsCalls[1].method, 'GET');
      assert.equal(contentsCalls[1].parsed.pathname, '/api/contents/content/bin.dat');
      assert.deepEqual(Array.from(contentsCalls[1].parsed.searchParams.keys()).sort(), [
        'authuser',
        'content',
        'format',
        'type',
      ]);
      assert.equal(contentsCalls[1].parsed.searchParams.get('type'), 'file');
      assert.equal(contentsCalls[1].parsed.searchParams.get('format'), 'base64');
      assert.equal(contentsCalls[1].parsed.searchParams.get('content'), '1');

      // base64 mode rejects > 30 MiB without issuing second GET.
      contentsCalls.length = 0;
      nextContentsHandler = () =>
        jsonRes({ name: 'huge.bin', path: 'huge.bin', type: 'file', size: binaryMaxBytes + 1, content: null });
      const b64HugeRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'huge.bin',
        mode: 'base64',
      })) as { ok: boolean; code?: string };
      checkResponse(b64HugeRes);
      assert.equal(b64HugeRes.ok, false);
      assert.equal(b64HugeRes.code, 'too_large');
      assert.equal(contentsCalls.length, 1);

      // base64 mode rejects directory without issuing second GET.
      contentsCalls.length = 0;
      nextContentsHandler = () =>
        jsonRes({ name: 'folder', path: 'folder', type: 'directory', content: null });
      const b64DirRes = (await worker.request('colab.files.read', {
        id: runtimeId,
        path: 'folder',
        mode: 'base64',
      })) as { ok: boolean; code?: string };
      checkResponse(b64DirRes);
      assert.equal(b64DirRes.ok, false);
      assert.equal(b64DirRes.code, 'is_directory');
      assert.equal(contentsCalls.length, 1);

      // Empty path rejected for read with code 'invalid_path'.
      contentsCalls.length = 0;
      const readEmptyRes = (await worker.request('colab.files.read', { id: runtimeId, path: '' })) as {
        ok: boolean;
        code?: string;
      };
      checkResponse(readEmptyRes);
      assert.equal(readEmptyRes.ok, false);
      assert.equal(readEmptyRes.code, 'invalid_path');
      assert.equal(contentsCalls.length, 0);

      // 3. colab.files.write: text, valid .ipynb, base64, size/format rejections, empty root rejection.
      contentsCalls.length = 0;
      nextContentsHandler = () => jsonRes({ name: 'note.txt', path: 'content/note.txt', type: 'file' }, 201);
      const writeTextRes = (await worker.request('colab.files.write', {
        id: runtimeId,
        path: 'content/note.txt',
        format: 'text',
        content: 'hello save',
      })) as { ok: boolean; path?: string };
      checkResponse(writeTextRes);
      assert.equal(writeTextRes.ok, true);
      assert.equal(writeTextRes.path, 'content/note.txt');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].method, 'PUT');
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/note.txt');
      assert.deepEqual(contentsCalls[0].bodyJson, {
        name: 'note.txt',
        path: 'content/note.txt',
        type: 'file',
        format: 'text',
        content: 'hello save',
      });

      contentsCalls.length = 0;
      const nbToWrite = { cells: [], nbformat: 4 };
      nextContentsHandler = () => jsonRes({ name: 'nb.ipynb', path: 'content/nb.ipynb', type: 'notebook' }, 200);
      const writeNbRes = (await worker.request('colab.files.write', {
        id: runtimeId,
        path: 'content/nb.ipynb',
        format: 'text',
        content: JSON.stringify(nbToWrite),
      })) as { ok: boolean; path?: string };
      checkResponse(writeNbRes);
      assert.equal(writeNbRes.ok, true);
      assert.equal(writeNbRes.path, 'content/nb.ipynb');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].method, 'PUT');
      assert.deepEqual(contentsCalls[0].bodyJson, {
        name: 'nb.ipynb',
        path: 'content/nb.ipynb',
        type: 'notebook',
        format: 'json',
        content: nbToWrite,
      });

      // Text > 30 MiB (ASCII and multi-byte UTF-8) rejected before PUT.
      contentsCalls.length = 0;
      for (const oversizedText of ['a'.repeat(textMaxBytes + 1), '中'.repeat(11_000_000)]) {
        const res = (await worker.request('colab.files.write', {
          id: runtimeId,
          path: 'content/big.txt',
          format: 'text',
          content: oversizedText,
        })) as { ok: boolean; error?: string };
        checkResponse(res);
        assert.equal(res.ok, false);
        assert.ok(typeof res.error === 'string' && res.error.length > 0);
      }
      assert.equal(contentsCalls.length, 0);

      // Valid base64 upload.
      contentsCalls.length = 0;
      nextContentsHandler = () => jsonRes({ name: 'up.bin', path: 'content/up.bin', type: 'file' }, 201);
      const writeB64Res = (await worker.request('colab.files.write', {
        id: runtimeId,
        path: 'content/up.bin',
        format: 'base64',
        content: 'AQIDBA==',
      })) as { ok: boolean; path?: string };
      checkResponse(writeB64Res);
      assert.equal(writeB64Res.ok, true);
      assert.equal(writeB64Res.path, 'content/up.bin');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].method, 'PUT');
      assert.deepEqual(contentsCalls[0].bodyJson, {
        name: 'up.bin',
        path: 'content/up.bin',
        type: 'file',
        format: 'base64',
        content: 'AQIDBA==',
      });

      // Invalid base64 & > 30 MiB base64 rejected before PUT.
      contentsCalls.length = 0;
      const oversizedBase64 = 'A'.repeat(41_943_044); // 31,457,283 raw bytes (> 30 MiB)
      for (const badB64 of ['not!valid@base64', 'abc', oversizedBase64]) {
        const res = (await worker.request('colab.files.write', {
          id: runtimeId,
          path: 'content/bad.bin',
          format: 'base64',
          content: badB64,
        })) as { ok: boolean; error?: string };
        checkResponse(res);
        assert.equal(res.ok, false);
        assert.ok(typeof res.error === 'string' && res.error.length > 0);
      }
      // Empty root path rejected for write.
      for (const emptyPath of ['', '/']) {
        const res = (await worker.request('colab.files.write', {
          id: runtimeId,
          path: emptyPath,
          format: 'text',
          content: 'x',
        })) as { ok: boolean };
        checkResponse(res);
        assert.equal(res.ok, false);
      }
      assert.equal(contentsCalls.length, 0);

      // 4. colab.files.mkdir: PUT { type: 'directory' }; rejects empty root "".
      contentsCalls.length = 0;
      nextContentsHandler = () => jsonRes({ name: 'new dir', path: 'content/new dir', type: 'directory' }, 201);
      const mkdirRes = (await worker.request('colab.files.mkdir', {
        id: runtimeId,
        path: 'content/new dir',
      })) as { ok: boolean; path?: string };
      checkResponse(mkdirRes);
      assert.equal(mkdirRes.ok, true);
      assert.equal(mkdirRes.path, 'content/new dir');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].method, 'PUT');
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/new%20dir');
      assert.deepEqual(contentsCalls[0].bodyJson, { type: 'directory' });

      contentsCalls.length = 0;
      for (const emptyPath of ['', '/']) {
        const res = (await worker.request('colab.files.mkdir', { id: runtimeId, path: emptyPath })) as { ok: boolean };
        checkResponse(res);
        assert.equal(res.ok, false);
      }
      assert.equal(contentsCalls.length, 0);

      // 5. colab.files.rename: PATCH { path: newPath }; rejects empty root "" on either side.
      contentsCalls.length = 0;
      nextContentsHandler = () => jsonRes({ name: 'new name.txt', path: 'content/new name.txt', type: 'file' }, 200);
      const renameRes = (await worker.request('colab.files.rename', {
        id: runtimeId,
        path: 'content/old name.txt',
        newPath: 'content/new name.txt',
      })) as { ok: boolean; path?: string };
      checkResponse(renameRes);
      assert.equal(renameRes.ok, true);
      assert.equal(renameRes.path, 'content/new name.txt');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].method, 'PATCH');
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/old%20name.txt');
      assert.deepEqual(contentsCalls[0].bodyJson, { path: 'content/new name.txt' });

      contentsCalls.length = 0;
      for (const pair of [
        { path: '', newPath: 'content/a.txt' },
        { path: 'content/a.txt', newPath: '' },
        { path: '/', newPath: 'content/a.txt' },
        { path: 'content/a.txt', newPath: '/' },
      ]) {
        const res = (await worker.request('colab.files.rename', { id: runtimeId, ...pair })) as { ok: boolean };
        checkResponse(res);
        assert.equal(res.ok, false);
      }
      assert.equal(contentsCalls.length, 0);

      // 6. colab.files.delete: DELETE accepts 204 empty body; rejects empty root "".
      contentsCalls.length = 0;
      nextContentsHandler = () => new Response(null, { status: 204 });
      const delRes = (await worker.request('colab.files.delete', {
        id: runtimeId,
        path: 'content/del me.txt',
      })) as { ok: boolean; path?: string };
      checkResponse(delRes);
      assert.equal(delRes.ok, true);
      assert.equal(delRes.path, 'content/del me.txt');
      assert.equal(contentsCalls.length, 1);
      assert.equal(contentsCalls[0].method, 'DELETE');
      assert.equal(contentsCalls[0].parsed.pathname, '/api/contents/content/del%20me.txt');

      contentsCalls.length = 0;
      for (const emptyPath of ['', '/']) {
        const res = (await worker.request('colab.files.delete', { id: runtimeId, path: emptyPath })) as { ok: boolean };
        checkResponse(res);
        assert.equal(res.ok, false);
      }
      assert.equal(contentsCalls.length, 0);
    } finally {
      await worker.deactivate();
    }
  });

  test('create-only file and directory writes serialize the same destination without blocking a different file', async () => {
    const id = 'm-files';
    const names = new Set<string>();
    const methods: string[] = [];
    let finish!: () => void;
    const worker = await mountWorker({
      default: createWorkerRuntime({
        fetchFn: async (input, init) => {
          const path = new URL(String(input)).pathname;
          if (path.endsWith('/assignments')) return xssiJson({ assignments: [{
            endpoint: id, accelerator: 'NONE',
            runtimeProxyInfo: { url: 'https://test.colab.dev', token: 'mock', tokenExpiresInSeconds: 3600 },
          }] });
          const name = path.split('/').pop()!;
          methods.push(init?.method + ' ' + name);
          if (init?.method === 'GET') {
            return names.has(name) ? Response.json({ type: 'file' }) : new Response(null, { status: 404 });
          }
          if (name === 'same.py' && !names.has(name)) await new Promise<void>(resolve => { finish = resolve; });
          names.add(name);
          return Response.json({});
        },
      }), deactivate,
    }, { host: makeSignedInHost() });
    try {
      const draft = { id, path: 'same.py', content: 'first', createOnly: true };
      const first = worker.request('colab.files.write', draft);
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(typeof finish, 'function');
      const second = worker.request('colab.files.write', { ...draft, content: 'second' });
      const directory = worker.request('colab.files.mkdir', { id, path: 'same.py', createOnly: true });
      await worker.request('colab.files.write', { ...draft, path: 'other.py' });
      assert.deepEqual(methods, ['GET same.py', 'PUT same.py', 'GET other.py', 'PUT other.py']);
      finish();
      const results = await Promise.all([first, second, directory]) as Array<{ ok: boolean; code?: string }>;
      assert.deepEqual(results.map(result => result.ok || result.code), [true, 'already_exists', 'already_exists']);
      assert.equal(methods.filter(value => value === 'PUT same.py').length, 1);
      await worker.request('colab.files.write', { ...draft, createOnly: false });
      assert.equal(methods.filter(value => value === 'PUT same.py').length, 2);
    } finally { finish?.(); await worker.deactivate(); }
  });

  test('colab.files rejects path traversal, injection, and invalid runtime IDs without calling proxy', async () => {
    const now = 1_700_003_100_000;
    const runtimeId = 'm-files-sec';
    const proxyBase = `https://8080-${runtimeId}.prod.colab.dev`;
    const proxyToken = 'proxy-sec-secret-tok';
    const accessToken = 'ya29.sec-access-secret';
    let proxyHits = 0;

    const host = makeSignedInHost({ accessToken, expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('/tun/m/assignments')) {
              return xssiJson({
                assignments: [
                  {
                    endpoint: runtimeId,
                    accelerator: 'NONE',
                    variant: 0,
                    machineShape: 0,
                    runtimeProxyInfo: { url: proxyBase, token: proxyToken, tokenExpiresInSeconds: 3600 },
                  },
                ],
              });
            }
            if (url.includes('/api/contents')) {
              proxyHits += 1;
            }
            return new Response('', { status: 500 });
          },
        }),
      },
      { host }
    );

    try {
      const badPaths = ['../etc/passwd', 'content/../secret', 'a\\b', 'a\0b', '.'];
      for (const bad of badPaths) {
        const cases: Array<{ method: string; payload: Record<string, string>; requireCode: boolean }> = [
          { method: 'colab.files.list', payload: { id: runtimeId, path: bad }, requireCode: false },
          { method: 'colab.files.read', payload: { id: runtimeId, path: bad, mode: 'text' }, requireCode: true },
          { method: 'colab.files.write', payload: { id: runtimeId, path: bad, format: 'text', content: 'x' }, requireCode: false },
          { method: 'colab.files.mkdir', payload: { id: runtimeId, path: bad }, requireCode: false },
          { method: 'colab.files.rename', payload: { id: runtimeId, path: bad, newPath: 'ok.txt' }, requireCode: false },
          { method: 'colab.files.rename', payload: { id: runtimeId, path: 'ok.txt', newPath: bad }, requireCode: false },
          { method: 'colab.files.delete', payload: { id: runtimeId, path: bad }, requireCode: false },
        ];
        for (const c of cases) {
          const res = (await worker.request(c.method, c.payload)) as { ok: boolean; code?: string; error?: string };
          assertNoUndefinedValues(res);
          assert.equal(res.ok, false, `Expected ${c.method} to reject ${JSON.stringify(bad)}`);
          if (c.requireCode || res.code !== undefined) {
            assert.equal(res.code, 'invalid_path', `Expected invalid_path for ${c.method} ${JSON.stringify(bad)}`);
          }
          const serialized = JSON.stringify(res);
          assert.equal(serialized.includes(proxyToken), false);
          assert.equal(serialized.includes(accessToken), false);
        }
      }

      const badIdRes = (await worker.request('colab.files.read', { id: '../evil', path: 'ok.txt' })) as {
        ok: boolean;
        code?: string;
      };
      assertNoUndefinedValues(badIdRes);
      assert.equal(badIdRes.ok, false);
      assert.equal(badIdRes.code, 'invalid_path');
      assert.equal(proxyHits, 0);
    } finally {
      await worker.deactivate();
    }

    // Signed-out worker returns ok: false without calling fetch.
    let signedOutFetches = 0;
    const signedOutWorker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async () => {
            signedOutFetches += 1;
            return new Response('', { status: 200 });
          },
        }),
      },
      { host: mockHost({}) }
    );
    try {
      const res = (await signedOutWorker.request('colab.files.read', { id: runtimeId, path: 'a.txt' })) as {
        ok: boolean;
        code?: string;
      };
      assertNoUndefinedValues(res);
      assert.equal(res.ok, false);
      assert.equal(res.code, 'not_signed_in');
      assert.equal(signedOutFetches, 0);
    } finally {
      await signedOutWorker.deactivate();
    }
  });

  test('colab.files retries once on 401/403 after refreshing proxy credentials and never leaks tokens', async () => {
    const now = 1_700_003_200_000;
    const runtimeId = 'm-files-auth';
    const proxyBase = `https://8080-${runtimeId}.prod.colab.dev`;
    const accessToken = 'ya29.retry-access-secret';
    const refreshToken = '1//retry-refresh-secret';
    const tokensByAttempt = [
      'proxy-tok-secret-v1',
      'proxy-tok-secret-v2',
      'proxy-tok-secret-v3',
      'proxy-tok-secret-v4',
    ];
    const allSecrets = [accessToken, refreshToken, ...tokensByAttempt];
    let assignmentCalls = 0;
    const seenProxyTokens: Array<string | null> = [];
    let mode: 'retry-401' | 'retry-403' | 'always-401' | 'throw-secret' | 'http-500-secret' = 'retry-401';

    const assertClean = (res: unknown): void => {
      assertNoUndefinedValues(res);
      const serialized = JSON.stringify(res);
      for (const secret of allSecrets) {
        assert.equal(serialized.includes(secret), false, 'Secret token leaked into RPC response');
      }
    };

    const host = makeSignedInHost({ accessToken, refreshToken, expiresAt: now + 86_400_000 });
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          nowFn: () => now,
          fetchFn: async (input, init) => {
            const url = String(input);
            if (url.includes('/tun/m/assignments')) {
              const tok = tokensByAttempt[Math.min(assignmentCalls, tokensByAttempt.length - 1)];
              assignmentCalls += 1;
              return xssiJson({
                assignments: [
                  {
                    endpoint: runtimeId,
                    accelerator: 'T4',
                    variant: 1,
                    machineShape: 0,
                    runtimeProxyInfo: { url: proxyBase, token: tok, tokenExpiresInSeconds: 3600 },
                  },
                ],
              });
            }
            if (url.startsWith(`${proxyBase}/api/contents/`)) {
              const hdrToken = new Headers(init?.headers).get('X-Colab-Runtime-Proxy-Token');
              seenProxyTokens.push(hdrToken);
              assert.equal(url.includes(hdrToken ?? '__none__'), false);
              if (mode === 'retry-401' && hdrToken === tokensByAttempt[0]) {
                return new Response(`expired X-Colab-Runtime-Proxy-Token: ${hdrToken}`, { status: 401 });
              }
              if (mode === 'retry-403' && hdrToken === tokensByAttempt[1]) {
                return new Response(`forbidden token=${hdrToken}`, { status: 403 });
              }
              if (mode === 'always-401') {
                return new Response(`unauthorized ${hdrToken} Bearer ${accessToken}`, { status: 401 });
              }
              if (mode === 'throw-secret') {
                throw new Error(`network failure for ${hdrToken} Bearer ${accessToken}`);
              }
              if (mode === 'http-500-secret') {
                return new Response(`internal error ${hdrToken} Bearer ${accessToken}`, { status: 500 });
              }
              return new Response(
                JSON.stringify({ name: '', path: '', type: 'directory', format: 'json', content: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } }
              );
            }
            return new Response('', { status: 404 });
          },
        }),
      },
      { host }
    );

    try {
      // 401 triggers refresh via /tun/m/assignments and retries with v2 token.
      mode = 'retry-401';
      const res401 = (await worker.request('colab.files.list', { id: runtimeId, path: '' })) as {
        ok: boolean;
        items?: unknown[];
      };
      assertClean(res401);
      assert.equal(res401.ok, true);
      assert.equal(assignmentCalls, 2);
      assert.deepEqual(seenProxyTokens, [tokensByAttempt[0], tokensByAttempt[1]]);

      // 403 triggers refresh and retries with v3 token.
      mode = 'retry-403';
      seenProxyTokens.length = 0;
      const res403 = (await worker.request('colab.files.list', { id: runtimeId, path: '' })) as { ok: boolean };
      assertClean(res403);
      assert.equal(res403.ok, true);
      assert.equal(assignmentCalls, 3);
      assert.deepEqual(seenProxyTokens, [tokensByAttempt[1], tokensByAttempt[2]]);

      // Persistent 401 retries only once and never leaks tokens.
      mode = 'always-401';
      seenProxyTokens.length = 0;
      const callsBefore = assignmentCalls;
      const resAlways = (await worker.request('colab.files.list', { id: runtimeId, path: '' })) as {
        ok: boolean;
        error?: string;
      };
      assertClean(resAlways);
      assert.equal(resAlways.ok, false);
      assert.ok(typeof resAlways.error === 'string' && resAlways.error.length > 0);
      assert.equal(assignmentCalls, callsBefore + 1);
      assert.equal(seenProxyTokens.length, 2);

      // Thrown network error and HTTP 500 body never leak proxy or access tokens.
      for (const errMode of ['throw-secret', 'http-500-secret'] as const) {
        mode = errMode;
        const errRes = (await worker.request('colab.files.list', { id: runtimeId, path: '' })) as {
          ok: boolean;
          error?: string;
        };
        assertClean(errRes);
        assert.equal(errRes.ok, false);
        assert.ok(typeof errRes.error === 'string' && errRes.error.length > 0);
      }
    } finally {
      await worker.deactivate();
    }
  });

  test('colab.files.read streams progress events, handles gzip/overflow/no-getReader, and supports cancel & ctx.signal', async () => {
    const now = 1_700_003_300_000;
    const runtimeId = 'm-files-prog';
    const proxyBase = `https://8080-${runtimeId}.prod.colab.dev`;
    const proxyToken = 'proxy-prog-secret-tok';
    const accessToken = 'ya29.prog-access-secret';

    // 1. Direct readColabFile: Content-Length progress, gzip fallback + total:null overflow, wire-overflow, no-getReader, pre-aborted.
    const makeMeta = (size: number | null) =>
      new Response(JSON.stringify({ name: 'f.txt', path: 'f.txt', type: 'file', size, content: null }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });

    // 1a. Trusted Content-Length (identity/absent) reports exact total.
    const clBody = Buffer.from(JSON.stringify({ name: 'f.txt', path: 'f.txt', type: 'file', format: 'text', size: 5, content: 'hello' }));
    const clEvents: Array<{ loaded: number; total: number | null }> = [];
    const clRes = await readColabFile({
      proxyUrl: proxyBase,
      proxyToken,
      path: 'f.txt',
      mode: 'text',
      onProgress: p => clEvents.push(p),
      fetchFn: async input => {
        const u = new URL(String(input));
        if (u.searchParams.get('content') === '0') return makeMeta(5);
        return new Response(clBody, {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Content-Length': String(clBody.byteLength) },
        });
      },
    });
    assert.equal(clRes.ok, true);
    assert.deepEqual(clEvents[0], { loaded: 0, total: clBody.byteLength });
    assert.deepEqual(clEvents[clEvents.length - 1], { loaded: clBody.byteLength, total: clBody.byteLength });

    // 1b. gzip ignores Content-Length, falls back to metaSize estimate, and flips total to null once loaded > estimate.
    const gzBody = Buffer.from(JSON.stringify({ name: 'f.txt', path: 'f.txt', type: 'file', format: 'text', size: 10, content: '0123456789' }));
    const gzEvents: Array<{ loaded: number; total: number | null }> = [];
    const gzRes = await readColabFile({
      proxyUrl: proxyBase,
      proxyToken,
      path: 'f.txt',
      mode: 'text',
      onProgress: p => gzEvents.push(p),
      fetchFn: async input => {
        const u = new URL(String(input));
        if (u.searchParams.get('content') === '0') return makeMeta(10);
        return new Response(gzBody, {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip', 'Content-Length': '999999' },
        });
      },
    });
    assert.equal(gzRes.ok, true);
    assert.deepEqual(gzEvents[0], { loaded: 0, total: 10 });
    assert.deepEqual(gzEvents[gzEvents.length - 1], { loaded: gzBody.byteLength, total: null });

    // 1c. Wire overflow (> 2 * FILE_BINARY_MAX_BYTES = 60 MiB) cancels reader and returns too_large.
    const oneMiB = new Uint8Array(1024 * 1024);
    let wireReads = 0;
    let wireCancelled = false;
    const wireRes = await readColabFile({
      proxyUrl: proxyBase,
      proxyToken,
      path: 'bomb.txt',
      mode: 'text',
      fetchFn: async input => {
        const u = new URL(String(input));
        if (u.searchParams.get('content') === '0') return makeMeta(null);
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          body: {
            getReader: () => ({
              read: async () => {
                wireReads += 1;
                return { done: false, value: oneMiB };
              },
              cancel: async () => {
                wireCancelled = true;
              },
              releaseLock: () => {},
            }),
          },
        } as unknown as Response;
      },
    });
    assert.equal(wireRes.ok, false);
    if (!wireRes.ok) assert.equal(wireRes.code, 'too_large');
    assert.equal(wireCancelled, true);
    assert.equal(wireReads, 61);

    // 1d. Fallback when response.body has no getReader.
    const noReaderRes = await readColabFile({
      proxyUrl: proxyBase,
      proxyToken,
      path: 'f.txt',
      mode: 'text',
      fetchFn: async input => {
        const u = new URL(String(input));
        if (u.searchParams.get('content') === '0') return makeMeta(2);
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          body: null,
          text: async () => JSON.stringify({ name: 'f.txt', path: 'f.txt', type: 'file', format: 'text', size: 2, content: 'ok' }),
        } as unknown as Response;
      },
    });
    assert.equal(noReaderRes.ok, true);
    if (noReaderRes.ok) assert.equal(noReaderRes.content, 'ok');

    // 1e. Pre-aborted signal issues zero fetches.
    let preAbortFetches = 0;
    const preAc = new AbortController();
    preAc.abort();
    const preRes = await readColabFile({
      proxyUrl: proxyBase,
      proxyToken,
      path: 'f.txt',
      signal: preAc.signal,
      fetchFn: async () => {
        preAbortFetches += 1;
        return makeMeta(1);
      },
    });
    assert.deepEqual(preRes, { ok: false, code: 'cancelled', error: 'File read cancelled' });
    assert.equal(preAbortFetches, 0);

    // 2. Worker RPC: colab.files.progress events (no undefined, only when requestId set), cancel idempotency,
    //    duplicate requestId replacement, and ctx.signal abort.
    type PendingStream = {
      started: Promise<void>;
      cancelled: () => boolean;
      finish: (payload: unknown) => void;
    };
    const makeControlledResponse = (): { response: Response; stream: PendingStream } => {
      let resolveStarted!: () => void;
      const started = new Promise<void>(r => { resolveStarted = r; });
      let resolveFinish!: (payload: unknown) => void;
      const finishPromise = new Promise<unknown>(r => { resolveFinish = r; });
      let resolveCancel!: () => void;
      const cancelPromise = new Promise<void>(r => { resolveCancel = r; });
      let isCancelled = false;
      let sent = false;
      const response = {
        ok: true,
        status: 200,
        headers: new Headers({ 'Content-Type': 'application/json' }),
        body: {
          getReader: () => ({
            read: async () => {
              resolveStarted();
              if (isCancelled || sent) return { done: true, value: undefined };
              const payload = await Promise.race([
                finishPromise.then(p => ({ kind: 'data' as const, p })),
                cancelPromise.then(() => ({ kind: 'cancel' as const })),
              ]);
              if (payload.kind === 'cancel' || isCancelled) return { done: true, value: undefined };
              sent = true;
              return { done: false, value: new Uint8Array(Buffer.from(JSON.stringify(payload.p))) };
            },
            cancel: async () => {
              isCancelled = true;
              resolveCancel();
            },
            releaseLock: () => {},
          }),
        },
      } as unknown as Response;
      return { response, stream: { started, cancelled: () => isCancelled, finish: resolveFinish } };
    };

    let nextDataResponse!: () => Response;
    const caller: { signal?: AbortSignal } = {};
    const host = makeSignedInHost({ accessToken, expiresAt: now + 86_400_000 });
    const runtime = createWorkerRuntime({
      nowFn: () => now,
      fetchFn: async input => {
        const url = String(input);
        if (url.includes('/tun/m/assignments')) {
          return xssiJson({
            assignments: [
              {
                endpoint: runtimeId,
                accelerator: 'NONE',
                variant: 0,
                machineShape: 0,
                runtimeProxyInfo: { url: proxyBase, token: proxyToken, tokenExpiresInSeconds: 3600 },
              },
            ],
          });
        }
        const parsed = new URL(url);
        if (parsed.pathname.startsWith('/api/contents/')) {
          if (parsed.searchParams.get('content') === '0') {
            return makeMeta(4);
          }
          return nextDataResponse();
        }
        return new Response('', { status: 404 });
      },
    });
    const worker = await mountWorker({ default: withSignal(runtime, 'colab.files.read', caller), deactivate }, { host });

    try {
      // 2a. Emits colab.files.progress when requestId is set; none when omitted.
      const bodyObj = { name: 'a.txt', path: 'a.txt', type: 'file', format: 'text', size: 4, content: 'abcd' };
      const bodyBuf = Buffer.from(JSON.stringify(bodyObj));
      nextDataResponse = () =>
        new Response(bodyBuf, {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Content-Length': String(bodyBuf.byteLength) },
        });
      const rWithId = await worker.request('colab.files.read', { id: runtimeId, path: 'a.txt', mode: 'text', requestId: 'req-1' });
      assertNoUndefinedValues(rWithId);
      const prog1 = worker.posts.filter(p => p.event === 'colab.files.progress');
      assert.ok(prog1.length >= 2);
      for (const p of prog1) {
        assertNoUndefinedValues(p.payload);
        assert.equal(JSON.stringify(p.payload).includes(proxyToken), false);
      }
      assert.deepEqual(prog1[0].payload, { requestId: 'req-1', id: runtimeId, path: 'a.txt', loaded: 0, total: bodyBuf.byteLength });
      assert.deepEqual(prog1[prog1.length - 1].payload, {
        requestId: 'req-1',
        id: runtimeId,
        path: 'a.txt',
        loaded: bodyBuf.byteLength,
        total: bodyBuf.byteLength,
      });

      const countBeforeNoId = worker.posts.filter(p => p.event === 'colab.files.progress').length;
      await worker.request('colab.files.read', { id: runtimeId, path: 'a.txt', mode: 'text' });
      assert.equal(worker.posts.filter(p => p.event === 'colab.files.progress').length, countBeforeNoId);

      // 2b. colab.files.cancel aborts active read and is idempotent.
      const cUnknown = await worker.request('colab.files.cancel', { requestId: 'missing' });
      assert.deepEqual(cUnknown, { ok: true, cancelled: false });
      const cEmpty = await worker.request('colab.files.cancel', { requestId: '' });
      assert.deepEqual(cEmpty, { ok: true, cancelled: false });

      const controlled1 = makeControlledResponse();
      nextDataResponse = () => controlled1.response;
      const inflight1 = worker.request('colab.files.read', { id: runtimeId, path: 'slow.txt', requestId: 'req-cancel' });
      await controlled1.stream.started;
      const cOk = await worker.request('colab.files.cancel', { requestId: 'req-cancel' });
      assert.deepEqual(cOk, { ok: true, cancelled: true });
      const cAgain = await worker.request('colab.files.cancel', { requestId: 'req-cancel' });
      assert.deepEqual(cAgain, { ok: true, cancelled: false });
      const inflight1Res = await inflight1;
      assertNoUndefinedValues(inflight1Res);
      assert.deepEqual(inflight1Res, { ok: false, code: 'cancelled', error: 'File read cancelled' });
      assert.equal(controlled1.stream.cancelled(), true);

      // 2c. Duplicate active requestId aborts & replaces prior read without clobbering the replacement's entry.
      const dupA = makeControlledResponse();
      const dupB = makeControlledResponse();
      let dupTurn = 0;
      nextDataResponse = () => {
        dupTurn += 1;
        return dupTurn === 1 ? dupA.response : dupB.response;
      };
      const reqA = worker.request('colab.files.read', { id: runtimeId, path: 'a.txt', requestId: 'req-dup' });
      await dupA.stream.started;
      const reqB = worker.request('colab.files.read', { id: runtimeId, path: 'a.txt', requestId: 'req-dup' });
      await dupB.stream.started;
      assert.deepEqual(await reqA, { ok: false, code: 'cancelled', error: 'File read cancelled' });
      assert.equal(dupA.stream.cancelled(), true);
      dupB.stream.finish(bodyObj);
      const resB = (await reqB) as { ok: boolean; content?: string };
      assertNoUndefinedValues(resB);
      assert.equal(resB.ok, true);
      assert.equal(resB.content, 'abcd');
      assert.deepEqual(await worker.request('colab.files.cancel', { requestId: 'req-dup' }), { ok: true, cancelled: false });

      // 2d. ctx.signal abort cancels read handler cleanly (mid-flight and pre-aborted).
      caller.signal = AbortSignal.abort();
      assert.deepEqual(
        await worker.request('colab.files.read', { id: runtimeId, path: 'a.txt' }),
        { ok: false, code: 'cancelled', error: 'File read cancelled' }
      );
      const ctxStream = makeControlledResponse();
      nextDataResponse = () => ctxStream.response;
      const ctxAc = new AbortController();
      caller.signal = ctxAc.signal;
      const ctxReq = worker.request('colab.files.read', { id: runtimeId, path: 'a.txt', requestId: 'req-ctx' });
      await ctxStream.stream.started;
      ctxAc.abort();
      assert.deepEqual(await ctxReq, { ok: false, code: 'cancelled', error: 'File read cancelled' });
      assert.equal(ctxStream.stream.cancelled(), true);
    } finally {
      await worker.deactivate();
    }
  });
});

import { assert, describe, mockHost, mountWorker, test } from 'orca/testing';
import {
  BUILTIN_OAUTH_CONFIG,
  DRIVE_FILE_SCOPE,
  buildGoogleAuthUrl,
  fetchColabAccountInfo,
  generatePkcePair,
  getRequestedScopes,
  probeColabConnectivity,
  refreshOAuthToken,
  startLoopbackAuthServer,
  stripXssiPrefix,
} from './colab-oauth.ts';
import {
  HIGH_MEM_MACHINES,
  buildColabUrl,
  computeKernelCounts,
  isTrustedProxyUrl,
  isValidEndpoint,
  listAssignments,
  listKernels,
  restartRuntimeKernels,
  unassignRuntime,
  verifyOrReleaseAssignment,
  type ListedAssignment,
} from './colab-runtime.ts';
import { createWorkerRuntime } from './worker.ts';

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
  storage?: Record<string, unknown>;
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
  const storage: Record<string, unknown> = { ...(options.storage ?? {}) };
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
    storage: storage as Record<string, never>,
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
    assert.match(errResult.error ?? '', /ETIMEDOUT/);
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

    const failed = await fetchColabAccountInfo({
      accessToken: 'tok-2',
      fetchFn: async () => new Response('unauthorized', { status: 401 }),
    });
    assert.equal(failed.cuBalance, null);
    assert.equal(failed.eligibleModels, null);
    assert.equal(failed.consumptionRateHourly, null);
    assert.equal(failed.assignmentsCount, null);
    assert.match(failed.error ?? '', /401/);
  });
});

describe('colab-runtime helpers', () => {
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

  test('verifyOrReleaseAssignment covers match, mismatch, single-shape, list fallback retry, unverifiable, 404 release retry, and allowSpecMismatch', async () => {
    assert.deepEqual(Array.from(HIGH_MEM_MACHINES).sort(), ['A100', 'NONE', 'T4']);

    // 1. Direct match skips listAssignments and releaseRuntime.
    let listCalls = 0;
    let releaseCalls = 0;
    const matchRes = await verifyOrReleaseAssignment({
      requested: { accelerator: 'T4', variant: 'GPU', highRam: true },
      assigned: { endpoint: 'm-1', accelerator: 'T4', variant: 1, machineShape: 1 },
      allowSpecMismatch: false,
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
        allowSpecMismatch: false,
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
      allowSpecMismatch: false,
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
      allowSpecMismatch: false,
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
      allowSpecMismatch: false,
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
      allowSpecMismatch: false,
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

    // 7. allowSpecMismatch: true never releases even on mismatch.
    let allowedRel = 0;
    const allowedRes = await verifyOrReleaseAssignment({
      requested: { accelerator: 'A100' },
      assigned: { endpoint: 'm-6', accelerator: 'NONE' },
      allowSpecMismatch: true,
      listAssignments: async () => [],
      releaseRuntime: async () => {
        allowedRel += 1;
        return { ok: true };
      },
      delayMs: 0,
    });
    assert.equal(allowedRel, 0);
    assert.equal(allowedRes.released, false);
    assert.equal(allowedRes.matched, false);
  });
});

describe('colab worker handlers', () => {
  test('connectivity check and settings persistence; legacy guardrail keys are ignored and never written back', async () => {
    const host = mockHost({
      storage: {
        'colab.settings': {
          allowedGpus: ['A100'],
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
      assert.equal(initialBoot.settings.allowSpecMismatch, false);
      assert.equal('allowedGpus' in initialBoot.settings, false);
      assert.equal('cuCap' in initialBoot.settings, false);
      assert.equal('idleMinutes' in initialBoot.settings, false);
      assertNoUndefinedValues(initialBoot);

      const saved = (await worker.request('colab.settings.save', {
        authMode: 'custom',
        customClientId: 'my-client.apps.googleusercontent.com',
        customClientSecret: 'my-secret',
        allowedGpus: ['NONE', 'T4'],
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
      assert.equal(stored.allowSpecMismatch, true);
      assert.equal(stored.hw, 'L4');
      assertNoUndefinedValues(stored);

      // Non-boolean allowSpecMismatch keeps the previous value.
      const keep = (await worker.request('colab.settings.save', { allowSpecMismatch: 'yes' })) as {
        settings: { allowSpecMismatch: boolean };
      };
      assert.equal(keep.settings.allowSpecMismatch, true);

      const boot = (await worker.request('colab.bootstrap')) as {
        signedIn: boolean;
        settings: {
          authMode: string;
          customClientId: string;
          hasCustomSecret: boolean;
          allowSpecMismatch: boolean;
        };
      };
      assert.equal(boot.signedIn, false);
      assert.equal(boot.settings.authMode, 'custom');
      assert.equal(boot.settings.customClientId, 'my-client.apps.googleusercontent.com');
      assert.equal(boot.settings.hasCustomSecret, true);
      assert.equal(boot.settings.allowSpecMismatch, true);
      assert.equal(host.data().secrets['colab.oauth.customSecret'], 'my-secret');

      const conn = (await worker.request('colab.connectivity.check')) as { ok: boolean; pingMs: number };
      assert.equal(conn.ok, true);
      assert.ok(conn.pingMs >= 1);
    } finally {
      await worker.deactivate();
    }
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
      await waitForPosts(worker, 1);

      assert.equal(worker.posts.length, 1);
      assert.equal(worker.posts[0].event, 'colab.auth.changed');
      const postPayload = worker.posts[0].payload as {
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
      assert.equal(host.data().secrets['colab.oauth.tokens'], undefined);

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
      await waitForPosts(worker, 3);

      const post2 = worker.posts[2].payload as {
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

      assert.equal(worker.posts.length, 0);
      assert.ok(host.data().secrets['colab.oauth.tokens']);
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

      const stored = JSON.parse(String(host1.data().secrets['colab.oauth.tokens']));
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
      assert.ok(host2.data().secrets['colab.oauth.tokens']);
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
      assert.ok(host2b.data().secrets['colab.oauth.tokens']);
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
      assert.equal(host3.data().secrets['colab.oauth.tokens'], undefined);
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
      assert.ok(host4.data().secrets['colab.oauth.tokens']);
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

      // Proactive refresh when <= 5 min to expiry.
      proxyUrlHost = '8080-m-1.prod.colab.dev';
      proxyTtl = 120; // 2 min
      await worker.request('colab.runtimes.list');
      assert.equal(assignmentsCalls, 5);
      proxyTtl = 3600;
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

  test('runtimes.restart RPC handles 403 single refresh, vanished endpoint, 0 kernels, and list prunes firstSeenAt', async () => {
    let now = 1_700_000_000_000;
    let active = ['m-1'];
    let proxyVersion = 1;
    let force403Once = true;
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
});

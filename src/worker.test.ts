import { assert, describe, mockHost, mountWorker, test } from 'orca/testing';
import {
  BUILTIN_OAUTH_CONFIG,
  DRIVE_FILE_SCOPE,
  buildGoogleAuthUrl,
  fetchColabAccountInfo,
  generatePkcePair,
  getRequestedScopes,
  normalizeSubscriptionTier,
  probeColabConnectivity,
  startLoopbackAuthServer,
  stripXssiPrefix,
} from './colab-oauth.ts';
import { createWorkerRuntime } from './worker.ts';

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

  test('probeColabConnectivity handles reachable and unreachable hosts', async () => {
    const okResult = await probeColabConnectivity({
      fetchFn: async input => {
        const url = String(input);
        return new Response('', { status: url.includes('colaboratory.googleapis.com') ? 401 : 200 });
      },
    });
    assert.equal(okResult.ok, true);
    assert.equal(okResult.colabStatus, 200);
    assert.equal(okResult.apiReachable, true);
    assert.equal(okResult.apiStatus, 401);
    assert.ok(typeof okResult.pingMs === 'number' && okResult.pingMs >= 1);

    const errResult = await probeColabConnectivity({
      fetchFn: async () => {
        throw new Error('connect ETIMEDOUT');
      },
    });
    assert.equal(errResult.ok, false);
    assert.equal(errResult.pingMs, null);
    assert.match(errResult.error ?? '', /ETIMEDOUT/);
  });

  test('fetchColabAccountInfo merges subscription, user-info, and ccu-info with XSSI prefix', async () => {
    assert.equal(normalizeSubscriptionTier('SUBSCRIPTION_TIER_PRO_PLUS'), 'pro_plus');
    assert.equal(normalizeSubscriptionTier('SUBSCRIPTION_TIER_FREE'), 'free');
    assert.equal(stripXssiPrefix(")]}'\n{\"a\":1}"), '{"a":1}');

    const primary = await fetchColabAccountInfo({
      accessToken: 'tok-1',
      fetchFn: async input => {
        const url = String(input);
        if (url.includes('v1beta/subscription')) {
          return new Response(JSON.stringify({ name: 'subscription', tier: 'SUBSCRIPTION_TIER_PRO_PLUS' }), {
            status: 200,
          });
        }
        if (url.includes('v1/user-info')) {
          return new Response(
            ")]}'\n" +
              JSON.stringify({
                subscriptionTier: 'SUBSCRIPTION_TIER_PRO_PLUS',
                paidComputeUnitsBalance: 412.5,
                eligibleAccelerators: [
                  { variant: 'GPU', models: ['T4', 'L4', 'A100', 'H100'] },
                  { variant: 'TPU', models: ['V5E-1', 'V6E-1'] },
                ],
              }),
            { status: 200 }
          );
        }
        return new Response('', { status: 404 });
      },
    });
    assert.equal(primary.tier, 'pro_plus');
    assert.equal(primary.cuBalance, 412.5);
    assert.deepEqual(primary.eligibleModels, ['T4', 'L4', 'A100', 'H100', 'V5E1', 'V6E1']);
    assert.equal(primary.source, 'subscription+user-info');

    const fallback = await fetchColabAccountInfo({
      accessToken: 'tok-2',
      fetchFn: async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        if (url.includes('v1beta/subscription')) {
          return new Response(JSON.stringify({ tier: 'SUBSCRIPTION_TIER_PRO' }), { status: 200 });
        }
        if (url.includes('v1/user-info')) {
          assert.match(url, /get_ccu_consumption_info=true/);
          return new Response('forbidden', { status: 403 });
        }
        if (url.includes('tun/m/ccu-info')) {
          assert.match(url, /authuser=0/);
          assert.equal(headers.get('X-Colab-Client-Agent'), 'colab-cli');
          assert.equal(headers.get('X-Colab-Tunnel'), null);
          return new Response(
            ")]}'\n" +
              JSON.stringify({
                currentBalance: 88.25,
                eligibleGpus: ['T4', 'L4'],
                ineligibleGpus: ['A100', 'H100'],
                eligibleTpus: ['v5e-1'],
              }),
            { status: 200 }
          );
        }
        return new Response('', { status: 404 });
      },
    });
    assert.equal(fallback.tier, 'pro');
    assert.equal(fallback.cuBalance, 88.25);
    assert.deepEqual(fallback.eligibleModels, ['T4', 'L4', 'V5E1']);
    assert.deepEqual(fallback.ineligibleModels, ['A100', 'H100']);
    assert.equal(fallback.source, 'subscription+ccu-info');

    const failed = await fetchColabAccountInfo({
      accessToken: 'tok-3',
      fetchFn: async () => new Response('unauthorized', { status: 401 }),
    });
    assert.equal(failed.tier, null);
    assert.equal(failed.source, null);
    assert.match(failed.error ?? '', /401/);
  });
});

describe('colab worker handlers', () => {
  test('connectivity check and settings persistence round-trip', async () => {
    const host = mockHost();
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async input => {
            const url = String(input);
            return new Response('', { status: url.includes('colaboratory.googleapis.com') ? 401 : 200 });
          },
        }),
      },
      { host }
    );

    try {
      const saved = await worker.request('colab.settings.save', {
        authMode: 'custom',
        customClientId: 'my-client.apps.googleusercontent.com',
        customClientSecret: 'my-secret',
        allowedGpus: ['NONE', 'T4'],
        cuCap: 250,
        idleMinutes: 15,
      });
      assert.equal((saved as { ok: boolean }).ok, true);

      const boot = (await worker.request('colab.bootstrap')) as {
        signedIn: boolean;
        settings: { authMode: string; customClientId: string; hasCustomSecret: boolean; cuCap: number };
      };
      assert.equal(boot.signedIn, false);
      assert.equal(boot.settings.authMode, 'custom');
      assert.equal(boot.settings.customClientId, 'my-client.apps.googleusercontent.com');
      assert.equal(boot.settings.hasCustomSecret, true);
      assert.equal(boot.settings.cuCap, 250);
      assert.equal(host.data().secrets['colab.oauth.customSecret'], 'my-secret');

      const conn = (await worker.request('colab.connectivity.check')) as { ok: boolean; colabStatus: number };
      assert.equal(conn.ok, true);
      assert.equal(conn.colabStatus, 200);
    } finally {
      await worker.deactivate();
    }
  });

  test('auth flow exchanges code, saves encrypted tokens, posts event, and signs out cleanly', async () => {
    const host = mockHost();
    const worker = await mountWorker(
      {
        default: createWorkerRuntime({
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
            return new Response('', { status: 200 });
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
      const authUrl = new URL(started.authUrl);
      const stateParam = authUrl.searchParams.get('state');
      assert.ok(stateParam);

      const cbRes = await fetch(`${started.redirectUri}/?state=${encodeURIComponent(stateParam)}&code=good-code`);
      assert.equal(cbRes.status, 200);

      // Allow the background token exchange + userinfo promise chain to settle.
      for (let i = 0; i < 20 && worker.posts.length === 0; i++) {
        await new Promise(r => setTimeout(r, 15));
      }

      assert.equal(worker.posts.length, 1);
      assert.equal(worker.posts[0].event, 'colab.auth.changed');
      const postPayload = worker.posts[0].payload as { signedIn: boolean; profile: { email: string } };
      assert.equal(postPayload.signedIn, true);
      assert.equal(postPayload.profile.email, 'alice@example.com');

      const storedSecret = JSON.parse(String(host.data().secrets['colab.oauth.tokens']));
      assert.equal(storedSecret.accessToken, 'access-123');
      assert.equal(storedSecret.refreshToken, 'refresh-456');

      const bootAfter = (await worker.request('colab.bootstrap')) as {
        signedIn: boolean;
        profile: { email: string };
      };
      assert.equal(bootAfter.signedIn, true);
      assert.equal(bootAfter.profile.email, 'alice@example.com');

      await worker.request('colab.auth.signout');
      assert.equal(host.data().secrets['colab.oauth.tokens'], undefined);
      const bootOut = (await worker.request('colab.bootstrap')) as { signedIn: boolean };
      assert.equal(bootOut.signedIn, false);
    } finally {
      await worker.deactivate();
    }
  });

  test('bootstrap refreshes near-expiry tokens and clears expired invalid_grant tokens', async () => {
    const expiredSoon = JSON.stringify({
      accessToken: 'old-access',
      refreshToken: 'refresh-789',
      expiresAt: Date.now() + 60_000,
      scope: 'openid email https://www.googleapis.com/auth/colaboratory',
      authMode: 'builtin',
      clientId: BUILTIN_OAUTH_CONFIG.clientId,
    });
    const host1 = mockHost({
      secrets: { 'colab.oauth.tokens': expiredSoon },
    });
    const w1 = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('oauth2.googleapis.com/token')) {
              return new Response(
                JSON.stringify({ access_token: 'new-access-999', expires_in: 3600 }),
                { status: 200, headers: { 'Content-Type': 'application/json' } }
              );
            }
            if (url.includes('googleapis.com/oauth2/v2/userinfo')) {
              return new Response(
                JSON.stringify({ email: 'bob@example.com' }),
                { status: 200, headers: { 'Content-Type': 'application/json' } }
              );
            }
            return new Response('', { status: 200 });
          },
        }),
      },
      { host: host1 }
    );
    try {
      const boot = (await w1.request('colab.bootstrap')) as { signedIn: boolean; profile: { email: string } };
      assert.equal(boot.signedIn, true);
      assert.equal(boot.profile.email, 'bob@example.com');
      const updated = JSON.parse(String(host1.data().secrets['colab.oauth.tokens']));
      assert.equal(updated.accessToken, 'new-access-999');
    } finally {
      await w1.deactivate();
    }

    const host2 = mockHost({
      secrets: { 'colab.oauth.tokens': expiredSoon },
    });
    const w2 = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async () =>
            new Response(JSON.stringify({ error: 'invalid_grant' }), {
              status: 400,
              headers: { 'Content-Type': 'application/json' },
            }),
        }),
      },
      { host: host2 }
    );
    try {
      const boot2 = (await w2.request('colab.bootstrap')) as { signedIn: boolean; authError: string | null };
      assert.equal(boot2.signedIn, false);
      assert.match(boot2.authError ?? '', /expired/i);
      assert.equal(host2.data().secrets['colab.oauth.tokens'], undefined);
    } finally {
      await w2.deactivate();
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

  test('colab.account.info returns signedOut when anonymous and live account summary when signed in', async () => {
    const anonWorker = await mountWorker({ default: createWorkerRuntime() }, { host: mockHost() });
    try {
      const anonRes = (await anonWorker.request('colab.account.info')) as { signedIn: boolean; account: null };
      assert.equal(anonRes.signedIn, false);
      assert.equal(anonRes.account, null);
    } finally {
      await anonWorker.deactivate();
    }

    const validSecret = JSON.stringify({
      accessToken: 'live-access-token',
      refreshToken: 'live-refresh-token',
      expiresAt: Date.now() + 3600_000,
      scope: 'openid email https://www.googleapis.com/auth/colaboratory',
      authMode: 'builtin',
      clientId: BUILTIN_OAUTH_CONFIG.clientId,
    });
    const host = mockHost({
      secrets: { 'colab.oauth.tokens': validSecret },
      storage: {
        'colab.auth.profile': {
          email: 'pro-user@example.com',
          authMode: 'builtin',
          scopes: ['openid', 'https://www.googleapis.com/auth/colaboratory'],
          updatedAt: Date.now(),
        },
      },
    });
    const signedWorker = await mountWorker(
      {
        default: createWorkerRuntime({
          fetchFn: async input => {
            const url = String(input);
            if (url.includes('v1beta/subscription')) {
              return new Response(JSON.stringify({ name: 'subscription', tier: 'SUBSCRIPTION_TIER_PRO' }), { status: 200 });
            }
            if (url.includes('v1/user-info')) {
              return new Response(
                JSON.stringify({
                  subscriptionTier: 'SUBSCRIPTION_TIER_PRO',
                  paidComputeUnitsBalance: 97.5,
                  eligibleAccelerators: [{ variant: 'GPU', models: ['T4', 'L4', 'A100'] }],
                }),
                { status: 200 }
              );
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
        account: { tier: string; cuBalance: number; eligibleModels: string[] };
      };
      assert.equal(boot.signedIn, true);
      assert.equal(boot.account.tier, 'pro');
      assert.equal(boot.account.cuBalance, 97.5);
      assert.deepEqual(boot.account.eligibleModels, ['T4', 'L4', 'A100']);

      const info = (await signedWorker.request('colab.account.info')) as {
        signedIn: boolean;
        account: { tier: string; cuBalance: number };
      };
      assert.equal(info.signedIn, true);
      assert.equal(info.account.tier, 'pro');
      assert.equal(info.account.cuBalance, 97.5);
    } finally {
      await signedWorker.deactivate();
    }
  });
});

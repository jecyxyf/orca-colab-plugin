import type { JsonValue, OrcaWorkerApi } from 'orca/worker';
import {
  BUILTIN_OAUTH_CONFIG,
  buildGoogleAuthUrl,
  exchangeCodeForTokens,
  fetchColabAccountInfo,
  fetchUserProfile,
  generatePkcePair,
  getRequestedScopes,
  probeColabConnectivity,
  refreshOAuthToken,
  startLoopbackAuthServer,
  type AuthMode,
  type ColabAccountInfo,
  type ConnectivityResult,
  type FetchLike,
  type LoopbackAuthServer,
  type OAuthClientConfig,
  type TokenPayload,
  type UserProfile,
} from './colab-oauth.ts';
import {
  PROXY_REFRESH_WINDOW_MS,
  buildColabUrl,
  fetchRuntimeResourceSnapshot,
  isValidEndpoint,
  listAssignments,
  restartRuntimeKernels,
  unassignRuntime,
  type ListedAssignment,
  type ResourceSnapshot,
  type RuntimeProxyCredentials,
  type RuntimeSummary,
} from './colab-runtime.ts';

const STORAGE_SETTINGS_KEY = 'colab.settings';
const STORAGE_PROFILE_KEY = 'colab.auth.profile';
const SECRET_TOKENS_KEY = 'colab.oauth.tokens';
const SECRET_CUSTOM_SECRET_KEY = 'colab.oauth.customSecret';

const TOKEN_REFRESH_WINDOW_MS = 5 * 60 * 1000;

export type StoredSettings = {
  authMode: AuthMode;
  customClientId: string;
  mountDrive: boolean;
  highRam: boolean;
  allowSpecMismatch: boolean;
  hw: string;
  lang: 'zh' | 'en' | null;
};

export type StoredProfile = UserProfile & {
  authMode: AuthMode;
  scopes: string[];
  updatedAt: number;
};

const DEFAULT_SETTINGS: StoredSettings = {
  authMode: 'builtin',
  customClientId: '',
  mountDrive: true,
  highRam: true,
  allowSpecMismatch: false,
  hw: 'T4',
  lang: null,
};

let activeAuthCleanup: (() => Promise<void>) | null = null;

export type WorkerDeps = {
  fetchFn?: FetchLike;
  startLoopback?: typeof startLoopbackAuthServer;
  nowFn?: () => number;
};

function parseScopes(scope: string): string[] {
  return scope ? scope.split(/\s+/).filter(Boolean) : [];
}

function scopesEqual(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((item, index) => item === b[index]);
}

function asRecord(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? (input as Record<string, unknown>)
    : {};
}

export function createWorkerRuntime(deps: WorkerDeps = {}) {
  const fetchFn = deps.fetchFn ?? fetch;
  const startLoopback = deps.startLoopback ?? startLoopbackAuthServer;
  const nowFn = deps.nowFn ?? Date.now;

  let memoryTokens: TokenPayload | null = null;
  let memoryCustomSecret = '';
  let lastConnectivity: ConnectivityResult | null = null;
  let lastAccountInfo: ColabAccountInfo | null = null;
  let pendingAuth: { server: LoopbackAuthServer; authUrl: string } | null = null;
  let refreshPromise: Promise<{ tokens: TokenPayload | null; error?: string }> | null = null;
  let proxyRefreshPromise: Promise<{ ok: boolean; error?: string }> | null = null;
  let authGeneration = 0;

  // Kept strictly in worker memory; never serialized into RPC responses.
  const proxyCache = new Map<string, RuntimeProxyCredentials>();
  const firstSeenAtMap = new Map<string, number>();

  const cancelPendingAuth = async () => {
    if (!pendingAuth) return;
    const current = pendingAuth;
    pendingAuth = null;
    await current.server.close().catch(() => {});
  };

  activeAuthCleanup = cancelPendingAuth;

  function clearRuntimeCaches(): void {
    proxyCache.clear();
    firstSeenAtMap.clear();
    proxyRefreshPromise = null;
  }

  function syncAssignmentsIntoCaches(assignments: readonly ListedAssignment[], nowMs: number): RuntimeSummary[] {
    const activeIds = new Set<string>();
    const summaries: RuntimeSummary[] = [];

    for (const assignment of assignments) {
      activeIds.add(assignment.endpoint);
      if (assignment.proxy) {
        proxyCache.set(assignment.endpoint, assignment.proxy);
      } else {
        proxyCache.delete(assignment.endpoint);
      }

      let firstSeenAt = firstSeenAtMap.get(assignment.endpoint);
      if (firstSeenAt === undefined) {
        firstSeenAt = nowMs;
        firstSeenAtMap.set(assignment.endpoint, firstSeenAt);
      }

      summaries.push({
        id: assignment.endpoint,
        accelerator: assignment.accelerator,
        variant: assignment.variant,
        highRam: assignment.highRam,
        firstSeenAt,
        colabUrl: buildColabUrl(assignment.endpoint),
      });
    }

    for (const id of Array.from(proxyCache.keys())) {
      if (!activeIds.has(id)) proxyCache.delete(id);
    }
    for (const id of Array.from(firstSeenAtMap.keys())) {
      if (!activeIds.has(id)) firstSeenAtMap.delete(id);
    }

    return summaries;
  }

  async function loadSettings(orca: OrcaWorkerApi): Promise<StoredSettings> {
    const raw = await orca.storage.get(STORAGE_SETTINGS_KEY).catch(() => null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ...DEFAULT_SETTINGS };
    }
    const obj = raw as Record<string, unknown>;
    return {
      authMode: obj.authMode === 'custom' ? 'custom' : 'builtin',
      customClientId: typeof obj.customClientId === 'string' ? obj.customClientId : '',
      mountDrive: typeof obj.mountDrive === 'boolean' ? obj.mountDrive : DEFAULT_SETTINGS.mountDrive,
      highRam: typeof obj.highRam === 'boolean' ? obj.highRam : DEFAULT_SETTINGS.highRam,
      allowSpecMismatch: typeof obj.allowSpecMismatch === 'boolean'
        ? obj.allowSpecMismatch
        : DEFAULT_SETTINGS.allowSpecMismatch,
      hw: typeof obj.hw === 'string' ? obj.hw : DEFAULT_SETTINGS.hw,
      lang: obj.lang === 'zh' || obj.lang === 'en' ? obj.lang : null,
    };
  }

  async function saveSettings(orca: OrcaWorkerApi, settings: StoredSettings): Promise<void> {
    await orca.storage.set(STORAGE_SETTINGS_KEY, settings as unknown as JsonValue);
  }

  async function readSecret(orca: OrcaWorkerApi, key: string): Promise<string | null> {
    try {
      return await orca.secrets.get(key);
    } catch {
      return null;
    }
  }

  async function writeSecret(orca: OrcaWorkerApi, key: string, value: string): Promise<boolean> {
    try {
      await orca.secrets.set(key, value);
      return true;
    } catch (err) {
      orca.log(`secrets.set failed for ${key}: ${err instanceof Error ? err.message : String(err)}`);
      return false;
    }
  }

  async function deleteSecret(orca: OrcaWorkerApi, key: string): Promise<void> {
    try {
      await orca.secrets.delete(key);
    } catch {
      // Ignore missing or unavailable keyring on delete.
    }
  }

  async function loadTokens(orca: OrcaWorkerApi): Promise<TokenPayload | null> {
    const raw = await readSecret(orca, SECRET_TOKENS_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as TokenPayload;
        if (parsed && typeof parsed.accessToken === 'string') {
          memoryTokens = parsed;
          return parsed;
        }
      } catch {
        // Ignore malformed secret payload.
      }
    }
    return memoryTokens;
  }

  async function storeTokens(orca: OrcaWorkerApi, tokens: TokenPayload): Promise<boolean> {
    memoryTokens = tokens;
    return await writeSecret(orca, SECRET_TOKENS_KEY, JSON.stringify(tokens));
  }

  async function clearAuthData(orca: OrcaWorkerApi): Promise<void> {
    authGeneration += 1;
    memoryTokens = null;
    lastAccountInfo = null;
    refreshPromise = null;
    clearRuntimeCaches();
    await deleteSecret(orca, SECRET_TOKENS_KEY);
    await orca.storage.delete(STORAGE_PROFILE_KEY).catch(() => {});
  }

  async function loadProfile(orca: OrcaWorkerApi): Promise<StoredProfile | null> {
    const raw = await orca.storage.get(STORAGE_PROFILE_KEY).catch(() => null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const obj = raw as Record<string, unknown>;
    if (typeof obj.email !== 'string') return null;
    return {
      email: obj.email,
      authMode: obj.authMode === 'custom' ? 'custom' : 'builtin',
      scopes: Array.isArray(obj.scopes) ? obj.scopes.filter((s): s is string => typeof s === 'string') : [],
      updatedAt: typeof obj.updatedAt === 'number' ? obj.updatedAt : nowFn(),
    };
  }

  async function resolveOAuthConfig(
    orca: OrcaWorkerApi,
    settings: StoredSettings,
    override?: { authMode?: unknown; customClientId?: unknown; customClientSecret?: unknown }
  ): Promise<{ authMode: AuthMode; config: OAuthClientConfig }> {
    const authMode: AuthMode = override?.authMode === 'custom'
      ? 'custom'
      : (override?.authMode === 'builtin' ? 'builtin' : settings.authMode);

    if (authMode === 'builtin') {
      return { authMode, config: BUILTIN_OAUTH_CONFIG };
    }

    const clientId = (typeof override?.customClientId === 'string'
      ? override.customClientId
      : settings.customClientId).trim();
    const overrideSecret = typeof override?.customClientSecret === 'string'
      ? override.customClientSecret.trim()
      : '';
    const storedSecret = overrideSecret || (await readSecret(orca, SECRET_CUSTOM_SECRET_KEY)) || memoryCustomSecret;

    if (!clientId || !storedSecret) {
      const err = new Error('Custom OAuth Client ID and Client Secret are required') as Error & { code?: string };
      err.code = 'invalid_params';
      throw err;
    }

    return { authMode, config: { clientId, clientSecret: storedSecret } };
  }

  async function ensureValidTokens(
    orca: OrcaWorkerApi,
    settings: StoredSettings
  ): Promise<{ tokens: TokenPayload | null; error?: string }> {
    const tokens = await loadTokens(orca);
    if (!tokens) {
      return { tokens: null };
    }

    const needsRefresh = nowFn() >= tokens.expiresAt - TOKEN_REFRESH_WINDOW_MS;
    if (needsRefresh && tokens.refreshToken) {
      if (!refreshPromise) {
        const gen = authGeneration;
        let currentPromise: Promise<{ tokens: TokenPayload | null; error?: string }> | undefined;
        currentPromise = (async (): Promise<{ tokens: TokenPayload | null; error?: string }> => {
          let current = tokens;
          try {
            current = (await loadTokens(orca)) ?? tokens;
            if (nowFn() < current.expiresAt - TOKEN_REFRESH_WINDOW_MS) {
              return { tokens: current };
            }
            const { config } = await resolveOAuthConfig(orca, settings, {
              authMode: current.authMode,
              customClientId: current.clientId,
            });
            const refreshed = await refreshOAuthToken({ fetchFn, config, current, nowFn });
            if (gen !== authGeneration) {
              return { tokens: null };
            }
            await storeTokens(orca, refreshed);
            return { tokens: refreshed };
          } catch (err) {
            if (gen !== authGeneration) {
              return { tokens: null };
            }
            const invalidGrant = Boolean((err as Error & { invalidGrant?: boolean })?.invalidGrant);
            if (invalidGrant) {
              await clearAuthData(orca);
              return { tokens: null, error: 'Google session expired; please sign in again' };
            }
            const message = err instanceof Error ? err.message : String(err);
            if (nowFn() >= current.expiresAt) {
              return { tokens: null, error: message };
            }
            return { tokens: current };
          } finally {
            if (refreshPromise === currentPromise) {
              refreshPromise = null;
            }
          }
        })();
        refreshPromise = currentPromise;
      }
      return await refreshPromise;
    }

    if (needsRefresh && !tokens.refreshToken && nowFn() >= tokens.expiresAt) {
      await clearAuthData(orca);
      return { tokens: null, error: 'Google session expired; please sign in again' };
    }

    return { tokens };
  }

  async function loadAccountInfoSafe(accessToken: string): Promise<ColabAccountInfo> {
    const gen = authGeneration;
    try {
      const info = await fetchColabAccountInfo({ fetchFn, accessToken });
      if (!info.error) {
        const account: ColabAccountInfo = {
          cuBalance: info.cuBalance,
          eligibleModels: info.eligibleModels,
          consumptionRateHourly: info.consumptionRateHourly,
          assignmentsCount: info.assignmentsCount,
        };
        if (gen === authGeneration) {
          lastAccountInfo = account;
        }
        return account;
      }

      return {
        cuBalance: info.cuBalance ?? lastAccountInfo?.cuBalance ?? null,
        eligibleModels: info.eligibleModels ?? lastAccountInfo?.eligibleModels ?? null,
        consumptionRateHourly: info.consumptionRateHourly ?? lastAccountInfo?.consumptionRateHourly ?? null,
        assignmentsCount: info.assignmentsCount ?? lastAccountInfo?.assignmentsCount ?? null,
        error: info.error,
      };
    } catch (err) {
      return {
        cuBalance: lastAccountInfo?.cuBalance ?? null,
        eligibleModels: lastAccountInfo?.eligibleModels ?? null,
        consumptionRateHourly: lastAccountInfo?.consumptionRateHourly ?? null,
        assignmentsCount: lastAccountInfo?.assignmentsCount ?? null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async function loadRuntimesSafe(accessToken: string): Promise<{ runtimes: RuntimeSummary[]; error: string | null }> {
    const gen = authGeneration;
    const res = await listAssignments({ fetchFn, accessToken, nowFn });
    if (!res.ok) {
      return { runtimes: [], error: res.error ?? 'Failed to list runtimes' };
    }
    if (gen !== authGeneration) {
      return { runtimes: [], error: null };
    }
    return { runtimes: syncAssignmentsIntoCaches(res.assignments, nowFn()), error: null };
  }

  async function refreshProxyCache(accessToken: string): Promise<{ ok: boolean; error?: string }> {
    if (!proxyRefreshPromise) {
      const gen = authGeneration;
      let currentPromise: Promise<{ ok: boolean; error?: string }> | undefined;
      currentPromise = (async (): Promise<{ ok: boolean; error?: string }> => {
        try {
          const res = await listAssignments({ fetchFn, accessToken, nowFn });
          if (!res.ok) {
            return { ok: false, ...(res.error ? { error: res.error } : {}) };
          }
          if (gen === authGeneration) {
            syncAssignmentsIntoCaches(res.assignments, nowFn());
          }
          return { ok: true };
        } finally {
          if (proxyRefreshPromise === currentPromise) {
            proxyRefreshPromise = null;
          }
        }
      })();
      proxyRefreshPromise = currentPromise;
    }
    return await proxyRefreshPromise;
  }

  async function ensureProxyCredentials(
    id: string,
    accessToken: string
  ): Promise<{ proxy: RuntimeProxyCredentials } | { error: string }> {
    let proxy = proxyCache.get(id);
    if (!proxy || proxy.expiresAt - nowFn() <= PROXY_REFRESH_WINDOW_MS) {
      const refreshed = await refreshProxyCache(accessToken);
      proxy = proxyCache.get(id);
      if (!proxy) {
        return { error: refreshed.ok ? 'Runtime not found' : (refreshed.error ?? 'Runtime not found') };
      }
    }
    return { proxy };
  }

  async function ensureFreshProfile(orca: OrcaWorkerApi, settings: StoredSettings): Promise<{
    signedIn: boolean;
    profile: StoredProfile | null;
    accessToken: string | null;
    error?: string;
  }> {
    const authTokens = await ensureValidTokens(orca, settings);
    if (!authTokens.tokens) {
      return {
        signedIn: false,
        profile: null,
        accessToken: null,
        ...(authTokens.error ? { error: authTokens.error } : {}),
      };
    }
    const currentTokens = authTokens.tokens;
    const tokenScopes = parseScopes(currentTokens.scope);

    let profile = await loadProfile(orca);
    if (!profile) {
      try {
        const info = await fetchUserProfile({ fetchFn, accessToken: currentTokens.accessToken });
        profile = {
          email: info.email,
          authMode: currentTokens.authMode,
          scopes: tokenScopes,
          updatedAt: nowFn(),
        };
        await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
      } catch (err) {
        // Keep tokens active on transient userinfo failure, but surface the error explicitly.
        return {
          signedIn: false,
          profile: null,
          accessToken: null,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    } else if (tokenScopes.length > 0 && !scopesEqual(profile.scopes, tokenScopes)) {
      profile = {
        ...profile,
        authMode: currentTokens.authMode,
        scopes: tokenScopes,
        updatedAt: nowFn(),
      };
      await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue).catch(() => {});
    }

    return { signedIn: true, profile, accessToken: currentTokens.accessToken };
  }

  return function activate(orca: OrcaWorkerApi) {
    orca.panels.handle('colab.bootstrap', async () => {
      const settings = await loadSettings(orca);
      const storedSecret = await readSecret(orca, SECRET_CUSTOM_SECRET_KEY);
      const hasCustomSecret = Boolean(storedSecret || memoryCustomSecret);
      const auth = await ensureFreshProfile(orca, settings);

      let account: ColabAccountInfo | null = null;
      let runtimes: RuntimeSummary[] = [];
      let runtimesError: string | null = null;
      if (auth.signedIn && auth.accessToken) {
        const [accountRes, runtimeRes] = await Promise.all([
          loadAccountInfoSafe(auth.accessToken),
          loadRuntimesSafe(auth.accessToken),
        ]);
        account = accountRes;
        runtimes = runtimeRes.runtimes;
        runtimesError = runtimeRes.error;
      }

      return {
        signedIn: auth.signedIn,
        profile: auth.profile,
        account,
        runtimes,
        runtimesError,
        authError: auth.error ?? null,
        pendingAuthUrl: pendingAuth?.authUrl ?? null,
        settings: {
          ...settings,
          hasCustomSecret,
        },
        lastConnectivity,
      };
    });

    orca.panels.handle('colab.runtimes.list', async () => {
      const fetchedAt = nowFn();
      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        return {
          signedIn: false,
          runtimes: [],
          account: null,
          fetchedAt,
          ...(auth.error ? { error: auth.error } : {}),
        };
      }

      const [runtimeRes, account] = await Promise.all([
        loadRuntimesSafe(auth.tokens.accessToken),
        loadAccountInfoSafe(auth.tokens.accessToken),
      ]);
      return {
        signedIn: true,
        runtimes: runtimeRes.runtimes,
        account,
        fetchedAt,
        ...(runtimeRes.error ? { error: runtimeRes.error } : {}),
      };
    });

    orca.panels.handle('colab.runtimes.resources', async input => {
      const fetchedAt = nowFn();
      const obj = asRecord(input);
      const requestedIds = Array.isArray(obj.ids)
        ? Array.from(new Set(obj.ids.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map(x => x.trim())))
        : Array.from(proxyCache.keys());

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        return { resources: {}, account: null, fetchedAt };
      }
      const accessToken = auth.tokens.accessToken;

      const fetchOne = async (id: string): Promise<[string, ResourceSnapshot | { error: string }]> => {
        const creds = await ensureProxyCredentials(id, accessToken);
        if ('error' in creds) {
          return [id, { error: creds.error }];
        }

        const first = await fetchRuntimeResourceSnapshot({
          fetchFn,
          proxyUrl: creds.proxy.url,
          proxyToken: creds.proxy.token,
          accessToken,
        });
        if (first.ok) {
          return [id, first.snapshot];
        }

        if (first.status === 401 || first.status === 403) {
          const refreshed = await refreshProxyCache(accessToken);
          const nextProxy = proxyCache.get(id);
          if (!nextProxy) {
            return [id, { error: refreshed.ok ? 'Runtime not found' : (refreshed.error ?? first.error) }];
          }
          const second = await fetchRuntimeResourceSnapshot({
            fetchFn,
            proxyUrl: nextProxy.url,
            proxyToken: nextProxy.token,
            accessToken,
          });
          return [id, second.ok ? second.snapshot : { error: second.error }];
        }

        return [id, { error: first.error }];
      };

      const entries = await Promise.all(requestedIds.map(fetchOne));
      const account = lastAccountInfo;

      const resources: Record<string, ResourceSnapshot | { error: string }> = {};
      for (const [id, value] of entries) {
        resources[id] = value;
      }

      return { resources, account, fetchedAt };
    });

    orca.panels.handle('colab.runtimes.restart', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id) {
        return {
          ok: false,
          restartedCount: 0,
          failedCount: 0,
          message: 'Missing runtime ID',
          error: 'Missing runtime ID',
        };
      }

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        const error = auth.error ?? 'Not signed in';
        return {
          ok: false,
          restartedCount: 0,
          failedCount: 0,
          message: error,
          error,
        };
      }
      const accessToken = auth.tokens.accessToken;

      const creds = await ensureProxyCredentials(id, accessToken);
      if ('error' in creds) {
        return {
          ok: false,
          restartedCount: 0,
          failedCount: 0,
          message: creds.error,
          error: creds.error,
        };
      }

      let res = await restartRuntimeKernels({
        fetchFn,
        proxyUrl: creds.proxy.url,
        proxyToken: creds.proxy.token,
      });

      if (!res.ok && res.restartedCount === 0 && (res.status === 401 || res.status === 403)) {
        const refreshed = await refreshProxyCache(accessToken);
        const nextProxy = proxyCache.get(id);
        if (!nextProxy) {
          const error = refreshed.ok ? 'Runtime not found' : (refreshed.error ?? res.error ?? 'Runtime not found');
          return {
            ok: false,
            restartedCount: 0,
            failedCount: 0,
            message: error,
            error,
          };
        }
        res = await restartRuntimeKernels({
          fetchFn,
          proxyUrl: nextProxy.url,
          proxyToken: nextProxy.token,
        });
      }

      return {
        ok: res.ok,
        restartedCount: res.restartedCount,
        failedCount: res.failedCount,
        message: res.message,
        ...(res.error ? { error: res.error } : {}),
      };
    });

    orca.panels.handle('colab.runtimes.release', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, error: 'Invalid runtime ID' };
      }

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        return { ok: false, error: auth.error ?? 'Not signed in' };
      }
      const accessToken = auth.tokens.accessToken;

      const res = await unassignRuntime({ fetchFn, accessToken, endpoint: id });
      if (res.ok || res.status === 404) {
        proxyCache.delete(id);
        firstSeenAtMap.delete(id);
        const [runtimeRes, account] = await Promise.all([
          loadRuntimesSafe(accessToken),
          loadAccountInfoSafe(accessToken),
        ]);
        if (res.ok) {
          return {
            ok: true,
            ...(runtimeRes.error ? {} : { runtimes: runtimeRes.runtimes }),
            account,
          };
        }
        return {
          ok: false,
          ...(runtimeRes.error ? {} : { runtimes: runtimeRes.runtimes }),
          account,
          error: 'Runtime not found (HTTP 404)',
        };
      }

      return { ok: false, error: res.error ?? 'Failed to release runtime' };
    });

    orca.panels.handle('colab.connectivity.check', async () => {
      lastConnectivity = await probeColabConnectivity({ fetchFn });
      return lastConnectivity;
    });

    orca.panels.handle('colab.settings.save', async input => {
      const obj = asRecord(input);
      const prev = await loadSettings(orca);
      const next: StoredSettings = {
        authMode: obj.authMode === 'custom' ? 'custom' : (obj.authMode === 'builtin' ? 'builtin' : prev.authMode),
        customClientId: typeof obj.customClientId === 'string' ? obj.customClientId.trim() : prev.customClientId,
        mountDrive: typeof obj.mountDrive === 'boolean' ? obj.mountDrive : prev.mountDrive,
        highRam: typeof obj.highRam === 'boolean' ? obj.highRam : prev.highRam,
        allowSpecMismatch: typeof obj.allowSpecMismatch === 'boolean'
          ? obj.allowSpecMismatch
          : prev.allowSpecMismatch,
        hw: typeof obj.hw === 'string' ? obj.hw : prev.hw,
        lang: obj.lang === 'zh' || obj.lang === 'en' ? obj.lang : prev.lang,
      };
      await saveSettings(orca, next);

      let secretSaved = true;
      if (typeof obj.customClientSecret === 'string' && obj.customClientSecret.trim()) {
        const trimmed = obj.customClientSecret.trim();
        memoryCustomSecret = trimmed;
        secretSaved = await writeSecret(orca, SECRET_CUSTOM_SECRET_KEY, trimmed);
      }

      const hasCustomSecret = Boolean((await readSecret(orca, SECRET_CUSTOM_SECRET_KEY)) || memoryCustomSecret);
      return { ok: true, settings: { ...next, hasCustomSecret }, secretSaved };
    });

    orca.panels.handle('colab.auth.start', async input => {
      const obj = asRecord(input);
      const settings = await loadSettings(orca);
      const { authMode, config } = await resolveOAuthConfig(orca, settings, obj);
      const includeDrive = typeof obj.includeDrive === 'boolean' ? obj.includeDrive : settings.mountDrive;
      if (typeof obj.includeDrive === 'boolean' && obj.includeDrive !== settings.mountDrive) {
        await saveSettings(orca, { ...settings, mountDrive: includeDrive });
      }
      const lang = obj.lang === 'en' ? 'en' : (obj.lang === 'zh' ? 'zh' : (settings.lang ?? 'zh'));

      await cancelPendingAuth();

      const pkce = generatePkcePair();
      const server = await startLoopback({ expectedState: pkce.state, lang });
      const scopes = getRequestedScopes(includeDrive);
      const authUrl = buildGoogleAuthUrl({
        clientId: config.clientId,
        redirectUri: server.redirectUri,
        state: pkce.state,
        codeChallenge: pkce.codeChallenge,
        scopes,
      });

      const currentSession = { server, authUrl };
      pendingAuth = currentSession;

      void server.waitForCallback
        .then(async ({ code }) => {
          const tokens = await exchangeCodeForTokens({
            fetchFn,
            config,
            authMode,
            code,
            codeVerifier: pkce.codeVerifier,
            redirectUri: server.redirectUri,
            nowFn,
          });
          const userInfo = await fetchUserProfile({ fetchFn, accessToken: tokens.accessToken });
          const profile: StoredProfile = {
            email: userInfo.email,
            authMode,
            scopes: tokens.scope ? parseScopes(tokens.scope) : scopes,
            updatedAt: nowFn(),
          };
          authGeneration += 1;
          refreshPromise = null;
          lastAccountInfo = null;
          clearRuntimeCaches();
          const persisted = await storeTokens(orca, tokens);
          await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
          const [account, runtimeRes] = await Promise.all([
            loadAccountInfoSafe(tokens.accessToken),
            loadRuntimesSafe(tokens.accessToken),
          ]);
          if (pendingAuth === currentSession) pendingAuth = null;
          orca.panels.post('colab.auth.changed', {
            signedIn: true,
            profile,
            persisted,
            account: account as unknown as JsonValue,
            runtimes: runtimeRes.runtimes as unknown as JsonValue,
            runtimesError: runtimeRes.error,
          });
        })
        .catch(async err => {
          if (pendingAuth === currentSession) pendingAuth = null;
          const message = err instanceof Error ? err.message : String(err);
          if (message === 'OAuth sign-in cancelled') return;
          orca.log(`OAuth flow error: ${message}`);
          const existing = await loadTokens(orca);
          const hasValidSession = Boolean(existing && (nowFn() < existing.expiresAt || existing.refreshToken));
          if (hasValidSession) return;
          orca.panels.post('colab.auth.changed', {
            signedIn: false,
            profile: null,
            error: message,
          });
        });

      return { authUrl, redirectUri: server.redirectUri };
    });

    orca.panels.handle('colab.auth.cancel', async () => {
      await cancelPendingAuth();
      return { ok: true };
    });

    orca.panels.handle('colab.auth.signout', async () => {
      await cancelPendingAuth();
      await clearAuthData(orca);
      orca.panels.post('colab.auth.changed', { signedIn: false, profile: null });
      return { signedIn: false };
    });
  };
}

export async function deactivate() {
  if (activeAuthCleanup) {
    await activeAuthCleanup().catch(() => {});
  }
}

export default createWorkerRuntime();

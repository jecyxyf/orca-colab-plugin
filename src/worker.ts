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

const STORAGE_SETTINGS_KEY = 'colab.settings';
const STORAGE_PROFILE_KEY = 'colab.auth.profile';
const SECRET_TOKENS_KEY = 'colab.oauth.tokens';
const SECRET_CUSTOM_SECRET_KEY = 'colab.oauth.customSecret';

export type StoredSettings = {
  authMode: AuthMode;
  customClientId: string;
  allowedGpus: string[];
  cuCap: number;
  idleMinutes: number;
  mountDrive: boolean;
  highRam: boolean;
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
  allowedGpus: ['NONE', 'T4', 'L4', 'V5E1'],
  cuCap: 100,
  idleMinutes: 30,
  mountDrive: true,
  highRam: true,
  hw: 'T4',
  lang: null,
};

let activeAuthCleanup: (() => Promise<void>) | null = null;

export type WorkerDeps = {
  fetchFn?: FetchLike;
  startLoopback?: typeof startLoopbackAuthServer;
};

export function createWorkerRuntime(deps: WorkerDeps = {}) {
  const fetchFn = deps.fetchFn ?? fetch;
  const startLoopback = deps.startLoopback ?? startLoopbackAuthServer;

  let memoryTokens: TokenPayload | null = null;
  let memoryCustomSecret = '';
  let lastConnectivity: ConnectivityResult | null = null;
  let lastAccountInfo: ColabAccountInfo | null = null;
  let pendingAuth: { server: LoopbackAuthServer; authUrl: string } | null = null;

  const cancelPendingAuth = async () => {
    if (!pendingAuth) return;
    const current = pendingAuth;
    pendingAuth = null;
    await current.server.close().catch(() => {});
  };

  activeAuthCleanup = cancelPendingAuth;

  async function loadSettings(orca: OrcaWorkerApi): Promise<StoredSettings> {
    const raw = await orca.storage.get(STORAGE_SETTINGS_KEY).catch(() => null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ...DEFAULT_SETTINGS, allowedGpus: [...DEFAULT_SETTINGS.allowedGpus] };
    }
    const obj = raw as Record<string, unknown>;
    return {
      authMode: obj.authMode === 'custom' ? 'custom' : 'builtin',
      customClientId: typeof obj.customClientId === 'string' ? obj.customClientId : '',
      allowedGpus: Array.isArray(obj.allowedGpus)
        ? obj.allowedGpus.filter((x): x is string => typeof x === 'string')
        : [...DEFAULT_SETTINGS.allowedGpus],
      cuCap: typeof obj.cuCap === 'number' && Number.isFinite(obj.cuCap) ? obj.cuCap : 100,
      idleMinutes: typeof obj.idleMinutes === 'number' && Number.isFinite(obj.idleMinutes) ? obj.idleMinutes : 30,
      mountDrive: typeof obj.mountDrive === 'boolean' ? obj.mountDrive : true,
      highRam: typeof obj.highRam === 'boolean' ? obj.highRam : true,
      hw: typeof obj.hw === 'string' ? obj.hw : 'T4',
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
    memoryTokens = null;
    lastAccountInfo = null;
    await deleteSecret(orca, SECRET_TOKENS_KEY);
    await orca.storage.delete(STORAGE_PROFILE_KEY).catch(() => {});
  }

  async function loadProfile(orca: OrcaWorkerApi): Promise<StoredProfile | null> {
    const raw = await orca.storage.get(STORAGE_PROFILE_KEY).catch(() => null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const obj = raw as Record<string, unknown>;
    if (typeof obj.email !== 'string') return null;
    const profile: StoredProfile = {
      email: obj.email,
      authMode: obj.authMode === 'custom' ? 'custom' : 'builtin',
      scopes: Array.isArray(obj.scopes) ? obj.scopes.filter((s): s is string => typeof s === 'string') : [],
      updatedAt: typeof obj.updatedAt === 'number' ? obj.updatedAt : Date.now(),
    };
    if (typeof obj.name === 'string') profile.name = obj.name;
    if (typeof obj.picture === 'string') profile.picture = obj.picture;
    return profile;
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

    let currentTokens = tokens;
    const needsRefresh = Date.now() >= tokens.expiresAt - 5 * 60 * 1000;
    if (needsRefresh && tokens.refreshToken) {
      try {
        const { config } = await resolveOAuthConfig(orca, settings, {
          authMode: tokens.authMode,
          customClientId: tokens.clientId,
        });
        currentTokens = await refreshOAuthToken({ fetchFn, config, current: tokens });
        await storeTokens(orca, currentTokens);
      } catch (err) {
        const invalidGrant = Boolean((err as Error & { invalidGrant?: boolean })?.invalidGrant);
        if (invalidGrant) {
          await clearAuthData(orca);
          return { tokens: null, error: 'Google session expired; please sign in again' };
        }
      }
    } else if (needsRefresh && !tokens.refreshToken && Date.now() >= tokens.expiresAt) {
      await clearAuthData(orca);
      return { tokens: null, error: 'Google session expired; please sign in again' };
    }

    return { tokens: currentTokens };
  }

  async function loadAccountInfoSafe(accessToken: string): Promise<ColabAccountInfo> {
    try {
      const info = await fetchColabAccountInfo({ fetchFn, accessToken });
      if (info.source) {
        lastAccountInfo = info;
      }
      return info;
    } catch (err) {
      return {
        tier: lastAccountInfo?.tier ?? null,
        rawTier: lastAccountInfo?.rawTier ?? null,
        cuBalance: lastAccountInfo?.cuBalance ?? null,
        eligibleModels: lastAccountInfo?.eligibleModels ?? null,
        ineligibleModels: lastAccountInfo?.ineligibleModels ?? null,
        consumptionRateHourly: lastAccountInfo?.consumptionRateHourly ?? null,
        assignmentsCount: lastAccountInfo?.assignmentsCount ?? null,
        source: null,
        fetchedAt: Date.now(),
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async function ensureFreshProfile(orca: OrcaWorkerApi, settings: StoredSettings): Promise<{
    signedIn: boolean;
    profile: StoredProfile | null;
    accessToken: string | null;
    error?: string;
  }> {
    const authTokens = await ensureValidTokens(orca, settings);
    if (!authTokens.tokens) {
      return { signedIn: false, profile: null, accessToken: null, ...(authTokens.error ? { error: authTokens.error } : {}) };
    }
    const currentTokens = authTokens.tokens;

    let profile = await loadProfile(orca);
    if (!profile) {
      try {
        const info = await fetchUserProfile({ fetchFn, accessToken: currentTokens.accessToken });
        profile = {
          ...info,
          authMode: currentTokens.authMode,
          scopes: currentTokens.scope ? currentTokens.scope.split(/\s+/).filter(Boolean) : [],
          updatedAt: Date.now(),
        };
        await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
      } catch {
        // Keep token active even if userinfo transiently fails.
      }
    }

    return { signedIn: Boolean(profile), profile, accessToken: currentTokens.accessToken };
  }

  return function activate(orca: OrcaWorkerApi) {
    orca.panels.handle('colab.bootstrap', async () => {
      const settings = await loadSettings(orca);
      const storedSecret = await readSecret(orca, SECRET_CUSTOM_SECRET_KEY);
      const hasCustomSecret = Boolean(storedSecret || memoryCustomSecret);
      const auth = await ensureFreshProfile(orca, settings);
      const account = auth.signedIn && auth.accessToken
        ? await loadAccountInfoSafe(auth.accessToken)
        : null;
      return {
        signedIn: auth.signedIn,
        profile: auth.profile,
        account,
        authError: auth.error ?? null,
        pendingAuthUrl: pendingAuth?.authUrl ?? null,
        settings: {
          ...settings,
          hasCustomSecret,
        },
        lastConnectivity,
      };
    });

    orca.panels.handle('colab.account.info', async () => {
      const settings = await loadSettings(orca);
      const authTokens = await ensureValidTokens(orca, settings);
      if (!authTokens.tokens) {
        return {
          signedIn: false,
          account: null,
          ...(authTokens.error ? { authError: authTokens.error } : {}),
        };
      }
      const account = await loadAccountInfoSafe(authTokens.tokens.accessToken);
      return {
        signedIn: true,
        account,
      };
    });

    orca.panels.handle('colab.connectivity.check', async () => {
      lastConnectivity = await probeColabConnectivity({ fetchFn });
      return lastConnectivity;
    });

    orca.panels.handle('colab.settings.save', async input => {
      const obj = (input && typeof input === 'object' && !Array.isArray(input) ? input : {}) as Record<string, unknown>;
      const prev = await loadSettings(orca);
      const next: StoredSettings = {
        authMode: obj.authMode === 'custom' ? 'custom' : (obj.authMode === 'builtin' ? 'builtin' : prev.authMode),
        customClientId: typeof obj.customClientId === 'string' ? obj.customClientId.trim() : prev.customClientId,
        allowedGpus: Array.isArray(obj.allowedGpus)
          ? obj.allowedGpus.filter((x): x is string => typeof x === 'string')
          : prev.allowedGpus,
        cuCap: typeof obj.cuCap === 'number' && Number.isFinite(obj.cuCap) ? obj.cuCap : prev.cuCap,
        idleMinutes: typeof obj.idleMinutes === 'number' && Number.isFinite(obj.idleMinutes) ? obj.idleMinutes : prev.idleMinutes,
        mountDrive: typeof obj.mountDrive === 'boolean' ? obj.mountDrive : prev.mountDrive,
        highRam: typeof obj.highRam === 'boolean' ? obj.highRam : prev.highRam,
        hw: typeof obj.hw === 'string' ? obj.hw : prev.hw,
        lang: obj.lang === 'zh' || obj.lang === 'en' ? obj.lang : prev.lang,
      };
      await saveSettings(orca, next);

      let secretSaved = true;
      if (typeof obj.customClientSecret === 'string' && obj.customClientSecret.trim()) {
        const trimmed = obj.customClientSecret.trim();
        memoryCustomSecret = trimmed;
        secretSaved = await writeSecret(orca, SECRET_CUSTOM_SECRET_KEY, trimmed);
      } else if (obj.clearCustomSecret === true) {
        memoryCustomSecret = '';
        await deleteSecret(orca, SECRET_CUSTOM_SECRET_KEY);
      }

      const hasCustomSecret = Boolean((await readSecret(orca, SECRET_CUSTOM_SECRET_KEY)) || memoryCustomSecret);
      return { ok: true, settings: { ...next, hasCustomSecret }, secretSaved };
    });

    orca.panels.handle('colab.auth.start', async input => {
      const obj = (input && typeof input === 'object' && !Array.isArray(input) ? input : {}) as Record<string, unknown>;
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
          });
          const userInfo = await fetchUserProfile({ fetchFn, accessToken: tokens.accessToken });
          const profile: StoredProfile = {
            ...userInfo,
            authMode,
            scopes: tokens.scope ? tokens.scope.split(/\s+/).filter(Boolean) : scopes,
            updatedAt: Date.now(),
          };
          const persisted = await storeTokens(orca, tokens);
          await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
          const account = await loadAccountInfoSafe(tokens.accessToken);
          if (pendingAuth === currentSession) pendingAuth = null;
          orca.panels.post('colab.auth.changed', {
            signedIn: true,
            profile,
            persisted,
            account,
          });
        })
        .catch(err => {
          if (pendingAuth === currentSession) pendingAuth = null;
          const message = err instanceof Error ? err.message : String(err);
          if (message === 'OAuth sign-in cancelled') return;
          orca.log(`OAuth flow error: ${message}`);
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

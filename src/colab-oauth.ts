import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';

export type AuthMode = 'builtin' | 'custom';

export type OAuthClientConfig = {
  clientId: string;
  clientSecret: string;
};

export type TokenPayload = {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
  scope: string;
  authMode: AuthMode;
  clientId: string;
};

export type UserProfile = {
  email: string;
  name?: string;
  picture?: string;
};

export type ConnectivityResult = {
  ok: boolean;
  pingMs: number | null;
  colabStatus?: number;
  apiReachable: boolean;
  apiStatus?: number;
  checkedAt: number;
  error?: string;
};

export type SubscriptionTier = 'free' | 'pro' | 'pro_plus';

export type ColabAccountInfo = {
  tier: SubscriptionTier | null;
  rawTier: string | null;
  cuBalance: number | null;
  eligibleModels: string[] | null;
  ineligibleModels: string[] | null;
  consumptionRateHourly: number | null;
  assignmentsCount: number | null;
  source: string | null;
  fetchedAt: number;
  error?: string;
};

// Public desktop OAuth client used by googlecolab/google-colab-cli (Apache-2.0).
export const BUILTIN_OAUTH_CONFIG: OAuthClientConfig = {
  clientId: '764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com',
  clientSecret: 'd-FL95Q19q7MQmFpd7hHD0Ty',
};

const GOOGLE_AUTH_URI = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URI = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URI = 'https://www.googleapis.com/oauth2/v2/userinfo';
const COLAB_WEB_URL = 'https://colab.research.google.com/';
const COLAB_API_URL = 'https://colaboratory.googleapis.com/v1beta/runtimes';
const COLAB_SUBSCRIPTION_URL = 'https://colaboratory.googleapis.com/v1beta/subscription';
const COLAB_USERINFO_URL = 'https://colab.pa.googleapis.com/v1/user-info?get_ccu_consumption_info=true';
const COLAB_CCU_INFO_URL = 'https://colab.research.google.com/tun/m/ccu-info?authuser=0';
const COLAB_CLIENT_AGENT = 'colab-cli';

export const BASE_COLAB_SCOPES = [
  'openid',
  'https://www.googleapis.com/auth/userinfo.profile',
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/colaboratory',
] as const;

export const DRIVE_FILE_SCOPE = 'https://www.googleapis.com/auth/drive.file';

export type FetchLike = typeof fetch;

export function getRequestedScopes(includeDrive: boolean): string[] {
  const scopes: string[] = [...BASE_COLAB_SCOPES];
  if (includeDrive) {
    scopes.push(DRIVE_FILE_SCOPE);
  }
  return scopes;
}

export function generatePkcePair(): { codeVerifier: string; codeChallenge: string; state: string } {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  const state = randomBytes(16).toString('base64url');
  return { codeVerifier, codeChallenge, state };
}

export function buildGoogleAuthUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  scopes: readonly string[];
}): string {
  const url = new URL(GOOGLE_AUTH_URI);
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', params.scopes.join(' '));
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('access_type', 'offline');
  url.searchParams.set('prompt', 'consent');
  return url.toString();
}

function callbackHtml(ok: boolean, lang: 'zh' | 'en', detail?: string): string {
  const title = ok
    ? (lang === 'zh' ? 'Google 授权成功' : 'Google Sign-in Complete')
    : (lang === 'zh' ? 'Google 授权未完成' : 'Google Sign-in Failed');
  const body = ok
    ? (lang === 'zh'
      ? '已完成 Colab 授权，可以关闭当前标签页并返回 Orca。'
      : 'Authorization finished. You may close this tab and return to Orca.')
    : (lang === 'zh'
      ? `授权失败：${escapeHtml(detail || '未知错误')}`
      : `Authorization failed: ${escapeHtml(detail || 'Unknown error')}`);
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><style>body{font-family:system-ui,sans-serif;background:#14161a;color:#f1f3f5;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px}.box{max-width:420px;padding:24px;border-radius:12px;border:1px solid #2e3340;background:#1c1f26;text-align:center}h1{font-size:18px;margin:0 0 8px;color:${ok ? '#4ade80' : '#f87171'}}p{margin:0;font-size:14px;color:#98a1b2;line-height:1.5}</style></head><body><div class="box"><h1>${title}</h1><p>${body}</p></div></body></html>`;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export type LoopbackAuthServer = {
  port: number;
  redirectUri: string;
  waitForCallback: Promise<{ code: string }>;
  close: () => Promise<void>;
};

export async function startLoopbackAuthServer(options: {
  expectedState: string;
  lang?: 'zh' | 'en';
  timeoutMs?: number;
}): Promise<LoopbackAuthServer> {
  const lang = options.lang === 'en' ? 'en' : 'zh';
  const timeoutMs = options.timeoutMs ?? 180_000;

  let settle!: (result: { ok: true; code: string } | { ok: false; error: Error }) => void;
  let settled = false;
  const waitForCallback = new Promise<{ code: string }>((resolve, reject) => {
    settle = result => {
      if (settled) return;
      settled = true;
      if (result.ok) resolve({ code: result.code });
      else reject(result.error);
    };
  });

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    if (reqUrl.pathname === '/favicon.ico') {
      res.writeHead(204);
      res.end();
      return;
    }

    const receivedState = reqUrl.searchParams.get('state');
    if (receivedState !== options.expectedState) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(callbackHtml(false, lang, 'Invalid OAuth state'));
      return;
    }

    const oauthError = reqUrl.searchParams.get('error');
    const code = reqUrl.searchParams.get('code');
    if (oauthError) {
      const desc = reqUrl.searchParams.get('error_description') || oauthError;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(callbackHtml(false, lang, desc));
      settle({ ok: false, error: new Error(`OAuth denied: ${desc}`) });
      void close();
      return;
    }

    if (!code) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(callbackHtml(false, lang, 'Missing authorization code'));
      settle({ ok: false, error: new Error('OAuth callback missing code') });
      void close();
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(callbackHtml(true, lang));
    settle({ ok: true, code });
    void close();
  });

  const timer = setTimeout(() => {
    settle({ ok: false, error: new Error('OAuth sign-in timed out') });
    void close();
  }, timeoutMs);

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    if (!settled) {
      settle({ ok: false, error: new Error('OAuth sign-in cancelled') });
    }
    await new Promise<void>(resolve => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
  };

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    await close();
    throw new Error('Failed to bind local OAuth callback port');
  }

  return {
    port: addr.port,
    redirectUri: `http://127.0.0.1:${addr.port}`,
    waitForCallback,
    close,
  };
}

export async function exchangeCodeForTokens(params: {
  fetchFn?: FetchLike;
  config: OAuthClientConfig;
  authMode: AuthMode;
  code: string;
  codeVerifier: string;
  redirectUri: string;
}): Promise<TokenPayload> {
  const fetchFn = params.fetchFn ?? fetch;
  const body = new URLSearchParams({
    client_id: params.config.clientId,
    client_secret: params.config.clientSecret,
    code: params.code,
    code_verifier: params.codeVerifier,
    redirect_uri: params.redirectUri,
    grant_type: 'authorization_code',
  });

  const res = await fetchFn(GOOGLE_TOKEN_URI, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
    signal: AbortSignal.timeout(15_000),
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.access_token !== 'string') {
    const detail = formatOAuthError(json, res.status);
    throw new Error(`Token exchange failed: ${detail}`);
  }

  const expiresInSec = typeof json.expires_in === 'number' ? json.expires_in : 3600;
  return {
    accessToken: json.access_token,
    refreshToken: typeof json.refresh_token === 'string' ? json.refresh_token : undefined,
    expiresAt: Date.now() + expiresInSec * 1000,
    scope: typeof json.scope === 'string' ? json.scope : '',
    authMode: params.authMode,
    clientId: params.config.clientId,
  };
}

export async function refreshOAuthToken(params: {
  fetchFn?: FetchLike;
  config: OAuthClientConfig;
  current: TokenPayload;
}): Promise<TokenPayload> {
  if (!params.current.refreshToken) {
    throw new Error('Missing refresh token');
  }
  const fetchFn = params.fetchFn ?? fetch;
  const body = new URLSearchParams({
    client_id: params.config.clientId,
    client_secret: params.config.clientSecret,
    refresh_token: params.current.refreshToken,
    grant_type: 'refresh_token',
  });

  const res = await fetchFn(GOOGLE_TOKEN_URI, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
    signal: AbortSignal.timeout(15_000),
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.access_token !== 'string') {
    const detail = formatOAuthError(json, res.status);
    const err = new Error(`Token refresh failed: ${detail}`) as Error & { invalidGrant?: boolean };
    if (json?.error === 'invalid_grant' || res.status === 401) {
      err.invalidGrant = true;
    }
    throw err;
  }

  const expiresInSec = typeof json.expires_in === 'number' ? json.expires_in : 3600;
  return {
    ...params.current,
    accessToken: json.access_token,
    expiresAt: Date.now() + expiresInSec * 1000,
    scope: typeof json.scope === 'string' ? json.scope : params.current.scope,
  };
}

export async function fetchUserProfile(params: {
  fetchFn?: FetchLike;
  accessToken: string;
}): Promise<UserProfile> {
  const fetchFn = params.fetchFn ?? fetch;
  const res = await fetchFn(GOOGLE_USERINFO_URI, {
    method: 'GET',
    headers: { Authorization: `Bearer ${params.accessToken}` },
    signal: AbortSignal.timeout(10_000),
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.email !== 'string') {
    const detail = formatOAuthError(json, res.status);
    throw new Error(`Failed to fetch Google profile: ${detail}`);
  }
  const profile: UserProfile = { email: json.email };
  if (typeof json.name === 'string') profile.name = json.name;
  if (typeof json.picture === 'string') profile.picture = json.picture;
  return profile;
}

export async function probeColabConnectivity(params: {
  fetchFn?: FetchLike;
  timeoutMs?: number;
} = {}): Promise<ConnectivityResult> {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 8_000;
  const startedAt = performance.now();
  const checkedAt = Date.now();

  try {
    const [webRes, apiRes] = await Promise.all([
      fetchFn(COLAB_WEB_URL, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      }),
      fetchFn(COLAB_API_URL, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      }).catch(() => null),
    ]);

    await webRes.body?.cancel().catch(() => {});
    await apiRes?.body?.cancel().catch(() => {});

    const pingMs = Math.max(1, Math.round(performance.now() - startedAt));
    const colabStatus = webRes.status;
    const apiStatus = apiRes?.status;
    const ok = colabStatus >= 200 && colabStatus < 500;
    const apiReachable = apiStatus != null && apiStatus < 500;

    return {
      ok,
      pingMs,
      colabStatus,
      apiReachable,
      ...(apiStatus != null ? { apiStatus } : {}),
      checkedAt,
      ...(ok ? {} : { error: `HTTP ${colabStatus}` }),
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      pingMs: null,
      apiReachable: false,
      checkedAt,
      error: message,
    };
  }
}

export function stripXssiPrefix(text: string): string {
  return text.replace(/^\)\]\}'[,\s]*/, '');
}

async function parseColabJsonSafe(res: Response): Promise<Record<string, unknown> | null> {
  try {
    const raw = await res.text();
    const cleaned = stripXssiPrefix(raw).trim();
    if (!cleaned) return null;
    const data = JSON.parse(cleaned);
    return data && typeof data === 'object' && !Array.isArray(data) ? (data as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function normalizeSubscriptionTier(value: unknown): SubscriptionTier | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value === 2) return 'pro_plus';
    if (value === 1) return 'pro';
    if (value === 0) return 'free';
    return null;
  }
  if (typeof value !== 'string') return null;
  const upper = value.trim().toUpperCase();
  if (!upper || upper.includes('UNSPECIFIED')) return null;
  if (upper.includes('PRO_PLUS') || upper.includes('PRO+') || upper === '2') return 'pro_plus';
  if (upper === 'SUBSCRIPTION_TIER_PRO' || upper === 'PRO' || upper === '1') return 'pro';
  if (upper.includes('FREE') || upper === 'NONE' || upper === 'SUBSCRIPTION_TIER_NONE' || upper === '0') return 'free';
  return null;
}

function normalizeAcceleratorModel(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let norm = raw.trim().toUpperCase();
  if (!norm) return null;
  norm = norm.replace(/^NVIDIA_TESLA_/, '').replace(/^NVIDIA_/, '');
  if (norm === 'V5E-1' || norm === 'V5E') return 'V5E1';
  if (norm === 'V6E-1' || norm === 'V6E') return 'V6E1';
  return norm;
}

function collectModelArrays(...inputs: unknown[]): string[] | null {
  let sawArray = false;
  const seen = new Set<string>();
  for (const input of inputs) {
    if (!Array.isArray(input)) continue;
    sawArray = true;
    for (const item of input) {
      const model = normalizeAcceleratorModel(item);
      if (model) seen.add(model);
    }
  }
  return sawArray ? Array.from(seen) : null;
}

function extractEligibleAccelerators(input: unknown): string[] | null {
  if (!Array.isArray(input)) return null;
  const seen = new Set<string>();
  for (const entry of input) {
    if (typeof entry === 'string') {
      const model = normalizeAcceleratorModel(entry);
      if (model) seen.add(model);
      continue;
    }
    if (!entry || typeof entry !== 'object') continue;
    const obj = entry as Record<string, unknown>;
    if (Array.isArray(obj.models)) {
      for (const rawModel of obj.models) {
        const model = normalizeAcceleratorModel(rawModel);
        if (model) seen.add(model);
      }
    }
    if (typeof obj.model === 'string') {
      const model = normalizeAcceleratorModel(obj.model);
      if (model) seen.add(model);
    }
  }
  return Array.from(seen);
}

async function fetchColabEndpointJson(params: {
  fetchFn: FetchLike;
  url: string;
  accessToken: string;
  timeoutMs: number;
  headers?: Record<string, string>;
}): Promise<{ ok: boolean; status: number | null; json: Record<string, unknown> | null; error?: string }> {
  try {
    const res = await params.fetchFn(params.url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${params.accessToken}`,
        Accept: 'application/json',
        ...params.headers,
      },
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    const json = res.ok ? await parseColabJsonSafe(res) : null;
    if (!res.ok) {
      return { ok: false, status: res.status, json: null, error: `HTTP ${res.status}` };
    }
    return { ok: Boolean(json), status: res.status, json, ...(json ? {} : { error: 'Invalid JSON' }) };
  } catch (err) {
    return { ok: false, status: null, json: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function readFiniteNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** Query Google Colab subscription tier, CU balance, and eligible accelerators. */
export async function fetchColabAccountInfo(params: {
  fetchFn?: FetchLike;
  accessToken: string;
  timeoutMs?: number;
}): Promise<ColabAccountInfo> {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 8_000;
  const fetchedAt = Date.now();

  const [subRes, userRes] = await Promise.all([
    fetchColabEndpointJson({
      fetchFn,
      url: COLAB_SUBSCRIPTION_URL,
      accessToken: params.accessToken,
      timeoutMs,
      headers: { 'X-Colab-Client-Agent': COLAB_CLIENT_AGENT },
    }),
    fetchColabEndpointJson({
      fetchFn,
      url: COLAB_USERINFO_URL,
      accessToken: params.accessToken,
      timeoutMs,
      headers: { 'X-Colab-Client-Agent': COLAB_CLIENT_AGENT },
    }),
  ]);

  const userBalance = readFiniteNumber(userRes.json?.paidComputeUnitsBalance);
  const userEligible = extractEligibleAccelerators(userRes.json?.eligibleAccelerators);
  const needCcuFallback = !userRes.ok || (userBalance === null && userEligible === null);

  const ccuRes = needCcuFallback
    ? await fetchColabEndpointJson({
        fetchFn,
        url: COLAB_CCU_INFO_URL,
        accessToken: params.accessToken,
        timeoutMs,
        headers: { 'X-Colab-Client-Agent': COLAB_CLIENT_AGENT },
      })
    : null;

  const sources: string[] = [];
  if (subRes.ok) sources.push('subscription');
  if (userRes.ok) sources.push('user-info');
  if (ccuRes?.ok) sources.push('ccu-info');

  const rawTierVal = userRes.json?.subscriptionTier ?? subRes.json?.tier ?? ccuRes?.json?.subscriptionTier ?? null;
  const rawTier = rawTierVal == null ? null : String(rawTierVal);
  const tier = normalizeSubscriptionTier(userRes.json?.subscriptionTier)
    ?? normalizeSubscriptionTier(subRes.json?.tier)
    ?? normalizeSubscriptionTier(ccuRes?.json?.subscriptionTier);

  const cuBalance = userBalance ?? readFiniteNumber(ccuRes?.json?.currentBalance);
  const eligibleModels = userEligible
    ?? collectModelArrays(ccuRes?.json?.eligibleGpus, ccuRes?.json?.eligibleTpus);
  const ineligibleModels = collectModelArrays(ccuRes?.json?.ineligibleGpus, ccuRes?.json?.ineligibleTpus);
  const consumptionRateHourly = readFiniteNumber(ccuRes?.json?.consumptionRateHourly);
  const assignmentsCount = readFiniteNumber(ccuRes?.json?.assignmentsCount);

  if (sources.length === 0) {
    const errors = [
      subRes.error ? `subscription: ${subRes.error}` : '',
      userRes.error ? `user-info: ${userRes.error}` : '',
      ccuRes?.error ? `ccu-info: ${ccuRes.error}` : '',
    ].filter(Boolean);
    return {
      tier: null,
      rawTier: null,
      cuBalance: null,
      eligibleModels: null,
      ineligibleModels: null,
      consumptionRateHourly: null,
      assignmentsCount: null,
      source: null,
      fetchedAt,
      error: errors.join('; ') || 'Failed to query Colab account info',
    };
  }

  return {
    tier,
    rawTier,
    cuBalance,
    eligibleModels,
    ineligibleModels,
    consumptionRateHourly,
    assignmentsCount,
    source: sources.join('+'),
    fetchedAt,
  };
}

async function parseJsonSafe(res: Response): Promise<Record<string, unknown> | null> {
  try {
    const data = await res.json();
    return data && typeof data === 'object' ? (data as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function formatOAuthError(json: Record<string, unknown> | null, status: number): string {
  const err = typeof json?.error === 'string' ? json.error : '';
  const desc = typeof json?.error_description === 'string' ? json.error_description : '';
  if (err && desc) return `${err} (${desc})`;
  if (err) return err;
  return `HTTP ${status}`;
}

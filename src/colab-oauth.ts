import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import { listenLoopback } from './loopback.ts';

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
};

export type ConnectivityResult = {
  ok: boolean;
  pingMs: number | null;
  error?: string;
  checks: Array<{
    target: 'colab' | 'callback' | 'token' | 'profile';
    host: string;
    ok: boolean;
    pingMs: number | null;
    status?: number;
    error?: string;
  }>;
};

export type ColabCcuInfo = {
  cuBalance: number | null;
  eligibleModels: string[] | null;
  consumptionRateHourly: number | null;
  assignmentsCount: number | null;
  error?: string;
};

export type ColabAccountInfo = ColabCcuInfo;

// Public desktop OAuth client used by googlecolab/google-colab-cli (Apache-2.0).
export const BUILTIN_OAUTH_CONFIG: OAuthClientConfig = {
  clientId: '764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com',
  clientSecret: 'd-FL95Q19q7MQmFpd7hHD0Ty',
};

const GOOGLE_AUTH_URI = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URI = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URI = 'https://www.googleapis.com/oauth2/v2/userinfo';
export const LOGIN_REQUEST_TIMEOUT_MS = 60_000;
export const LOGIN_CALLBACK_TIMEOUT_MS = 180_000;
const COLAB_WEB_URL = 'https://colab.research.google.com/';
const COLAB_CCU_INFO_URL = 'https://colab.research.google.com/tun/m/ccu-info?authuser=0';
export const COLAB_CLIENT_AGENT = 'colab-cli';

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

type AuthText = (key: string, ...args: string[]) => string;

function callbackHtml(ok: boolean, lang: string, t: AuthText, detail = ''): string {
  const title = escapeHtml(t(ok ? 'oauth-ok' : 'oauth-fail'));
  const body = escapeHtml(ok ? t('oauth-return') : t('oauth-denied', detail));
  return `<!doctype html><html lang="${escapeHtml(lang)}" dir="auto"><head><meta charset="utf-8"><title>${title}</title><style>body{font-family:system-ui,sans-serif;background:#14161a;color:#f1f3f5;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px}.box{max-width:420px;padding:24px;border-radius:12px;border:1px solid #2e3340;background:#1c1f26;text-align:center}h1{font-size:18px;margin:0 0 8px;color:${ok ? '#4ade80' : '#f87171'}}p{margin:0;font-size:14px;color:#98a1b2;line-height:1.5}</style></head><body><div class="box"><h1>${title}</h1><p>${body}</p></div></body></html>`;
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
  lang?: string;
  translate?: AuthText;
  timeoutMs?: number;
}): Promise<LoopbackAuthServer> {
  const lang = options.lang ?? 'zh-CN';
  // The standalone CLI ships as one file, without the plugin dictionaries.
  const t: AuthText = options.translate ?? ((key, detail) => ((lang === 'en' ? {
    'oauth-ok': 'Google authorization received',
    'oauth-fail': 'Google sign-in failed',
    'oauth-return': 'Return to Orca to check the sign-in result. You can close this tab.',
    'oauth-denied': 'Authorization failed: ' + detail,
    'oauth-invalid': 'Invalid OAuth state',
    'oauth-missing': 'Missing authorization code',
  } : {
    'oauth-ok': '已收到 Google 授权',
    'oauth-fail': 'Google 授权未完成',
    'oauth-return': '请返回 Orca 查看登录结果。可以关闭此标签页。',
    'oauth-denied': '授权失败：' + detail,
    'oauth-invalid': '授权状态无效',
    'oauth-missing': '缺少授权码',
  })[key] ?? key));
  const timeoutMs = options.timeoutMs ?? LOGIN_CALLBACK_TIMEOUT_MS;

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
      res.end(callbackHtml(false, lang, t, t('oauth-invalid')));
      return;
    }

    const oauthError = reqUrl.searchParams.get('error');
    const code = reqUrl.searchParams.get('code');
    if (oauthError) {
      const desc = reqUrl.searchParams.get('error_description') || oauthError;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(callbackHtml(false, lang, t, desc));
      settle({ ok: false, error: Object.assign(new Error(`OAuth denied: ${desc}`), { oauthCode: oauthError }) });
      void close();
      return;
    }

    if (!code) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(callbackHtml(false, lang, t, t('oauth-missing')));
      settle({ ok: false, error: new Error('OAuth callback missing code') });
      void close();
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(callbackHtml(true, lang, t));
    settle({ ok: true, code });
    void close();
  });

  const port = await listenLoopback(server);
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

  return {
    port,
    redirectUri: `http://127.0.0.1:${port}`,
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
  nowFn?: () => number;
}): Promise<TokenPayload> {
  const fetchFn = params.fetchFn ?? fetch;
  const nowFn = params.nowFn ?? Date.now;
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
    signal: AbortSignal.timeout(LOGIN_REQUEST_TIMEOUT_MS),
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.access_token !== 'string') {
    const detail = formatOAuthError(json, res.status);
    throw Object.assign(new Error(`Token exchange failed: ${detail}`), { status: res.status, oauthCode: json?.error });
  }

  const expiresInSec = typeof json.expires_in === 'number' ? json.expires_in : 3600;
  return {
    accessToken: json.access_token,
    ...(typeof json.refresh_token === 'string' && json.refresh_token ? { refreshToken: json.refresh_token } : {}),
    expiresAt: nowFn() + expiresInSec * 1000,
    scope: typeof json.scope === 'string' ? json.scope : '',
    authMode: params.authMode,
    clientId: params.config.clientId,
  };
}

export async function refreshOAuthToken(params: {
  fetchFn?: FetchLike;
  config: OAuthClientConfig;
  current: TokenPayload;
  nowFn?: () => number;
}): Promise<TokenPayload> {
  if (!params.current.refreshToken) {
    throw new Error('Missing refresh token');
  }
  const fetchFn = params.fetchFn ?? fetch;
  const nowFn = params.nowFn ?? Date.now;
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
  const refreshToken = typeof json.refresh_token === 'string' && json.refresh_token
    ? json.refresh_token
    : params.current.refreshToken;
  return {
    ...params.current,
    accessToken: json.access_token,
    refreshToken,
    expiresAt: nowFn() + expiresInSec * 1000,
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
    signal: AbortSignal.timeout(LOGIN_REQUEST_TIMEOUT_MS),
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.email !== 'string') {
    const detail = formatOAuthError(json, res.status);
    throw Object.assign(new Error(`Failed to fetch Google profile: ${detail}`), { status: res.status });
  }
  return { email: json.email };
}

// Never put raw provider messages, callback URLs, request bodies or credentials in diagnostics.
export function loginFailureReason(error: unknown): string {
  const err = error as { name?: string; message?: string; status?: number; oauthCode?: unknown;
    code?: unknown; cause?: { code?: unknown } } | null;
  if (err?.name === 'TimeoutError' || /timed out|timeout|ETIMEDOUT/i.test(err?.message ?? '')) return 'timeout';
  if (typeof err?.oauthCode === 'string' &&
      /^(access_denied|invalid_grant|invalid_client|invalid_request|invalid_scope|unauthorized_client|server_error|temporarily_unavailable)$/.test(err.oauthCode)) {
    return err.oauthCode;
  }
  if (typeof err?.status === 'number') return err.status >= 400 ? `HTTP ${err.status}` : 'invalid_response';
  const code = err?.cause?.code ?? err?.code;
  if (typeof code === 'string' &&
      /^(ENOTFOUND|ECONNRESET|EAI_AGAIN|ECONNREFUSED|ENETUNREACH|ETIMEDOUT|EHOSTUNREACH|UND_ERR_CONNECT_TIMEOUT|CERT_HAS_EXPIRED|UNABLE_TO_VERIFY_LEAF_SIGNATURE)$/.test(code)) return code;
  if (err?.message === 'OAuth callback missing code') return 'missing_code';
  if (err?.name === 'TypeError') return 'network_error';
  return 'error';
}

export async function probeColabConnectivity(params: {
  fetchFn?: FetchLike;
  timeoutMs?: number;
} = {}): Promise<ConnectivityResult> {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 8_000;
  type Check = ConnectivityResult['checks'][number];
  async function probe(target: Check['target'], url: string, expected: number[] = []): Promise<Check> {
    const host = new URL(url).hostname;
    const startedAt = performance.now();
    try {
      const res = await fetchFn(url, {
        method: 'GET', credentials: 'omit', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
      });
      const pingMs = Math.max(1, Math.round(performance.now() - startedAt));
      await res.body?.cancel().catch(() => {});
      const ok = (res.status >= 200 && res.status < 400) || expected.includes(res.status);
      return { target, host, ok, status: res.status, pingMs, ...(ok ? {} : { error: `HTTP ${res.status}` }) };
    } catch (err) {
      return { target, host, ok: false, pingMs: null, error: loginFailureReason(err) };
    }
  }
  // Only test reachability. A GET to the POST-only endpoint and an anonymous
  // profile request normally return a method error and an auth challenge.
  const checks = await Promise.all([
    probe('colab', COLAB_WEB_URL),
    probe('callback', new URL(GOOGLE_AUTH_URI).origin + '/'),
    probe('token', GOOGLE_TOKEN_URI, [400, 404, 405]),
    probe('profile', GOOGLE_USERINFO_URI, [400, 401]),
  ]);
  const failed = checks.find(check => !check.ok);
  return { ok: !failed, pingMs: checks[0].pingMs, checks, ...(failed ? { error: failed.error } : {}) };
}

export function stripXssiPrefix(text: string): string {
  return text.replace(/^\)\]\}'[,\s]*/, '');
}

export async function parseColabJsonValueSafe(source: Response | string): Promise<unknown> {
  try {
    const text = typeof source === 'string' ? source : await source.text();
    return JSON.parse(stripXssiPrefix(text).trim()) as unknown;
  } catch {
    return null;
  }
}

export async function parseColabJsonSafe(source: Response | string): Promise<Record<string, unknown> | null> {
  const value = await parseColabJsonValueSafe(source);
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

export function normalizeAcceleratorModel(raw: unknown): string | null {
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

export function readFiniteNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** Query Google Colab CU balance, burn rate, and eligible accelerators via ccu-info. */
export async function fetchColabAccountInfo(params: {
  fetchFn?: FetchLike;
  accessToken: string;
  timeoutMs?: number;
}): Promise<ColabCcuInfo> {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 8_000;
  const failed = (error: string): ColabCcuInfo => ({
    cuBalance: null, eligibleModels: null, consumptionRateHourly: null, assignmentsCount: null, error,
  });

  try {
    const res = await fetchFn(COLAB_CCU_INFO_URL, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${params.accessToken}`,
        Accept: 'application/json',
        'X-Colab-Client-Agent': COLAB_CLIENT_AGENT,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return failed(`HTTP ${res.status}`);
    const json = await parseColabJsonSafe(res);
    if (!json) return failed('Invalid JSON');
    return {
      cuBalance: readFiniteNumber(json.currentBalance),
      eligibleModels: collectModelArrays(json.eligibleGpus, json.eligibleTpus),
      consumptionRateHourly: readFiniteNumber(json.consumptionRateHourly),
      assignmentsCount: readFiniteNumber(json.assignmentsCount),
    };
  } catch (err) {
    return failed(err instanceof Error ? err.message : String(err));
  }
}

async function parseJsonSafe(res: Response): Promise<Record<string, unknown> | null> {
  try {
    const data = await res.json();
    return data && typeof data === 'object' ? (data as Record<string, unknown>) : null;
  } catch (err) {
    if (err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError')) throw err;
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

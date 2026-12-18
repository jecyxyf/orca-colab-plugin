import { randomUUID } from 'node:crypto';
import {
  COLAB_CLIENT_AGENT,
  normalizeAcceleratorModel,
  parseColabJsonSafe,
  readFiniteNumber,
  stripXssiPrefix,
  type FetchLike,
} from './colab-oauth.ts';

const COLAB_ASSIGN_URL = 'https://colab.research.google.com/tun/m/assign';
const COLAB_ASSIGNMENTS_URL = 'https://colab.research.google.com/tun/m/assignments?authuser=0';
const COLAB_UNASSIGN_BASE_URL = 'https://colab.research.google.com/tun/m/unassign';
const COLAB_NOTEBOOK_URL = 'https://colab.research.google.com/notebooks/empty.ipynb';

const SAFE_ENDPOINT_RE = /^[A-Za-z0-9._:~-]+$/;
const ACTIVE_KERNEL_STATES = new Set(['busy', 'starting']);

export const PROXY_REFRESH_WINDOW_MS = 5 * 60 * 1000;

/** Accelerators that support explicit standard vs high-RAM shape selection. */
export const HIGH_MEM_MACHINES = new Set(['NONE', 'T4', 'A100']);

export type RuntimeVariant = 'DEFAULT' | 'GPU' | 'TPU';

export type RuntimeProxyCredentials = {
  url: string;
  token: string;
  expiresAt: number;
};

export type ListedAssignment = {
  endpoint: string;
  accelerator: string;
  variant: RuntimeVariant;
  machineShape: number;
  highRam: boolean;
  proxy: RuntimeProxyCredentials | null;
};

export type RuntimeSummary = {
  id: string;
  accelerator: string;
  variant: RuntimeVariant;
  highRam: boolean;
  firstSeenAt: number;
  colabUrl: string;
};

export type GpuResourceSnapshot = {
  name: string;
  memoryUsedBytes: number;
  memoryTotalBytes: number;
  gpuUtilization: number | null;
  memoryUtilization: number | null;
};

export type ResourceSnapshot = {
  memoryUsedBytes: number | null;
  memoryTotalBytes: number | null;
  diskUsedBytes: number | null;
  diskTotalBytes: number | null;
  diskLabel: string | null;
  gpus: GpuResourceSnapshot[];
  kernelCount: number;
  activeKernelCount: number;
};

export type KernelInfo = {
  id: string;
  name: string;
  executionState: string | null;
  connections: number | null;
};

export type ListAssignmentsResult = {
  ok: boolean;
  assignments: ListedAssignment[];
  status?: number;
  error?: string;
};

export type UnassignResult = {
  ok: boolean;
  status?: number;
  notFound?: boolean;
  error?: string;
};

export type AssignOutcome = 'ok' | 'quota' | 'denylisted' | 'tos' | 'captcha' | 'too_many' | 'error';

export type AssignRuntimeResult =
  | { ok: true; assignment: ListedAssignment; rawSpec: AssignedRuntimeCandidate; reused?: boolean }
  | { ok: false; outcome: AssignOutcome; status?: number; shouldPromptRecaptcha?: boolean; error: string };

export type RestartKernelsResult = {
  ok: boolean;
  restartedCount: number;
  failedCount: number;
  message: string;
  status?: number;
  error?: string;
};

export type FetchSnapshotResult =
  | { ok: true; snapshot: ResourceSnapshot }
  | { ok: false; status?: number; error: string };

export type RequestedAssignmentSpec = {
  accelerator: string;
  variant?: RuntimeVariant | number | string;
  highRam?: boolean;
};

export type AssignedRuntimeCandidate = {
  endpoint: string;
  accelerator?: string | null;
  variant?: RuntimeVariant | number | string | null;
  machineShape?: number | string | null;
  highRam?: boolean | null;
};

export type VerifiedAssignmentSpec = {
  endpoint: string;
  accelerator: string | null;
  variant: RuntimeVariant | null;
  highRam: boolean | null;
};

export type VerifyAssignmentResult = {
  matched: boolean;
  released: boolean;
  reason: string;
  actual: VerifiedAssignmentSpec;
};

export function isValidEndpoint(endpoint: string): boolean {
  if (!endpoint || endpoint === '.' || endpoint === '..' || endpoint.includes('..')) {
    return false;
  }
  return SAFE_ENDPOINT_RE.test(endpoint);
}

/**
 * Validate that a runtime proxy URL uses HTTPS without embedded credentials
 * and belongs to a *.colab.dev or *.google.com subdomain.
 */
export function normalizeTrustedProxyBase(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    const isColabDev = host.endsWith('.colab.dev') && host.length > '.colab.dev'.length;
    const isGoogle = host.endsWith('.google.com') && host.length > '.google.com'.length;
    if (!isColabDev && !isGoogle) return null;
    const pathname = parsed.pathname.replace(/\/+$/, '');
    return `${parsed.origin}${pathname}`;
  } catch {
    return null;
  }
}

export function isTrustedProxyUrl(rawUrl: string): boolean {
  return normalizeTrustedProxyBase(rawUrl) !== null;
}

/**
 * Build a Colab web URL targeting an existing tunnel runtime without calling assign.
 * The `dbu` query parameter is percent-encoded; `#datalabBackendUrl=` stays raw.
 */
export function buildColabUrl(endpoint: string): string {
  const dbu = encodeURIComponent(`/tun/m/${endpoint}`);
  return `${COLAB_NOTEBOOK_URL}?dbu=${dbu}#datalabBackendUrl=https://colab.research.google.com/tun/m/${endpoint}`;
}

/** Generate a 44-char notebook hash matching Colab's `^[a-zA-Z0-9\-_.]{44}$` format. */
export function generateNotebookHash(): string {
  return randomUUID().replace(/-/g, '_').padEnd(44, '.');
}

export function parseVariant(raw: unknown): RuntimeVariant {
  if (raw === undefined || raw === null || raw === 0) return 'DEFAULT';
  if (raw === 1) return 'GPU';
  if (raw === 2) return 'TPU';
  if (typeof raw === 'string') {
    const norm = raw.trim().toUpperCase();
    if (norm === '1' || norm === 'GPU' || norm === 'ASSIGNMENT_VARIANT_GPU') return 'GPU';
    if (norm === '2' || norm === 'TPU' || norm === 'ASSIGNMENT_VARIANT_TPU') return 'TPU';
  }
  return 'DEFAULT';
}

export function parseMachineShape(raw: unknown): number {
  if (raw === undefined || raw === null || raw === 0) return 0;
  if (raw === 1) return 1;
  if (typeof raw === 'boolean') return raw ? 1 : 0;
  if (typeof raw === 'string') {
    const norm = raw.trim().toUpperCase();
    if (norm === '1' || norm === 'HIGHMEM' || norm === 'HIGH_MEM' || norm === 'HIGH_RAM' || norm === 'SHAPE_HIGHMEM') {
      return 1;
    }
  }
  return 0;
}

export function parseAccelerator(raw: unknown): string {
  return normalizeAcceleratorModel(raw) ?? 'NONE';
}

/** Array-safe JSON parser that strips Colab's optional XSSI prefix first. */
export async function parseColabJsonValueSafe(res: Response): Promise<unknown | null> {
  try {
    const raw = await res.text();
    const cleaned = stripXssiPrefix(raw).trim();
    if (!cleaned) return null;
    return JSON.parse(cleaned) as unknown;
  } catch {
    return null;
  }
}

function redactSensitiveText(text: string, secrets?: readonly string[]): string {
  let safe = text
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\b(X-Goog-Colab-Token|X-Colab-Runtime-Proxy-Token|Authorization)\s*[:=]\s*\S+/gi, '$1: [redacted]')
    .replace(/([?&](?:nbh|token|access_token|refresh_token|client_secret|code|key)=)[^&\s#]+/gi, '$1[redacted]')
    .replace(/(https?:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1[redacted]@');
  if (secrets) {
    for (const secret of secrets) {
      if (secret && secret.length >= 6) {
        safe = safe.split(secret).join('[redacted]');
      }
    }
  }
  return safe;
}

function errorMessage(err: unknown, secrets?: readonly string[]): string {
  let raw: string;
  if (err instanceof Error) {
    const trimmed = err.message.trim();
    if (trimmed) {
      raw = trimmed;
    } else if (err.name === 'TimeoutError') {
      raw = 'Request timed out';
    } else if (err.name === 'AbortError') {
      raw = 'Request was aborted';
    } else {
      raw = err.name || 'Unknown error';
    }
  } else {
    raw = String(err);
  }
  return redactSensitiveText(raw, secrets);
}

function buildTunnelHeaders(accessToken: string): Record<string, string> {
  return {
    Authorization: `Bearer ${accessToken}`,
    Accept: 'application/json',
    'X-Colab-Client-Agent': COLAB_CLIENT_AGENT,
  };
}

function buildTunnelPostHeaders(accessToken: string, xsrfToken: string): Record<string, string> {
  return {
    ...buildTunnelHeaders(accessToken),
    'X-Goog-Colab-Token': xsrfToken,
    'Content-Type': 'application/json',
  };
}

function buildProxyHeaders(proxyToken: string, accessToken?: string): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Colab-Runtime-Proxy-Token': proxyToken,
    'X-Colab-Client-Agent': COLAB_CLIENT_AGENT,
    Accept: 'application/json',
  };
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }
  return headers;
}

function parseProxyCredentials(raw: unknown, nowMs: number): RuntimeProxyCredentials | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const url = typeof obj.url === 'string' ? obj.url.trim() : '';
  const token = typeof obj.token === 'string' ? obj.token.trim() : '';
  if (!url || !token) return null;
  const ttlSec = readFiniteNumber(obj.tokenExpiresInSeconds);
  const expiresInSec = ttlSec !== null && ttlSec >= 0 ? ttlSec : 3600;
  return {
    url,
    token,
    expiresAt: nowMs + expiresInSec * 1000,
  };
}

function parseListedAssignment(
  item: Record<string, unknown>,
  endpoint: string,
  nowMs: number
): ListedAssignment {
  const machineShape = parseMachineShape(item.machineShape);
  return {
    endpoint,
    accelerator: parseAccelerator(item.accelerator),
    variant: parseVariant(item.variant),
    machineShape,
    highRam: machineShape === 1,
    proxy: parseProxyCredentials(item.runtimeProxyInfo, nowMs),
  };
}

function buildAssignedRuntime(
  json: Record<string, unknown>,
  endpoint: string,
  nowMs: number
): { assignment: ListedAssignment; rawSpec: AssignedRuntimeCandidate } {
  return {
    assignment: parseListedAssignment(json, endpoint, nowMs),
    rawSpec: {
      endpoint,
      accelerator: typeof json.accelerator === 'string' ? json.accelerator : null,
      variant: typeof json.variant === 'string' || typeof json.variant === 'number' ? json.variant : null,
      machineShape:
        typeof json.machineShape === 'string' || typeof json.machineShape === 'number'
          ? json.machineShape
          : null,
    },
  };
}

function readEndpointField(json: Record<string, unknown> | null): string {
  return typeof json?.endpoint === 'string' ? json.endpoint.trim() : '';
}

function buildAssignUrl(params: {
  nbh: string;
  variant: RuntimeVariant;
  accelerator: string;
  highRam: boolean;
}): string {
  const url = new URL(COLAB_ASSIGN_URL);
  url.searchParams.set('authuser', '0');
  url.searchParams.set('nbh', params.nbh);
  url.searchParams.set('variant', params.variant);
  url.searchParams.set('accelerator', params.accelerator);
  if (params.highRam && HIGH_MEM_MACHINES.has(params.accelerator)) {
    url.searchParams.set('shape', 'hm');
  }
  return url.toString();
}

function mapAssignOutcomeError(rawOutcome: unknown, status: number): AssignRuntimeResult | null {
  if (rawOutcome === 1 || rawOutcome === 2) {
    return {
      ok: false,
      outcome: 'quota',
      status,
      error: rawOutcome === 2
        ? 'Colab compute usage quota exceeded'
        : 'Insufficient Colab quota for requested accelerator',
    };
  }
  if (rawOutcome === 5) {
    return {
      ok: false,
      outcome: 'denylisted',
      status,
      error: 'Account is temporarily restricted from Colab runtime assignment',
    };
  }
  return null;
}

function isTosStatus(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

function tosErrorResult(status: number): AssignRuntimeResult {
  return {
    ok: false,
    outcome: 'tos',
    status,
    error: `Colab runtime unavailable or Terms of Service acceptance required in browser (HTTP ${status})`,
  };
}

type RecoveryProbeResult =
  | { recovered: AssignRuntimeResult; retryable: false }
  | { recovered: null; retryable: boolean };

async function probeAssignedRuntime(params: {
  fetchFn: FetchLike;
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
  nowFn: () => number;
}): Promise<RecoveryProbeResult> {
  try {
    const res = await params.fetchFn(params.url, {
      method: 'GET',
      headers: params.headers,
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return {
        recovered: null,
        retryable: res.status === 404 || isTosStatus(res.status),
      };
    }
    const json = await parseColabJsonSafe(res);
    const endpoint = readEndpointField(json);
    if (!json || !isValidEndpoint(endpoint)) {
      return { recovered: null, retryable: false };
    }
    const { assignment, rawSpec } = buildAssignedRuntime(json, endpoint, params.nowFn());
    return { recovered: { ok: true, assignment, rawSpec, reused: true }, retryable: false };
  } catch {
    return { recovered: null, retryable: true };
  }
}

async function tryRecoverAssignedRuntime(params: {
  fetchFn: FetchLike;
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
  nowFn: () => number;
}): Promise<AssignRuntimeResult | null> {
  const probe = await probeAssignedRuntime(params);
  return probe.recovered;
}

/** List currently assigned Colab tunnel runtimes. */
export async function listAssignments(params: {
  fetchFn?: FetchLike;
  accessToken: string;
  timeoutMs?: number;
  nowFn?: () => number;
}): Promise<ListAssignmentsResult> {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const nowFn = params.nowFn ?? Date.now;

  try {
    const res = await fetchFn(COLAB_ASSIGNMENTS_URL, {
      method: 'GET',
      headers: buildTunnelHeaders(params.accessToken),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, assignments: [], status: res.status, error: `HTTP ${res.status}` };
    }
    const json = await parseColabJsonSafe(res);
    if (!json) {
      return { ok: false, assignments: [], status: res.status, error: 'Invalid JSON' };
    }

    const nowMs = nowFn();
    const rawList = Array.isArray(json.assignments) ? json.assignments : [];
    const assignments: ListedAssignment[] = [];
    for (const entry of rawList) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const item = entry as Record<string, unknown>;
      const endpoint = typeof item.endpoint === 'string' ? item.endpoint.trim() : '';
      if (!isValidEndpoint(endpoint)) continue;
      assignments.push(parseListedAssignment(item, endpoint, nowMs));
    }
    return { ok: true, assignments };
  } catch (err) {
    return { ok: false, assignments: [], error: errorMessage(err) };
  }
}

/** Assign (or reuse) a Colab runtime via the two-step XSRF GET + POST tunnel assign flow. */
export async function assignRuntime(params: {
  fetchFn?: FetchLike;
  accessToken: string;
  nbh?: string;
  accelerator: string;
  variant?: RuntimeVariant | number | string;
  highRam?: boolean;
  timeoutMs?: number;
  recoveryDelayMs?: number;
  nowFn?: () => number;
}): Promise<AssignRuntimeResult> {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 60_000;
  const getTimeoutMs = Math.min(timeoutMs, 20_000);
  const recoveryTimeoutMs = Math.min(timeoutMs, 15_000);
  const recoveryDelayMs = params.recoveryDelayMs ?? 1_500;
  const nowFn = params.nowFn ?? Date.now;

  const accelerator = parseAccelerator(params.accelerator);
  const variant = parseVariant(params.variant);
  const nbh = typeof params.nbh === 'string' && params.nbh.trim() ? params.nbh.trim() : generateNotebookHash();
  const assignUrl = buildAssignUrl({
    nbh,
    variant,
    accelerator,
    highRam: Boolean(params.highRam),
  });
  const headers = buildTunnelHeaders(params.accessToken);
  let xsrfToken = '';
  let postAttempted = false;

  try {
    const getRes = await fetchFn(assignUrl, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(getTimeoutMs),
    });
    if (!getRes.ok) {
      await getRes.body?.cancel().catch(() => {});
      return isTosStatus(getRes.status)
        ? tosErrorResult(getRes.status)
        : { ok: false, outcome: 'error', status: getRes.status, error: `HTTP ${getRes.status}` };
    }

    const getJson = await parseColabJsonSafe(getRes);
    if (!getJson) {
      return { ok: false, outcome: 'error', status: getRes.status, error: 'Invalid assign response JSON' };
    }

    const existingEndpoint = readEndpointField(getJson);
    if (existingEndpoint) {
      if (!isValidEndpoint(existingEndpoint)) {
        return { ok: false, outcome: 'error', status: getRes.status, error: 'Invalid runtime endpoint' };
      }
      const { assignment, rawSpec } = buildAssignedRuntime(getJson, existingEndpoint, nowFn());
      return { ok: true, assignment, rawSpec, reused: true };
    }

    if (getJson.p === true) {
      return {
        ok: false,
        outcome: 'captcha',
        shouldPromptRecaptcha: true,
        error: 'Browser verification required: please launch once in Colab web',
      };
    }

    xsrfToken = typeof getJson.token === 'string' ? getJson.token.trim() : '';
    if (!xsrfToken) {
      return { ok: false, outcome: 'error', status: getRes.status, error: 'Missing XSRF token' };
    }

    postAttempted = true;
    const postRes = await fetchFn(assignUrl, {
      method: 'POST',
      headers: buildTunnelPostHeaders(params.accessToken, xsrfToken),
      // Google frontends reject body-less POSTs with HTTP 411 on some edges.
      body: '{}',
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (isTosStatus(postRes.status)) {
      await postRes.body?.cancel().catch(() => {});
      const recovered = await tryRecoverAssignedRuntime({
        fetchFn,
        url: assignUrl,
        headers,
        timeoutMs: recoveryTimeoutMs,
        nowFn,
      });
      return recovered ?? tosErrorResult(postRes.status);
    }

    if (postRes.status === 412) {
      await postRes.body?.cancel().catch(() => {});
      return {
        ok: false,
        outcome: 'too_many',
        status: 412,
        error: 'Maximum concurrent Colab runtimes reached (HTTP 412)',
      };
    }

    const postJson = await parseColabJsonSafe(postRes);
    const outcomeErr = postJson ? mapAssignOutcomeError(postJson.outcome, postRes.status) : null;
    if (outcomeErr) {
      return outcomeErr;
    }

    if (!postRes.ok) {
      return { ok: false, outcome: 'error', status: postRes.status, error: `HTTP ${postRes.status}` };
    }
    if (!postJson) {
      return { ok: false, outcome: 'error', status: postRes.status, error: 'Invalid assign response JSON' };
    }

    const endpoint = readEndpointField(postJson);
    if (!isValidEndpoint(endpoint)) {
      return { ok: false, outcome: 'error', status: postRes.status, error: 'Invalid or missing runtime endpoint' };
    }

    const { assignment, rawSpec } = buildAssignedRuntime(postJson, endpoint, nowFn());
    return { ok: true, assignment, rawSpec };
  } catch (err) {
    if (postAttempted) {
      const firstProbe = await probeAssignedRuntime({
        fetchFn,
        url: assignUrl,
        headers,
        timeoutMs: recoveryTimeoutMs,
        nowFn,
      });
      if (firstProbe.recovered) {
        return firstProbe.recovered;
      }
      if (firstProbe.retryable) {
        await sleep(recoveryDelayMs);
        const secondRecovered = await tryRecoverAssignedRuntime({
          fetchFn,
          url: assignUrl,
          headers,
          timeoutMs: recoveryTimeoutMs,
          nowFn,
        });
        if (secondRecovered) {
          return secondRecovered;
        }
      }
    }
    return {
      ok: false,
      outcome: 'error',
      error: errorMessage(err, [params.accessToken, xsrfToken, nbh]),
    };
  }
}

/** Release a Colab runtime via the two-step XSRF GET + POST unassign flow. */
export async function unassignRuntime(params: {
  fetchFn?: FetchLike;
  accessToken: string;
  endpoint: string;
  timeoutMs?: number;
}): Promise<UnassignResult> {
  const endpoint = params.endpoint.trim();
  if (!isValidEndpoint(endpoint)) {
    return { ok: false, status: 400, error: 'Invalid runtime endpoint' };
  }

  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const url = `${COLAB_UNASSIGN_BASE_URL}/${encodeURIComponent(endpoint)}?authuser=0`;
  const headers = buildTunnelHeaders(params.accessToken);

  try {
    const getRes = await fetchFn(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!getRes.ok) {
      await getRes.body?.cancel().catch(() => {});
      return {
        ok: false,
        status: getRes.status,
        ...(getRes.status === 404 ? { notFound: true } : {}),
        error: `HTTP ${getRes.status}`,
      };
    }
    const getJson = await parseColabJsonSafe(getRes);
    const xsrfToken = typeof getJson?.token === 'string' ? getJson.token.trim() : '';
    if (!xsrfToken) {
      return { ok: false, status: getRes.status, error: 'Missing XSRF token' };
    }

    const postRes = await fetchFn(url, {
      method: 'POST',
      headers: buildTunnelPostHeaders(params.accessToken, xsrfToken),
      // Google frontends reject body-less POSTs with HTTP 411 on some edges.
      body: '{}',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!postRes.ok) {
      await postRes.body?.cancel().catch(() => {});
      return {
        ok: false,
        status: postRes.status,
        ...(postRes.status === 404 ? { notFound: true } : {}),
        error: `HTTP ${postRes.status}`,
      };
    }

    const raw = await postRes.text();
    const cleaned = stripXssiPrefix(raw).trim();
    if (!cleaned) {
      return { ok: true, status: postRes.status };
    }
    try {
      const parsed = JSON.parse(cleaned);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return { ok: true, status: postRes.status };
      }
      return { ok: false, status: postRes.status, error: 'Unexpected unassign response' };
    } catch {
      return { ok: false, status: postRes.status, error: 'Invalid unassign response JSON' };
    }
  } catch (err) {
    return { ok: false, error: errorMessage(err) };
  }
}

/** List Jupyter kernels running inside a Colab runtime proxy. */
export async function listKernels(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  timeoutMs?: number;
}): Promise<{ ok: boolean; kernels: KernelInfo[]; status?: number; error?: string }> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, kernels: [], error: 'Untrusted runtime proxy URL' };
  }

  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;

  try {
    const res = await fetchFn(`${base}/api/kernels`, {
      method: 'GET',
      headers: buildProxyHeaders(params.proxyToken),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, kernels: [], status: res.status, error: `HTTP ${res.status}` };
    }
    const data = await parseColabJsonValueSafe(res);
    if (!Array.isArray(data)) {
      return { ok: false, kernels: [], status: res.status, error: 'Invalid kernels JSON' };
    }
    const kernels: KernelInfo[] = [];
    for (const entry of data) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const item = entry as Record<string, unknown>;
      const id = typeof item.id === 'string' ? item.id.trim() : '';
      if (!id) continue;
      kernels.push({
        id,
        name: typeof item.name === 'string' ? item.name : '',
        executionState: typeof item.execution_state === 'string' ? item.execution_state : null,
        connections: readFiniteNumber(item.connections),
      });
    }
    return { ok: true, kernels };
  } catch (err) {
    return { ok: false, kernels: [], error: errorMessage(err) };
  }
}

async function restartSingleKernel(params: {
  fetchFn: FetchLike;
  base: string;
  proxyToken: string;
  kernelId: string;
  timeoutMs: number;
}): Promise<{ ok: boolean; status?: number; error?: string }> {
  const url = `${params.base}/api/kernels/${encodeURIComponent(params.kernelId)}/restart`;
  const headers = {
    ...buildProxyHeaders(params.proxyToken),
    'Content-Type': 'application/json',
  };

  try {
    let res = await params.fetchFn(url, {
      method: 'POST',
      headers,
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    if (res.status === 411) {
      await res.body?.cancel().catch(() => {});
      res = await params.fetchFn(url, {
        method: 'POST',
        headers,
        body: '{}',
        signal: AbortSignal.timeout(params.timeoutMs),
      });
    }
    await res.body?.cancel().catch(() => {});
    if (res.ok) {
      return { ok: true, status: res.status };
    }
    return { ok: false, status: res.status, error: `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, error: errorMessage(err) };
  }
}

/** Restart all active Jupyter kernels on a runtime without creating a new kernel. */
export async function restartRuntimeKernels(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  timeoutMs?: number;
}): Promise<RestartKernelsResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return {
      ok: false,
      restartedCount: 0,
      failedCount: 0,
      message: 'Untrusted runtime proxy URL',
      error: 'Untrusted runtime proxy URL',
    };
  }

  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const listed = await listKernels({ fetchFn, proxyUrl: params.proxyUrl, proxyToken: params.proxyToken, timeoutMs });
  if (!listed.ok) {
    const err = listed.error ?? 'Failed to list kernels';
    return {
      ok: false,
      restartedCount: 0,
      failedCount: 0,
      message: err,
      ...(listed.status !== undefined ? { status: listed.status } : {}),
      error: err,
    };
  }

  if (listed.kernels.length === 0) {
    return {
      ok: true,
      restartedCount: 0,
      failedCount: 0,
      message: 'No active kernel to restart',
    };
  }

  const settled = await Promise.allSettled(
    listed.kernels.map(kernel =>
      restartSingleKernel({
        fetchFn,
        base,
        proxyToken: params.proxyToken,
        kernelId: kernel.id,
        timeoutMs,
      })
    )
  );

  let restartedCount = 0;
  let failedCount = 0;
  let firstError = '';
  let authStatus: number | undefined;
  for (const outcome of settled) {
    if (outcome.status === 'fulfilled' && outcome.value.ok) {
      restartedCount += 1;
      continue;
    }
    failedCount += 1;
    if (outcome.status === 'fulfilled') {
      if (!firstError && outcome.value.error) firstError = outcome.value.error;
      if (authStatus === undefined && (outcome.value.status === 401 || outcome.value.status === 403)) {
        authStatus = outcome.value.status;
      }
    } else if (!firstError) {
      firstError = errorMessage(outcome.reason);
    }
  }

  if (failedCount === 0) {
    return {
      ok: true,
      restartedCount,
      failedCount: 0,
      message: restartedCount === 1 ? 'Restarted 1 kernel' : `Restarted ${restartedCount} kernels`,
    };
  }

  const message = restartedCount > 0
    ? `Restarted ${restartedCount} kernel(s); ${failedCount} failed`
    : `Failed to restart ${failedCount} kernel(s)`;
  return {
    ok: false,
    restartedCount,
    failedCount,
    message,
    ...(authStatus !== undefined ? { status: authStatus } : {}),
    error: firstError || message,
  };
}

export function computeKernelCounts(kernels: readonly KernelInfo[]): {
  kernelCount: number;
  activeKernelCount: number;
} {
  let activeKernelCount = 0;
  for (const kernel of kernels) {
    if (kernel.executionState && ACTIVE_KERNEL_STATES.has(kernel.executionState)) {
      activeKernelCount += 1;
    }
  }
  return { kernelCount: kernels.length, activeKernelCount };
}

async function fetchRawResources(params: {
  fetchFn: FetchLike;
  base: string;
  proxyToken: string;
  accessToken: string;
  timeoutMs: number;
}): Promise<
  | {
      ok: true;
      memoryUsedBytes: number | null;
      memoryTotalBytes: number | null;
      diskUsedBytes: number | null;
      diskTotalBytes: number | null;
      diskLabel: string | null;
      gpus: GpuResourceSnapshot[];
    }
  | { ok: false; status?: number; error: string }
> {
  try {
    const res = await params.fetchFn(`${params.base}/api/colab/resources`, {
      method: 'GET',
      headers: buildProxyHeaders(params.proxyToken, params.accessToken),
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    }
    const json = await parseColabJsonSafe(res);
    if (!json) {
      return { ok: false, status: res.status, error: 'Invalid resources JSON' };
    }

    let memoryTotalBytes: number | null = null;
    let memoryUsedBytes: number | null = null;
    if (json.memory && typeof json.memory === 'object' && !Array.isArray(json.memory)) {
      const mem = json.memory as Record<string, unknown>;
      const total = readFiniteNumber(mem.totalBytes);
      const free = readFiniteNumber(mem.freeBytes);
      if (total !== null && total >= 0) {
        memoryTotalBytes = total;
        if (free !== null) {
          memoryUsedBytes = Math.max(0, total - free);
        }
      }
    }

    let diskUsedBytes: number | null = null;
    let diskTotalBytes: number | null = null;
    let diskLabel: string | null = null;
    const rawDisks = Array.isArray(json.disks) ? json.disks : [];
    const filesystems: Record<string, unknown>[] = [];
    for (const entry of rawDisks) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const fs = (entry as Record<string, unknown>).filesystem;
      if (fs && typeof fs === 'object' && !Array.isArray(fs)) {
        filesystems.push(fs as Record<string, unknown>);
      }
    }
    const primaryFs = filesystems.find(fs => fs.label === 'kernel') ?? filesystems[0] ?? null;
    if (primaryFs) {
      diskLabel = typeof primaryFs.label === 'string' && primaryFs.label ? primaryFs.label : null;
      diskTotalBytes = Math.max(0, readFiniteNumber(primaryFs.totalBytes) ?? 0);
      diskUsedBytes = Math.max(0, readFiniteNumber(primaryFs.usedBytes) ?? 0);
    }

    const gpus: GpuResourceSnapshot[] = [];
    const rawGpus = Array.isArray(json.gpus) ? json.gpus : [];
    for (const entry of rawGpus) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const gpu = entry as Record<string, unknown>;
      gpus.push({
        name: typeof gpu.name === 'string' && gpu.name ? gpu.name : 'GPU',
        memoryUsedBytes: Math.max(0, readFiniteNumber(gpu.memoryUsedBytes) ?? 0),
        memoryTotalBytes: Math.max(0, readFiniteNumber(gpu.memoryTotalBytes) ?? 0),
        gpuUtilization: readFiniteNumber(gpu.gpuUtilization),
        memoryUtilization: readFiniteNumber(gpu.memoryUtilization),
      });
    }

    return {
      ok: true,
      memoryUsedBytes,
      memoryTotalBytes,
      diskUsedBytes,
      diskTotalBytes,
      diskLabel,
      gpus,
    };
  } catch (err) {
    return { ok: false, error: errorMessage(err) };
  }
}

/** Fetch combined resource telemetry and kernel idle state for one runtime proxy. */
export async function fetchRuntimeResourceSnapshot(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  accessToken: string;
  timeoutMs?: number;
}): Promise<FetchSnapshotResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }

  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const [rawRes, kernelsRes] = await Promise.all([
    fetchRawResources({
      fetchFn,
      base,
      proxyToken: params.proxyToken,
      accessToken: params.accessToken,
      timeoutMs,
    }),
    listKernels({
      fetchFn,
      proxyUrl: params.proxyUrl,
      proxyToken: params.proxyToken,
      timeoutMs,
    }),
  ]);

  if (!rawRes.ok) {
    return rawRes;
  }
  if (!kernelsRes.ok && (kernelsRes.status === 401 || kernelsRes.status === 403)) {
    return {
      ok: false,
      status: kernelsRes.status,
      error: kernelsRes.error ?? `HTTP ${kernelsRes.status}`,
    };
  }

  const kernelCounts = computeKernelCounts(kernelsRes.ok ? kernelsRes.kernels : []);
  return {
    ok: true,
    snapshot: {
      memoryUsedBytes: rawRes.memoryUsedBytes,
      memoryTotalBytes: rawRes.memoryTotalBytes,
      diskUsedBytes: rawRes.diskUsedBytes,
      diskTotalBytes: rawRes.diskTotalBytes,
      diskLabel: rawRes.diskLabel,
      gpus: rawRes.gpus,
      ...kernelCounts,
    },
  };
}

function extractActualSpec(src: AssignedRuntimeCandidate): VerifiedAssignmentSpec {
  const accelerator = src.accelerator !== undefined && src.accelerator !== null && String(src.accelerator).trim() !== ''
    ? parseAccelerator(src.accelerator)
    : null;
  const variant = src.variant !== undefined && src.variant !== null
    ? parseVariant(src.variant)
    : null;
  let highRam: boolean | null = null;
  if (typeof src.highRam === 'boolean') {
    highRam = src.highRam;
  } else if (src.machineShape !== undefined && src.machineShape !== null) {
    highRam = parseMachineShape(src.machineShape) === 1;
  }
  return {
    endpoint: src.endpoint,
    accelerator,
    variant,
    highRam,
  };
}

function describeSpecMismatch(
  reqAccelerator: string,
  reqVariant: RuntimeVariant | null,
  reqHighRam: boolean | null,
  actual: VerifiedAssignmentSpec
): string | null {
  if (actual.accelerator !== null && actual.accelerator !== reqAccelerator) {
    return `Accelerator mismatch: expected ${reqAccelerator}, got ${actual.accelerator}`;
  }
  if (reqVariant !== null && actual.variant !== null && actual.variant !== reqVariant) {
    return `Variant mismatch: expected ${reqVariant}, got ${actual.variant}`;
  }
  if (reqHighRam !== null && actual.highRam !== null && actual.highRam !== reqHighRam) {
    return `High-RAM mismatch: expected ${reqHighRam}, got ${actual.highRam}`;
  }
  return null;
}

function isSpecComplete(actual: VerifiedAssignmentSpec, needsVariant: boolean, needsHighRam: boolean): boolean {
  return actual.accelerator !== null
    && (!needsVariant || actual.variant !== null)
    && (!needsHighRam || actual.highRam !== null);
}

function sleep(ms: number): Promise<void> {
  return ms > 0 ? new Promise(resolve => setTimeout(resolve, ms)) : Promise.resolve();
}

/**
 * Post-assign guard helper (not wired to any assign handler in Phase 2).
 * Verifies an assigned runtime matches the requested accelerator, variant, and
 * (only for HIGH_MEM_MACHINES) high-RAM shape, consulting listAssignments with
 * one retry when required fields are omitted, and releasing on mismatch or
 * unverifiable spec when allowSpecMismatch is false (retrying release once on 404).
 */
export async function verifyOrReleaseAssignment(params: {
  requested: RequestedAssignmentSpec;
  assigned: AssignedRuntimeCandidate;
  allowSpecMismatch: boolean;
  listAssignments: () => Promise<readonly AssignedRuntimeCandidate[]>;
  releaseRuntime: (endpoint: string) => Promise<UnassignResult>;
  delayMs?: number;
}): Promise<VerifyAssignmentResult> {
  const retryDelayMs = params.delayMs ?? 500;
  const reqAccelerator = parseAccelerator(params.requested.accelerator);
  const reqVariant = params.requested.variant !== undefined ? parseVariant(params.requested.variant) : null;
  const needsHighRam = HIGH_MEM_MACHINES.has(reqAccelerator) && typeof params.requested.highRam === 'boolean';
  const reqHighRam = needsHighRam ? Boolean(params.requested.highRam) : null;
  const needsVariant = reqVariant !== null;

  let actual = extractActualSpec(params.assigned);
  const initialMismatch = describeSpecMismatch(reqAccelerator, reqVariant, reqHighRam, actual);

  if (params.allowSpecMismatch) {
    const matched = initialMismatch === null && isSpecComplete(actual, needsVariant, needsHighRam);
    return {
      matched,
      released: false,
      reason: initialMismatch ? `Allowed mismatch: ${initialMismatch}` : 'Spec mismatch allowed by setting',
      actual,
    };
  }

  let failureReason = initialMismatch;
  if (!failureReason && !isSpecComplete(actual, needsVariant, needsHighRam)) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (attempt > 0) await sleep(retryDelayMs);
      try {
        const listed = await params.listAssignments();
        const found = listed.find(item => item.endpoint === params.assigned.endpoint);
        if (found) {
          const fromList = extractActualSpec(found);
          actual = {
            endpoint: actual.endpoint,
            accelerator: fromList.accelerator ?? actual.accelerator,
            variant: fromList.variant ?? actual.variant,
            highRam: fromList.highRam ?? actual.highRam,
          };
          if (isSpecComplete(actual, needsVariant, needsHighRam)) {
            break;
          }
        }
      } catch {
        // Retry once on transient list failure; otherwise fail closed below.
      }
    }
    failureReason = describeSpecMismatch(reqAccelerator, reqVariant, reqHighRam, actual);
    if (!failureReason && !isSpecComplete(actual, needsVariant, needsHighRam)) {
      failureReason = 'Could not verify assigned runtime specification';
    }
  }

  if (!failureReason) {
    return {
      matched: true,
      released: false,
      reason: 'Assigned runtime matches requested specification',
      actual,
    };
  }

  let released = false;
  let releaseError = '';
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (attempt > 0) await sleep(retryDelayMs);
    try {
      const res = await params.releaseRuntime(params.assigned.endpoint);
      if (res.ok) {
        released = true;
        break;
      }
      releaseError = res.error ?? (res.status !== undefined ? `HTTP ${res.status}` : 'Release failed');
      const is404 = res.status === 404 || res.notFound === true;
      if (!is404) break;
    } catch (err) {
      releaseError = errorMessage(err);
      const errStatus = (err as { status?: unknown })?.status;
      if (errStatus !== 404) break;
    }
  }

  return {
    matched: false,
    released,
    reason: released ? failureReason : `${failureReason} (release failed: ${releaseError})`,
    actual,
  };
}

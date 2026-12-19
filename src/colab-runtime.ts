import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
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
const COLAB_CREDENTIAL_PROPAGATION_BASE_URL = 'https://colab.research.google.com/tun/m/credentials-propagation';
const COLAB_TERMINAL_AGENT = 'vscode';
const KERNEL_STREAM_MAX_CHARS = 16_384;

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

export function redactSensitiveText(text: string, secrets?: readonly string[]): string {
  let safe = text
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\b(X-Goog-Colab-Token|X-Colab-Runtime-Proxy-Token|Authorization)\s*[:=]\s*\S+/gi, '$1: [redacted]')
    .replace(/([?&](?:nbh|token|access_token|refresh_token|client_secret|code|key|colab-runtime-proxy-token)=)[^&\s#]+/gi, '$1[redacted]')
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

/** Keep per-request timeouts while allowing the caller to stop the entire operation. */
export function cancellableFetch(fetchFn: FetchLike, signal?: AbortSignal): FetchLike {
  if (!signal) return fetchFn;
  return async (input, init) => {
    signal.throwIfAborted();
    const combined = init?.signal ? AbortSignal.any([signal, init.signal]) : signal;
    const response = await fetchFn(input, { ...init, signal: combined });
    signal.throwIfAborted();
    return response;
  };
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
  signal?: AbortSignal;
  nowFn?: () => number;
}): Promise<AssignRuntimeResult> {
  const fetchFn = cancellableFetch(params.fetchFn ?? fetch, params.signal);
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
    // A user cancellation must not start the transport-failure recovery probes.
    params.signal?.throwIfAborted();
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
        await delay(recoveryDelayMs, undefined, { signal: params.signal });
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
  signal?: AbortSignal;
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
      params.signal?.throwIfAborted();
      if (attempt > 0) await delay(retryDelayMs, undefined, { signal: params.signal });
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
    // Never release an assignment because Stop interrupted verification.
    params.signal?.throwIfAborted();
    if (attempt > 0) await delay(retryDelayMs, undefined, { signal: params.signal });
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

export type ColabCredentialAuthType = 'dfs_ephemeral' | 'auth_user_ephemeral';

export type PropagateCredentialsResult =
  | { ok: true }
  | { ok: false; consentRequired: true; redirectUri: string }
  | { ok: false; consentRequired?: false; status?: number; error: string };

function isSafeGoogleConsentUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string' || !raw.trim()) return false;
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'https:') return false;
    const host = u.hostname.toLowerCase();
    return host === 'google.com' || host.endsWith('.google.com');
  } catch {
    return false;
  }
}

/**
 * Propagates ephemeral Drive/user credentials to a Colab runtime via the
 * official tunnel endpoint used by googlecolab/google-colab-cli (`colab drivemount`),
 * compatible with the bundled public OAuth client without a GCP quota project.
 */
export async function propagateColabCredentials(params: {
  fetchFn?: FetchLike;
  accessToken: string;
  endpoint: string;
  authType?: ColabCredentialAuthType;
  dryRun: boolean;
  timeoutMs?: number;
}): Promise<PropagateCredentialsResult> {
  if (!isValidEndpoint(params.endpoint)) {
    return { ok: false, error: 'Invalid runtime endpoint' };
  }
  const accessToken = params.accessToken.trim();
  if (!accessToken) {
    return { ok: false, error: 'Missing access token' };
  }
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;
  const authType = params.authType === 'auth_user_ephemeral' ? 'auth_user_ephemeral' : 'dfs_ephemeral';
  const buildUrl = (dryRun: boolean) => {
    const url = new URL(`${COLAB_CREDENTIAL_PROPAGATION_BASE_URL}/${encodeURIComponent(params.endpoint)}`);
    url.searchParams.set('authuser', '0');
    url.searchParams.set('authtype', authType);
    url.searchParams.set('version', '2');
    url.searchParams.set('dryrun', dryRun ? 'true' : 'false');
    url.searchParams.set('propagate', 'true');
    url.searchParams.set('record', 'false');
    return url.toString();
  };
  // Matches google-colab-cli: XSRF preflight GET always uses dryrun=true; POST uses actual dryRun.
  const getUrl = buildUrl(true);
  const postUrl = buildUrl(params.dryRun);

  const baseHeaders = {
    Authorization: `Bearer ${accessToken}`,
    Accept: 'application/json',
    'X-Colab-Client-Agent': COLAB_CLIENT_AGENT,
  };

  try {
    const getRes = await fetchFn(getUrl, {
      method: 'GET',
      headers: baseHeaders,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const getData = await parseColabJsonSafe(getRes);
    const xsrfToken = getData && typeof getData.token === 'string' ? getData.token.trim() : '';
    if (!getRes.ok || !xsrfToken) {
      const detail = getData && typeof getData.error === 'string'
        ? getData.error
        : (getData && typeof getData.message === 'string' ? getData.message : '');
      const msg = detail ? `HTTP ${getRes.status}: ${detail}` : `HTTP ${getRes.status}`;
      return { ok: false, status: getRes.status, error: redactSensitiveText(msg, [accessToken]) };
    }

    const form = new FormData();
    form.append('file_id', 'empty.ipynb');
    const postRes = await fetchFn(postUrl, {
      method: 'POST',
      headers: {
        ...baseHeaders,
        'x-goog-colab-token': xsrfToken,
      },
      body: form,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const rawText = await postRes.text().catch(() => '');
    let postData: Record<string, unknown> | null = null;
    for (const candidate of [stripXssiPrefix(rawText), rawText.split('\n', 2)[1] ?? '']) {
      const trimmed = candidate.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          postData = parsed as Record<string, unknown>;
          break;
        }
      } catch {
        // Ignore non-JSON bodies (e.g. HTML error pages).
      }
    }

    if (postRes.ok && postData?.success === true) {
      return { ok: true };
    }
    const redirectUri = postData?.unauthorized_redirect_uri;
    if (isSafeGoogleConsentUrl(redirectUri)) {
      return { ok: false, consentRequired: true, redirectUri: redirectUri.trim() };
    }
    const detail = (typeof postData?.error === 'string' && postData.error.trim())
      || (typeof postData?.message === 'string' && postData.message.trim())
      || '';
    const msg = detail
      ? `HTTP ${postRes.status}: ${detail.slice(0, 200)}`
      : `HTTP ${postRes.status}`;
    return {
      ok: false,
      status: postRes.status,
      error: redactSensitiveText(msg, [accessToken, xsrfToken]),
    };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [accessToken]) };
  }
}

/** Returns an existing Jupyter kernel ID or starts a new python3 kernel. */
export async function ensureKernel(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  timeoutMs?: number;
}): Promise<{ ok: true; kernelId: string; created: boolean } | { ok: false; status?: number; error: string }> {
  const listed = await listKernels(params);
  if (!listed.ok) {
    return { ok: false, status: listed.status, error: listed.error ?? 'Failed to list kernels' };
  }
  if (listed.ok && listed.kernels.length > 0) {
    return { ok: true, kernelId: listed.kernels[0].id, created: false };
  }
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 20_000;
  try {
    const res = await fetchFn(`${base}/api/kernels`, {
      method: 'POST',
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'python3' }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    }
    const json = await parseColabJsonSafe(res);
    const id = typeof json?.id === 'string' ? json.id.trim() : '';
    if (!id) {
      return { ok: false, status: res.status, error: 'Missing kernel ID' };
    }
    return { ok: true, kernelId: id, created: true };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

export type KernelWebSocketLike = {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, fn: (ev: unknown) => void): void;
};

export type KernelWebSocketCtor = new (
  url: string,
  opts?: { headers?: Record<string, string> }
) => KernelWebSocketLike;

// Child exits are 0..255 and -1 means launch failed. This internal value
// requests another output check, and must never reach release handling.
const SCRIPT_PENDING = -2;

/**
 * Executes Python code on a Jupyter kernel over WebSocket and handles Colab's
 * `colab_request` (`request_auth`) handshake via `input_reply` on stdin.
 */
export async function executeKernelCode(params: {
  WebSocketImpl?: KernelWebSocketCtor;
  proxyUrl: string;
  proxyToken: string;
  kernelId: string;
  code: string;
  /** Zero keeps the connection deadline but allows long-running scripts. */
  timeoutMs?: number;
  exitCodeVariable?: string;
  /** Sent only after a confirmed pending result. Never resubmit the launch. */
  pollCode?: string;
  signal?: AbortSignal;
  /** Stream the full output and wait for both shell reply and IOPub idle. */
  onStream?: (name: 'stdout' | 'stderr', text: string) => void;
  onAuthRequest?: (authType: ColabCredentialAuthType) => Promise<void>;
}): Promise<{ ok: boolean; stdout: string; stderr: string; exitCode?: number; error?: string }> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, stdout: '', stderr: '', error: 'Untrusted runtime proxy URL' };
  }
  const WsCtor = params.WebSocketImpl ?? (globalThis.WebSocket as unknown as KernelWebSocketCtor);
  const url = new URL(base);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  const sessionId = randomUUID();
  let msgId = '';
  url.pathname = `${url.pathname.replace(/\/$/, '')}/api/kernels/${encodeURIComponent(params.kernelId)}/channels`;
  url.search = `?session_id=${encodeURIComponent(sessionId)}`;

  const timeoutMs = params.timeoutMs ?? 90_000;
  let stdout = '';
  let stderr = '';
  let execError = '';
  let settled = false;
  let idle = false;
  let reply: boolean | undefined;
  let exitCode: number | undefined;

  return await new Promise(resolve => {
    let ws: KernelWebSocketLike | null = null;
    const finish = (result: { ok: boolean; stdout: string; stderr: string; exitCode?: number; error?: string }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (completionTimer) clearTimeout(completionTimer);
      if (pollTimer) clearTimeout(pollTimer);
      params.signal?.removeEventListener('abort', abort);
      if (ws) {
        try {
          if (ws.readyState === 0 || ws.readyState === 1) ws.close(1000, 'done');
        } catch {}
        ws = null;
      }
      resolve(result);
    };

    const abort = () => finish({ ok: false, stdout, stderr, error: 'Kernel connection cancelled' });
    let completionTimer: ReturnType<typeof setTimeout> | undefined;
    let pollTimer: ReturnType<typeof setTimeout> | undefined;
    const timer = setTimeout(() => {
      finish({ ok: false, stdout, stderr, error: 'Kernel execution timed out' });
    }, timeoutMs || 30_000);
    if (params.signal?.aborted) return abort();
    params.signal?.addEventListener('abort', abort, { once: true });
    if (typeof (timer as { unref?: () => void }).unref === 'function') {
      (timer as { unref: () => void }).unref();
    }

    try {
      ws = new WsCtor(url.toString(), {
        headers: {
          'X-Colab-Runtime-Proxy-Token': params.proxyToken,
          'X-Colab-Client-Agent': COLAB_TERMINAL_AGENT,
        },
      });
    } catch (err) {
      finish({ ok: false, stdout, stderr, error: errorMessage(err, [params.proxyToken]) });
      return;
    }

    const sendRequest = (code: string) => {
      if (settled || !ws) return;
      msgId = randomUUID();
      idle = false;
      reply = undefined;
      exitCode = undefined;
      execError = '';
      try {
        ws.send(JSON.stringify({
          header: {
            msg_id: msgId,
            username: 'username',
            session: sessionId,
            date: new Date().toISOString(),
            msg_type: 'execute_request',
            version: '5.3',
          },
          parent_header: {},
          metadata: {},
          content: {
            code,
            silent: false,
            store_history: false,
            user_expressions: params.exitCodeVariable
              ? { exitCode: 'globals().pop(' + JSON.stringify(params.exitCodeVariable) + ')' }
              : {},
            allow_stdin: Boolean(params.onAuthRequest),
            stop_on_error: true,
          },
          channel: 'shell',
        }));
      } catch (err) {
        finish({ ok: false, stdout, stderr, error: errorMessage(err, [params.proxyToken]) });
      }
    };

    ws.addEventListener('open', () => {
      if (timeoutMs === 0) clearTimeout(timer);
      sendRequest(params.code);
    });

    ws.addEventListener('message', (ev: unknown) => {
      if (settled || !ws) return;
      const raw = (ev as { data?: unknown })?.data;
      const text = typeof raw === 'string'
        ? raw
        : (ArrayBuffer.isView(raw) ? Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString('utf8') : String(raw ?? ''));
      let msg: {
        header?: { msg_type?: string };
        parent_header?: { msg_id?: string };
        metadata?: { colab_request_type?: string; colab_msg_id?: number };
        content?: Record<string, unknown>;
      };
      try {
        msg = JSON.parse(text);
      } catch {
        return;
      }

      if (params.exitCodeVariable && (!msgId || msg.parent_header?.msg_id !== msgId)) return;
      if (msg.header?.msg_type === 'colab_request' && msg.metadata?.colab_request_type === 'request_auth') {
        const colabMsgId = msg.metadata.colab_msg_id;
        const reqObj = msg.content?.request as { authType?: unknown } | undefined;
        const authType: ColabCredentialAuthType = reqObj?.authType === 'auth_user_ephemeral'
          ? 'auth_user_ephemeral'
          : 'dfs_ephemeral';
        const sendReply = (err?: unknown) => {
          if (settled || !ws || ws.readyState !== 1) return;
          ws.send(JSON.stringify({
            header: {
              msg_id: randomUUID(),
              msg_type: 'input_reply',
              session: sessionId,
              date: new Date().toISOString(),
              username: 'username',
              version: '5.0',
            },
            parent_header: msg.header && typeof msg.header === 'object' ? msg.header : {},
            metadata: {},
            channel: 'stdin',
            content: {
              value: {
                type: 'colab_reply',
                colab_msg_id: colabMsgId,
                ...(err ? { error: err instanceof Error ? err.message : String(err) } : {}),
              },
            },
          }));
        };
        if (!params.onAuthRequest) {
          sendReply(new Error('No auth handler registered'));
          return;
        }
        Promise.resolve(params.onAuthRequest(authType)).then(
          () => sendReply(),
          err => sendReply(err)
        );
        return;
      }

      if (msg.parent_header?.msg_id !== msgId) return;
      const msgType = msg.header?.msg_type;
      if (msgType === 'stream') {
        const chunk = typeof msg.content?.text === 'string' ? msg.content.text : '';
        params.onStream?.(msg.content?.name === 'stderr' ? 'stderr' : 'stdout', chunk);
        if (msg.content?.name === 'stderr') {
          if (stderr.length < KERNEL_STREAM_MAX_CHARS) stderr += chunk.slice(0, KERNEL_STREAM_MAX_CHARS - stderr.length);
        } else if (stdout.length < KERNEL_STREAM_MAX_CHARS) {
          stdout += chunk.slice(0, KERNEL_STREAM_MAX_CHARS - stdout.length);
        }
      } else if (msgType === 'error') {
        const ename = typeof msg.content?.ename === 'string' ? msg.content.ename : 'Error';
        const evalue = typeof msg.content?.evalue === 'string' ? msg.content.evalue : '';
        execError = evalue ? `${ename}: ${evalue}` : ename;
      } else if (msgType === 'status' && msg.content?.execution_state === 'idle') {
        idle = true;
      } else if (msgType === 'execute_reply') {
        reply = msg.content?.status === 'ok';
        if (params.exitCodeVariable) {
          const expressions = msg.content?.user_expressions as Record<string, { status?: string; data?: Record<string, unknown> }> | undefined;
          const value = expressions?.exitCode;
          const rawCode = value?.data?.['text/plain'];
          if (reply && value?.status === 'ok' && rawCode === String(SCRIPT_PENDING) && params.pollCode) {
            exitCode = SCRIPT_PENDING;
          } else if (reply && value?.status === 'ok' && typeof rawCode === 'string'
            && /^(?:-1|0|[1-9]\d{0,2})$/.test(rawCode) && Number(rawCode) <= 255) {
            exitCode = Number(rawCode);
          } else {
            finish({ ok: false, stdout, stderr, error: execError || 'Missing script exit code' });
            return;
          }
        }
        if (!reply && !execError && typeof msg.content?.evalue === 'string') {
          execError = String(msg.content.ename ?? 'Error') + ': ' + msg.content.evalue;
        }
      }
      if (reply !== undefined && (idle || (!params.onStream && !params.exitCodeVariable))) {
        const pollCode = params.pollCode;
        if (exitCode === SCRIPT_PENDING && pollCode) {
          // Keep one socket per run. Each short poll gets a new Jupyter request
          // ID so late output or replies from another run cannot finish it.
          msgId = '';
          if (completionTimer) clearTimeout(completionTimer);
          completionTimer = undefined;
          pollTimer = setTimeout(() => sendRequest(pollCode), 350);
          return;
        }
        finish({
          ok: reply,
          stdout,
          stderr,
          ...(exitCode !== undefined ? { exitCode } : {}),
          ...(!reply ? { error: execError || 'Kernel execution failed' } : {}),
        });
      } else if (params.exitCodeVariable && (idle || reply !== undefined) && !completionTimer) {
        // The kernel has already signalled completion on one channel. A lost
        // counterpart must not leave the card running forever.
        completionTimer = setTimeout(() => {
          finish({ ok: false, stdout, stderr, error: 'Incomplete kernel response' });
        }, 30_000);
        completionTimer.unref?.();
      }
    });

    ws.addEventListener('error', (ev: unknown) => {
      if (settled) return;
      const msg = (ev as { message?: string; error?: { message?: string } })?.message
        || (ev as { error?: { message?: string } })?.error?.message
        || 'Kernel WebSocket error';
      execError = redactSensitiveText(msg, [params.proxyToken]);
      if (params.exitCodeVariable) finish({ ok: false, stdout, stderr, error: execError });
    });

    ws.addEventListener('close', () => {
      if (!settled) {
        finish({ ok: false, stdout, stderr, error: execError || 'Kernel WebSocket closed before completion' });
      }
    });
  });
}

export const FILE_TEXT_MAX_BYTES = 30 * 1024 * 1024;
export const FILE_BINARY_MAX_BYTES = 30 * 1024 * 1024;

const FILE_TRANSFER_DEFAULT_TIMEOUT_MS = 120_000;
const FILE_PROGRESS_THROTTLE_MS = 80;
const FILE_BINARY_MAX_BASE64_CHARS = Math.ceil(FILE_BINARY_MAX_BYTES / 3) * 4;
const FILE_BINARY_MAX_RAW_BASE64_CHARS = FILE_BINARY_MAX_BASE64_CHARS * 2;
const FILE_PATH_FORBIDDEN_RE = /[\u0000-\u001F\u007F\\]/;
const BASE64_PADDED_RE = /^[A-Za-z0-9+/]*={0,2}$/;

export type ColabFileErrorCode =
  | 'invalid_path'
  | 'not_signed_in'
  | 'not_found'
  | 'is_directory'
  | 'binary'
  | 'too_large'
  | 'invalid_content'
  | 'cancelled';

export type ColabFileEntry = {
  name: string;
  path: string;
  type: 'directory' | 'file';
  size: number | null;
  lastModified: string | null;
};

export type ColabFileFailure = {
  ok: false;
  status?: number;
  code?: ColabFileErrorCode;
  error: string;
};

export type ListColabFilesResult =
  | { ok: true; path: string; items: ColabFileEntry[] }
  | ColabFileFailure;

export type ReadColabFileTextResult = {
  ok: true;
  path: string;
  name: string;
  format: 'text';
  mimeType: string | null;
  size: number;
  content: string;
  isNotebook: boolean;
};

export type ReadColabFileBase64Result = {
  ok: true;
  path: string;
  name: string;
  format: 'base64';
  mimeType: string | null;
  size: number;
  content: string;
};

export type ReadColabFileResult =
  | ReadColabFileTextResult
  | ReadColabFileBase64Result
  | ColabFileFailure;

export type ColabFilePathResult =
  | { ok: true; path: string }
  | ColabFileFailure;

type ColabFileWritePayload =
  | { name: string; path: string; type: 'notebook'; format: 'json'; content: unknown }
  | { name: string; path: string; type: 'file'; format: 'text' | 'base64'; content: string };

function splitColabFilePath(raw: unknown): string[] | null {
  if (typeof raw !== 'string') return null;
  if (FILE_PATH_FORBIDDEN_RE.test(raw)) return null;
  const trimmed = raw.replace(/^\/+|\/+$/g, '');
  if (!trimmed) return [];
  const segments = trimmed.split('/').filter(Boolean);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') return null;
  }
  return segments;
}

/**
 * Validate and normalize a Colab VM-relative path for Jupyter Contents URLs.
 * Accepts '' or '/' as '' (VM root), rejects control chars/NUL, backslashes, and '.'/'..'
 * segments, collapses repeated '/', and URL-encodes each segment joined by '/'.
 */
export function normalizeColabFilePath(raw: unknown): string | null {
  const segments = splitColabFilePath(raw);
  if (segments === null) return null;
  return segments.map(encodeURIComponent).join('/');
}

/** Validate and return the canonical unencoded VM-relative path ('' for root), or null if invalid. */
export function sanitizeColabFilePath(raw: unknown): string | null {
  const segments = splitColabFilePath(raw);
  if (segments === null) return null;
  return segments.join('/');
}

type PythonInvocation = { interpreter: 'python' | 'python3'; path: string; args: string[] };

// Keep quoted fragments together and pass arguments directly to Popen without a shell.
export function parsePythonCommand(command: unknown, source: 'local' | 'remote' = 'remote'): PythonInvocation | null {
  if (typeof command !== 'string' || command.length > 2048 || /[\x00-\x1f\x7f]/.test(command)) return null;
  const line = command.trim();
  // Local cards keep the host path, including Windows drive letters and backslashes.
  const match = /^(?:(python3?) +(?:-u +)?)?(?:"([^"]+)"|'([^']+)'|([^ "';&|<>]+))(?= |$)/.exec(line);
  if (!match) return null;
  const file = match[2] ?? match[3] ?? match[4];
  if (!/\.py$/i.test(file) || file.startsWith('-')) return null;
  const path = source === 'local' ? file : sanitizeColabFilePath(file.startsWith('/') ? file : 'content/' + file);
  if (!path) return null;

  const fragment = / +|"([^"]*)"|'([^']*)'|([^ "';&|<>]+)/y;
  fragment.lastIndex = match[0].length;
  const args: string[] = [];
  let separated = true;
  while (fragment.lastIndex < line.length) {
    const part = fragment.exec(line);
    if (!part) return null;
    if (part[0][0] === ' ') {
      separated = true;
      continue;
    }
    if (separated) args.push('');
    args[args.length - 1] += part[1] ?? part[2] ?? part[3];
    separated = false;
  }
  return { interpreter: match[1] === 'python3' ? 'python3' : 'python', path, args };
}

// The kernel only starts the child or collects a batch of output. Waiting for
// pipes and process exit happens on a separate reader thread for each script.
export function pythonKernelProgram(path: string, invocation: PythonInvocation) {
  const id = randomUUID().replaceAll('-', '');
  const job = '_orca_job_' + id;
  const exitCodeVariable = '_orca_exit_' + id;
  const argv = [invocation.interpreter, '-u', '/' + path, ...invocation.args];
  const pollCode = `${exitCodeVariable} = ${job}()
if ${exitCodeVariable} != ${SCRIPT_PENDING}:
    del ${job}`;
  const code = `def ${job}():
    import codecs, os, queue, selectors, subprocess, sys, threading
    argv = ${JSON.stringify(argv)}
    if not os.path.isfile(argv[2]) or not os.access(argv[2], os.R_OK):
        return lambda: -1
    try:
        proc = subprocess.Popen(argv, cwd=os.path.dirname(argv[2]), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        return lambda: -1

    events = queue.Queue(maxsize=256)
    consumed = threading.Event()

    def send(name, value):
        if consumed.is_set():
            return
        try:
            events.put((name, value), timeout=60)
        except queue.Full:
            # The observer is gone. Keep draining pipes so training can finish.
            globals().pop("${job}", None)
            consumed.set()

    def read_output():
        rc = None
        try:
            with proc.stdout, proc.stderr, selectors.DefaultSelector() as selector:
                for pipe, name in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
                    decoder = codecs.getincrementaldecoder("utf-8")("replace")
                    selector.register(pipe, selectors.EVENT_READ, (name, decoder))
                while selector.get_map():
                    ready = selector.select(timeout=0.5)
                    if not ready and proc.poll() is not None:
                        # Descendants may have inherited the parent's handles.
                        ready = selector.select(timeout=0)
                        if not ready:
                            break
                    for key, _ in ready:
                        name, decoder = key.data
                        data = os.read(key.fd, 8192)
                        text = decoder.decode(data, final=not data)
                        if text:
                            send(name, text)
                        if not data:
                            selector.unregister(key.fileobj)
            rc = proc.wait()
            if rc < 0:
                rc = 128 - rc
        finally:
            send("exit", rc)
            # Only expire abandoned results after the process has ended.
            if not consumed.wait(300):
                globals().pop("${job}", None)

    def poll():
        for _ in range(256):
            try:
                name, value = events.get_nowait()
            except queue.Empty:
                break
            if name == "exit":
                consumed.set()
                return value
            getattr(sys, name).write(value)
        return ${SCRIPT_PENDING}

    threading.Thread(target=read_output, daemon=True).start()
    return poll
${job} = ${job}()
${pollCode}`;
  return { code, pollCode, exitCodeVariable, timeoutMs: 0 };
}

function buildContentsUrl(base: string, encodedPath: string, query?: Record<string, string>): string {
  const params = new URLSearchParams({ authuser: '0', ...(query ?? {}) });
  return `${base}/api/contents/${encodedPath}?${params.toString()}`;
}

/** Read-only check via Jupyter. null means the previous status should be kept. */
export async function fetchDriveMountStatus(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
}): Promise<boolean | null> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) return null;
  const fetchFn = params.fetchFn ?? fetch;
  // Both requests share one deadline shorter than the panel's 3-second tick.
  const init: RequestInit = {
    method: 'GET',
    headers: buildProxyHeaders(params.proxyToken),
    signal: AbortSignal.timeout(2500),
    cache: 'no-store',
    redirect: 'error',
  };
  try {
    const mounts = await fetchFn(buildContentsUrl(base, 'proc/mounts', {
      content: '1', type: 'file', format: 'text',
    }), init);
    if (!mounts.ok) {
      await mounts.body?.cancel();
      return null;
    }
    const table = await parseColabJsonSafe(mounts);
    if (table?.type !== 'file' || table.format !== 'text' || typeof table.content !== 'string') return null;
    const rows = table.content.trim().split('\n').map(line => line.trim().split(/\s+/));
    if (!rows.some(([, path, type]) => path === '/content/drive' && type === 'fuse.drive')) {
      // An empty or malformed response is not evidence of an unmount.
      return rows.some(([, path, type]) => path === '/' && type) ? false : null;
    }

    // Check directory metadata only. Never list the user's Drive files.
    const dir = await fetchFn(buildContentsUrl(base, 'content/drive/MyDrive', { content: '0' }), init);
    if (!dir.ok) {
      await dir.body?.cancel();
      return dir.status === 404 ? false : null;
    }
    const meta = await parseColabJsonSafe(dir);
    if (meta?.type === 'directory') return true;
    return meta?.type === 'file' || meta?.type === 'notebook' ? false : null;
  } catch {
    return null;
  }
}

function inspectBase64Content(
  raw: string
): { ok: true; content: string; byteLength: number } | { ok: false; code: 'too_large' | 'invalid_content'; error: string } {
  if (raw.length > FILE_BINARY_MAX_RAW_BASE64_CHARS) {
    return { ok: false, code: 'too_large', error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  const hasWhitespace = /\s/.test(raw);
  if (!hasWhitespace && raw.length > FILE_BINARY_MAX_BASE64_CHARS) {
    return { ok: false, code: 'too_large', error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  const cleaned = hasWhitespace ? raw.replace(/\s+/g, '') : raw;
  if (cleaned.length > FILE_BINARY_MAX_BASE64_CHARS) {
    return { ok: false, code: 'too_large', error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  if (cleaned.length % 4 !== 0 || !BASE64_PADDED_RE.test(cleaned)) {
    return { ok: false, code: 'invalid_content', error: 'Invalid base64 content' };
  }
  const padding = cleaned.endsWith('==') ? 2 : (cleaned.endsWith('=') ? 1 : 0);
  const byteLength = (cleaned.length / 4) * 3 - padding;
  if (byteLength > FILE_BINARY_MAX_BYTES) {
    return { ok: false, code: 'too_large', error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  return { ok: true, content: cleaned, byteLength };
}

async function contentsHttpFailure(res: Response, proxyToken: string): Promise<ColabFileFailure> {
  const data = await parseColabJsonSafe(res);
  const detail = (typeof data?.message === 'string' && data.message.trim())
    || (typeof data?.reason === 'string' && data.reason.trim())
    || (typeof data?.error === 'string' && data.error.trim())
    || '';
  const msg = detail ? `HTTP ${res.status}: ${detail.slice(0, 200)}` : `HTTP ${res.status}`;
  return {
    ok: false,
    status: res.status,
    ...(res.status === 404 ? { code: 'not_found' as const } : {}),
    error: redactSensitiveText(msg, [proxyToken]),
  };
}

/** Validate and build the Jupyter Contents API write payload without performing network I/O. */
export function prepareColabFileWrite(params: {
  path: unknown;
  format?: 'text' | 'base64';
  content: unknown;
  isNotebook?: boolean;
}):
  | { ok: true; path: string; encodedPath: string; format: 'text' | 'base64'; payload: ColabFileWritePayload }
  | { ok: false; code: ColabFileErrorCode; error: string } {
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: 'invalid_path', error: 'Invalid or empty file path' };
  }
  if (typeof params.content !== 'string') {
    return { ok: false, code: 'invalid_content', error: 'File content must be a string' };
  }
  const format = params.format ?? 'text';
  if (format !== 'text' && format !== 'base64') {
    return { ok: false, code: 'invalid_content', error: 'Invalid file format' };
  }

  const cleanPath = segments.join('/');
  const encodedPath = segments.map(encodeURIComponent).join('/');
  const name = segments[segments.length - 1];

  if (format === 'base64') {
    const checked = inspectBase64Content(params.content);
    if (!checked.ok) {
      return checked;
    }
    return {
      ok: true,
      path: cleanPath,
      encodedPath,
      format,
      payload: { name, path: cleanPath, type: 'file', format: 'base64', content: checked.content },
    };
  }

  if (Buffer.byteLength(params.content, 'utf8') > FILE_TEXT_MAX_BYTES) {
    return { ok: false, code: 'too_large', error: `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit` };
  }
  if (params.isNotebook || cleanPath.endsWith('.ipynb')) {
    try {
      const parsed: unknown = JSON.parse(params.content);
      if (parsed !== null && typeof parsed === 'object') {
        return {
          ok: true,
          path: cleanPath,
          encodedPath,
          format,
          payload: { name, path: cleanPath, type: 'notebook', format: 'json', content: parsed },
        };
      }
    } catch {
      // Fall back to saving invalid notebook JSON as a plain text file.
    }
  }
  return {
    ok: true,
    path: cleanPath,
    encodedPath,
    format,
    payload: { name, path: cleanPath, type: 'file', format: 'text', content: params.content },
  };
}

/** List directory entries from a Colab runtime via the Jupyter Contents API. */
export async function listColabFiles(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  path?: string;
  timeoutMs?: number;
}): Promise<ListColabFilesResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const segments = splitColabFilePath(params.path ?? '');
  if (segments === null) {
    return { ok: false, code: 'invalid_path', error: 'Invalid file path' };
  }
  const cleanPath = segments.join('/');
  const encodedPath = segments.map(encodeURIComponent).join('/');
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;

  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath, { content: '1' }), {
      method: 'GET',
      headers: buildProxyHeaders(params.proxyToken),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    const data = await parseColabJsonSafe(res);
    if (!data) {
      return { ok: false, status: res.status, error: 'Invalid contents response JSON' };
    }
    if (data.type !== 'directory') {
      return { ok: false, error: 'Path is not a directory' };
    }
    const rawItems = Array.isArray(data.content) ? data.content : [];
    const items: ColabFileEntry[] = [];
    for (const entry of rawItems) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const item = entry as Record<string, unknown>;
      const name = typeof item.name === 'string' ? item.name : '';
      if (!name || name === '.' || name === '..' || name.includes('/') || FILE_PATH_FORBIDDEN_RE.test(name)) {
        continue;
      }
      const rawItemPath = typeof item.path === 'string'
        ? item.path
        : (cleanPath ? `${cleanPath}/${name}` : name);
      const itemPath = sanitizeColabFilePath(rawItemPath);
      if (!itemPath) continue;
      const rawSize = readFiniteNumber(item.size);
      items.push({
        name,
        path: itemPath,
        type: item.type === 'directory' ? 'directory' : 'file',
        size: rawSize !== null && rawSize >= 0 ? rawSize : null,
        lastModified: typeof item.last_modified === 'string' && item.last_modified ? item.last_modified : null,
      });
    }
    items.sort((a, b) => {
      if (a.type !== b.type) return a.type === 'directory' ? -1 : 1;
      const cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      return cmp !== 0 ? cmp : a.name.localeCompare(b.name);
    });
    return { ok: true, path: cleanPath, items };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

function createLinkedAbortSignal(
  timeoutMs: number,
  external?: AbortSignal
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    const err = new Error('Request timed out');
    err.name = 'TimeoutError';
    controller.abort(err);
  }, timeoutMs);
  if (typeof (timer as { unref?: () => void }).unref === 'function') {
    (timer as { unref: () => void }).unref();
  }
  const onExternalAbort = () => controller.abort(external?.reason);
  if (external) {
    if (external.aborted) {
      controller.abort(external.reason);
    } else {
      external.addEventListener('abort', onExternalAbort, { once: true });
    }
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      external?.removeEventListener('abort', onExternalAbort);
    },
  };
}

/** Read a remote file as UTF-8 text (or formatted JSON notebook) or base64 via Jupyter Contents API. */
export async function readColabFile(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  path: string;
  mode?: 'text' | 'base64';
  timeoutMs?: number;
  signal?: AbortSignal;
  onProgress?: (p: { loaded: number; total: number | null }) => void;
}): Promise<ReadColabFileResult> {
  const cancelledFailure = (): ColabFileFailure => ({
    ok: false,
    code: 'cancelled',
    error: 'File read cancelled',
  });
  if (params.signal?.aborted) {
    return cancelledFailure();
  }
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: 'invalid_path', error: 'Invalid or empty file path' };
  }
  const mode = params.mode ?? 'text';
  const cleanPath = segments.join('/');
  const encodedPath = segments.map(encodeURIComponent).join('/');
  const fallbackName = segments[segments.length - 1];
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? FILE_TRANSFER_DEFAULT_TIMEOUT_MS;
  const maxBytes = mode === 'base64' ? FILE_BINARY_MAX_BYTES : FILE_TEXT_MAX_BYTES;
  const headers = buildProxyHeaders(params.proxyToken);

  try {
    let meta: Record<string, unknown> | null = null;
    const metaSig = createLinkedAbortSignal(Math.min(timeoutMs, 15_000), params.signal);
    try {
      const metaRes = await fetchFn(buildContentsUrl(base, encodedPath, { content: '0' }), {
        method: 'GET',
        headers,
        signal: metaSig.signal,
      });
      if (params.signal?.aborted) return cancelledFailure();
      if (!metaRes.ok) {
        return await contentsHttpFailure(metaRes, params.proxyToken);
      }
      meta = await parseColabJsonSafe(metaRes);
      if (params.signal?.aborted) return cancelledFailure();
      if (!meta) {
        return { ok: false, status: metaRes.status, error: 'Invalid contents response JSON' };
      }
    } finally {
      metaSig.cleanup();
    }

    if (meta.type === 'directory') {
      return { ok: false, code: 'is_directory', error: 'Path is a directory' };
    }
    const metaSize = readFiniteNumber(meta.size);
    if (metaSize !== null && metaSize > maxBytes) {
      return {
        ok: false,
        code: 'too_large',
        error: mode === 'base64'
          ? `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit`
          : `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit`,
      };
    }

    let data: Record<string, unknown> | null = null;
    let dataStatus = 200;
    const dataSig = createLinkedAbortSignal(timeoutMs, params.signal);
    try {
      const query = mode === 'base64'
        ? { type: 'file', format: 'base64', content: '1' }
        : { content: '1' };
      const dataRes = await fetchFn(buildContentsUrl(base, encodedPath, query), {
        method: 'GET',
        headers,
        signal: dataSig.signal,
      });
      dataStatus = dataRes.status;
      if (params.signal?.aborted) return cancelledFailure();
      if (!dataRes.ok) {
        return await contentsHttpFailure(dataRes, params.proxyToken);
      }

      const encoding = dataRes.headers?.get('content-encoding')?.trim().toLowerCase() ?? '';
      const rawLen = dataRes.headers?.get('content-length')?.trim() ?? '';
      const parsedLen = /^\d+$/.test(rawLen) ? Number(rawLen) : NaN;
      const hasTrustedLen = (!encoding || encoding === 'identity') && Number.isFinite(parsedLen) && parsedLen > 0;
      const estimatedTotal = hasTrustedLen
        ? parsedLen
        : (metaSize !== null && metaSize > 0
            ? (mode === 'base64' ? Math.ceil(metaSize / 3) * 4 : metaSize)
            : null);

      let lastEmittedLoaded = -1;
      const emitProgress = (loaded: number) => {
        if (!params.onProgress || params.signal?.aborted) return;
        lastEmittedLoaded = loaded;
        const total = estimatedTotal !== null && loaded > estimatedTotal ? null : estimatedTotal;
        params.onProgress({ loaded, total });
      };
      emitProgress(0);

      if (typeof dataRes.body?.getReader === 'function') {
        const reader = dataRes.body.getReader();
        const maxWireBytes = FILE_BINARY_MAX_BYTES * 2;
        const chunks: Uint8Array[] = [];
        let loaded = 0;
        let lastEmitAt = Date.now();
        const onReaderAbort = () => {
          void reader.cancel().catch(() => {});
        };
        if (dataSig.signal.aborted) {
          onReaderAbort();
        } else {
          dataSig.signal.addEventListener('abort', onReaderAbort, { once: true });
        }
        try {
          while (true) {
            if (params.signal?.aborted) {
              await reader.cancel().catch(() => {});
              return cancelledFailure();
            }
            if (dataSig.signal.aborted) {
              await reader.cancel().catch(() => {});
              throw dataSig.signal.reason ?? Object.assign(new Error('Request timed out'), { name: 'TimeoutError' });
            }
            const step = await reader.read();
            if (step.done) break;
            const value = step.value;
            if (value && value.byteLength > 0) {
              loaded += value.byteLength;
              if (loaded > maxWireBytes) {
                await reader.cancel().catch(() => {});
                return { ok: false, code: 'too_large', error: `File exceeds ${maxBytes} bytes limit` };
              }
              chunks.push(value);
              const now = Date.now();
              if (now - lastEmitAt >= FILE_PROGRESS_THROTTLE_MS) {
                lastEmitAt = now;
                emitProgress(loaded);
              }
            }
          }
        } finally {
          dataSig.signal.removeEventListener('abort', onReaderAbort);
          try { reader.releaseLock(); } catch {}
        }
        if (params.signal?.aborted) return cancelledFailure();
        if (dataSig.signal.aborted) {
          throw dataSig.signal.reason ?? Object.assign(new Error('Request timed out'), { name: 'TimeoutError' });
        }
        if (loaded !== lastEmittedLoaded) {
          emitProgress(loaded);
        }
        try {
          const cleaned = stripXssiPrefix(Buffer.concat(chunks).toString('utf8')).trim();
          const parsed: unknown = cleaned ? JSON.parse(cleaned) : null;
          data = parsed && typeof parsed === 'object' && !Array.isArray(parsed)
            ? (parsed as Record<string, unknown>)
            : null;
        } catch {
          data = null;
        }
      } else {
        data = await parseColabJsonSafe(dataRes);
        if (params.signal?.aborted) return cancelledFailure();
      }
    } finally {
      dataSig.cleanup();
    }

    if (!data) {
      return { ok: false, status: dataStatus, error: 'Invalid contents response JSON' };
    }
    if (data.type === 'directory') {
      return { ok: false, code: 'is_directory', error: 'Path is a directory' };
    }
    const name = (typeof data.name === 'string' && data.name)
      || (typeof meta.name === 'string' && meta.name)
      || fallbackName;
    const mimeType = (typeof data.mimetype === 'string' && data.mimetype)
      || (typeof meta.mimetype === 'string' && meta.mimetype)
      || null;

    if (mode === 'base64') {
      if (data.format !== 'base64' || typeof data.content !== 'string') {
        return { ok: false, error: 'Runtime did not return base64 file content' };
      }
      const checked = inspectBase64Content(data.content);
      if (!checked.ok) {
        return checked.code === 'too_large'
          ? { ok: false, code: 'too_large', error: checked.error }
          : { ok: false, error: 'Runtime returned invalid base64 content' };
      }
      return {
        ok: true,
        path: cleanPath,
        name,
        format: 'base64',
        mimeType,
        size: checked.byteLength,
        content: checked.content,
      };
    }

    const reportedSize = readFiniteNumber(data.size);
    if (reportedSize !== null && reportedSize > FILE_TEXT_MAX_BYTES) {
      return { ok: false, code: 'too_large', error: `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit` };
    }
    if (data.format === 'base64') {
      return { ok: false, code: 'binary', error: 'Binary files cannot be opened as text' };
    }
    const content = data.format === 'json'
      ? JSON.stringify(data.content ?? null, null, 2)
      : String(data.content ?? '');
    if (content.includes('\0')) {
      return { ok: false, code: 'binary', error: 'Binary files cannot be opened as text' };
    }
    const byteLength = Buffer.byteLength(content, 'utf8');
    if (byteLength > FILE_TEXT_MAX_BYTES) {
      return { ok: false, code: 'too_large', error: `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit` };
    }
    const isNotebook = data.type === 'notebook' || cleanPath.endsWith('.ipynb');
    const resolvedSize = reportedSize !== null && reportedSize >= 0
      ? reportedSize
      : (metaSize !== null && metaSize >= 0 ? metaSize : byteLength);
    return {
      ok: true,
      path: cleanPath,
      name,
      format: 'text',
      mimeType,
      size: resolvedSize,
      content,
      isNotebook,
    };
  } catch (err) {
    if (params.signal?.aborted) {
      return cancelledFailure();
    }
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

/** Write (create or overwrite) a remote file via Jupyter Contents API PUT. */
export async function writeColabFile(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  path: string;
  format?: 'text' | 'base64';
  content: string;
  isNotebook?: boolean;
  timeoutMs?: number;
}): Promise<ColabFilePathResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const prepared = prepareColabFileWrite(params);
  if (!prepared.ok) {
    return prepared;
  }
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? FILE_TRANSFER_DEFAULT_TIMEOUT_MS;

  try {
    const res = await fetchFn(buildContentsUrl(base, prepared.encodedPath), {
      method: 'PUT',
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(prepared.payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {});
    return { ok: true, path: prepared.path };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

/** Create a remote directory via Jupyter Contents API PUT. */
export async function mkdirColab(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  path: string;
  timeoutMs?: number;
}): Promise<ColabFilePathResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: 'invalid_path', error: 'Invalid or empty directory path' };
  }
  const cleanPath = segments.join('/');
  const encodedPath = segments.map(encodeURIComponent).join('/');
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;

  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath), {
      method: 'PUT',
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ type: 'directory' }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {});
    return { ok: true, path: cleanPath };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

/** Rename or move a remote file or directory via Jupyter Contents API PATCH. */
export async function renameColabFile(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  path: string;
  newPath: string;
  timeoutMs?: number;
}): Promise<ColabFilePathResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const segments = splitColabFilePath(params.path);
  const newSegments = splitColabFilePath(params.newPath);
  if (segments === null || segments.length === 0 || newSegments === null || newSegments.length === 0) {
    return { ok: false, code: 'invalid_path', error: 'Invalid or empty file path' };
  }
  const encodedPath = segments.map(encodeURIComponent).join('/');
  const cleanNewPath = newSegments.join('/');
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;

  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath), {
      method: 'PATCH',
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ path: cleanNewPath }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {});
    return { ok: true, path: cleanNewPath };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

/** Delete a remote file or directory via Jupyter Contents API DELETE. */
export async function deleteColabFile(params: {
  fetchFn?: FetchLike;
  proxyUrl: string;
  proxyToken: string;
  path: string;
  timeoutMs?: number;
}): Promise<ColabFilePathResult> {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: 'Untrusted runtime proxy URL' };
  }
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: 'invalid_path', error: 'Invalid or empty file path' };
  }
  const cleanPath = segments.join('/');
  const encodedPath = segments.map(encodeURIComponent).join('/');
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;

  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath), {
      method: 'DELETE',
      headers: buildProxyHeaders(params.proxyToken),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {});
    return { ok: true, path: cleanPath };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

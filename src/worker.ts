import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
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
  HIGH_MEM_MACHINES,
  PROXY_REFRESH_WINDOW_MS,
  assignRuntime,
  buildColabUrl,
  ensureKernel,
  executeKernelCode,
  fetchRuntimeResourceSnapshot,
  isTrustedProxyUrl,
  isValidEndpoint,
  listAssignments,
  parseAccelerator,
  parseVariant,
  propagateColabCredentials,
  restartRuntimeKernels,
  unassignRuntime,
  verifyOrReleaseAssignment,
  type AssignOutcome,
  type KernelWebSocketCtor,
  type ListedAssignment,
  type ResourceSnapshot,
  type RuntimeProxyCredentials,
  type RuntimeSummary,
  type RuntimeVariant,
  type VerifiedAssignmentSpec,
} from './colab-runtime.ts';

const STORAGE_SETTINGS_KEY = 'colab.settings';
const STORAGE_PROFILE_KEY = 'colab.auth.profile';
const STORAGE_HARDWARE_PROFILES_KEY = 'colab.hardwareProfiles.v1';
const STORAGE_RUNTIME_ALIASES_KEY = 'colab.runtimeAliases.v1';
const STORAGE_RUNTIME_TRACKING_KEY = 'colab.runtimeTracking.v1';
const STORAGE_SCHEDULED_RELEASES_KEY = 'colab.scheduledReleases.v1';
const STORAGE_SCHEDULED_AUTO_APPLY_KEY = 'colab.scheduledAutoApply.v1';
const SECRET_TOKENS_KEY = 'colab.oauth.tokens';
const SECRET_CUSTOM_SECRET_KEY = 'colab.oauth.customSecret';

const HARDWARE_PROFILE_KEY_RE = /^[A-Z0-9_-]{1,32}:(std|hm)$/;
const SPEC_BYTES_DIFF_THRESHOLD = 1024 * 1024;
const MAX_RUNTIME_ALIAS_LENGTH = 40;

const TOKEN_REFRESH_WINDOW_MS = 5 * 60 * 1000;
const ASSIGN_RUNTIME_TIMEOUT_MS = 60_000;
const SCHEDULE_MAX_TIMEOUT_MS = 60_000;
const AUTO_APPLY_LATE_GRACE_MS = 5 * 60 * 1000;
const AUTO_APPLY_DEFAULT_INTERVAL_SEC = 180;
const AUTO_APPLY_MIN_INTERVAL_SEC = 60;
const AUTO_APPLY_MAX_INTERVAL_SEC = 3600;
const AUTO_APPLY_DEFAULT_MAX_ATTEMPTS = 10;
const AUTO_APPLY_MIN_ATTEMPTS = 1;
const AUTO_APPLY_MAX_ATTEMPTS = 100;
const AUTO_APPLY_STOP_OUTCOMES = new Set(['captcha', 'quota', 'too_many', 'denylisted', 'mismatch']);
const COLAB_TERMINAL_CLIENT_AGENT = 'vscode';
const TERMINAL_TICKET_TTL_MS = 30_000;
const TERMINAL_BODY_MAX_BYTES = 4096;
const PROXY_REFRESH_RETRY_MS = 30_000;
const STATUS_BAR_ITEM_ID = 'colab-status';
const INIT_SCRIPT_DIR_NAME = 'orca-colab-plugin';
const INIT_SCRIPT_FILE_NAME = 'colab-drive-init.py';
const INIT_SCRIPT_REMOTE_PATH = '/content/colab-drive-init.py';
const INIT_SCRIPT_MAX_BYTES = 256 * 1024;
const INIT_SCRIPT_TEMPLATE = [
  '# Orca Colab 容器初始化脚本',
  '# 容器启动且 Google Drive 原本未挂载时，插件会自动把本文件复制到',
  '# /content/colab-drive-init.py 并运行（空文件或纯注释会自动跳过）。',
  '# 如果容器里原本已经挂载了 Google Drive，则不会复制也不会运行。',
  '',
].join('\n');

export type StoredSettings = {
  authMode: AuthMode;
  customClientId: string;
  mountDrive: boolean;
  highRam: boolean;
  allowSpecMismatch: boolean;
  hw: string;
  lang: 'zh' | 'en' | null;
  autoRunInitScript: boolean;
};

export type LearnedHardwareProfile = {
  rateHourly?: number;
  memoryTotalBytes?: number;
  diskTotalBytes?: number;
  gpuName?: string;
  gpuMemoryTotalBytes?: number;
  gpuCount?: number;
  rateUpdatedAt?: number;
  specUpdatedAt?: number;
};

export type HardwareProfilesMap = Record<string, LearnedHardwareProfile>;
export type RuntimeAliasesMap = Record<string, string>;
export type ScheduledReleasesMap = Record<string, number>;
export type AutoApplyPhase = 'idle' | 'scheduled' | 'requesting' | 'waiting';
export type AutoApplyState = {
  active: boolean;
  phase: AutoApplyPhase;
  hw: string;
  highRam: boolean;
  allowSpecMismatch: boolean;
  intervalSec: number;
  maxAttempts: number;
  attempt: number;
  startAt: number | null;
  nextAttemptAt: number | null;
  attemptDeadlineAt: number | null;
  cancelRequested: boolean;
};
export type ScheduleNoticeKind =
  | 'release-ok'
  | 'release-not-found'
  | 'release-failed'
  | 'auto-apply-ok'
  | 'auto-apply-stopped'
  | 'auto-apply-fatal'
  | 'auto-apply-exhausted'
  | 'auto-apply-expired';
export type ScheduleNotice = {
  seq: number;
  kind: ScheduleNoticeKind;
  runtimeId: string | null;
  runtimeName: string | null;
  attempt: number | null;
  maxAttempts: number | null;
  outcome: string | null;
  message: string | null;
  at: number;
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
  autoRunInitScript: true,
};

let activeAuthCleanup: (() => Promise<void>) | null = null;
const activeScheduleCleanups = new Set<() => void>();

export type TimerHandle = ReturnType<typeof setTimeout>;
export type WorkerDeps = {
  fetchFn?: FetchLike;
  startLoopback?: typeof startLoopbackAuthServer;
  nowFn?: () => number;
  setTimeoutFn?: (fn: () => void, ms: number) => TimerHandle;
  clearTimeoutFn?: (handle: TimerHandle) => void;
  terminalClientPath?: string;
  WebSocketImpl?: KernelWebSocketCtor;
  initScriptPath?: string;
  revealFileFn?: (filePath: string) => void;
};

function roundRateHourly(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

export function formatHardwareProfileKey(accelerator: unknown, highRam: boolean): string {
  return `${normalizeTargetAccelerator(accelerator)}:${highRam ? 'hm' : 'std'}`;
}

function readPositiveFinite(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : undefined;
}

function readNonNegFinite(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}

function sanitizeHardwareProfiles(raw: unknown): HardwareProfilesMap {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const result: HardwareProfilesMap = {};
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!HARDWARE_PROFILE_KEY_RE.test(key)) continue;
    if (!value || typeof value !== 'object' || Array.isArray(value)) continue;
    const obj = value as Record<string, unknown>;
    const entry: LearnedHardwareProfile = {};
    const rate = readPositiveFinite(obj.rateHourly);
    if (rate !== undefined) entry.rateHourly = roundRateHourly(rate);
    const mem = readPositiveFinite(obj.memoryTotalBytes);
    if (mem !== undefined) entry.memoryTotalBytes = Math.round(mem);
    const disk = readPositiveFinite(obj.diskTotalBytes);
    if (disk !== undefined) entry.diskTotalBytes = Math.round(disk);
    if (typeof obj.gpuName === 'string' && obj.gpuName.trim()) {
      entry.gpuName = obj.gpuName.trim().slice(0, 120);
    }
    const gpuMem = readPositiveFinite(obj.gpuMemoryTotalBytes);
    if (gpuMem !== undefined) entry.gpuMemoryTotalBytes = Math.round(gpuMem);
    if (typeof obj.gpuCount === 'number' && Number.isInteger(obj.gpuCount) && obj.gpuCount > 0 && obj.gpuCount <= 64) {
      entry.gpuCount = obj.gpuCount;
    }
    const rateAt = readNonNegFinite(obj.rateUpdatedAt);
    if (rateAt !== undefined) entry.rateUpdatedAt = Math.round(rateAt);
    const specAt = readNonNegFinite(obj.specUpdatedAt);
    if (specAt !== undefined) entry.specUpdatedAt = Math.round(specAt);
    if (Object.keys(entry).length > 0) {
      result[key] = entry;
    }
  }
  return result;
}

function cloneHardwareProfiles(profiles: HardwareProfilesMap): HardwareProfilesMap {
  const out: HardwareProfilesMap = {};
  for (const [key, entry] of Object.entries(profiles)) {
    const clean: LearnedHardwareProfile = {};
    for (const [field, val] of Object.entries(entry)) {
      if (val !== undefined) {
        (clean as Record<string, unknown>)[field] = val;
      }
    }
    out[key] = clean;
  }
  return out;
}

function bytesChangedSignificantly(prev: number | undefined, next: number): boolean {
  return prev === undefined || Math.abs(prev - next) >= SPEC_BYTES_DIFF_THRESHOLD;
}

function sanitizeRuntimeAlias(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, MAX_RUNTIME_ALIAS_LENGTH);
}

function sanitizeRuntimeAliases(raw: unknown): RuntimeAliasesMap {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out: RuntimeAliasesMap = {};
  for (const [id, val] of Object.entries(raw as Record<string, unknown>)) {
    if (!isValidEndpoint(id)) continue;
    const clean = sanitizeRuntimeAlias(val);
    if (clean) out[id] = clean;
  }
  return out;
}

function cloneRuntimeAliases(aliases: RuntimeAliasesMap): RuntimeAliasesMap {
  const out: RuntimeAliasesMap = {};
  for (const [id, name] of Object.entries(aliases)) {
    if (typeof name === 'string' && name) out[id] = name;
  }
  return out;
}

function clampScheduleInt(raw: unknown, min: number, max: number, fallback: number): number {
  const n = typeof raw === 'number' ? raw : Number.parseInt(String(raw ?? '').trim(), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function createIdleAutoApply(overrides?: Partial<Pick<AutoApplyState, 'hw' | 'highRam' | 'allowSpecMismatch' | 'intervalSec' | 'maxAttempts'>>): AutoApplyState {
  return {
    active: false,
    phase: 'idle',
    hw: overrides?.hw ?? DEFAULT_SETTINGS.hw,
    highRam: overrides?.highRam ?? DEFAULT_SETTINGS.highRam,
    allowSpecMismatch: overrides?.allowSpecMismatch ?? DEFAULT_SETTINGS.allowSpecMismatch,
    intervalSec: overrides?.intervalSec ?? AUTO_APPLY_DEFAULT_INTERVAL_SEC,
    maxAttempts: overrides?.maxAttempts ?? AUTO_APPLY_DEFAULT_MAX_ATTEMPTS,
    attempt: 0,
    startAt: null,
    nextAttemptAt: null,
    attemptDeadlineAt: null,
    cancelRequested: false,
  };
}

function cloneAutoApply(state: AutoApplyState): AutoApplyState {
  return {
    active: Boolean(state.active),
    phase: state.phase,
    hw: state.hw,
    highRam: Boolean(state.highRam),
    allowSpecMismatch: Boolean(state.allowSpecMismatch),
    intervalSec: state.intervalSec,
    maxAttempts: state.maxAttempts,
    attempt: state.attempt,
    startAt: typeof state.startAt === 'number' && Number.isFinite(state.startAt) ? Math.round(state.startAt) : null,
    nextAttemptAt: typeof state.nextAttemptAt === 'number' && Number.isFinite(state.nextAttemptAt) ? Math.round(state.nextAttemptAt) : null,
    attemptDeadlineAt: typeof state.attemptDeadlineAt === 'number' && Number.isFinite(state.attemptDeadlineAt) ? Math.round(state.attemptDeadlineAt) : null,
    cancelRequested: Boolean(state.cancelRequested),
  };
}

function sanitizeScheduledReleases(raw: unknown): ScheduledReleasesMap {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out: ScheduledReleasesMap = {};
  for (const [id, val] of Object.entries(raw as Record<string, unknown>)) {
    if (!isValidEndpoint(id)) continue;
    const ts = readPositiveFinite(val);
    if (ts !== undefined) out[id] = Math.round(ts);
  }
  return out;
}

function cloneScheduledReleases(map: ScheduledReleasesMap): ScheduledReleasesMap {
  const out: ScheduledReleasesMap = {};
  for (const [id, ts] of Object.entries(map)) {
    if (typeof ts === 'number' && Number.isFinite(ts) && ts > 0) {
      out[id] = Math.round(ts);
    }
  }
  return out;
}

function sanitizeStoredAutoApply(raw: unknown): AutoApplyState {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return createIdleAutoApply();
  const obj = raw as Record<string, unknown>;
  if (obj.active !== true) return createIdleAutoApply();
  const hw = typeof obj.hw === 'string' && obj.hw.trim()
    ? normalizeTargetAccelerator(obj.hw.trim())
    : DEFAULT_SETTINGS.hw;
  const highRam = Boolean(obj.highRam);
  const allowSpecMismatch = Boolean(obj.allowSpecMismatch);
  const intervalSec = clampScheduleInt(obj.intervalSec, AUTO_APPLY_MIN_INTERVAL_SEC, AUTO_APPLY_MAX_INTERVAL_SEC, AUTO_APPLY_DEFAULT_INTERVAL_SEC);
  const maxAttempts = clampScheduleInt(obj.maxAttempts, AUTO_APPLY_MIN_ATTEMPTS, AUTO_APPLY_MAX_ATTEMPTS, AUTO_APPLY_DEFAULT_MAX_ATTEMPTS);
  // Never auto-replay an interrupted in-flight POST ('requesting') across a worker restart.
  if (obj.phase === 'scheduled') {
    const startAt = readPositiveFinite(obj.startAt);
    if (startAt === undefined) return createIdleAutoApply();
    return {
      active: true,
      phase: 'scheduled',
      hw,
      highRam,
      allowSpecMismatch,
      intervalSec,
      maxAttempts,
      attempt: 0,
      startAt: Math.round(startAt),
      nextAttemptAt: null,
      attemptDeadlineAt: null,
      cancelRequested: false,
    };
  }
  if (obj.phase === 'waiting') {
    const nextAttemptAt = readPositiveFinite(obj.nextAttemptAt);
    const attempt = clampScheduleInt(obj.attempt, 0, maxAttempts, 0);
    if (nextAttemptAt === undefined || attempt < 1 || attempt >= maxAttempts) {
      return createIdleAutoApply();
    }
    return {
      active: true,
      phase: 'waiting',
      hw,
      highRam,
      allowSpecMismatch,
      intervalSec,
      maxAttempts,
      attempt,
      startAt: null,
      nextAttemptAt: Math.round(nextAttemptAt),
      attemptDeadlineAt: null,
      cancelRequested: false,
    };
  }
  return createIdleAutoApply();
}

function hasExecutablePythonContent(raw: string): boolean {
  const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  return clean.split(/\r?\n/).some(line => {
    const trimmed = line.trim();
    return Boolean(trimmed && !trimmed.startsWith('#'));
  });
}

function defaultRevealFile(filePath: string): void {
  const child = process.platform === 'win32'
    ? spawn('explorer.exe', [`/select,${filePath}`], { detached: true, stdio: 'ignore' })
    : process.platform === 'darwin'
      ? spawn('open', ['-R', filePath], { detached: true, stdio: 'ignore' })
      : spawn('xdg-open', [dirname(filePath)], { detached: true, stdio: 'ignore' });
  child.on('error', () => {});
  child.unref();
}

function buildTerminalWsUrl(proxyUrl: string): string | null {
  if (!isTrustedProxyUrl(proxyUrl)) return null;
  try {
    const url = new URL(proxyUrl);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    url.pathname = '/colab/tty';
    url.search = '';
    url.hash = '';
    return url.toString();
  } catch {
    return null;
  }
}

function readLoopbackJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > TERMINAL_BODY_MAX_BYTES) {
        req.destroy();
        reject(new Error('Request body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {});
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function parseScopes(scope: string): string[] {
  return scope ? scope.split(/\s+/).filter(Boolean) : [];
}

function scopesEqual(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((item, index) => item === b[index]);
}

const TPU_ACCELERATORS = new Set(['V5E1', 'V6E1', 'V28']);
const PAID_ACCELERATORS = new Set(['L4', 'A100', 'G4', 'H100', 'V5E1', 'V6E1']);

function asRecord(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? (input as Record<string, unknown>)
    : {};
}

function normalizeTargetAccelerator(raw: unknown): string {
  const parsed = parseAccelerator(raw);
  return parsed === 'CPU' ? 'NONE' : parsed;
}

function resolveVariantForAccelerator(accelerator: string, fallbackVariant?: unknown): RuntimeVariant {
  if (accelerator === 'NONE') return 'DEFAULT';
  if (TPU_ACCELERATORS.has(accelerator)) return 'TPU';
  if (fallbackVariant !== undefined && parseVariant(fallbackVariant) === 'TPU') return 'TPU';
  return 'GPU';
}

function isFreeZeroCuAccount(account: ColabAccountInfo | null): boolean {
  if (!account) return false;
  if (typeof account.cuBalance !== 'number' || !Number.isFinite(account.cuBalance) || account.cuBalance > 0) {
    return false;
  }
  if (!Array.isArray(account.eligibleModels)) return true;
  return !account.eligibleModels.some(model => PAID_ACCELERATORS.has(normalizeTargetAccelerator(model)));
}

function sanitizeLogMessage(raw: string): string {
  const singleLine = raw.replace(/[\r\n]+/g, ' ').trim();
  const redactedUrls = singleLine.replace(/https?:\/\/[^\s"'<>]+/gi, match => {
    try {
      const parsed = new URL(match);
      const host = parsed.hostname.toLowerCase();
      if (host === 'colab.dev' || host.endsWith('.colab.dev')) {
        return '[redacted-proxy-url]';
      }
      const hasParams = Boolean(parsed.search || parsed.hash);
      return `${parsed.origin}${parsed.pathname}${hasParams ? '?[redacted]' : ''}`;
    } catch {
      return match.replace(/[?#][^\s"'<>]*/g, '?[redacted]');
    }
  });
  const redactedTokens = redactedUrls
    .replace(/\b[A-Za-z0-9.-]+\.colab\.dev\b/gi, '[redacted-proxy-host]')
    .replace(/\b(Bearer)\s+\S+/gi, '$1 [redacted]')
    .replace(/\bya29\.[A-Za-z0-9._-]+/g, '[redacted-token]')
    .replace(/\bGOCSPX-[A-Za-z0-9._-]+/g, '[redacted-secret]')
    .replace(/\b1\/\/[A-Za-z0-9._-]+/g, '[redacted-token]')
    .replace(
      /\b(access_?token|refresh_?token|client_?secret|xsrf_?token|proxy_?token|x-goog-colab-token|x-colab-runtime-proxy-token|authorization|token|secret|nbh)(["']?\s*[:=]\s*["']?)([^\s,;'"&}]+)/gi,
      '$1$2[redacted]'
    );
  return redactedTokens.length > 300 ? `${redactedTokens.slice(0, 297)}...` : redactedTokens;
}

export function createWorkerRuntime(deps: WorkerDeps = {}) {
  const fetchFn = deps.fetchFn ?? fetch;
  const startLoopback = deps.startLoopback ?? startLoopbackAuthServer;
  const nowFn = deps.nowFn ?? Date.now;
  const setTimeoutFn = deps.setTimeoutFn ?? ((fn: () => void, ms: number) => {
    const handle = setTimeout(fn, ms);
    if (handle && typeof (handle as { unref?: () => void }).unref === 'function') {
      (handle as { unref: () => void }).unref();
    }
    return handle;
  });
  const clearTimeoutFn = deps.clearTimeoutFn ?? ((handle: TimerHandle) => clearTimeout(handle));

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
  const runtimeMetaCache = new Map<string, { accelerator: string; highRam: boolean }>();
  let lastRuntimes: RuntimeSummary[] | null = null;
  const lastResources = new Map<string, ResourceSnapshot>();
  let lastBurnSnapshot: { gen: number; ids: Map<string, string>; totalRate: number } | null = null;
  let hardwareProfilesCache: HardwareProfilesMap | null = null;
  let runtimeAliasesCache: RuntimeAliasesMap | null = null;
  let runtimeTrackingLoaded = false;
  let lastSavedTrackingJson = '';
  let schedulesLoaded = false;
  let scheduledReleasesCache: ScheduledReleasesMap = {};
  let autoApplyState: AutoApplyState = createIdleAutoApply();
  let lastScheduleNotice: ScheduleNotice | null = null;
  let scheduleNoticeSeq = 0;
  let scheduleTimer: TimerHandle | null = null;
  let autoApplyRunId = 0;
  let autoApplyAttemptRunning = false;
  const releasingScheduledIds = new Set<string>();
  let activeOrca: OrcaWorkerApi | null = null;
  let disposed = false;
  const refreshingProxyIds = new Set<string>();
  const proxyRefreshRetryAt = new Map<string, number>();
  let terminalBridgeServer: Server | null = null;
  let terminalBridgePort = 0;
  let terminalBridgeStartPromise: Promise<number> | null = null;
  type TerminalTicket = {
    runtimeId: string;
    wsUrl: string;
    proxyToken: string;
    expiresAt: number;
    refreshSecret: string;
    label: string;
    ticketExpiresAt: number;
  };
  type TerminalSession = {
    runtimeId: string;
    workspaceId: string;
    terminalId: string | null;
  };
  const terminalTickets = new Map<string, TerminalTicket>();
  const terminalSessions = new Map<string, TerminalSession>();
  const runtimeTerminalMap = new Map<string, { workspaceId: string; terminalId: string }>();
  const autoInitDoneIds = new Set<string>();
  const mountedDriveIds = new Set<string>();
  const mountingDriveIds = new Set<string>();
  const pendingDriveConsent = new Map<string, { runtimeId: string; redirectUri: string; runStartupScript: boolean }>();

  function emitLog(
    _orca: OrcaWorkerApi | null | undefined,
    level: 'info' | 'warn',
    event: string,
    fields: Record<string, unknown> = {}
  ): void {
    const safeFields: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(fields)) {
      if (value === undefined) continue;
      safeFields[key] = typeof value === 'string' ? sanitizeLogMessage(value) : value;
    }
    const nowVal = nowFn();
    const ts = Number.isFinite(nowVal) ? new Date(nowVal).toISOString() : new Date().toISOString();
    const payload = Object.keys(safeFields).length > 0 ? ` ${JSON.stringify(safeFields)}` : '';
    const line = `[colab-plugin] ${ts} [${level.toUpperCase()}] ${event}${payload}`;
    if (level === 'warn') {
      console.warn(line);
    } else {
      console.info(line);
    }
  }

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
    runtimeMetaCache.clear();
    lastRuntimes = null;
    lastResources.clear();
    lastBurnSnapshot = null;
    proxyRefreshPromise = null;
    runtimeTrackingLoaded = false;
  }

  function setLastRuntimes(runtimes: readonly RuntimeSummary[]): void {
    const active = new Set<string>();
    lastRuntimes = runtimes.map(rt => {
      active.add(rt.id);
      return { ...rt };
    });
    for (const id of Array.from(lastResources.keys())) {
      if (!active.has(id)) lastResources.delete(id);
    }
    updateStatusBar(activeOrca, active.size);
  }

  function cloneLastResources(): Record<string, ResourceSnapshot> {
    const out: Record<string, ResourceSnapshot> = {};
    for (const [id, snap] of lastResources.entries()) {
      out[id] = snap;
    }
    return out;
  }

  async function ensureRuntimeTrackingLoaded(orca: OrcaWorkerApi | null | undefined): Promise<void> {
    if (runtimeTrackingLoaded || !orca) return;
    runtimeTrackingLoaded = true;
    const raw = await orca.storage.get(STORAGE_RUNTIME_TRACKING_KEY).catch(() => null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
    const normalized: Record<string, number> = {};
    for (const [id, val] of Object.entries(raw as Record<string, unknown>)) {
      if (!isValidEndpoint(id)) continue;
      if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
        const ts = Math.round(val);
        normalized[id] = ts;
        if (!firstSeenAtMap.has(id)) {
          firstSeenAtMap.set(id, ts);
        }
      }
    }
    lastSavedTrackingJson = JSON.stringify(normalized);
  }

  async function persistRuntimeTracking(orca: OrcaWorkerApi | null | undefined): Promise<void> {
    if (!orca) return;
    const next: Record<string, number> = {};
    for (const [id, ts] of firstSeenAtMap.entries()) {
      if (isValidEndpoint(id) && Number.isFinite(ts) && ts > 0) {
        next[id] = Math.round(ts);
      }
    }
    const json = JSON.stringify(next);
    if (json === lastSavedTrackingJson) return;
    lastSavedTrackingJson = json;
    await orca.storage.set(STORAGE_RUNTIME_TRACKING_KEY, next as unknown as JsonValue).catch(() => {});
  }

  async function loadRuntimeAliases(orca: OrcaWorkerApi | null | undefined): Promise<RuntimeAliasesMap> {
    if (runtimeAliasesCache !== null) return runtimeAliasesCache;
    if (!orca) return {};
    const raw = await orca.storage.get(STORAGE_RUNTIME_ALIASES_KEY).catch(() => null);
    runtimeAliasesCache = sanitizeRuntimeAliases(raw);
    return runtimeAliasesCache;
  }

  async function saveRuntimeAliases(orca: OrcaWorkerApi, aliases: RuntimeAliasesMap): Promise<void> {
    runtimeAliasesCache = aliases;
    await orca.storage.set(STORAGE_RUNTIME_ALIASES_KEY, aliases as unknown as JsonValue).catch(() => {});
  }

  async function pruneRuntimeAliases(orca: OrcaWorkerApi | null | undefined, activeIds: ReadonlySet<string>): Promise<void> {
    if (!orca) return;
    const aliases = await loadRuntimeAliases(orca);
    let dirty = false;
    for (const id of Object.keys(aliases)) {
      if (!activeIds.has(id)) {
        delete aliases[id];
        dirty = true;
      }
    }
    if (dirty) {
      await saveRuntimeAliases(orca, aliases);
    }
  }

  function clearScheduleTimer(): void {
    if (scheduleTimer !== null) {
      clearTimeoutFn(scheduleTimer);
      scheduleTimer = null;
    }
  }

  async function ensureSchedulesLoaded(orca: OrcaWorkerApi | null | undefined): Promise<void> {
    if (schedulesLoaded || !orca) return;
    const [rawReleases, rawAutoApply] = await Promise.all([
      orca.storage.get(STORAGE_SCHEDULED_RELEASES_KEY).catch(() => null),
      orca.storage.get(STORAGE_SCHEDULED_AUTO_APPLY_KEY).catch(() => null),
    ]);
    if (schedulesLoaded) return;
    scheduledReleasesCache = sanitizeScheduledReleases(rawReleases);
    autoApplyState = sanitizeStoredAutoApply(rawAutoApply);
    schedulesLoaded = true;
    // Normalize away any interrupted 'requesting' state so storage stays clean.
    if (rawAutoApply && typeof rawAutoApply === 'object' && !Array.isArray(rawAutoApply)) {
      const prevPhase = (rawAutoApply as Record<string, unknown>).phase;
      if (prevPhase === 'requesting' && !autoApplyState.active) {
        await orca.storage.delete(STORAGE_SCHEDULED_AUTO_APPLY_KEY).catch(() => {});
      }
    }
  }

  async function saveScheduledReleases(orca: OrcaWorkerApi): Promise<void> {
    if (Object.keys(scheduledReleasesCache).length === 0) {
      await orca.storage.delete(STORAGE_SCHEDULED_RELEASES_KEY).catch(() => {});
      return;
    }
    await orca.storage.set(
      STORAGE_SCHEDULED_RELEASES_KEY,
      cloneScheduledReleases(scheduledReleasesCache) as unknown as JsonValue
    ).catch(() => {});
  }

  async function saveAutoApplyState(orca: OrcaWorkerApi): Promise<void> {
    if (!autoApplyState.active) {
      await orca.storage.delete(STORAGE_SCHEDULED_AUTO_APPLY_KEY).catch(() => {});
      return;
    }
    await orca.storage.set(
      STORAGE_SCHEDULED_AUTO_APPLY_KEY,
      cloneAutoApply(autoApplyState) as unknown as JsonValue
    ).catch(() => {});
  }

  async function clearAllSchedules(orca: OrcaWorkerApi): Promise<void> {
    clearScheduleTimer();
    autoApplyRunId += 1;
    schedulesLoaded = true;
    scheduledReleasesCache = {};
    autoApplyState = createIdleAutoApply();
    lastScheduleNotice = null;
    releasingScheduledIds.clear();
    await Promise.all([
      orca.storage.delete(STORAGE_SCHEDULED_RELEASES_KEY).catch(() => {}),
      orca.storage.delete(STORAGE_SCHEDULED_AUTO_APPLY_KEY).catch(() => {}),
    ]);
  }

  async function removeScheduledRelease(orca: OrcaWorkerApi, id: string): Promise<boolean> {
    await ensureSchedulesLoaded(orca);
    if (!Object.prototype.hasOwnProperty.call(scheduledReleasesCache, id)) {
      return false;
    }
    delete scheduledReleasesCache[id];
    await saveScheduledReleases(orca);
    armScheduleTimer(orca);
    return true;
  }

  async function pruneScheduledReleases(orca: OrcaWorkerApi | null | undefined, activeIds: ReadonlySet<string>): Promise<void> {
    if (!orca) return;
    await ensureSchedulesLoaded(orca);
    let dirty = false;
    for (const id of Object.keys(scheduledReleasesCache)) {
      if (!activeIds.has(id) && !releasingScheduledIds.has(id)) {
        delete scheduledReleasesCache[id];
        dirty = true;
      }
    }
    if (dirty) {
      await saveScheduledReleases(orca);
      armScheduleTimer(orca);
    }
  }

  function makeScheduleNotice(
    kind: ScheduleNoticeKind,
    fields?: Partial<Omit<ScheduleNotice, 'seq' | 'kind' | 'at'>>
  ): ScheduleNotice {
    scheduleNoticeSeq += 1;
    const notice: ScheduleNotice = {
      seq: scheduleNoticeSeq,
      kind,
      runtimeId: fields?.runtimeId ?? null,
      runtimeName: fields?.runtimeName ?? null,
      attempt: typeof fields?.attempt === 'number' ? fields.attempt : null,
      maxAttempts: typeof fields?.maxAttempts === 'number' ? fields.maxAttempts : null,
      outcome: fields?.outcome ?? null,
      message: fields?.message ? sanitizeLogMessage(fields.message) : null,
      at: Math.round(nowFn()),
    };
    lastScheduleNotice = notice;
    return notice;
  }

  function broadcastScheduleChanged(
    orca: OrcaWorkerApi,
    extra?: {
      runtimes?: RuntimeSummary[];
      account?: ColabAccountInfo | null;
      hardwareProfiles?: HardwareProfilesMap;
      runtimeAliases?: RuntimeAliasesMap;
      notice?: ScheduleNotice | null;
    }
  ): void {
    if (disposed) return;
    const payload: Record<string, unknown> = {
      scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
      autoApply: cloneAutoApply(autoApplyState),
    };
    if (extra?.runtimes !== undefined) payload.runtimes = extra.runtimes;
    if (extra?.account !== undefined && extra.account !== null) payload.account = extra.account;
    if (extra?.hardwareProfiles !== undefined) payload.hardwareProfiles = extra.hardwareProfiles;
    if (extra?.runtimeAliases !== undefined) payload.runtimeAliases = extra.runtimeAliases;
    if (extra?.notice !== undefined && extra.notice !== null) payload.notice = extra.notice;
    try {
      orca.panels.post('colab.schedule.changed', payload as unknown as JsonValue);
    } catch {
      // Ignore posting errors when no panel is open.
    }
  }

  function updateStatusBar(orca: OrcaWorkerApi | null, count: number): void {
    if (!orca || disposed) return;
    if (!orca.host || typeof orca.host.has !== 'function' || !orca.host.has('statusBar.update')) return;
    const payload = count > 0
      ? {
          id: STATUS_BAR_ITEM_ID,
          icon: 'cloud' as const,
          text: `Colab · ${count}`,
          tooltip: `Colab: ${count} active runtime(s)`,
          visible: true,
        }
      : { id: STATUS_BAR_ITEM_ID, text: '', visible: false };
    void orca.host.call('statusBar.update', payload).catch(() => {});
  }

  function revokeTerminalSessionsForRuntime(id: string): void {
    proxyRefreshRetryAt.delete(id);
    runtimeTerminalMap.delete(id);
    autoInitDoneIds.delete(id);
    mountedDriveIds.delete(id);
    mountingDriveIds.delete(id);
    pendingDriveConsent.delete(id);
    for (const [ticket, info] of Array.from(terminalTickets.entries())) {
      if (info.runtimeId === id) terminalTickets.delete(ticket);
    }
    for (const [secret, sess] of Array.from(terminalSessions.entries())) {
      if (sess.runtimeId === id) terminalSessions.delete(secret);
    }
  }

  function closeTerminalBridgeServer(): void {
    terminalTickets.clear();
    terminalSessions.clear();
    runtimeTerminalMap.clear();
    autoInitDoneIds.clear();
    mountedDriveIds.clear();
    mountingDriveIds.clear();
    pendingDriveConsent.clear();
    terminalBridgePort = 0;
    terminalBridgeStartPromise = null;
    if (terminalBridgeServer) {
      const srv = terminalBridgeServer;
      terminalBridgeServer = null;
      try { srv.close(); } catch {}
    }
  }

  async function ensureTerminalBridgeServer(orca: OrcaWorkerApi): Promise<number> {
    if (terminalBridgeServer && terminalBridgePort > 0) {
      return terminalBridgePort;
    }
    if (terminalBridgeStartPromise) {
      return await terminalBridgeStartPromise;
    }
    const startPromise = new Promise<number>((resolve, reject) => {
      const sendJson = (res: import('node:http').ServerResponse, status: number, body: Record<string, unknown>) => {
        if (res.writableEnded) return;
        const payload = JSON.stringify(body);
        res.writeHead(status, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Length': Buffer.byteLength(payload),
        });
        res.end(payload);
      };

      const srv = createServer(async (req, res) => {
        try {
          if (disposed || activeOrca !== orca) {
            sendJson(res, 503, { ok: false, error: 'Worker stopped' });
            return;
          }
          const reqPath = (req.url || '').split('?')[0];
          if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, error: 'Method not allowed' });
            return;
          }
          if (reqPath === '/claim') {
            const body = await readLoopbackJsonBody(req);
            const ticket = typeof body.ticket === 'string' ? body.ticket.trim() : '';
            const now = nowFn();
            for (const [k, v] of Array.from(terminalTickets.entries())) {
              if (v.ticketExpiresAt <= now) terminalTickets.delete(k);
            }
            const info = ticket ? terminalTickets.get(ticket) : undefined;
            if (!info) {
              sendJson(res, 404, { ok: false, error: 'Ticket invalid or expired' });
              return;
            }
            terminalTickets.delete(ticket);
            sendJson(res, 200, {
              wsUrl: info.wsUrl,
              proxyToken: info.proxyToken,
              expiresAt: info.expiresAt,
              refreshSecret: info.refreshSecret,
              clientAgent: COLAB_TERMINAL_CLIENT_AGENT,
              label: info.label,
            });
            return;
          }
          if (reqPath === '/refresh') {
            const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
            const secret = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
            const session = secret ? terminalSessions.get(secret) : undefined;
            if (!session) {
              sendJson(res, 401, { ok: false, error: 'Unauthorized' });
              return;
            }
            const body = await readLoopbackJsonBody(req);
            const force = body.force === true;
            const id = session.runtimeId;
            let proxy = proxyCache.get(id);
            const needsRefresh = force || !proxy || proxy.expiresAt - nowFn() <= PROXY_REFRESH_WINDOW_MS;
            if (needsRefresh) {
              const settings = await loadSettings(orca);
              const auth = await ensureValidTokens(orca, settings);
              if (!auth.tokens) {
                sendJson(res, 401, { ok: false, error: auth.error ?? 'Not signed in' });
                return;
              }
              const refreshed = await refreshProxyCache(auth.tokens.accessToken);
              proxy = proxyCache.get(id);
              if (!proxy) {
                if (refreshed.ok) {
                  revokeTerminalSessionsForRuntime(id);
                  sendJson(res, 404, { ok: false, gone: true, error: 'Runtime not found' });
                  return;
                }
                sendJson(res, 502, { ok: false, error: refreshed.error ?? 'Failed to refresh proxy token' });
                return;
              }
              proxyRefreshRetryAt.delete(id);
              armScheduleTimer(orca);
            }
            const wsUrl = proxy ? buildTerminalWsUrl(proxy.url) : null;
            if (!proxy || !wsUrl) {
              sendJson(res, 404, { ok: false, gone: true, error: 'Runtime proxy unavailable' });
              return;
            }
            sendJson(res, 200, {
              ok: true,
              wsUrl,
              proxyToken: proxy.token,
              expiresAt: proxy.expiresAt,
              clientAgent: COLAB_TERMINAL_CLIENT_AGENT,
            });
            return;
          }
          sendJson(res, 404, { ok: false, error: 'Not found' });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
        }
      });

      srv.once('error', err => {
        if (terminalBridgeServer === srv) terminalBridgeServer = null;
        terminalBridgePort = 0;
        terminalBridgeStartPromise = null;
        reject(err);
      });
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          try { srv.close(); } catch {}
          terminalBridgeStartPromise = null;
          reject(new Error('Failed to bind local terminal bridge'));
          return;
        }
        srv.unref();
        if (disposed || activeOrca !== orca) {
          try { srv.close(); } catch {}
          terminalBridgeStartPromise = null;
          reject(new Error('Worker disposed'));
          return;
        }
        terminalBridgeServer = srv;
        terminalBridgePort = addr.port;
        terminalBridgeStartPromise = null;
        resolve(addr.port);
      });
    });
    terminalBridgeStartPromise = startPromise;
    return await startPromise;
  }

  async function refreshRuntimeProxyProactively(orca: OrcaWorkerApi, id: string, gen: number): Promise<void> {
    refreshingProxyIds.add(id);
    try {
      if (disposed || gen !== authGeneration || !proxyCache.has(id)) return;
      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (disposed || gen !== authGeneration) return;
      if (!auth.tokens) {
        emitLog(orca, 'warn', 'proxy.refresh.skipped', { id, reason: 'not_signed_in' });
        return;
      }
      const refreshed = await refreshProxyCache(auth.tokens.accessToken);
      if (disposed || gen !== authGeneration) return;
      if (refreshed.ok) {
        proxyRefreshRetryAt.delete(id);
        if (!proxyCache.has(id)) {
          revokeTerminalSessionsForRuntime(id);
        } else {
          emitLog(orca, 'info', 'proxy.refresh.ok', { id });
        }
      } else if (proxyCache.has(id)) {
        proxyRefreshRetryAt.set(id, nowFn() + PROXY_REFRESH_RETRY_MS);
        emitLog(orca, 'warn', 'proxy.refresh.failed', {
          id,
          retryInMs: PROXY_REFRESH_RETRY_MS,
          error: refreshed.error ?? 'Failed to refresh proxy token',
        });
      }
    } catch (err) {
      if (!disposed && gen === authGeneration && proxyCache.has(id)) {
        proxyRefreshRetryAt.set(id, nowFn() + PROXY_REFRESH_RETRY_MS);
        emitLog(orca, 'warn', 'proxy.refresh.error', {
          id,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      refreshingProxyIds.delete(id);
      if (!disposed && activeOrca === orca) {
        armScheduleTimer(orca);
      }
    }
  }

  function armScheduleTimer(orca: OrcaWorkerApi): void {
    clearScheduleTimer();
    if (disposed || activeOrca !== orca) return;
    let earliest: number | null = null;
    for (const [id, ts] of Object.entries(scheduledReleasesCache)) {
      if (releasingScheduledIds.has(id)) continue;
      if (earliest === null || ts < earliest) earliest = ts;
    }
    if (autoApplyState.active && !autoApplyAttemptRunning) {
      if (autoApplyState.phase === 'scheduled' && autoApplyState.startAt !== null) {
        if (earliest === null || autoApplyState.startAt < earliest) earliest = autoApplyState.startAt;
      } else if (autoApplyState.phase === 'waiting' && autoApplyState.nextAttemptAt !== null) {
        if (earliest === null || autoApplyState.nextAttemptAt < earliest) earliest = autoApplyState.nextAttemptAt;
      }
    }
    for (const [id, proxy] of proxyCache.entries()) {
      if (refreshingProxyIds.has(id)) continue;
      const retryAt = proxyRefreshRetryAt.get(id);
      const dueAt = retryAt !== undefined ? retryAt : (proxy.expiresAt - PROXY_REFRESH_WINDOW_MS);
      if (earliest === null || dueAt < earliest) earliest = dueAt;
    }
    if (earliest === null) return;
    const delay = Math.max(0, Math.min(earliest - nowFn(), SCHEDULE_MAX_TIMEOUT_MS));
    scheduleTimer = setTimeoutFn(() => {
      scheduleTimer = null;
      runScheduleTick(orca);
    }, delay);
  }

  async function executeScheduledRelease(orca: OrcaWorkerApi, id: string, gen: number): Promise<void> {
    try {
      await ensureSchedulesLoaded(orca);
      if (disposed || gen !== authGeneration) return;
      if (!Object.prototype.hasOwnProperty.call(scheduledReleasesCache, id)) return;
      delete scheduledReleasesCache[id];
      await saveScheduledReleases(orca);

      const aliases = await loadRuntimeAliases(orca);
      const runtimeName = aliases[id] || id;
      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (disposed || gen !== authGeneration) return;
      if (!auth.tokens) {
        const error = auth.error ?? 'Not signed in';
        emitLog(orca, 'warn', 'runtimes.scheduledRelease.failed', { id, error });
        const notice = makeScheduleNotice('release-failed', { runtimeId: id, runtimeName, message: error });
        broadcastScheduleChanged(orca, { notice });
        return;
      }

      const accessToken = auth.tokens.accessToken;
      const res = await unassignRuntime({ fetchFn, accessToken, endpoint: id });
      if (disposed || gen !== authGeneration) return;
      if (res.ok || res.status === 404 || res.notFound === true) {
        proxyCache.delete(id);
        revokeTerminalSessionsForRuntime(id);
        firstSeenAtMap.delete(id);
        runtimeMetaCache.delete(id);
        lastResources.delete(id);
        if (lastRuntimes) {
          lastRuntimes = lastRuntimes.filter(rt => rt.id !== id);
        }
        const [runtimeRes, account] = await Promise.all([
          loadRuntimesSafe(accessToken, orca),
          loadAccountInfoSafe(accessToken),
        ]);
        if (disposed || gen !== authGeneration) return;
        const hardwareProfiles = runtimeRes.ok
          ? await recordBurnRateObservation(orca, gen, runtimeRes.runtimes, account)
          : cloneHardwareProfiles(await loadHardwareProfiles(orca));
        if (!runtimeRes.ok) {
          const curAliases = await loadRuntimeAliases(orca);
          if (Object.prototype.hasOwnProperty.call(curAliases, id)) {
            delete curAliases[id];
            await saveRuntimeAliases(orca, curAliases);
          }
          await persistRuntimeTracking(orca);
        }
        const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(orca));
        if (res.ok) {
          emitLog(orca, 'info', 'runtimes.scheduledRelease.ok', { id });
          const notice = makeScheduleNotice('release-ok', { runtimeId: id, runtimeName });
          broadcastScheduleChanged(orca, {
            ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
            account,
            hardwareProfiles,
            runtimeAliases,
            notice,
          });
        } else {
          emitLog(orca, 'info', 'runtimes.scheduledRelease.not_found', { id });
          const notice = makeScheduleNotice('release-not-found', { runtimeId: id, runtimeName });
          broadcastScheduleChanged(orca, {
            ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
            account,
            hardwareProfiles,
            runtimeAliases,
            notice,
          });
        }
        return;
      }

      const error = res.error ?? 'Failed to release runtime';
      emitLog(orca, 'warn', 'runtimes.scheduledRelease.failed', {
        id,
        ...(res.status !== undefined ? { status: res.status } : {}),
        error,
      });
      const notice = makeScheduleNotice('release-failed', { runtimeId: id, runtimeName, message: error });
      broadcastScheduleChanged(orca, { notice });
    } catch (err) {
      if (disposed || gen !== authGeneration) return;
      const error = err instanceof Error ? err.message : String(err);
      emitLog(orca, 'warn', 'runtimes.scheduledRelease.error', { id, error });
      const notice = makeScheduleNotice('release-failed', { runtimeId: id, runtimeName: id, message: error });
      broadcastScheduleChanged(orca, { notice });
    } finally {
      releasingScheduledIds.delete(id);
      if (!disposed && activeOrca === orca) {
        armScheduleTimer(orca);
      }
    }
  }

  async function executeAutoApplyAttempt(orca: OrcaWorkerApi, gen: number, runId: number): Promise<void> {
    autoApplyAttemptRunning = true;
    try {
      if (disposed || gen !== authGeneration || runId !== autoApplyRunId || !autoApplyState.active) return;
      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (disposed || gen !== authGeneration || runId !== autoApplyRunId || !autoApplyState.active) return;
      if (!auth.tokens) {
        const error = auth.error ?? 'Not signed in';
        autoApplyState = createIdleAutoApply();
        await saveAutoApplyState(orca);
        const notice = makeScheduleNotice('auto-apply-fatal', { outcome: 'error', message: error });
        broadcastScheduleChanged(orca, { notice });
        return;
      }
      const accessToken = auth.tokens.accessToken;
      if (lastRuntimes === null) {
        await loadRuntimesSafe(accessToken, orca);
        if (disposed || gen !== authGeneration || runId !== autoApplyRunId || !autoApplyState.active) return;
      }
      const beforeIds = new Set((lastRuntimes ?? []).map(r => r.id));
      const accountInfo = lastAccountInfo ?? await loadAccountInfoSafe(accessToken);
      if (disposed || gen !== authGeneration || runId !== autoApplyRunId || !autoApplyState.active) return;

      const attempt = autoApplyState.attempt;
      const maxAttempts = autoApplyState.maxAttempts;
      const intervalSec = autoApplyState.intervalSec;
      const prov = await provisionRuntime({
        orca,
        source: 'start',
        accessToken,
        requestedHw: autoApplyState.hw,
        requestedHighRam: autoApplyState.highRam,
        usedSettingsDefaultHighRam: false,
        allowSpecMismatch: autoApplyState.allowSpecMismatch,
        accountInfo,
      });
      if (disposed || gen !== authGeneration || runId !== autoApplyRunId || !autoApplyState.active) return;

      const syncedRuntimes = prov.runtimes;
      const created = prov.ok || (Array.isArray(syncedRuntimes) && syncedRuntimes.some(r => !beforeIds.has(r.id)));
      const syncExtra = {
        ...(syncedRuntimes !== undefined ? { runtimes: syncedRuntimes } : {}),
        ...(prov.account ? { account: prov.account } : {}),
        hardwareProfiles: prov.hardwareProfiles,
        runtimeAliases: prov.runtimeAliases,
      };

      if (created) {
        autoApplyState = createIdleAutoApply();
        await saveAutoApplyState(orca);
        const notice = makeScheduleNotice('auto-apply-ok', {
          attempt,
          maxAttempts,
          runtimeId: prov.ok ? prov.runtime.id : null,
        });
        broadcastScheduleChanged(orca, { ...syncExtra, notice });
        return;
      }

      if (autoApplyState.cancelRequested) {
        autoApplyState = createIdleAutoApply();
        await saveAutoApplyState(orca);
        const notice = makeScheduleNotice('auto-apply-stopped', { attempt, maxAttempts });
        broadcastScheduleChanged(orca, { ...syncExtra, notice });
        return;
      }

      if (!prov.ok && (prov.shouldPromptRecaptcha || AUTO_APPLY_STOP_OUTCOMES.has(prov.outcome))) {
        autoApplyState = createIdleAutoApply();
        await saveAutoApplyState(orca);
        const notice = makeScheduleNotice('auto-apply-fatal', {
          attempt,
          maxAttempts,
          outcome: prov.shouldPromptRecaptcha ? 'captcha' : prov.outcome,
          message: prov.mismatchReason ?? prov.error,
        });
        broadcastScheduleChanged(orca, { ...syncExtra, notice });
        return;
      }

      if (attempt < maxAttempts) {
        autoApplyState = {
          ...autoApplyState,
          phase: 'waiting',
          nextAttemptAt: Math.round(nowFn() + intervalSec * 1000),
          attemptDeadlineAt: null,
        };
        await saveAutoApplyState(orca);
        // Silent mid-loop failure: omit notice so panel keeps waiting cleanly.
        broadcastScheduleChanged(orca, syncExtra);
        return;
      }

      autoApplyState = createIdleAutoApply();
      await saveAutoApplyState(orca);
      const notice = makeScheduleNotice('auto-apply-exhausted', {
        attempt,
        maxAttempts,
        outcome: prov.ok ? null : prov.outcome,
        message: prov.ok ? null : prov.error,
      });
      broadcastScheduleChanged(orca, { ...syncExtra, notice });
    } catch (err) {
      if (disposed || gen !== authGeneration || runId !== autoApplyRunId || !autoApplyState.active) return;
      const error = err instanceof Error ? err.message : String(err);
      const attempt = autoApplyState.attempt;
      const maxAttempts = autoApplyState.maxAttempts;
      if (!autoApplyState.cancelRequested && attempt < maxAttempts) {
        autoApplyState = {
          ...autoApplyState,
          phase: 'waiting',
          nextAttemptAt: Math.round(nowFn() + autoApplyState.intervalSec * 1000),
          attemptDeadlineAt: null,
        };
        await saveAutoApplyState(orca);
        broadcastScheduleChanged(orca);
        return;
      }
      const wasCancelled = autoApplyState.cancelRequested;
      autoApplyState = createIdleAutoApply();
      await saveAutoApplyState(orca);
      const notice = makeScheduleNotice(
        wasCancelled ? 'auto-apply-stopped' : 'auto-apply-exhausted',
        { attempt, maxAttempts, message: error }
      );
      broadcastScheduleChanged(orca, { notice });
    } finally {
      autoApplyAttemptRunning = false;
      if (!disposed && activeOrca === orca) {
        armScheduleTimer(orca);
      }
    }
  }

  function runScheduleTick(orca: OrcaWorkerApi): void {
    if (disposed || activeOrca !== orca) return;
    const now = nowFn();
    const gen = authGeneration;

    for (const [id, releaseAt] of Object.entries(scheduledReleasesCache)) {
      if (releaseAt <= now && !releasingScheduledIds.has(id)) {
        releasingScheduledIds.add(id);
        void executeScheduledRelease(orca, id, gen);
      }
    }

    if (autoApplyState.active && !autoApplyAttemptRunning) {
      if (autoApplyState.phase === 'scheduled' && autoApplyState.startAt !== null && autoApplyState.startAt <= now) {
        const missedMs = now - autoApplyState.startAt;
        if (missedMs > AUTO_APPLY_LATE_GRACE_MS) {
          emitLog(orca, 'warn', 'autoApply.expired', { missedMs });
          autoApplyState = createIdleAutoApply();
          const notice = makeScheduleNotice('auto-apply-expired');
          void saveAutoApplyState(orca);
          broadcastScheduleChanged(orca, { notice });
        } else {
          autoApplyRunId += 1;
          const runId = autoApplyRunId;
          autoApplyState = {
            ...autoApplyState,
            phase: 'requesting',
            attempt: 1,
            nextAttemptAt: null,
            attemptDeadlineAt: Math.round(now + ASSIGN_RUNTIME_TIMEOUT_MS),
          };
          void saveAutoApplyState(orca);
          broadcastScheduleChanged(orca);
          void executeAutoApplyAttempt(orca, gen, runId);
        }
      } else if (autoApplyState.phase === 'waiting' && autoApplyState.nextAttemptAt !== null && autoApplyState.nextAttemptAt <= now) {
        const missedMs = now - autoApplyState.nextAttemptAt;
        if (missedMs > AUTO_APPLY_LATE_GRACE_MS) {
          emitLog(orca, 'warn', 'autoApply.expired', { missedMs });
          autoApplyState = createIdleAutoApply();
          const notice = makeScheduleNotice('auto-apply-expired');
          void saveAutoApplyState(orca);
          broadcastScheduleChanged(orca, { notice });
        } else {
          const runId = autoApplyRunId;
          autoApplyState = {
            ...autoApplyState,
            phase: 'requesting',
            attempt: autoApplyState.attempt + 1,
            nextAttemptAt: null,
            attemptDeadlineAt: Math.round(now + ASSIGN_RUNTIME_TIMEOUT_MS),
          };
          void saveAutoApplyState(orca);
          broadcastScheduleChanged(orca);
          void executeAutoApplyAttempt(orca, gen, runId);
        }
      }
    }

    for (const [id, proxy] of proxyCache.entries()) {
      if (refreshingProxyIds.has(id)) continue;
      const retryAt = proxyRefreshRetryAt.get(id);
      const due = retryAt !== undefined ? retryAt <= now : (proxy.expiresAt - now <= PROXY_REFRESH_WINDOW_MS);
      if (due) {
        proxyRefreshRetryAt.delete(id);
        void refreshRuntimeProxyProactively(orca, id, gen);
      }
    }

    armScheduleTimer(orca);
  }

  async function restoreSchedulesIfSignedIn(orca: OrcaWorkerApi): Promise<void> {
    await ensureSchedulesLoaded(orca);
    if (disposed || activeOrca !== orca) return;
    if (Object.keys(scheduledReleasesCache).length === 0 && !autoApplyState.active) return;
    const [tokens, profile] = await Promise.all([
      memoryTokens ? Promise.resolve(memoryTokens) : loadTokens(orca),
      loadProfile(orca),
    ]);
    if (disposed || activeOrca !== orca) return;
    const hasToken = Boolean(tokens && (nowFn() < tokens.expiresAt || tokens.refreshToken));
    if (hasToken && profile && profile.email) {
      armScheduleTimer(orca);
    }
  }

  async function loadHardwareProfiles(orca: OrcaWorkerApi | null | undefined): Promise<HardwareProfilesMap> {
    if (hardwareProfilesCache !== null) return hardwareProfilesCache;
    if (!orca) return {};
    const raw = await orca.storage.get(STORAGE_HARDWARE_PROFILES_KEY).catch(() => null);
    hardwareProfilesCache = sanitizeHardwareProfiles(raw);
    return hardwareProfilesCache;
  }

  async function saveHardwareProfiles(orca: OrcaWorkerApi, profiles: HardwareProfilesMap): Promise<void> {
    hardwareProfilesCache = profiles;
    await orca.storage.set(STORAGE_HARDWARE_PROFILES_KEY, profiles as unknown as JsonValue).catch(() => {});
  }

  async function recordBurnRateObservation(
    orca: OrcaWorkerApi | null | undefined,
    gen: number,
    runtimes: readonly RuntimeSummary[],
    account: ColabAccountInfo | null
  ): Promise<HardwareProfilesMap> {
    const profiles = await loadHardwareProfiles(orca);
    if (!orca || gen !== authGeneration) return cloneHardwareProfiles(profiles);
    if (
      !account
      || account.error
      || typeof account.consumptionRateHourly !== 'number'
      || !Number.isFinite(account.consumptionRateHourly)
      || account.consumptionRateHourly < 0
      || account.assignmentsCount !== runtimes.length
    ) {
      return cloneHardwareProfiles(profiles);
    }

    const totalRate = roundRateHourly(account.consumptionRateHourly);
    const curIds = new Map<string, string>();
    for (const rt of runtimes) {
      const normalized = normalizeTargetAccelerator(rt.accelerator);
      runtimeMetaCache.set(rt.id, { accelerator: normalized, highRam: Boolean(rt.highRam) });
      curIds.set(rt.id, formatHardwareProfileKey(normalized, Boolean(rt.highRam)));
    }

    const updates = new Map<string, number>();
    if (runtimes.length === 1 && totalRate > 0) {
      const onlyKey = curIds.values().next().value as string;
      updates.set(onlyKey, totalRate);
    } else if (runtimes.length >= 2 && totalRate > 0) {
      const distinctKeys = new Set(curIds.values());
      if (distinctKeys.size === 1) {
        const sharedKey = distinctKeys.values().next().value as string;
        const perUnit = roundRateHourly(totalRate / runtimes.length);
        if (perUnit > 0) updates.set(sharedKey, perUnit);
      }
    }

    if (lastBurnSnapshot && lastBurnSnapshot.gen === gen) {
      const prevIds = lastBurnSnapshot.ids;
      const added: string[] = [];
      const removed: string[] = [];
      for (const id of curIds.keys()) {
        if (!prevIds.has(id)) added.push(id);
      }
      for (const id of prevIds.keys()) {
        if (!curIds.has(id)) removed.push(id);
      }
      if (added.length === 1 && removed.length === 0) {
        const delta = roundRateHourly(totalRate - lastBurnSnapshot.totalRate);
        const addedKey = curIds.get(added[0])!;
        if (delta > 0 && !updates.has(addedKey)) {
          updates.set(addedKey, delta);
        }
      } else if (removed.length === 1 && added.length === 0) {
        const delta = roundRateHourly(lastBurnSnapshot.totalRate - totalRate);
        const removedKey = prevIds.get(removed[0])!;
        if (delta > 0 && !updates.has(removedKey)) {
          updates.set(removedKey, delta);
        }
      }
    }

    lastBurnSnapshot = { gen, ids: curIds, totalRate };

    let dirty = false;
    const updatedAt = Math.round(nowFn());
    for (const [key, rateHourly] of updates.entries()) {
      const existing = profiles[key] ?? {};
      if (existing.rateHourly !== rateHourly) {
        profiles[key] = { ...existing, rateHourly, rateUpdatedAt: updatedAt };
        dirty = true;
        emitLog(orca, 'info', 'hardware.profile.rate', { key, rateHourly });
      }
    }

    if (dirty) {
      await saveHardwareProfiles(orca, profiles);
    }
    return cloneHardwareProfiles(profiles);
  }

  async function recordSpecObservations(
    orca: OrcaWorkerApi,
    entries: ReadonlyArray<[string, ResourceSnapshot | { error: string }]>
  ): Promise<HardwareProfilesMap> {
    const profiles = await loadHardwareProfiles(orca);
    let dirty = false;
    const updatedAt = Math.round(nowFn());

    for (const [id, value] of entries) {
      if ('error' in value) continue;
      const meta = runtimeMetaCache.get(id);
      if (!meta) continue;
      const key = formatHardwareProfileKey(meta.accelerator, meta.highRam);
      const existing = profiles[key] ?? {};
      const next: LearnedHardwareProfile = { ...existing };
      let entryDirty = false;

      const mem = readPositiveFinite(value.memoryTotalBytes);
      if (mem !== undefined && bytesChangedSignificantly(existing.memoryTotalBytes, mem)) {
        next.memoryTotalBytes = Math.round(mem);
        entryDirty = true;
      }
      const disk = readPositiveFinite(value.diskTotalBytes);
      if (disk !== undefined && bytesChangedSignificantly(existing.diskTotalBytes, disk)) {
        next.diskTotalBytes = Math.round(disk);
        entryDirty = true;
      }
      if (Array.isArray(value.gpus) && value.gpus.length > 0) {
        const gpuCount = value.gpus.length;
        if (gpuCount <= 64 && existing.gpuCount !== gpuCount) {
          next.gpuCount = gpuCount;
          entryDirty = true;
        }
        const firstGpu = value.gpus[0];
        if (firstGpu && typeof firstGpu === 'object') {
          const gpuName = typeof firstGpu.name === 'string' && firstGpu.name.trim()
            ? firstGpu.name.trim().slice(0, 120)
            : undefined;
          if (gpuName !== undefined && existing.gpuName !== gpuName) {
            next.gpuName = gpuName;
            entryDirty = true;
          }
          const gpuMem = readPositiveFinite(firstGpu.memoryTotalBytes);
          if (gpuMem !== undefined && bytesChangedSignificantly(existing.gpuMemoryTotalBytes, gpuMem)) {
            next.gpuMemoryTotalBytes = Math.round(gpuMem);
            entryDirty = true;
          }
        }
      }

      if (entryDirty) {
        next.specUpdatedAt = updatedAt;
        profiles[key] = next;
        dirty = true;
        emitLog(orca, 'info', 'hardware.profile.spec', {
          key,
          ...(next.memoryTotalBytes !== undefined ? { memoryTotalBytes: next.memoryTotalBytes } : {}),
          ...(next.diskTotalBytes !== undefined ? { diskTotalBytes: next.diskTotalBytes } : {}),
          ...(next.gpuName !== undefined ? { gpuName: next.gpuName } : {}),
          ...(next.gpuMemoryTotalBytes !== undefined ? { gpuMemoryTotalBytes: next.gpuMemoryTotalBytes } : {}),
          ...(next.gpuCount !== undefined ? { gpuCount: next.gpuCount } : {}),
        });
      }
    }

    if (dirty) {
      await saveHardwareProfiles(orca, profiles);
    }
    return cloneHardwareProfiles(profiles);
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

      runtimeMetaCache.set(assignment.endpoint, {
        accelerator: normalizeTargetAccelerator(assignment.accelerator),
        highRam: Boolean(assignment.highRam),
      });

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
      if (!activeIds.has(id)) {
        proxyCache.delete(id);
        revokeTerminalSessionsForRuntime(id);
      }
    }
    for (const id of Array.from(firstSeenAtMap.keys())) {
      if (!activeIds.has(id)) firstSeenAtMap.delete(id);
    }
    for (const id of Array.from(runtimeMetaCache.keys())) {
      if (!activeIds.has(id)) runtimeMetaCache.delete(id);
    }

    if (activeOrca && !disposed) {
      armScheduleTimer(activeOrca);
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
      autoRunInitScript: typeof obj.autoRunInitScript === 'boolean'
        ? obj.autoRunInitScript
        : DEFAULT_SETTINGS.autoRunInitScript,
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
    closeTerminalBridgeServer();
    proxyRefreshRetryAt.clear();
    refreshingProxyIds.clear();
    updateStatusBar(orca, 0);
    runtimeAliasesCache = null;
    lastSavedTrackingJson = '';
    await deleteSecret(orca, SECRET_TOKENS_KEY);
    await orca.storage.delete(STORAGE_PROFILE_KEY).catch(() => {});
    await orca.storage.delete(STORAGE_RUNTIME_TRACKING_KEY).catch(() => {});
    await orca.storage.delete(STORAGE_RUNTIME_ALIASES_KEY).catch(() => {});
    await clearAllSchedules(orca);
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

  async function loadRuntimesSafe(
    accessToken: string,
    orca?: OrcaWorkerApi
  ): Promise<{ ok: boolean; runtimes: RuntimeSummary[]; error: string | null }> {
    const gen = authGeneration;
    const res = await listAssignments({ fetchFn, accessToken, nowFn });
    if (!res.ok) {
      const error = res.error ?? 'Failed to list runtimes';
      emitLog(orca, 'warn', 'runtimes.list.failed', {
        ...(res.status !== undefined ? { status: res.status } : {}),
        error,
      });
      return { ok: false, runtimes: [], error };
    }
    if (gen !== authGeneration) {
      return { ok: false, runtimes: [], error: null };
    }
    await ensureRuntimeTrackingLoaded(orca);
    const summaries = syncAssignmentsIntoCaches(res.assignments, nowFn());
    const activeIdSet = new Set(summaries.map(item => item.id));
    await Promise.all([
      persistRuntimeTracking(orca),
      pruneRuntimeAliases(orca, activeIdSet),
      pruneScheduledReleases(orca, activeIdSet),
    ]);
    if (gen === authGeneration) {
      setLastRuntimes(summaries);
    }
    return { ok: true, runtimes: summaries, error: null };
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

  type ProvisionParams = {
    orca?: OrcaWorkerApi;
    source: 'start' | 'restartContainer';
    accessToken: string;
    requestedHw: unknown;
    fallbackVariant?: unknown;
    requestedHighRam: boolean;
    usedSettingsDefaultHighRam: boolean;
    allowSpecMismatch: boolean;
    accountInfo: ColabAccountInfo | null;
  };

  type ProvisionResult =
    | {
        ok: true;
        runtime: RuntimeSummary;
        runtimes: RuntimeSummary[];
        account: ColabAccountInfo;
        hardwareProfiles: HardwareProfilesMap;
        runtimeAliases: RuntimeAliasesMap;
        notice?: string;
      }
    | {
        ok: false;
        outcome: AssignOutcome | 'mismatch';
        status?: number;
        shouldPromptRecaptcha?: boolean;
        released?: boolean;
        mismatchReason?: string;
        actualSpec?: VerifiedAssignmentSpec;
        runtimes?: RuntimeSummary[];
        account?: ColabAccountInfo;
        hardwareProfiles: HardwareProfilesMap;
        runtimeAliases: RuntimeAliasesMap;
        error: string;
      };

  async function provisionRuntime(params: ProvisionParams): Promise<ProvisionResult> {
    const gen = authGeneration;
    const accelerator = normalizeTargetAccelerator(params.requestedHw);
    const variant = resolveVariantForAccelerator(accelerator, params.fallbackVariant);
    const supportsHighRam = HIGH_MEM_MACHINES.has(accelerator);
    const effectiveHighRam = supportsHighRam
      && Boolean(params.requestedHighRam)
      && !(params.usedSettingsDefaultHighRam && isFreeZeroCuAccount(params.accountInfo));

    emitLog(params.orca, 'info', 'runtimes.provision.start', {
      source: params.source,
      accelerator,
      variant,
      highRam: effectiveHighRam,
      allowSpecMismatch: params.allowSpecMismatch,
    });

    const assignRes = await assignRuntime({
      fetchFn,
      accessToken: params.accessToken,
      accelerator,
      variant,
      highRam: effectiveHighRam,
      timeoutMs: ASSIGN_RUNTIME_TIMEOUT_MS,
      nowFn,
    });
    if (!assignRes.ok) {
      const [runtimeRes, account] = await Promise.all([
        loadRuntimesSafe(params.accessToken, params.orca),
        loadAccountInfoSafe(params.accessToken),
      ]);
      const hardwareProfiles = runtimeRes.ok
        ? await recordBurnRateObservation(params.orca, gen, runtimeRes.runtimes, account)
        : cloneHardwareProfiles(await loadHardwareProfiles(params.orca));
      emitLog(params.orca, 'warn', 'runtimes.provision.failed', {
        source: params.source,
        accelerator,
        variant,
        highRam: effectiveHighRam,
        outcome: assignRes.outcome,
        ...(assignRes.status !== undefined ? { status: assignRes.status } : {}),
        ...(assignRes.shouldPromptRecaptcha ? { shouldPromptRecaptcha: true } : {}),
        syncedRuntimeCount: runtimeRes.ok ? runtimeRes.runtimes.length : null,
        error: assignRes.error,
      });
      const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(params.orca));
      return {
        ok: false,
        outcome: assignRes.outcome,
        ...(assignRes.status !== undefined ? { status: assignRes.status } : {}),
        ...(assignRes.shouldPromptRecaptcha ? { shouldPromptRecaptcha: true } : {}),
        ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
        ...(account ? { account } : {}),
        hardwareProfiles,
        runtimeAliases,
        error: assignRes.error,
      };
    }

    const verifyRes = await verifyOrReleaseAssignment({
      requested: {
        accelerator,
        variant,
        ...(supportsHighRam ? { highRam: effectiveHighRam } : {}),
      },
      assigned: assignRes.rawSpec,
      allowSpecMismatch: params.allowSpecMismatch,
      listAssignments: async () => (await listAssignments({ fetchFn, accessToken: params.accessToken, nowFn })).assignments,
      releaseRuntime: endpoint => unassignRuntime({ fetchFn, accessToken: params.accessToken, endpoint }),
    });

    if (!verifyRes.matched && !params.allowSpecMismatch) {
      const [runtimeRes, account] = await Promise.all([
        loadRuntimesSafe(params.accessToken, params.orca),
        loadAccountInfoSafe(params.accessToken),
      ]);
      const hardwareProfiles = runtimeRes.ok
        ? await recordBurnRateObservation(params.orca, gen, runtimeRes.runtimes, account)
        : cloneHardwareProfiles(await loadHardwareProfiles(params.orca));
      emitLog(params.orca, 'warn', 'runtimes.provision.mismatch', {
        source: params.source,
        accelerator,
        variant,
        highRam: effectiveHighRam,
        outcome: 'mismatch',
        released: verifyRes.released,
        actualAccelerator: verifyRes.actual.accelerator,
        actualVariant: verifyRes.actual.variant,
        actualHighRam: verifyRes.actual.highRam,
        syncedRuntimeCount: runtimeRes.ok ? runtimeRes.runtimes.length : null,
        error: verifyRes.reason,
      });
      const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(params.orca));
      return {
        ok: false,
        released: verifyRes.released,
        outcome: 'mismatch',
        mismatchReason: verifyRes.reason,
        actualSpec: verifyRes.actual,
        ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
        ...(account ? { account } : {}),
        hardwareProfiles,
        runtimeAliases,
        error: verifyRes.reason,
      };
    }

    const endpoint = assignRes.assignment.endpoint;
    const assignedAt = nowFn();
    const fallbackFirstSeenAt = (gen === authGeneration ? firstSeenAtMap.get(endpoint) : undefined) ?? assignedAt;

    const [runtimeRes, account] = await Promise.all([
      loadRuntimesSafe(params.accessToken, params.orca),
      loadAccountInfoSafe(params.accessToken),
    ]);

    let runtimes = runtimeRes.runtimes;
    let runtime = runtimes.find(item => item.id === endpoint) ?? null;

    if (gen === authGeneration) {
      const listedProxy = runtime ? proxyCache.get(endpoint) : undefined;
      if (assignRes.assignment.proxy && (!listedProxy || assignRes.assignment.proxy.expiresAt > listedProxy.expiresAt)) {
        proxyCache.set(endpoint, assignRes.assignment.proxy);
        if (activeOrca && !disposed) armScheduleTimer(activeOrca);
      }
      if (!firstSeenAtMap.has(endpoint)) {
        firstSeenAtMap.set(endpoint, fallbackFirstSeenAt);
      }
      await persistRuntimeTracking(params.orca);
    }

    if (!runtime) {
      const firstSeenAt = (gen === authGeneration ? firstSeenAtMap.get(endpoint) : undefined) ?? fallbackFirstSeenAt;
      runtime = {
        id: endpoint,
        accelerator: verifyRes.actual.accelerator ?? assignRes.assignment.accelerator,
        variant: verifyRes.actual.variant ?? assignRes.assignment.variant,
        highRam: verifyRes.actual.highRam ?? assignRes.assignment.highRam,
        firstSeenAt,
        colabUrl: buildColabUrl(endpoint),
      };
      runtimes = [runtime, ...runtimes];
    }

    if (gen === authGeneration) {
      runtimeMetaCache.set(runtime.id, {
        accelerator: normalizeTargetAccelerator(runtime.accelerator),
        highRam: Boolean(runtime.highRam),
      });
      setLastRuntimes(runtimes);
    }

    const hardwareProfiles = await recordBurnRateObservation(params.orca, gen, runtimes, account);

    let notice: string | undefined;
    if (params.allowSpecMismatch && !verifyRes.matched) {
      if (verifyRes.reason.startsWith('Allowed mismatch:')) {
        notice = verifyRes.reason;
      } else if (runtime.accelerator !== accelerator) {
        notice = `Allowed mismatch: Accelerator mismatch: expected ${accelerator}, got ${runtime.accelerator}`;
      } else if (runtime.variant !== variant) {
        notice = `Allowed mismatch: Variant mismatch: expected ${variant}, got ${runtime.variant}`;
      } else if (supportsHighRam && runtime.highRam !== effectiveHighRam) {
        notice = `Allowed mismatch: High-RAM mismatch: expected ${effectiveHighRam}, got ${runtime.highRam}`;
      }
    }

    emitLog(params.orca, 'info', 'runtimes.provision.ok', {
      source: params.source,
      id: runtime.id,
      accelerator: runtime.accelerator,
      variant: runtime.variant,
      highRam: runtime.highRam,
      outcome: 'ok',
      ...(assignRes.reused ? { reused: true } : {}),
      ...(notice ? { notice } : {}),
      syncedRuntimeCount: runtimes.length,
    });

    const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(params.orca));
    return {
      ok: true,
      runtime,
      runtimes,
      account,
      hardwareProfiles,
      runtimeAliases,
      ...(notice ? { notice } : {}),
    };
  }

  const initScriptPath = deps.initScriptPath ?? join(homedir(), '.orca', INIT_SCRIPT_DIR_NAME, INIT_SCRIPT_FILE_NAME);
  const revealFileFn = deps.revealFileFn ?? defaultRevealFile;

  async function ensureLocalInitScript(): Promise<void> {
    await mkdir(dirname(initScriptPath), { recursive: true });
    try {
      await writeFile(initScriptPath, INIT_SCRIPT_TEMPLATE, { encoding: 'utf8', flag: 'wx' });
    } catch (err) {
      if ((err as { code?: string })?.code !== 'EEXIST') throw err;
    }
  }

  async function readLocalInitScript(): Promise<
    | { status: 'ready'; content: string }
    | { status: 'empty' }
    | { status: 'error'; error: string }
  > {
    try {
      await ensureLocalInitScript();
      const info = await stat(initScriptPath);
      if (info.size > INIT_SCRIPT_MAX_BYTES) {
        return { status: 'error', error: `Init script exceeds ${Math.round(INIT_SCRIPT_MAX_BYTES / 1024)}KB limit` };
      }
      const raw = await readFile(initScriptPath, 'utf8');
      if (!hasExecutablePythonContent(raw)) {
        return { status: 'empty' };
      }
      const normalized = (raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw).replace(/\r\n/g, '\n');
      return { status: 'ready', content: normalized };
    } catch (err) {
      return { status: 'error', error: err instanceof Error ? err.message : String(err) };
    }
  }

  function postDriveStatus(orca: OrcaWorkerApi, payload: Record<string, unknown>): void {
    if (disposed) return;
    try {
      orca.panels.post('colab.drive.status', payload as unknown as JsonValue);
    } catch {
      // Ignore when no panel is open.
    }
  }

  async function runStartupScriptForRuntime(
    orca: OrcaWorkerApi,
    id: string,
    opts?: { kernelId?: string; skipMountCheck?: boolean; force?: boolean }
  ): Promise<{ ok: boolean; status: 'skipped' | 'already_mounted' | 'ok' | 'error'; code?: number; output?: string; error?: string }> {
    const settings = await loadSettings(orca);
    if (!opts?.force && !settings.autoRunInitScript) {
      return { ok: true, status: 'skipped' };
    }
    const aliases = await loadRuntimeAliases(orca);
    const runtimeName = aliases[id] || id;
    const localScript = await readLocalInitScript();
    if (localScript.status === 'empty') {
      return { ok: true, status: 'skipped' };
    }
    if (localScript.status === 'error') {
      emitLog(orca, 'warn', 'runtimes.startup.failed', { id, error: localScript.error });
      postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'startup_error', message: sanitizeLogMessage(localScript.error) });
      return { ok: false, status: 'error', error: localScript.error };
    }
    const auth = await ensureValidTokens(orca, settings);
    if (!auth.tokens) {
      return { ok: false, status: 'error', error: auth.error ?? 'Not signed in' };
    }
    const proxyRes = await ensureProxyCredentials(id, auth.tokens.accessToken);
    if ('error' in proxyRes) {
      return { ok: false, status: 'error', error: proxyRes.error };
    }
    let kernelId = opts?.kernelId ?? '';
    if (!kernelId) {
      const k = await ensureKernel({ fetchFn, proxyUrl: proxyRes.proxy.url, proxyToken: proxyRes.proxy.token });
      if (!k.ok) {
        postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'startup_error', message: k.error });
        return { ok: false, status: 'error', error: k.error };
      }
      kernelId = k.kernelId;
    }
    const encoded = Buffer.from(localScript.content, 'utf8').toString('base64');
    const codeLines = ['import base64, json, os, subprocess, sys'];
    if (!opts?.skipMountCheck) {
      codeLines.push(
        "if os.path.ismount('/content/drive') or os.path.isdir('/content/drive/MyDrive'):",
        '    print("__ORCA_STARTUP__:" + json.dumps({"status": "already_mounted"}))',
        'else:',
        `    _p = ${JSON.stringify(INIT_SCRIPT_REMOTE_PATH)}`,
        '    with open(_p, "wb") as _f:',
        `        _f.write(base64.b64decode(${JSON.stringify(encoded)}))`,
        '    _r = subprocess.run([sys.executable, _p], capture_output=True, text=True)',
        '    _tail = ((_r.stdout or "") + "\\n" + (_r.stderr or "")).strip()[-1000:]',
        '    print("__ORCA_STARTUP__:" + json.dumps({"status": "ok" if _r.returncode == 0 else "error", "code": _r.returncode, "output": _tail}))'
      );
    } else {
      codeLines.push(
        `_p = ${JSON.stringify(INIT_SCRIPT_REMOTE_PATH)}`,
        'with open(_p, "wb") as _f:',
        `    _f.write(base64.b64decode(${JSON.stringify(encoded)}))`,
        '_r = subprocess.run([sys.executable, _p], capture_output=True, text=True)',
        '_tail = ((_r.stdout or "") + "\\n" + (_r.stderr or "")).strip()[-1000:]',
        'print("__ORCA_STARTUP__:" + json.dumps({"status": "ok" if _r.returncode == 0 else "error", "code": _r.returncode, "output": _tail}))'
      );
    }
    const exec = await executeKernelCode({
      WebSocketImpl: deps.WebSocketImpl,
      proxyUrl: proxyRes.proxy.url,
      proxyToken: proxyRes.proxy.token,
      kernelId,
      code: codeLines.join('\n'),
      timeoutMs: 120_000,
    });
    if (!exec.ok) {
      const msg = exec.error ?? 'Startup script execution failed';
      emitLog(orca, 'warn', 'runtimes.startup.failed', { id, error: msg });
      postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'startup_error', message: msg });
      return { ok: false, status: 'error', error: msg };
    }
    const lines = exec.stdout.split(/\r?\n/);
    const markerLine = [...lines].reverse().find(l => l.startsWith('__ORCA_STARTUP__:'));
    if (!markerLine) {
      emitLog(orca, 'info', 'runtimes.startup.ok', { id });
      postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'startup_ok', message: null });
      return { ok: true, status: 'ok', code: 0 };
    }
    try {
      const parsed = JSON.parse(markerLine.slice('__ORCA_STARTUP__:'.length)) as { status?: string; code?: number; output?: string };
      if (parsed.status === 'already_mounted') {
        mountedDriveIds.add(id);
        emitLog(orca, 'info', 'runtimes.startup.skipped_mounted', { id });
        return { ok: true, status: 'already_mounted' };
      }
      if (parsed.status === 'ok') {
        emitLog(orca, 'info', 'runtimes.startup.ok', { id, code: 0 });
        postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'startup_ok', message: null });
        return { ok: true, status: 'ok', code: 0, ...(parsed.output ? { output: parsed.output } : {}) };
      }
      const exitCode = typeof parsed.code === 'number' ? parsed.code : 1;
      const tail = typeof parsed.output === 'string' && parsed.output ? parsed.output : `Exit code ${exitCode}`;
      emitLog(orca, 'warn', 'runtimes.startup.failed', { id, code: exitCode, error: tail });
      postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'startup_error', message: sanitizeLogMessage(tail) });
      return { ok: false, status: 'error', code: exitCode, output: tail, error: tail };
    } catch {
      return { ok: true, status: 'ok', code: 0 };
    }
  }

  async function mountDriveForRuntime(
    orca: OrcaWorkerApi,
    id: string,
    opts?: { runStartupScript?: boolean }
  ): Promise<
    | { ok: true; mounted: true; alreadyMounted?: boolean; startup?: { ok: boolean; status: string; error?: string } }
    | { ok: false; consentRequired: true; redirectUri: string }
    | { ok: false; error: string }
  > {
    if (!id || !isValidEndpoint(id)) {
      return { ok: false, error: 'Invalid runtime ID' };
    }
    if (mountingDriveIds.has(id)) {
      return { ok: false, error: 'Drive mount already in progress' };
    }
    const settings = await loadSettings(orca);
    const aliases = await loadRuntimeAliases(orca);
    const runtimeName = aliases[id] || id;
    const auth = await ensureValidTokens(orca, settings);
    if (!auth.tokens) {
      return { ok: false, error: auth.error ?? 'Not signed in' };
    }
    const accessToken = auth.tokens.accessToken;
    const proxyRes = await ensureProxyCredentials(id, accessToken);
    if ('error' in proxyRes) {
      return { ok: false, error: proxyRes.error };
    }

    mountingDriveIds.add(id);
    try {
      const dry = await propagateColabCredentials({
        fetchFn,
        accessToken,
        endpoint: id,
        authType: 'dfs_ephemeral',
        dryRun: true,
      });
      if (!dry.ok) {
        if (dry.consentRequired) {
          const runStartupScript = Boolean(opts?.runStartupScript);
          pendingDriveConsent.set(id, { runtimeId: id, redirectUri: dry.redirectUri, runStartupScript });
          emitLog(orca, 'info', 'runtimes.drive.consent_required', { id });
          postDriveStatus(orca, {
            runtimeId: id,
            runtimeName,
            status: 'consent_required',
            redirectUri: dry.redirectUri,
            runStartupScript,
          });
          return { ok: false, consentRequired: true, redirectUri: dry.redirectUri };
        }
        emitLog(orca, 'warn', 'runtimes.drive.failed', { id, step: 'dryRun', error: dry.error });
        postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'error', message: dry.error });
        return { ok: false, error: dry.error };
      }

      const kernel = await ensureKernel({ fetchFn, proxyUrl: proxyRes.proxy.url, proxyToken: proxyRes.proxy.token });
      if (!kernel.ok) {
        emitLog(orca, 'warn', 'runtimes.drive.failed', { id, step: 'kernel', error: kernel.error });
        postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'error', message: kernel.error });
        return { ok: false, error: kernel.error };
      }

      let consentUriDuringExec: string | null = null;
      const mountCode = [
        'import os',
        "if os.path.ismount('/content/drive') or os.path.isdir('/content/drive/MyDrive'):",
        '    print("__ORCA_DRV__:already_mounted")',
        'else:',
        '    from google.colab import drive',
        "    drive.mount('/content/drive')",
        '    print("__ORCA_DRV__:mounted_now")',
      ].join('\n');
      const exec = await executeKernelCode({
        WebSocketImpl: deps.WebSocketImpl,
        proxyUrl: proxyRes.proxy.url,
        proxyToken: proxyRes.proxy.token,
        kernelId: kernel.kernelId,
        code: mountCode,
        timeoutMs: 90_000,
        onAuthRequest: async authType => {
          const prop = await propagateColabCredentials({
            fetchFn,
            accessToken,
            endpoint: id,
            authType,
            dryRun: false,
          });
          if (!prop.ok) {
            if (prop.consentRequired) {
              consentUriDuringExec = prop.redirectUri;
              throw new Error('OAUTH_CONSENT_REQUIRED');
            }
            throw new Error(prop.error);
          }
        },
      });

      if (consentUriDuringExec) {
        const runStartupScript = Boolean(opts?.runStartupScript);
        pendingDriveConsent.set(id, { runtimeId: id, redirectUri: consentUriDuringExec, runStartupScript });
        postDriveStatus(orca, {
          runtimeId: id,
          runtimeName,
          status: 'consent_required',
          redirectUri: consentUriDuringExec,
          runStartupScript,
        });
        return { ok: false, consentRequired: true, redirectUri: consentUriDuringExec };
      }
      if (!exec.ok) {
        const msg = exec.error ?? 'Failed to mount Google Drive';
        emitLog(orca, 'warn', 'runtimes.drive.failed', { id, step: 'mount', error: msg });
        postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'error', message: msg });
        return { ok: false, error: msg };
      }

      const alreadyMounted = exec.stdout.includes('__ORCA_DRV__:already_mounted');
      pendingDriveConsent.delete(id);
      mountedDriveIds.add(id);
      emitLog(orca, 'info', 'runtimes.drive.mounted', { id, alreadyMounted });
      postDriveStatus(orca, { runtimeId: id, runtimeName, status: 'mounted', alreadyMounted, message: null });

      if (opts?.runStartupScript && !alreadyMounted) {
        const startup = await runStartupScriptForRuntime(orca, id, { kernelId: kernel.kernelId, skipMountCheck: true });
        return {
          ok: true,
          mounted: true,
          alreadyMounted: false,
          startup: { ok: startup.ok, status: startup.status, ...(startup.error ? { error: startup.error } : {}) },
        };
      }
      if (opts?.runStartupScript && alreadyMounted) {
        return { ok: true, mounted: true, alreadyMounted: true, startup: { ok: true, status: 'already_mounted' } };
      }
      return { ok: true, mounted: true, alreadyMounted };
    } finally {
      mountingDriveIds.delete(id);
    }
  }

  async function triggerPostProvisionHooks(orca: OrcaWorkerApi, id: string, gen: number): Promise<void> {
    if (autoInitDoneIds.has(id)) return;
    autoInitDoneIds.add(id);
    try {
      const settings = await loadSettings(orca);
      if (disposed || gen !== authGeneration) return;
      if (!settings.mountDrive && !settings.autoRunInitScript) return;
      if (settings.mountDrive) {
        const res = await mountDriveForRuntime(orca, id, { runStartupScript: settings.autoRunInitScript });
        if (!res.ok && !('consentRequired' in res && res.consentRequired)) {
          autoInitDoneIds.delete(id);
        }
      } else if (settings.autoRunInitScript) {
        const res = await runStartupScriptForRuntime(orca, id);
        if (!res.ok) {
          autoInitDoneIds.delete(id);
        }
      }
    } catch (err) {
      emitLog(orca, 'warn', 'runtimes.postProvision.error', {
        id,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return function activate(orca: OrcaWorkerApi) {
    disposed = false;
    activeOrca = orca;
    const cleanup = () => {
      disposed = true;
      clearScheduleTimer();
      closeTerminalBridgeServer();
      proxyRefreshRetryAt.clear();
      refreshingProxyIds.clear();
      if (activeOrca === orca) activeOrca = null;
    };
    activeScheduleCleanups.add(cleanup);
    updateStatusBar(orca, 0);
    void ensureLocalInitScript().catch(err => {
      emitLog(orca, 'warn', 'initScript.ensure.failed', { error: err instanceof Error ? err.message : String(err) });
    });
    void restoreSchedulesIfSignedIn(orca);

    orca.panels.handle('colab.bootstrap', async input => {
      await ensureSchedulesLoaded(orca);
      const fast = asRecord(input).fast === true;
      if (fast) {
        const [settings, storedSecret, hardwareProfilesRaw, runtimeAliasesRaw, profile] = await Promise.all([
          loadSettings(orca),
          readSecret(orca, SECRET_CUSTOM_SECRET_KEY),
          loadHardwareProfiles(orca),
          loadRuntimeAliases(orca),
          loadProfile(orca),
        ]);
        const tokens = memoryTokens ?? await loadTokens(orca);
        const hasCustomSecret = Boolean(storedSecret || memoryCustomSecret);
        const hasToken = Boolean(tokens && (nowFn() < tokens.expiresAt || tokens.refreshToken));
        const hasSession = Boolean(hasToken && profile && profile.email);
        if (hasSession && scheduleTimer === null) {
          armScheduleTimer(orca);
        }
        return {
          signedIn: hasSession,
          profile: hasSession ? profile : null,
          account: hasSession ? lastAccountInfo : null,
          runtimes: hasSession && lastRuntimes ? lastRuntimes.map(rt => ({ ...rt })) : [],
          resources: hasSession ? cloneLastResources() : {},
          runtimesError: null,
          hardwareProfiles: cloneHardwareProfiles(hardwareProfilesRaw),
          runtimeAliases: cloneRuntimeAliases(runtimeAliasesRaw),
          scheduledReleases: hasSession ? cloneScheduledReleases(scheduledReleasesCache) : {},
          autoApply: hasSession ? cloneAutoApply(autoApplyState) : createIdleAutoApply(),
          scheduleNotice: hasSession ? lastScheduleNotice : null,
          authError: null,
          pendingAuthUrl: pendingAuth?.authUrl ?? null,
          settings: {
            ...settings,
            hasCustomSecret,
            initScriptPath,
          },
          lastConnectivity,
          stale: hasToken,
        };
      }

      const settings = await loadSettings(orca);
      const storedSecret = await readSecret(orca, SECRET_CUSTOM_SECRET_KEY);
      const hasCustomSecret = Boolean(storedSecret || memoryCustomSecret);
      const auth = await ensureFreshProfile(orca, settings);

      let account: ColabAccountInfo | null = null;
      let runtimes: RuntimeSummary[] = [];
      let runtimesError: string | null = null;
      let hardwareProfiles: HardwareProfilesMap;
      if (auth.signedIn && auth.accessToken) {
        const gen = authGeneration;
        const [accountRes, runtimeRes] = await Promise.all([
          loadAccountInfoSafe(auth.accessToken),
          loadRuntimesSafe(auth.accessToken, orca),
        ]);
        account = accountRes;
        runtimes = runtimeRes.runtimes;
        runtimesError = runtimeRes.error;
        hardwareProfiles = runtimeRes.ok
          ? await recordBurnRateObservation(orca, gen, runtimeRes.runtimes, account)
          : cloneHardwareProfiles(await loadHardwareProfiles(orca));
      } else {
        hardwareProfiles = cloneHardwareProfiles(await loadHardwareProfiles(orca));
      }

      const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(orca));
      if (auth.signedIn && scheduleTimer === null) {
        armScheduleTimer(orca);
      }
      return {
        signedIn: auth.signedIn,
        profile: auth.profile,
        account,
        runtimes,
        resources: auth.signedIn ? cloneLastResources() : {},
        runtimesError,
        hardwareProfiles,
        runtimeAliases,
        scheduledReleases: auth.signedIn ? cloneScheduledReleases(scheduledReleasesCache) : {},
        autoApply: auth.signedIn ? cloneAutoApply(autoApplyState) : createIdleAutoApply(),
        scheduleNotice: auth.signedIn ? lastScheduleNotice : null,
        authError: auth.error ?? null,
        pendingAuthUrl: pendingAuth?.authUrl ?? null,
        settings: {
          ...settings,
          hasCustomSecret,
          initScriptPath,
        },
        lastConnectivity,
        stale: false,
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

      const gen = authGeneration;
      const [runtimeRes, account] = await Promise.all([
        loadRuntimesSafe(auth.tokens.accessToken, orca),
        loadAccountInfoSafe(auth.tokens.accessToken),
      ]);
      const hardwareProfiles = runtimeRes.ok
        ? await recordBurnRateObservation(orca, gen, runtimeRes.runtimes, account)
        : cloneHardwareProfiles(await loadHardwareProfiles(orca));
      const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(orca));
      await ensureSchedulesLoaded(orca);
      return {
        signedIn: true,
        runtimes: runtimeRes.runtimes,
        account,
        hardwareProfiles,
        runtimeAliases,
        scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
        autoApply: cloneAutoApply(autoApplyState),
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

      const gen = authGeneration;
      const entries = await Promise.all(requestedIds.map(fetchOne));
      const account = lastAccountInfo;
      const hardwareProfiles = await recordSpecObservations(orca, entries);

      const resources: Record<string, ResourceSnapshot | { error: string }> = {};
      for (const [id, value] of entries) {
        resources[id] = value;
        if (gen === authGeneration && !('error' in value)) {
          lastResources.set(id, value);
        }
      }

      return { resources, account, hardwareProfiles, fetchedAt };
    });

    orca.panels.handle('colab.runtimes.restart', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id) {
        emitLog(orca, 'warn', 'runtimes.restart.rejected', { reason: 'missing_id' });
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
        emitLog(orca, 'warn', 'runtimes.restart.rejected', { id, reason: 'not_signed_in', error });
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
        emitLog(orca, 'warn', 'runtimes.restart.failed', { id, outcome: 'error', error: creds.error });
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
          emitLog(orca, 'warn', 'runtimes.restart.failed', {
            id,
            outcome: 'error',
            ...(res.status !== undefined ? { status: res.status } : {}),
            error,
          });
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

      emitLog(orca, res.ok ? 'info' : 'warn', res.ok ? 'runtimes.restart.ok' : 'runtimes.restart.failed', {
        id,
        outcome: res.ok ? 'ok' : 'error',
        restartedCount: res.restartedCount,
        failedCount: res.failedCount,
        ...(res.status !== undefined ? { status: res.status } : {}),
        ...(res.error ? { error: res.error } : {}),
      });

      return {
        ok: res.ok,
        restartedCount: res.restartedCount,
        failedCount: res.failedCount,
        message: res.message,
        ...(res.error ? { error: res.error } : {}),
      };
    });

    orca.panels.handle('colab.runtimes.start', async input => {
      const obj = asRecord(input);
      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        const error = auth.error ?? 'Not signed in';
        emitLog(orca, 'warn', 'runtimes.start.rejected', { reason: 'not_signed_in', error });
        return {
          ok: false,
          outcome: 'error',
          error,
        };
      }
      const accessToken = auth.tokens.accessToken;
      const accountInfo = lastAccountInfo ?? await loadAccountInfoSafe(accessToken);

      const requestedHw = typeof obj.hw === 'string' && obj.hw.trim() ? obj.hw.trim() : settings.hw;
      const hasExplicitHighRam = typeof obj.highRam === 'boolean';
      const requestedHighRam = hasExplicitHighRam ? (obj.highRam as boolean) : settings.highRam;
      const allowSpecMismatch = typeof obj.allowSpecMismatch === 'boolean'
        ? obj.allowSpecMismatch
        : settings.allowSpecMismatch;

      return await provisionRuntime({
        orca,
        source: 'start',
        accessToken,
        requestedHw,
        requestedHighRam,
        usedSettingsDefaultHighRam: !hasExplicitHighRam,
        allowSpecMismatch,
        accountInfo,
      });
    });

    orca.panels.handle('colab.runtimes.restartContainer', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        emitLog(orca, 'warn', 'runtimes.restartContainer.rejected', { reason: 'invalid_id' });
        return { ok: false, error: 'Invalid runtime ID' };
      }

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        const error = auth.error ?? 'Not signed in';
        emitLog(orca, 'warn', 'runtimes.restartContainer.rejected', { oldId: id, reason: 'not_signed_in', error });
        return {
          ok: false,
          outcome: 'error',
          error,
        };
      }
      const accessToken = auth.tokens.accessToken;

      const hasInputHw = typeof obj.hw === 'string' && obj.hw.trim().length > 0;
      const hasInputHighRam = typeof obj.highRam === 'boolean';
      let existingAssignment: ListedAssignment | null = null;
      if (!hasInputHw || !hasInputHighRam) {
        const listed = await listAssignments({ fetchFn, accessToken, nowFn });
        if (listed.ok) {
          existingAssignment = listed.assignments.find(item => item.endpoint === id) ?? null;
        }
      }

      const requestedHw = hasInputHw
        ? (obj.hw as string).trim()
        : (existingAssignment ? existingAssignment.accelerator : settings.hw);
      const fallbackVariant = !hasInputHw ? existingAssignment?.variant : undefined;
      const requestedHighRam = hasInputHighRam
        ? (obj.highRam as boolean)
        : (existingAssignment ? existingAssignment.highRam : settings.highRam);
      const usedSettingsDefaultHighRam = !hasInputHighRam && !existingAssignment;
      const allowSpecMismatch = typeof obj.allowSpecMismatch === 'boolean'
        ? obj.allowSpecMismatch
        : settings.allowSpecMismatch;

      emitLog(orca, 'info', 'runtimes.restartContainer.start', {
        oldId: id,
        step: 'release',
        accelerator: normalizeTargetAccelerator(requestedHw),
        highRam: requestedHighRam,
      });

      const existingAliases = await loadRuntimeAliases(orca);
      const inheritedAlias = existingAliases[id] ?? '';
      const releaseRes = await unassignRuntime({ fetchFn, accessToken, endpoint: id });
      if (!releaseRes.ok && releaseRes.status !== 404 && releaseRes.notFound !== true) {
        const error = releaseRes.error ?? 'Failed to release runtime';
        emitLog(orca, 'warn', 'runtimes.restartContainer.failed', {
          oldId: id,
          step: 'release',
          releasedOld: false,
          outcome: 'error',
          ...(releaseRes.status !== undefined ? { status: releaseRes.status } : {}),
          error,
        });
        return {
          ok: false,
          step: 'release',
          error,
        };
      }

      proxyCache.delete(id);
      firstSeenAtMap.delete(id);
      runtimeMetaCache.delete(id);
      lastResources.delete(id);
      if (lastRuntimes) {
        lastRuntimes = lastRuntimes.filter(rt => rt.id !== id);
        updateStatusBar(orca, lastRuntimes.length);
      }
      await removeScheduledRelease(orca, id);
      revokeTerminalSessionsForRuntime(id);

      emitLog(orca, 'info', 'runtimes.restartContainer.released', {
        oldId: id,
        step: 'assign',
        releasedOld: true,
        ...(releaseRes.status !== undefined ? { status: releaseRes.status } : {}),
        ...(releaseRes.notFound || releaseRes.status === 404 ? { oldNotFound: true } : {}),
      });

      const accountInfo = usedSettingsDefaultHighRam
        ? (lastAccountInfo ?? await loadAccountInfoSafe(accessToken))
        : lastAccountInfo;

      const prov = await provisionRuntime({
        orca,
        source: 'restartContainer',
        accessToken,
        requestedHw,
        fallbackVariant,
        requestedHighRam,
        usedSettingsDefaultHighRam,
        allowSpecMismatch,
        accountInfo,
      });

      if (!prov.ok) {
        let runtimes = prov.runtimes;
        let account = prov.account;
        if (!account) {
          const [runtimeRes, refreshedAccount] = await Promise.all([
            loadRuntimesSafe(accessToken, orca),
            loadAccountInfoSafe(accessToken),
          ]);
          if (runtimeRes.ok) {
            runtimes = runtimeRes.runtimes;
          }
          account = refreshedAccount;
        }
        emitLog(orca, 'warn', 'runtimes.restartContainer.failed', {
          oldId: id,
          step: 'assign',
          releasedOld: true,
          outcome: prov.outcome,
          ...(prov.status !== undefined ? { status: prov.status } : {}),
          ...(prov.released !== undefined ? { released: prov.released } : {}),
          syncedRuntimeCount: runtimes !== undefined ? runtimes.length : null,
          error: prov.error,
        });
        return {
          ok: false,
          releasedOld: true,
          oldId: id,
          outcome: prov.outcome,
          ...(prov.status !== undefined ? { status: prov.status } : {}),
          ...(prov.shouldPromptRecaptcha ? { shouldPromptRecaptcha: true } : {}),
          ...(prov.released !== undefined ? { released: prov.released } : {}),
          ...(prov.mismatchReason ? { mismatchReason: prov.mismatchReason } : {}),
          ...(prov.actualSpec ? { actualSpec: prov.actualSpec } : {}),
          ...(runtimes !== undefined ? { runtimes } : {}),
          ...(account ? { account } : {}),
          hardwareProfiles: prov.hardwareProfiles,
          runtimeAliases: prov.runtimeAliases,
          scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
          error: prov.error,
        };
      }

      if (inheritedAlias && prov.runtime.id !== id) {
        const aliases = await loadRuntimeAliases(orca);
        aliases[prov.runtime.id] = inheritedAlias;
        delete aliases[id];
        await saveRuntimeAliases(orca, aliases);
      }
      await persistRuntimeTracking(orca);
      const finalAliases = cloneRuntimeAliases(await loadRuntimeAliases(orca));

      emitLog(orca, 'info', 'runtimes.restartContainer.ok', {
        oldId: id,
        newId: prov.runtime.id,
        step: 'assign',
        releasedOld: true,
        outcome: 'ok',
        syncedRuntimeCount: prov.runtimes.length,
      });

      return {
        ok: true,
        oldId: id,
        runtime: prov.runtime,
        runtimes: prov.runtimes,
        account: prov.account,
        hardwareProfiles: prov.hardwareProfiles,
        runtimeAliases: finalAliases,
        scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
        ...(prov.notice ? { notice: prov.notice } : {}),
      };
    });

    orca.panels.handle('colab.runtimes.release', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        emitLog(orca, 'warn', 'runtimes.release.rejected', { reason: 'invalid_id' });
        return { ok: false, error: 'Invalid runtime ID' };
      }

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        const error = auth.error ?? 'Not signed in';
        emitLog(orca, 'warn', 'runtimes.release.rejected', { id, reason: 'not_signed_in', error });
        return { ok: false, error };
      }
      const accessToken = auth.tokens.accessToken;

      const res = await unassignRuntime({ fetchFn, accessToken, endpoint: id });
      if (res.ok || res.status === 404 || res.notFound === true) {
        proxyCache.delete(id);
        revokeTerminalSessionsForRuntime(id);
        firstSeenAtMap.delete(id);
        await removeScheduledRelease(orca, id);
        const gen = authGeneration;
        const [runtimeRes, account] = await Promise.all([
          loadRuntimesSafe(accessToken, orca),
          loadAccountInfoSafe(accessToken),
        ]);
        const hardwareProfiles = runtimeRes.ok
          ? await recordBurnRateObservation(orca, gen, runtimeRes.runtimes, account)
          : cloneHardwareProfiles(await loadHardwareProfiles(orca));
        if (!runtimeRes.ok) {
          const aliases = await loadRuntimeAliases(orca);
          if (Object.prototype.hasOwnProperty.call(aliases, id)) {
            delete aliases[id];
            await saveRuntimeAliases(orca, aliases);
          }
          await persistRuntimeTracking(orca);
        }
        const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(orca));
        if (res.ok) {
          emitLog(orca, 'info', 'runtimes.release.ok', {
            id,
            outcome: 'ok',
            ...(res.status !== undefined ? { status: res.status } : {}),
            syncedRuntimeCount: runtimeRes.ok ? runtimeRes.runtimes.length : null,
          });
          return {
            ok: true,
            ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
            ...(account ? { account } : {}),
            hardwareProfiles,
            runtimeAliases,
            scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
          };
        }
        emitLog(orca, 'warn', 'runtimes.release.not_found', {
          id,
          outcome: 'not_found',
          status: res.status ?? 404,
          syncedRuntimeCount: runtimeRes.ok ? runtimeRes.runtimes.length : null,
        });
        return {
          ok: false,
          ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
          ...(account ? { account } : {}),
          hardwareProfiles,
          runtimeAliases,
          scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
          error: 'Runtime not found (HTTP 404)',
        };
      }

      const error = res.error ?? 'Failed to release runtime';
      emitLog(orca, 'warn', 'runtimes.release.failed', {
        id,
        outcome: 'error',
        ...(res.status !== undefined ? { status: res.status } : {}),
        error,
      });
      return { ok: false, error };
    });

    orca.panels.handle('colab.runtimes.rename', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, error: 'Invalid runtime ID' };
      }
      const cleanName = sanitizeRuntimeAlias(obj.name);
      const aliases = await loadRuntimeAliases(orca);
      if (cleanName) {
        aliases[id] = cleanName;
      } else {
        delete aliases[id];
      }
      await saveRuntimeAliases(orca, aliases);
      emitLog(orca, 'info', 'runtimes.rename.ok', { id, cleared: !cleanName });
      return {
        ok: true,
        id,
        ...(cleanName ? { name: cleanName } : {}),
        runtimeAliases: cloneRuntimeAliases(aliases),
      };
    });

    orca.panels.handle('colab.runtimes.openTerminal', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, error: 'Invalid runtime ID' };
      }
      if (!orca.host || !orca.host.has('terminal.create') || !orca.host.has('workspace.list')) {
        return { ok: false, error: 'Current Orca version does not support creating terminals from plugins' };
      }

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca, settings);
      if (!auth.tokens) {
        return { ok: false, error: auth.error ?? 'Not signed in' };
      }

      const proxyRes = await ensureProxyCredentials(id, auth.tokens.accessToken);
      if ('error' in proxyRes) {
        return { ok: false, error: proxyRes.error };
      }
      const wsUrl = buildTerminalWsUrl(proxyRes.proxy.url);
      if (!wsUrl) {
        return { ok: false, error: 'Untrusted or invalid Colab proxy URL' };
      }

      // Reuse already-open terminal for this runtime if it still exists.
      const existing = runtimeTerminalMap.get(id);
      if (existing && orca.host.has('terminal.list') && orca.host.has('terminal.focus')) {
        const listed = await orca.host.call('terminal.list', { workspaceId: existing.workspaceId }).catch(() => null);
        if (listed && listed.terminals.some(t => t.id === existing.terminalId)) {
          await orca.host.call('terminal.focus', { terminalId: existing.terminalId }).catch(() => {});
          if (!disposed && !mountedDriveIds.has(id) && !mountingDriveIds.has(id) && !pendingDriveConsent.has(id)) {
            void triggerPostProvisionHooks(orca, id, authGeneration);
          }
          return { ok: true, reused: true, terminalId: existing.terminalId, workspaceId: existing.workspaceId };
        }
        runtimeTerminalMap.delete(id);
      }

      // Always pick a local workspace so the Node client runs on this machine (never on an SSH host).
      const wsList = await orca.host.call('workspace.list');
      const localWorkspaces = wsList.workspaces.filter(w => w.hostId === 'local');
      if (localWorkspaces.length === 0) {
        return { ok: false, code: 'no_local_workspace', error: 'No local workspace is open in Orca' };
      }
      let targetWorkspaceId = localWorkspaces[0].id;
      if (orca.host.has('workspace.readContext')) {
        const ctx = await orca.host.call('workspace.readContext').catch(() => null);
        if (ctx?.workspaceId && localWorkspaces.some(w => w.id === ctx.workspaceId)) {
          targetWorkspaceId = ctx.workspaceId;
        }
      }

      const aliases = await loadRuntimeAliases(orca);
      const label = aliases[id] || id;
      const port = await ensureTerminalBridgeServer(orca);
      const ticket = randomBytes(24).toString('base64url');
      const refreshSecret = randomBytes(32).toString('base64url');
      terminalTickets.set(ticket, {
        runtimeId: id,
        wsUrl,
        proxyToken: proxyRes.proxy.token,
        expiresAt: proxyRes.proxy.expiresAt,
        refreshSecret,
        label,
        ticketExpiresAt: nowFn() + TERMINAL_TICKET_TTL_MS,
      });
      const session: TerminalSession = { runtimeId: id, workspaceId: targetWorkspaceId, terminalId: null };
      terminalSessions.set(refreshSecret, session);

      const scriptPath = deps.terminalClientPath ?? fileURLToPath(new URL('./terminal-client.mjs', import.meta.url));
      const escapedPath = scriptPath.replace(/"/g, '\\"');
      const command = `node "${escapedPath}" --port ${port} --ticket ${ticket}`;
      const title = `Colab · ${label}`;

      try {
        const created = await orca.host.call('terminal.create', {
          workspaceId: targetWorkspaceId,
          title,
          command,
        });
        session.terminalId = created.terminalId;
        runtimeTerminalMap.set(id, { workspaceId: targetWorkspaceId, terminalId: created.terminalId });
        if (orca.host.has('terminal.focus')) {
          await orca.host.call('terminal.focus', { terminalId: created.terminalId }).catch(() => {});
        }
        armScheduleTimer(orca);
        emitLog(orca, 'info', 'runtimes.terminal.open', { id, workspaceId: targetWorkspaceId, terminalId: created.terminalId });
        if (!disposed && !mountedDriveIds.has(id) && !mountingDriveIds.has(id) && !pendingDriveConsent.has(id)) {
          void triggerPostProvisionHooks(orca, id, authGeneration);
        }
        return { ok: true, reused: false, terminalId: created.terminalId, workspaceId: targetWorkspaceId };
      } catch (err) {
        terminalTickets.delete(ticket);
        terminalSessions.delete(refreshSecret);
        const error = err instanceof Error ? err.message : String(err);
        emitLog(orca, 'warn', 'runtimes.terminal.failed', { id, error });
        return { ok: false, error };
      }
    });

    orca.panels.handle('colab.schedule.release.set', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, error: 'Invalid runtime ID' };
      }
      const tokens = memoryTokens ?? await loadTokens(orca);
      const hasToken = Boolean(tokens && (nowFn() < tokens.expiresAt || tokens.refreshToken));
      if (!hasToken) {
        return { ok: false, error: 'Not signed in' };
      }
      const releaseAt = readPositiveFinite(obj.releaseAt);
      if (releaseAt === undefined || Math.round(releaseAt) <= nowFn()) {
        return { ok: false, code: 'past_time', error: 'Release time must be in the future' };
      }
      await ensureSchedulesLoaded(orca);
      scheduledReleasesCache[id] = Math.round(releaseAt);
      await saveScheduledReleases(orca);
      armScheduleTimer(orca);
      emitLog(orca, 'info', 'schedule.release.set', { id, releaseAt: scheduledReleasesCache[id] });
      broadcastScheduleChanged(orca);
      return {
        ok: true,
        scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
        autoApply: cloneAutoApply(autoApplyState),
      };
    });

    orca.panels.handle('colab.schedule.release.clear', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, error: 'Invalid runtime ID' };
      }
      const removed = await removeScheduledRelease(orca, id);
      if (removed) {
        emitLog(orca, 'info', 'schedule.release.clear', { id });
        broadcastScheduleChanged(orca);
      }
      return {
        ok: true,
        scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
        autoApply: cloneAutoApply(autoApplyState),
      };
    });

    orca.panels.handle('colab.schedule.autoApply.start', async input => {
      const obj = asRecord(input);
      const tokens = memoryTokens ?? await loadTokens(orca);
      const hasToken = Boolean(tokens && (nowFn() < tokens.expiresAt || tokens.refreshToken));
      if (!hasToken) {
        return { ok: false, error: 'Not signed in' };
      }
      await ensureSchedulesLoaded(orca);
      if (autoApplyState.active) {
        return {
          ok: false,
          code: 'already_active',
          error: 'Auto-apply is already active',
          scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
          autoApply: cloneAutoApply(autoApplyState),
        };
      }
      const now = nowFn();
      let startAt: number | null = null;
      if (obj.startAt !== null && obj.startAt !== undefined) {
        const parsed = readPositiveFinite(obj.startAt);
        if (parsed === undefined || Math.round(parsed) <= now) {
          return { ok: false, code: 'past_time', error: 'Start time must be in the future' };
        }
        startAt = Math.round(parsed);
      }
      const settings = await loadSettings(orca);
      const hw = typeof obj.hw === 'string' && obj.hw.trim()
        ? normalizeTargetAccelerator(obj.hw.trim())
        : normalizeTargetAccelerator(settings.hw);
      const highRam = typeof obj.highRam === 'boolean' ? obj.highRam : settings.highRam;
      const allowSpecMismatch = typeof obj.allowSpecMismatch === 'boolean'
        ? obj.allowSpecMismatch
        : settings.allowSpecMismatch;
      const intervalSec = clampScheduleInt(
        obj.intervalSec,
        AUTO_APPLY_MIN_INTERVAL_SEC,
        AUTO_APPLY_MAX_INTERVAL_SEC,
        AUTO_APPLY_DEFAULT_INTERVAL_SEC
      );
      const maxAttempts = clampScheduleInt(
        obj.maxAttempts,
        AUTO_APPLY_MIN_ATTEMPTS,
        AUTO_APPLY_MAX_ATTEMPTS,
        AUTO_APPLY_DEFAULT_MAX_ATTEMPTS
      );

      autoApplyRunId += 1;
      const runId = autoApplyRunId;
      const gen = authGeneration;
      if (startAt !== null) {
        autoApplyState = {
          active: true,
          phase: 'scheduled',
          hw,
          highRam,
          allowSpecMismatch,
          intervalSec,
          maxAttempts,
          attempt: 0,
          startAt,
          nextAttemptAt: null,
          attemptDeadlineAt: null,
          cancelRequested: false,
        };
        await saveAutoApplyState(orca);
        armScheduleTimer(orca);
        emitLog(orca, 'info', 'schedule.autoApply.scheduled', { hw, highRam, intervalSec, maxAttempts, startAt });
        broadcastScheduleChanged(orca);
      } else {
        autoApplyState = {
          active: true,
          phase: 'requesting',
          hw,
          highRam,
          allowSpecMismatch,
          intervalSec,
          maxAttempts,
          attempt: 1,
          startAt: null,
          nextAttemptAt: null,
          attemptDeadlineAt: Math.round(now + ASSIGN_RUNTIME_TIMEOUT_MS),
          cancelRequested: false,
        };
        await saveAutoApplyState(orca);
        emitLog(orca, 'info', 'schedule.autoApply.started', { hw, highRam, intervalSec, maxAttempts });
        broadcastScheduleChanged(orca);
        void executeAutoApplyAttempt(orca, gen, runId);
      }
      return {
        ok: true,
        scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
        autoApply: cloneAutoApply(autoApplyState),
      };
    });

    orca.panels.handle('colab.schedule.autoApply.stop', async () => {
      await ensureSchedulesLoaded(orca);
      if (!autoApplyState.active) {
        return {
          ok: true,
          stoppedImmediately: true,
          scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
          autoApply: cloneAutoApply(autoApplyState),
        };
      }
      if (autoApplyState.phase === 'requesting') {
        autoApplyState = { ...autoApplyState, cancelRequested: true };
        broadcastScheduleChanged(orca);
        return {
          ok: true,
          stoppedImmediately: false,
          scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
          autoApply: cloneAutoApply(autoApplyState),
        };
      }
      autoApplyRunId += 1;
      autoApplyState = createIdleAutoApply();
      await saveAutoApplyState(orca);
      armScheduleTimer(orca);
      emitLog(orca, 'info', 'schedule.autoApply.stopped', {});
      broadcastScheduleChanged(orca);
      return {
        ok: true,
        stoppedImmediately: true,
        scheduledReleases: cloneScheduledReleases(scheduledReleasesCache),
        autoApply: cloneAutoApply(autoApplyState),
      };
    });

    orca.panels.handle('colab.runtimes.mountDrive', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      const pending = pendingDriveConsent.get(id);
      const settings = await loadSettings(orca);
      const runStartupScript = typeof obj.runStartupScript === 'boolean'
        ? obj.runStartupScript
        : (pending ? Boolean(pending.runStartupScript) : settings.autoRunInitScript);
      return await mountDriveForRuntime(orca, id, { runStartupScript });
    });

    orca.panels.handle('colab.runtimes.runStartupScript', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, status: 'error', error: 'Invalid runtime ID' };
      }
      return await runStartupScriptForRuntime(orca, id, { force: true });
    });

    orca.panels.handle('colab.settings.openInitScript', async () => {
      try {
        await ensureLocalInitScript();
        revealFileFn(initScriptPath);
        return { ok: true, path: initScriptPath };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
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
        autoRunInitScript: typeof obj.autoRunInitScript === 'boolean'
          ? obj.autoRunInitScript
          : prev.autoRunInitScript,
      };
      await saveSettings(orca, next);

      let secretSaved = true;
      if (typeof obj.customClientSecret === 'string' && obj.customClientSecret.trim()) {
        const trimmed = obj.customClientSecret.trim();
        memoryCustomSecret = trimmed;
        secretSaved = await writeSecret(orca, SECRET_CUSTOM_SECRET_KEY, trimmed);
      }

      const hasCustomSecret = Boolean((await readSecret(orca, SECRET_CUSTOM_SECRET_KEY)) || memoryCustomSecret);
      return { ok: true, settings: { ...next, hasCustomSecret, initScriptPath }, secretSaved };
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
    closeTerminalBridgeServer();
    proxyRefreshRetryAt.clear();
    refreshingProxyIds.clear();
    updateStatusBar(orca, 0);
          await clearAllSchedules(orca);
          const persisted = await storeTokens(orca, tokens);
          await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
          const gen = authGeneration;
          const [account, runtimeRes] = await Promise.all([
            loadAccountInfoSafe(tokens.accessToken),
            loadRuntimesSafe(tokens.accessToken, orca),
          ]);
          const hardwareProfiles = runtimeRes.ok
            ? await recordBurnRateObservation(orca, gen, runtimeRes.runtimes, account)
            : cloneHardwareProfiles(await loadHardwareProfiles(orca));
          const runtimeAliases = cloneRuntimeAliases(await loadRuntimeAliases(orca));
          if (pendingAuth === currentSession) pendingAuth = null;
          orca.panels.post('colab.auth.changed', {
            signedIn: true,
            profile,
            persisted,
            account: account as unknown as JsonValue,
            runtimes: runtimeRes.runtimes as unknown as JsonValue,
            runtimesError: runtimeRes.error,
            hardwareProfiles: hardwareProfiles as unknown as JsonValue,
            runtimeAliases: runtimeAliases as unknown as JsonValue,
            scheduledReleases: {},
            autoApply: createIdleAutoApply() as unknown as JsonValue,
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
  for (const cleanup of activeScheduleCleanups) {
    try { cleanup(); } catch {}
  }
  activeScheduleCleanups.clear();
  if (activeAuthCleanup) {
    await activeAuthCleanup().catch(() => {});
  }
}

export default createWorkerRuntime();

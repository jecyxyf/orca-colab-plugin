import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { access, constants, lstat, readFile, unlink } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, resolve, sep } from 'node:path';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { JsonValue, OrcaWorkerApi } from 'orca/worker';
import { listenLoopback } from './loopback.ts';
import { scheduleWriter } from './schedule-storage.ts';
import { openPythonDialog } from './script-picker.ts';
import {
  DEFAULT_RUNTIME, applyDueAt, autoApplySnapshot, hardwareSelection, hasAttemptsLeft, restoreAutoApply, startAutoApply,
  type AutoApplyTask,
} from './auto-apply.ts';
export type { AutoApplyPhase, AutoApplyState } from './auto-apply.ts';
// @ts-expect-error -- the installer is also used directly by Node outside Orca.
import { deploySkill } from '../skills/colab-skill/deploy.mjs';
// @ts-expect-error -- also loaded by the standalone Node terminal client.
import { createLocalePreferences, localeCode, translator } from './locales.mjs';
import { normalizeWorkdir } from '../skills/colab-skill/src/workdir.ts';
import {
  createSessionStore, parseSession, type Session, type SessionStore,
} from './colab-session.ts';
import {
  BUILTIN_OAUTH_CONFIG,
  LOGIN_CALLBACK_TIMEOUT_MS,
  LOGIN_REQUEST_TIMEOUT_MS,
  buildGoogleAuthUrl,
  exchangeCodeForTokens,
  fetchColabAccountInfo,
  fetchUserProfile,
  generatePkcePair,
  getRequestedScopes,
  loginFailureReason,
  probeColabConnectivity,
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
  FILE_BINARY_MAX_BYTES,
  HIGH_MEM_MACHINES,
  PROXY_REFRESH_WINDOW_MS,
  assignRuntime,
  buildColabUrl,
  deleteColabFile,
  cancellableFetch,
  ensureKernel,
  executeKernelCode,
  driveMountCode,
  fetchDriveMountStatus,
  fetchRuntimeResourceSnapshot,
  isTpuAccelerator,
  isTrustedProxyUrl,
  isValidEndpoint,
  listAssignments,
  listColabFiles,
  localScriptPickerCommand,
  parsePythonCommand,
  pythonKernelProgram,
  mkdirColab,
  normalizeTargetAccelerator,
  parseVariant,
  prepareColabFileWrite,
  putPreparedFile,
  propagateColabCredentials,
  readColabFile,
  redactSensitiveText,
  renameColabFile,
  restartRuntimeKernels,
  sanitizeColabFilePath,
  unassignRuntime,
  verifyOrReleaseAssignment,
  writeColabFile,
  type AssignOutcome,
  type ColabCredentialAuthType,
  type ColabFileFailure,
  type KernelWebSocketCtor,
  type ListedAssignment,
  type ResourceSnapshot,
  type RuntimeProxyCredentials,
  type RuntimeSummary,
  type RuntimeVariant,
  type VerifiedAssignmentSpec,
} from './colab-runtime.ts';

const STORAGE_SETTINGS_KEY = 'colab.settings';
const STORAGE_SKILL_HASHES_KEY = 'colab.skillHashes.v1';
const SKILL_PATH = '~/.orca/orca-colab-plugin/colab-skill/SKILL.md';
const STORAGE_PROFILE_KEY = 'colab.auth.profile';
const STORAGE_HARDWARE_PROFILES_KEY = 'colab.hardwareProfiles.v1';
const STORAGE_RUNTIME_ALIASES_KEY = 'colab.runtimeAliases.v1';
const STORAGE_RUNTIME_TRACKING_KEY = 'colab.runtimeTracking.v1';
const STORAGE_SCRIPTS_KEY = 'colab.scriptTasks.v1';
const STORAGE_SCRIPT_TERMINALS_KEY = 'colab.scriptTerminalOrder.v1';
const TERMINAL_TITLE = 'orca-colab-plugin';
const SCRIPT_ID = /^[\w-]{1,64}$/;
type ScriptTask = {
  id: string;
  source: 'local' | 'remote';
  runtimeId: string;
  command: string;
  path: string;
  startAt: number | null; // null is a manual run, never a pending timer.
  release: boolean;
  phase: 'scheduled' | 'running' | 'done' | 'failed' | 'unknown' | 'expired';
  exitCode?: number;
  error?: string;
  releaseSkipped?: boolean;
  uploadHash?: string; // Private marker for an unchanged, worker-created snapshot.
};

const STORAGE_SCHEDULED_RELEASES_KEY = 'colab.scheduledReleases.v1';
const STORAGE_SCHEDULED_AUTO_APPLY_KEY = 'colab.scheduledAutoApply.v1';
const SECRET_TOKENS_KEY = 'colab.oauth.tokens';
const SECRET_SESSION_KEY = 'colab.oauth.session.v2';
const SECRET_CUSTOM_SECRET_KEY = 'colab.oauth.customSecret';

const HARDWARE_PROFILE_KEY_RE = /^[A-Z0-9_-]{1,32}:(std|hm)$/;
const SPEC_BYTES_DIFF_THRESHOLD = 1024 * 1024;
const MAX_RUNTIME_ALIAS_LENGTH = 40;

const STORAGE_SESSION_KEY = 'colab.auth.sessionId.v2';
const PREVIOUS_SESSION_KEY = 'colab.auth.sessionId.v1';
const ASSIGN_RUNTIME_TIMEOUT_MS = 60_000;
const SCHEDULE_MAX_TIMEOUT_MS = 60_000;
const AUTO_APPLY_LATE_GRACE_MS = 5 * 60 * 1000;
const AUTO_APPLY_STOP_OUTCOMES = new Set(['captcha', 'quota', 'too_many', 'denylisted', 'mismatch']);
const COLAB_TERMINAL_CLIENT_AGENT = 'vscode';
const TERMINAL_TICKET_TTL_MS = 30_000;
const TERMINAL_BODY_MAX_BYTES = 4096;
const PROXY_REFRESH_RETRY_MS = 30_000;
const STATUS_BAR_ITEM_ID = 'colab-status';

type LoginStage = 'callback' | 'token' | 'profile' | 'save' | 'sync';
type LoginProgress = { attempt: number; stage: LoginStage; deadlineAt: number | null };

function loginProgress(attempt: number, stage: LoginStage, startedAt: number): LoginProgress {
  const duration = stage === 'callback' ? LOGIN_CALLBACK_TIMEOUT_MS
    : stage === 'token' || stage === 'profile' ? LOGIN_REQUEST_TIMEOUT_MS : null;
  return { attempt, stage, deadlineAt: duration === null ? null : startedAt + duration };
}

function loginErrorText(stage: LoginStage, reason: string, translate: (key: string) => string): string {
  const labels = {
    callback: translate('oauth-step-callback'),
    token: translate('oauth-step-token'),
    profile: translate('oauth-step-profile'),
    save: translate('oauth-step-save'),
    sync: translate('oauth-step-sync'),
  };
  const host = stage === 'token' ? 'oauth2.googleapis.com' : stage === 'profile' ? 'www.googleapis.com' : '';
  const detail = reason === 'timeout' ? translate('err-request-timeout')
    : reason === 'missing_code' ? translate('oauth-missing')
    : reason === 'error' ? translate('oauth-fail') : reason;
  return [labels[stage], host, detail].filter(Boolean).join(' · ');
}

export type StoredSettings = {
  authMode: AuthMode;
  customClientId: string;
  mountDrive: boolean;
  highRam: boolean;
  targets: string[];
  hw: string;
  lang: string;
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
export type ScheduleNoticeKind =
  | 'release-ok'
  | 'release-not-found'
  | 'release-failed'
  | 'auto-apply-ok'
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
  released?: boolean;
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
  ...DEFAULT_RUNTIME,
  lang: 'en',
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
  terminalExitDir?: string;
  openPanel?: (signal: AbortSignal) => Promise<void>;
  pickLocalScript?: (title: string, directory?: string) => Promise<string | null>;
  sessionStore?: (orca: OrcaWorkerApi) => SessionStore;
  installSkill?: (previous: Record<string, unknown>) => Promise<Record<string, string>>;
  WebSocketImpl?: KernelWebSocketCtor;
};

const PANEL_COMMANDS = [
  'colab.requestRuntime', 'colab.openTerminal', 'colab.manageFiles',
  'colab.scheduleScript', 'colab.monitorResources', 'colab.connectAgent',
] as const;

// panels.post reaches an existing frame but cannot show a closed sidebar.
// Folder installs use local.*; catalog installs live in <publisher.id>/<hash>/src.
async function openColabPanel(signal: AbortSignal) {
  const folder = basename(fileURLToPath(new URL('../../', import.meta.url)));
  const key = folder === 'jecyxyf.colab-plugin' ? folder : 'local.colab-plugin';
  const args = ['plugin', 'open', key, '--panel', 'colab', '--environment', 'local', '--json'];
  const options = { signal, timeout: 4000, windowsHide: true, cwd: homedir() };
  const run = promisify(execFile);
  // On Linux "orca" may be the desktop screen reader.
  try {
    await run(process.platform === 'linux' ? 'orca-ide' : 'orca', args, options);
  } catch (err) {
    if (process.platform !== 'linux' || (err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    await run(resolve(homedir(), '.local/bin/orca-ide'), args, options);
  }
}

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

const PAID_ACCELERATORS = new Set(['L4', 'A100', 'G4', 'H100', 'V5E1', 'V6E1']);

function asRecord(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? (input as Record<string, unknown>)
    : {};
}

function resolveVariantForAccelerator(accelerator: string, fallbackVariant?: unknown): RuntimeVariant {
  if (accelerator === 'NONE') return 'DEFAULT';
  if (isTpuAccelerator(accelerator)) return 'TPU';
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

  let language: Awaited<ReturnType<typeof createLocalePreferences>>;
  const t = (key: string, ...args: (string | number)[]): string => language.t(key, ...args);
  const translateFor = (lang: unknown) => translator(localeCode(lang) ?? language.code);
  let sessions: SessionStore;
  let activeSessionId: string | undefined;
  let pendingOrcaLoginEmail: string | undefined;
  let readingSession: Promise<Session | null> | undefined;
  let memoryCustomSecret = '';
  let lastConnectivity: ConnectivityResult | null = null;
  let lastAccountInfo: ColabAccountInfo | null = null;
  let authAttempt = 0;
  let pendingAuth: {
    server: LoopbackAuthServer; authUrl: string; controller: AbortController; progress: LoginProgress;
  } | null = null;
  let refreshPromise: Promise<{ tokens: TokenPayload | null; error?: string }> | null = null;
  let proxyRefreshPromise: Promise<{ ok: boolean; error?: string }> | null = null;
  let authGeneration = 0;
  let sessionAbort = new AbortController();
  function sessionSignal(signal?: AbortSignal) {
    return signal ? AbortSignal.any([sessionAbort.signal, signal]) : sessionAbort.signal;
  }
  // Commit responses by request order across panel polls, provisioning and credential refreshes.
  let runtimeRequest = 0;
  let runtimeRevision = 0;
  let accountRequest = 0;
  let accountRevision = 0;

  // Kept strictly in worker memory; never serialized into RPC responses.
  type CachedProxy = RuntimeProxyCredentials & { refreshAt: number; retrying?: boolean };
  const proxyCache = new Map<string, CachedProxy>();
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
  // A card can submit more than one run. Keep each live request separate.
  const scriptTasks = new Set<ScriptTask>();
  const preparingScripts = new Map<string, { runtimeId: string; task?: ScriptTask }>();
  const scriptConnections = new Map<ScriptTask, AbortController>();
  const scriptKernelStarts = new Map<string, ReturnType<typeof ensureKernel>>();
  const retrySaves = new Set<(orca: OrcaWorkerApi) => Promise<void>>();
  let retrySavesAt: number | null = null;
  let schedulingApply: AutoApplyTask | null = null;
  let scheduledReleasesCache: ScheduledReleasesMap = {};
  let autoApply: AutoApplyTask | null = null;
  let lastScheduleNotice: ScheduleNotice | null = null;
  let scheduleNoticeSeq = 0;
  let scheduleTimer: TimerHandle | null = null;
  const releasingScheduledIds = new Set<string>();
  let activeOrca: OrcaWorkerApi | null = null;
  let disposed = false;
  const refreshingProxyIds = new Set<string>();
  let terminalBridge: Promise<{ server: Server; port: number }> | null = null;
  type ScriptDisplay = {
    id: string;
    workspaceId: string;
    terminalId?: string;
    sequence: number;
    runs: Map<ScriptTask, number>;
    response?: import('node:http').ServerResponse;
  };
  const scriptDisplays = new Map<string, ScriptDisplay>();
  const pendingOperations = new Map<string, Promise<void>>();
  type TerminalTicket = {
    display?: ScriptDisplay;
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
    linkKey: string;
    exitMarker: string;
  };
  const terminalTickets = new Map<string, TerminalTicket>();
  const terminalSessions = new Map<string, TerminalSession>();
  const terminalLinks = new Map<string, TerminalLink>();
  const openingRuntimeTerminals = new Map<string, ReturnType<typeof openRuntimeTerminal>>();
  const mounts = new Map<string, AbortController>();
  const activeFileReads = new Map<string, AbortController>();
  let skillInstall: Promise<void> | undefined;

  async function ensureHarnessSkill(orca: OrcaWorkerApi) {
    if (!skillInstall) {
      skillInstall = (async () => {
        const previous = asRecord(await orca.storage.get(STORAGE_SKILL_HASHES_KEY));
        const hashes = await (deps.installSkill ?? deploySkill)(previous);
        if (Object.keys(hashes).some(name => hashes[name] !== previous[name])) {
          await orca.storage.set(STORAGE_SKILL_HASHES_KEY, hashes);
        }
      })().finally(() => { skillInstall = undefined; });
    }
    await skillInstall;
  }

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

  function postLoginProgress(progress: LoginProgress, finished = false) {
    // Never broadcast the authorization URL, code or tokens. Reopened panels use bootstrap.
    if (!activeOrca || disposed) return;
    try {
      activeOrca.panels.post('colab.auth.progress', { ...progress, finished });
    } catch { /* The last panel may have closed. */ }
  }

  const cancelPendingAuth = async () => {
    const attempt = ++authAttempt;
    const current = pendingAuth;
    pendingAuth = null;
    current?.controller.abort();
    if (current) postLoginProgress(current.progress, true);
    await current?.server.close().catch(() => {});
    return attempt;
  };

  activeAuthCleanup = async () => { await cancelPendingAuth(); };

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
    const gen = authGeneration;
    const raw = await orca.storage.get(STORAGE_RUNTIME_TRACKING_KEY).catch(() => null);
    if (runtimeTrackingLoaded || gen !== authGeneration) return;
    runtimeTrackingLoaded = true;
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
    const gen = authGeneration;
    const raw = await orca.storage.get(STORAGE_RUNTIME_ALIASES_KEY).catch(() => null);
    if (gen !== authGeneration) return {};
    return runtimeAliasesCache ??= sanitizeRuntimeAliases(raw);
  }

  async function saveRuntimeAliases(orca: OrcaWorkerApi, aliases: RuntimeAliasesMap): Promise<void> {
    runtimeAliasesCache = aliases;
    await orca.storage.set(STORAGE_RUNTIME_ALIASES_KEY, aliases as unknown as JsonValue).catch(() => {});
  }

  function clearScheduleTimer(): void {
    if (scheduleTimer !== null) {
      clearTimeoutFn(scheduleTimer);
      scheduleTimer = null;
    }
  }

  function latestScript(id: string) {
    let latest: ScriptTask | undefined;
    for (const task of scriptTasks) if (task.id === id) latest = task;
    return latest;
  }

  function scriptSnapshot() {
    const cards = new Map<string, ScriptTask & { hasRunning?: boolean }>();
    for (const task of scriptTasks) {
      const prior = cards.get(task.id);
      const hasRunning = prior?.phase === 'running' || prior?.hasRunning;
      const { uploadHash: _private, ...card } = task;
      cards.set(task.id, { ...card, ...(hasRunning ? { hasRunning: true } : {}) });
    }
    return [...cards.values()];
  }

  // Retry with the current snapshot. Never queue an older active task for replay.
  function retrySave(save: (orca: OrcaWorkerApi) => Promise<void>) {
    if (disposed || !activeOrca) return;
    retrySaves.add(save);
    retrySavesAt ??= nowFn() + 10_000;
    armScheduleTimer(activeOrca);
  }

  const saveScripts = scheduleWriter(STORAGE_SCRIPTS_KEY,
    () => scriptTasks.size ? Array.from(scriptTasks, task => ({ ...task })) : null, retrySave);
  const saveAutoApplyState = scheduleWriter(STORAGE_SCHEDULED_AUTO_APPLY_KEY,
    () => autoApply ? { ...autoApply.job } : null, retrySave);
  const releaseSnapshot = () => Object.keys(scheduledReleasesCache).length ? { ...scheduledReleasesCache } : null;
  const saveScheduledReleases = scheduleWriter(STORAGE_SCHEDULED_RELEASES_KEY, releaseSnapshot, retrySave);

  function publishScriptState(orca: OrcaWorkerApi): void {
    broadcastScheduleChanged(orca);
    void saveScripts(orca).catch(() => orca.log('Colab: could not persist script result'));
  }

  function isScriptStartTime(value: unknown): value is number | null {
    return value === null || (typeof value === 'number' && Number.isSafeInteger(value));
  }

  function restoreScripts(raw: unknown): void {
    if (!Array.isArray(raw)) return;
    for (const row of raw) {
      const { id, runtimeId, source, command, path, startAt, release, phase, exitCode, releaseSkipped, uploadHash } = asRecord(row);
      const parsed = parsePythonCommand(command, source === 'local' ? 'local' : 'remote');
      if (typeof id !== 'string' || !SCRIPT_ID.test(id) || typeof runtimeId !== 'string' || !isValidEndpoint(runtimeId)
        || (source !== 'local' && source !== 'remote') || typeof command !== 'string' || !parsed
        || typeof path !== 'string' || !validScriptPath(source, parsed.path, path)
        || !isScriptStartTime(startAt) || (phase === 'scheduled' && startAt === null)
        || (phase !== 'scheduled' && phase !== 'running' && phase !== 'done' && phase !== 'failed'
          && phase !== 'expired' && phase !== 'unknown')) continue;
      // A restarted worker cannot recover a previous kernel reply. Never replay it.
      scriptTasks.add({
        id, runtimeId, source, command, path, startAt, release: release === true,
        phase: phase === 'running' ? 'unknown' : phase,
        ...(typeof exitCode === 'number' ? { exitCode } : {}),
        ...(releaseSkipped === true ? { releaseSkipped: true } : {}),
        ...(source === 'local' && typeof uploadHash === 'string' && /^[a-f0-9]{64}$/.test(uploadHash) ? { uploadHash } : {}),
      });
    }
  }

  function validScriptPath(source: 'local' | 'remote', requested: string, path: string): boolean {
    if (source === 'remote') return path === requested;
    const match = /^content\/orca-[a-f0-9]{16}-([^/]+\.py)$/i.exec(path);
    return !!match && sanitizeColabFilePath(path) === path && basename(requested) === match[1];
  }

  // Use the same local workspace for explicit relative paths and the terminal.
  async function localWorkspaces(orca: OrcaWorkerApi) {
    if (!orca.host?.has('workspace.list')) return [];
    const { workspaces } = await orca.host.call('workspace.list');
    const local = workspaces.filter(w => w.hostId === 'local');
    if (orca.host.has('workspace.readContext')) {
      const ctx = await orca.host.call('workspace.readContext').catch(() => null);
      const index = local.findIndex(w => w.id === ctx?.workspaceId);
      if (index > 0) local.unshift(...local.splice(index, 1));
    }
    return local;
  }

  function localPath(value: string, base?: string): string | null {
    // Never interpret a network share, device path or drive-relative name as a local file.
    if (/[\x00-\x1f\x7f"]|^[\\/]{2}|^[a-z]:(?![\\/])/i.test(value)) return null;
    if (!isAbsolute(value) && (!base || !isAbsolute(base))) return null;
    const full = resolve(base ?? '', value);
    if (/^[\\/]{2}/.test(full) || (sep === '\\' && full.slice(2).includes(':'))) return null;
    return full;
  }

  let pickingScript = false;

  type ScriptPickResult =
    | { status: 'selected'; command: string }
    | { status: 'cancelled' | 'invalid' | 'too_large' };

  async function pickLocalScript(
    orca: OrcaWorkerApi, title: string, previousPath: string, commandParts: { prefix: string; suffix: string },
  ): Promise<ScriptPickResult> {
    const existing = previousPath && localPath(previousPath);
    const directory = existing ? dirname(existing) : (await localWorkspaces(orca).catch(() => []))[0]?.path;
    const select = deps.pickLocalScript ?? openPythonDialog;
    const selected = await select(title, directory ? localPath(directory) ?? undefined : undefined);
    if (!selected) return { status: 'cancelled' };
    // Only accept the actual absolute path returned by the native chooser. Never
    // concatenate a basename with a workspace path or store a browser fakepath.
    const path = localPath(selected);
    if (!path) return { status: 'invalid' };
    const command = commandParts.prefix + '"' + path + '"' + commandParts.suffix;
    if (parsePythonCommand(command, 'local')?.path !== path) return { status: 'invalid' };
    const info = await lstat(path).catch(() => null);
    if (!info?.isFile() || !info.size) return { status: 'invalid' };
    if (info.size > FILE_BINARY_MAX_BYTES) return { status: 'too_large' };
    const readable = await access(path, constants.R_OK).then(() => true, () => false);
    if (!readable) return { status: 'invalid' };
    return { status: 'selected', command };
  }

  // The user can leave a native dialog open longer than a panel request's timeout.
  // Acknowledge at once, then send the result only to the panel that opened it.
  function requestLocalScript(orca: OrcaWorkerApi, input: unknown, panel: string) {
    const { requestId, command, lang } = asRecord(input);
    if (typeof requestId !== 'string' || !SCRIPT_ID.test(requestId)) return { ok: false };
    if (pickingScript) return { ok: false, code: 'busy' };
    const parsed = localScriptPickerCommand(typeof command === 'string' ? command : '');
    if (!parsed) return { ok: false, code: 'invalid_command' };
    const { path, ...commandParts } = parsed;
    pickingScript = true;
    const gen = authGeneration;
    void pickLocalScript(orca, translateFor(lang)('pick-title'), path, commandParts)
      .catch(() => ({ status: 'unavailable', commandParts }))
      .then(result => {
        pickingScript = false;
        if (disposed) return;
        // Unlock the original row without disclosing the old account's selection.
        const selection = gen === authGeneration ? result : { status: 'cancelled' };
        orca.panels.post('colab.scripts.picked', { requestId, ...selection }, { panel });
      }).catch(() => orca.log('Colab: the script picker panel closed'));
    return { ok: true };
  }

  // Older drafts may have only a filename. Never pick a workspace file by name alone.
  async function readLocalScript(orca: OrcaWorkerApi, file: string): Promise<string | null> {
    if (file === basename(file)) return null;
    const base = isAbsolute(file) ? undefined : (await localWorkspaces(orca))[0]?.path;
    const path = localPath(file, base);
    if (!path || !/\.py$/i.test(path)) return null;
    const info = await lstat(path);
    if (!info.isFile() || !info.size || info.size > FILE_BINARY_MAX_BYTES) return null;
    const bytes = await readFile(path);
    return bytes.length && bytes.length <= FILE_BINARY_MAX_BYTES ? bytes.toString('base64') : null;
  }

  const uploadHash = (data: string) => createHash('sha256').update(data, 'base64').digest('hex');

  function cleanUpload(orca: OrcaWorkerApi, copy: Pick<ScriptTask, 'path' | 'runtimeId' | 'uploadHash'>, gen: number) {
    const { runtimeId: id, path, uploadHash: expected } = copy;
    if (!expected || gen !== authGeneration || disposed || releasingScheduledIds.has(id)) return;
    const signal = sessionSignal();
    const inUse = () => [...scriptTasks].some(item => item.runtimeId === id && item.path === path
      && (item.phase === 'scheduled' || item.phase === 'running' || item.phase === 'unknown'));
    // A user can replace or edit the snapshot from another client. A filename
    // alone never grants permission to delete it, even after a worker reload.
    void withLocks([fileKey(id, path)], async () => {
      if (signal.aborted || inUse()) return;
      await runFileRequest(orca, id, async proxy => {
        const target = { fetchFn: cancellableFetch(fetchFn, signal), proxyUrl: proxy.url, proxyToken: proxy.token, path };
        const file = await readColabFile({ ...target, mode: 'base64', signal, timeoutMs: 15_000 });
        if (!file.ok) return file;
        if (file.format !== 'base64' || uploadHash(file.content) !== expected || inUse()) return { ok: true, path };
        return deleteColabFile(target);
      }, signal);
    }).catch(() => orca.log('Colab: temporary script cleanup unavailable'));
  }

  async function scheduleScript(orca: OrcaWorkerApi, input: unknown, signal: AbortSignal) {
    const gen = authGeneration;
    await ensureSchedulesLoaded(orca);
    const cancelled = { ok: false, code: 'cancelled', error: t('job-cancelled') };
    if (signal.aborted || disposed || gen !== authGeneration) return cancelled;
    const { id, runtimeId, source, command, startAt, release, fileName, content } = asRecord(input);
    if (!isScriptStartTime(startAt)) {
      return { ok: false, error: t('err-schedule-invalid') };
    }
    if (startAt !== null && startAt <= nowFn()) return { ok: false, code: 'past_time' };
    const parsed = parsePythonCommand(command, source === 'local' ? 'local' : 'remote');
    const needsLocalScript = { ok: false, code: 'needs_local_script' };
    if (typeof id !== 'string' || !SCRIPT_ID.test(id) || (source !== 'local' && source !== 'remote')) {
      return { ok: false, error: t('job-invalid') };
    }
    if (typeof runtimeId !== 'string' || !isValidEndpoint(runtimeId)) {
      return { ok: false, error: t('script-select') };
    }
    if (typeof command !== 'string' || !parsed) {
      if (source === 'local') return needsLocalScript;
      return { ok: false, error: t('job-path') };
    }
    const previous = latestScript(id);
    if (previous?.phase === 'scheduled' || preparingScripts.has(id)
      || releasingScheduledIds.has(runtimeId)) return { ok: false, error: t('job-busy') };
    if (!orca.host?.has('terminal.create') || !orca.host.has('workspace.list')) {
      return { ok: false, error: t('terminal-unsupported') };
    }
    const pending: { runtimeId: string; task?: ScriptTask } = { runtimeId };
    preparingScripts.set(id, pending);
    let copy: Pick<ScriptTask, 'path' | 'runtimeId' | 'uploadHash'> | undefined;
    try {
      let path = parsed.path;
      if (source === 'local') {
        const name = basename(parsed.path);
        path = 'content/orca-' + randomBytes(8).toString('hex') + '-' + name;
        if (!validScriptPath(source, parsed.path, path)) return needsLocalScript;
        let data: string | null;
        if (fileName === undefined && content === undefined) {
          data = await readLocalScript(orca, parsed.path).catch(() => null);
        } else {
          if (fileName !== name || parsed.path !== name || typeof content !== 'string') return needsLocalScript;
          data = content;
        }
        if (!data) return needsLocalScript;
        if (signal.aborted) return cancelled;
        if (startAt !== null && startAt <= nowFn()) return { ok: false, code: 'past_time' };
        const upload = cancellableFetch(async (url, init) => {
          const res = await fetchFn(url, init);
          if (res.ok && init?.method === 'PUT') copy = { runtimeId, path, uploadHash: uploadHash(data) };
          return res;
        }, signal);
        const uploaded = await withLocks([fileKey(runtimeId, path)], () =>
          runFileRequest(orca, runtimeId, proxy => writeColabFile({
            fetchFn: upload, proxyUrl: proxy.url, proxyToken: proxy.token, path, format: 'base64', content: data, createOnly: true,
          }), signal));
        if (signal.aborted) return cancelled;
        if (!uploaded.ok) return uploaded;
      } else {
        const listing = await runFileRequest(orca, runtimeId, proxy => listColabFiles({
          fetchFn: cancellableFetch(fetchFn, signal), proxyUrl: proxy.url, proxyToken: proxy.token,
          path: path.split('/').slice(0, -1).join('/'),
        }), signal);
        if (signal.aborted) return cancelled;
        if (!listing.ok) return listing;
        if (!listing.items.some(item => item.type === 'file' && item.path === path)) {
          return { ok: false, error: t('job-missing') };
        }
      }
      if (disposed || gen !== authGeneration || releasingScheduledIds.has(runtimeId) || !proxyCache.has(runtimeId)) {
        return { ok: false, error: t('job-reselect') };
      }
      if (startAt !== null && startAt <= nowFn()) return { ok: false, code: 'past_time' };
      const task: ScriptTask = {
        id, runtimeId, source, command, path, startAt, release: release === true,
        ...(copy ? { uploadHash: copy.uploadHash } : {}),
        phase: startAt === null ? 'running' : 'scheduled',
      };
      pending.task = task;
      if (previous && previous.phase !== 'running' && previous.phase !== 'unknown') scriptTasks.delete(previous);
      scriptTasks.add(task);
      if (startAt === null) {
        // Persist as running before opening the terminal so a restart cannot replay it.
        copy = undefined;
        await launchScript(orca, task, gen, signal);
        return { ok: true, scriptTasks: scriptSnapshot() };
      }
      try {
        await saveScripts(orca);
        if (signal.aborted) throw new Error('cancelled');
      } catch {
        if (scriptTasks.delete(task) && previous) scriptTasks.add(previous);
        if (signal.aborted) {
          await saveScripts(orca).catch(() => {});
          return cancelled;
        }
        return { ok: false, error: t('job-save') };
      }
      if (!scriptTasks.has(task)) return { ok: false, error: t('job-cleared') };
      copy = undefined;
      broadcastScheduleChanged(orca);
      return { ok: true, scriptTasks: scriptSnapshot() };
    } finally {
      if (copy) cleanUpload(orca, copy, gen);
      if (preparingScripts.get(id) === pending) preparingScripts.delete(id);
      armScheduleTimer(orca);
    }
  }

  async function cancelScript(orca: OrcaWorkerApi, input: unknown) {
    const gen = authGeneration;
    await ensureSchedulesLoaded(orca);
    if (disposed || gen !== authGeneration) return { ok: false, error: t('auth-changed') };
    const { id } = asRecord(input);
    if (typeof id !== 'string' || !SCRIPT_ID.test(id)) return { ok: false, error: t('job-invalid') };
    const task = latestScript(id);
    const matching = [...scriptTasks].filter(item => item.id === id);
    if (preparingScripts.has(id) || (task?.phase !== 'scheduled' && matching.some(item => item.phase === 'running'))) {
      return { ok: false, error: t('job-active') };
    }
    if (task) {
      const removed = task.phase === 'scheduled' ? [task] : matching;
      for (const item of removed) scriptTasks.delete(item);
      if (task.phase === 'scheduled') cleanUpload(orca, task, gen);
      armScheduleTimer(orca);
      broadcastScheduleChanged(orca);
      try { await saveScripts(orca); }
      catch { return saveFailure(true); }
    }
    return { ok: true, scriptTasks: scriptSnapshot() };
  }

  // Reserve all keys before awaiting. Renaming a file locks both paths, while
  // independent files and independent terminal launches still run in parallel.
  async function withLocks<T>(keys: string[], work: () => Promise<T>): Promise<T> {
    const result = Promise.all(keys.map(key => pendingOperations.get(key))).then(work);
    const done = result.then(() => {}, () => {});
    for (const key of keys) pendingOperations.set(key, done);
    try {
      return await result;
    } finally {
      for (const key of keys) if (pendingOperations.get(key) === done) pendingOperations.delete(key);
    }
  }

  async function launchScript(orca: OrcaWorkerApi, task: ScriptTask, gen: number, signal?: AbortSignal): Promise<void> {
    task.phase = 'running';
    broadcastScheduleChanged(orca);
    try {
      // Persist the transition before handing a launch ticket to another process.
      await saveScripts(orca);
      if (disposed || gen !== authGeneration || !scriptTasks.has(task) || task.phase !== 'running') return;
      signal?.throwIfAborted();
      const result = await withLocks(['terminal:' + task.id], () => openRuntimeTerminal(orca, { id: task.runtimeId }, task, signal));
      if (result.ok) return;
      task.error = result.error;
    } catch (err) {
      task.error = redactSensitiveText(err instanceof Error ? err.message : String(err));
    }
    finishScript(orca, task, -1);
  }

  function finishScript(orca: OrcaWorkerApi, task: ScriptTask, code: number | null): void {
    if (task.phase !== 'running' || !scriptTasks.has(task) || disposed) return;
    task.phase = code === null ? 'unknown' : code === 0 ? 'done' : 'failed';
    if (code !== null) task.exitCode = code;
    if (task.release && code !== null && code >= 0) {
      const id = task.runtimeId;
      if (releasingScheduledIds.has(id) || [...preparingScripts.values()].some(p => p.task !== task && p.runtimeId === id)
        || [...scriptTasks.values()].some(other => other.runtimeId === id
          && (other.phase === 'running' || other.phase === 'scheduled' || other.phase === 'unknown'))) {
        task.releaseSkipped = true;
      } else {
        releasingScheduledIds.add(id);
        void executeScheduledRelease(orca, id, authGeneration, true);
      }
    }
    if (code !== null) cleanUpload(orca, task, authGeneration);
    if (code !== null && latestScript(task.id) !== task) scriptTasks.delete(task);
    publishScriptState(orca);
  }

  // Share only kernel discovery/startup. Each script gets its own process,
  // output queue and WebSocket, without holding a runtime-wide execution lock.
  async function getScriptKernel(id: string, credentials: { proxyUrl: string; proxyToken: string }) {
    const starting = scriptKernelStarts.get(id);
    if (starting) return starting;
    const pending = ensureKernel({ fetchFn, ...credentials });
    scriptKernelStarts.set(id, pending);
    try {
      return await pending;
    } finally {
      if (scriptKernelStarts.get(id) === pending) scriptKernelStarts.delete(id);
    }
  }

  function detachScriptDisplay(display: ScriptDisplay) {
    if (scriptDisplays.get(display.id) === display) scriptDisplays.delete(display.id);
  }

  function attachScriptDisplay(orca: OrcaWorkerApi, display: ScriptDisplay, res: import('node:http').ServerResponse) {
    display.response = res;
    res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store' });
    res.flushHeaders();
    const heartbeat = setInterval(() => { if (!res.destroyed) res.write('\n'); }, 20_000);
    heartbeat.unref();
    res.once('close', () => {
      clearInterval(heartbeat);
      detachScriptDisplay(display);
    });
    // One single-use ticket covers all clicks that arrived while Node was starting.
    for (const [task, run] of display.runs) void streamScript(orca, task, display, run);
  }

  async function streamScript(orca: OrcaWorkerApi, task: ScriptTask, display: ScriptDisplay, run: number) {
    const res = display.response!;
    const write = (event: Record<string, unknown>) => {
      if (!res.destroyed && !res.writableEnded) res.write(JSON.stringify({ run, ...event }) + '\n');
    };
    write({ started: true });
    const gen = authGeneration;
    const controller = new AbortController();
    scriptConnections.set(task, controller);
    const active = () => !disposed && gen === authGeneration && !controller.signal.aborted
      && scriptTasks.has(task) && task.phase === 'running' && !releasingScheduledIds.has(task.runtimeId);
    // Closing a local display does not end the remote process or its result check.
    let code: number | null = -1;
    try {
      const parsed = parsePythonCommand(task.command, task.source);
      const proxy = proxyCache.get(task.runtimeId);
      if (!active() || !parsed || !proxy) return;
      const credentials = { proxyUrl: proxy.url, proxyToken: proxy.token };
      const kernel = await getScriptKernel(task.runtimeId, credentials);
      if (!kernel.ok || !active() || res.destroyed) return;
      // A delivery failure may occur after execution began. Never retry this request.
      code = null;
      const result = await executeKernelCode({
        ...credentials,
        WebSocketImpl: deps.WebSocketImpl,
        kernelId: kernel.kernelId,
        ...pythonKernelProgram(task.path, parsed),
        signal: controller.signal,
        onStream(name, text) {
          write({ name, text });
        },
      });
      if (result.ok && active()) code = result.exitCode ?? null;
    } catch {
      orca.log('Colab: script execution could not be confirmed');
    } finally {
      scriptConnections.delete(task);
      display.runs.delete(task);
      if (gen === authGeneration) finishScript(orca, task, code);
      write({ exitCode: code });
      if (display.runs.size === 0) {
        detachScriptDisplay(display);
        if (!res.destroyed) res.end();
      }
    }
  }

  async function ensureSchedulesLoaded(orca: OrcaWorkerApi | null | undefined): Promise<void> {
    if (schedulesLoaded || !orca) return;
    const [rawReleases, rawAutoApply, rawScripts] = await Promise.all([
      orca.storage.get(STORAGE_SCHEDULED_RELEASES_KEY),
      orca.storage.get(STORAGE_SCHEDULED_AUTO_APPLY_KEY),
      orca.storage.get(STORAGE_SCRIPTS_KEY),
    ]);
    if (schedulesLoaded) return;
    restoreScripts(rawScripts);
    scheduledReleasesCache = sanitizeScheduledReleases(rawReleases);
    autoApply = restoreAutoApply(rawAutoApply);
    schedulesLoaded = true;
    if (rawAutoApply != null) await saveAutoApplyState(orca).catch(() => {});
  }

  function abortAutoApply(): void {
    const task = autoApply;
    autoApply = null;
    task?.controller.abort();
  }

  async function clearAllSchedules(orca: OrcaWorkerApi): Promise<void> {
    clearScheduleTimer();
    abortAutoApply();
    schedulesLoaded = true;
    scheduledReleasesCache = {};
    lastScheduleNotice = null;
    releasingScheduledIds.clear();
    scriptTasks.clear();
    preparingScripts.clear();
    await Promise.allSettled([saveScripts(orca), saveScheduledReleases(orca), saveAutoApplyState(orca)]);
  }

  async function changeRelease(orca: OrcaWorkerApi, id: string, at?: number, expected?: number) {
    const gen = authGeneration;
    const seen = firstSeenAtMap.get(id);
    const stale = () => disposed || gen !== authGeneration
      || (at !== undefined && seen !== undefined && firstSeenAtMap.get(id) !== seen);
    await ensureSchedulesLoaded(orca);
    let changed = false;
    await saveScheduledReleases(orca, async write => {
      if (stale() || (expected !== undefined && scheduledReleasesCache[id] !== expected)) return;
      // Disarm immediately. A new release is armed only after a successful write.
      if (at === undefined) delete scheduledReleasesCache[id];
      await write(at === undefined ? releaseSnapshot() : { ...scheduledReleasesCache, [id]: at });
      // The runtime could disappear while storage is busy.
      if (stale()) {
        if (gen === authGeneration && !disposed) await write(releaseSnapshot());
        return;
      }
      if (at !== undefined) scheduledReleasesCache[id] = at;
      changed = true;
    });
    armScheduleTimer(orca);
    return changed;
  }

  function scheduleState(enabled = true) {
    return {
      scheduledReleases: enabled ? { ...scheduledReleasesCache } : {},
      autoApply: autoApplySnapshot(enabled ? autoApply : null),
    };
  }

  function taskState(enabled = true) {
    return { ...scheduleState(enabled), scriptTasks: enabled ? scriptSnapshot() : [] };
  }

  function saveFailure(stopped = false) {
    const error = t(stopped ? 'job-stop-unsaved' : 'job-not-saved');
    return { ok: false, code: 'storage_failed', error, ...scheduleState() };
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
      ...(typeof fields?.released === 'boolean' ? { released: fields.released } : {}),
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
    const payload: Record<string, unknown> = taskState();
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
          tooltip: t('status-active', count),
          visible: true,
        }
      : { id: STATUS_BAR_ITEM_ID, text: '', visible: false };
    void orca.host.call('statusBar.update', payload).catch(() => {});
  }

  function revokeTerminalSessionsForRuntime(id: string): void {
    if (autoApply?.confirmed?.endpoint === id) autoApply.confirmed = null;
    scriptKernelStarts.delete(id);
    let changed = false;
    for (const task of scriptTasks.values()) {
      if (task.runtimeId !== id || (task.phase !== 'scheduled' && task.phase !== 'running')) continue;
      task.phase = task.phase === 'running' ? 'unknown' : 'failed';
      task.error = t('runtime-gone');
      scriptConnections.get(task)?.abort();
      changed = true;
    }
    if (changed && activeOrca) publishScriptState(activeOrca);
    const linkKey = 'colab.terminal.runtime.' + activeSessionId + '.' + id;
    terminalLinks.delete(linkKey);
    if (activeOrca) void activeOrca.storage.delete(linkKey).catch(() => {});
    mounts.get(id)?.abort();
    mounts.delete(id);
    for (const [ticket, info] of Array.from(terminalTickets.entries())) {
      if (info.display) {
        for (const task of info.display.runs.keys()) {
          if (task.runtimeId === id) info.display.runs.delete(task);
        }
        if (info.display.runs.size) continue;
        detachScriptDisplay(info.display);
      } else if (info.runtimeId !== id) continue;
      terminalTickets.delete(ticket);
    }
    for (const [secret, sess] of Array.from(terminalSessions.entries())) {
      if (sess.runtimeId === id) terminalSessions.delete(secret);
    }
  }

  function closeTerminalBridgeServer(): void {
    for (const controller of scriptConnections.values()) controller.abort();
    scriptConnections.clear();
    scriptKernelStarts.clear();
    scriptDisplays.clear();
    pendingOperations.clear();
    terminalTickets.clear();
    terminalSessions.clear();
    terminalLinks.clear();
    openingRuntimeTerminals.clear();
    for (const mount of mounts.values()) mount.abort();
    mounts.clear();
    void terminalBridge?.then(({ server }) => server.close()).catch(() => {});
    terminalBridge = null;
  }

  function ensureTerminalBridgeServer(orca: OrcaWorkerApi) {
    if (terminalBridge) return terminalBridge;
    const start = async () => {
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
              if (v.ticketExpiresAt <= now) expireTerminalTicket(orca, k, v);
            }
            const info = ticket ? terminalTickets.get(ticket) : undefined;
            if (!info) {
              sendJson(res, 404, { ok: false, error: 'Ticket invalid or expired' });
              return;
            }
            terminalTickets.delete(ticket);
            if (info.display) {
              attachScriptDisplay(orca, info.display, res);
              return;
            }
            sendJson(res, 200, {
              exitMarker: terminalSessions.get(info.refreshSecret)?.exitMarker,
              wsUrl: info.wsUrl,
              proxyToken: info.proxyToken,
              expiresAt: info.expiresAt,
              refreshSecret: info.refreshSecret,
              clientAgent: COLAB_TERMINAL_CLIENT_AGENT,
              label: info.label,
            });
            return;
          }
          if (reqPath === '/refresh' || reqPath === '/terminal-ended') {
            const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
            const secret = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
            const session = secret ? terminalSessions.get(secret) : undefined;
            if (!session || !await loadTokens(orca) || !terminalSessions.has(secret)) {
              sendJson(res, 401, { ok: false, error: 'Unauthorized' });
              return;
            }
            if (reqPath === '/terminal-ended') {
              await detachRuntimeClient(orca, secret);
              sendJson(res, 200, { ok: true });
              return;
            }
            const body = await readLoopbackJsonBody(req);
            const force = body.force === true;
            const id = session.runtimeId;
            let proxy = proxyCache.get(id);
            if (force || !proxy || proxy.refreshAt <= nowFn()) {
              const auth = await ensureValidTokens(orca);
              if (!auth.tokens || !terminalSessions.has(secret)) {
                sendJson(res, 401, { ok: false, error: auth.error ?? t('login-required') });
                return;
              }
              const refreshed = await refreshProxyCache(id, auth.tokens.accessToken);
              proxy = proxyCache.get(id);
              if (!refreshed.ok) {
                sendJson(res, 502, { ok: false, error: refreshed.error ?? 'Failed to refresh proxy token' });
                return;
              }
            }
            if (proxy && !terminalSessions.has(secret)) {
              sendJson(res, 401, { ok: false, error: 'Unauthorized' });
              return;
            }
            const wsUrl = proxy ? buildTerminalWsUrl(proxy.url) : null;
            if (!proxy || !wsUrl) {
              if (!proxy) revokeTerminalSessionsForRuntime(id);
              sendJson(res, 404, { ok: false, gone: true, error: t('proxy-unavailable') });
              return;
            }
            if (proxy.expiresAt <= nowFn()) {
              sendJson(res, 502, { ok: false, error: t('proxy-expired') });
              return;
            }
            sendJson(res, 200, {
              ok: true,
              wsUrl,
              proxyToken: proxy.token,
              expiresAt: proxy.expiresAt,
              refreshAt: proxy.refreshAt,
              clientAgent: COLAB_TERMINAL_CLIENT_AGENT,
            });
            return;
          }
          sendJson(res, 404, { ok: false, error: 'Not found' });
        } catch (err) {
          if (res.headersSent) return res.end();
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
        }
      });

      const port = await listenLoopback(srv);
      srv.once('error', () => {
        if (terminalBridge === opening) closeTerminalBridgeServer();
      });
      return { server: srv.unref(), port };
    };
    const opening = start();
    terminalBridge = opening;
    void opening.catch(() => { if (terminalBridge === opening) terminalBridge = null; });
    return opening;
  }

  async function refreshRuntimeProxyProactively(orca: OrcaWorkerApi, id: string, gen: number): Promise<void> {
    const cached = proxyCache.get(id);
    if (!cached || disposed || gen !== authGeneration) return;
    refreshingProxyIds.add(id);
    try {
      const auth = await ensureValidTokens(orca);
      if (disposed || gen !== authGeneration || proxyCache.get(id) !== cached || cached.refreshAt > nowFn()) return;
      if (!auth.tokens) {
        deferProxyRefresh(cached);
        emitLog(orca, 'warn', 'proxy.refresh.skipped', { id, reason: 'not_signed_in' });
        return;
      }
      const refreshed = await refreshProxyCache(id, auth.tokens.accessToken);
      if (disposed || gen !== authGeneration) return;
      if (refreshed.ok) {
        if (!proxyCache.has(id)) {
          revokeTerminalSessionsForRuntime(id);
        } else {
          emitLog(orca, 'info', 'proxy.refresh.ok', { id });
        }
      } else if (proxyCache.has(id)) {
        emitLog(orca, 'warn', 'proxy.refresh.failed', {
          id,
          retryInMs: PROXY_REFRESH_RETRY_MS,
          error: refreshed.error ?? 'Failed to refresh proxy token',
        });
      }
    } catch (err) {
      if (!disposed && gen === authGeneration && proxyCache.get(id) === cached) {
        deferProxyRefresh(cached);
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

  function expireTerminalTicket(orca: OrcaWorkerApi, key: string, ticket: TerminalTicket): void {
    terminalTickets.delete(key);
    if (!ticket.display) void detachRuntimeClient(orca, ticket.refreshSecret);
    if (ticket.display) {
      detachScriptDisplay(ticket.display);
      for (const task of ticket.display.runs.keys()) finishScript(orca, task, -1);
    }
  }

  function armScheduleTimer(orca: OrcaWorkerApi): void {
    clearScheduleTimer();
    if (disposed || activeOrca !== orca) return;
    let earliest = retrySavesAt;
    for (const task of scriptTasks.values()) {
      if (task.phase === 'scheduled' && task.startAt !== null && !preparingScripts.has(task.id) && (earliest === null || task.startAt < earliest)) {
        earliest = task.startAt;
      }
    }
    for (const ticket of terminalTickets.values()) {
      if (earliest === null || ticket.ticketExpiresAt < earliest) earliest = ticket.ticketExpiresAt;
    }
    for (const [id, ts] of Object.entries(scheduledReleasesCache)) {
      if (releasingScheduledIds.has(id)) continue;
      if (earliest === null || ts < earliest) earliest = ts;
    }
    if (autoApply && autoApply !== schedulingApply) {
      const due = applyDueAt(autoApply.job);
      if (Number.isFinite(due) && (earliest === null || due < earliest)) earliest = due;
    }
    for (const [id, proxy] of proxyCache.entries()) {
      if (refreshingProxyIds.has(id)) continue;
      if (earliest === null || proxy.refreshAt < earliest) earliest = proxy.refreshAt;
    }
    if (earliest === null) return;
    const delay = Math.max(0, Math.min(earliest - nowFn(), SCHEDULE_MAX_TIMEOUT_MS));
    scheduleTimer = setTimeoutFn(() => {
      scheduleTimer = null;
      runScheduleTick(orca);
    }, delay);
  }

  function clearRuntimeState(id: string) {
    proxyCache.delete(id);
    firstSeenAtMap.delete(id);
    runtimeMetaCache.delete(id);
    lastResources.delete(id);
    revokeTerminalSessionsForRuntime(id);
  }

  async function forgetRuntime(orca: OrcaWorkerApi, id: string) {
    runtimeRevision = ++runtimeRequest;
    clearRuntimeState(id);
    if (lastRuntimes) setLastRuntimes(lastRuntimes.filter(rt => rt.id !== id));
    if (scheduledReleasesCache[id]) await changeRelease(orca, id).catch(() => {});
  }

  // Manual release, timer expiry and a script's confirmed exit share one cleanup path.
  async function releaseRuntime(orca: OrcaWorkerApi, id: string, gen: number, scheduled: boolean) {
    const event = scheduled ? 'runtimes.scheduledRelease' : 'runtimes.release';
    const check = () => {
      if (disposed || gen !== authGeneration) throw new Error(t('auth-changed'));
    };
    const auth = await ensureValidTokens(orca);
    check();
    if (!auth.tokens) {
      const error = auth.error ?? t('login-required');
      emitLog(orca, 'warn', event + '.rejected', { id, reason: 'not_signed_in', error });
      return { ok: false, error } as const;
    }
    const accessToken = auth.tokens.accessToken;
    const res = await unassignRuntime({ fetchFn: cancellableFetch(fetchFn, sessionSignal()), accessToken, endpoint: id });
    check();
    if (!res.ok && res.status !== 404 && !res.notFound) {
      const error = res.error ?? 'Failed to release runtime';
      emitLog(orca, 'warn', event + '.failed', { id, outcome: 'error', status: res.status, error });
      return { ok: false, error } as const;
    }
    await forgetRuntime(orca, id);
    check();
    const { runtimeRes, account, hardwareProfiles, runtimeAliases } = await loadRuntimeView(orca, accessToken);
    check();
    if (!runtimeRes.ok) {
      const aliases = await loadRuntimeAliases(orca);
      if (Object.hasOwn(aliases, id)) {
        delete aliases[id];
        delete runtimeAliases[id];
        await saveRuntimeAliases(orca, aliases);
      }
      await persistRuntimeTracking(orca);
    }
    const outcome = res.ok ? 'ok' : 'not_found';
    emitLog(orca, res.ok ? 'info' : 'warn', event + '.' + outcome, {
      id, outcome, status: res.status, syncedRuntimeCount: runtimeRes.ok ? runtimeRes.runtimes.length : null,
    });
    return {
      ok: res.ok, ...(res.ok ? {} : { error: t('runtime-gone') + ' (HTTP 404)' }),
      ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}),
      account, hardwareProfiles, runtimeAliases, scheduledReleases: { ...scheduledReleasesCache },
    };
  }

  async function executeScheduledRelease(orca: OrcaWorkerApi, id: string, gen: number, afterScript = false) {
    let runtimeName = id;
    try {
      const due = scheduledReleasesCache[id];
      if (!afterScript && (!due || due > nowFn() || !await changeRelease(orca, id, undefined, due))) return;
      runtimeName = (await loadRuntimeAliases(orca))[id] || id;
      if (disposed || gen !== authGeneration) return;
      const result = await releaseRuntime(orca, id, gen, true);
      if (disposed || gen !== authGeneration) return;
      const kind = result.ok ? 'release-ok' : 'account' in result ? 'release-not-found' : 'release-failed';
      const notice = makeScheduleNotice(kind, { runtimeId: id, runtimeName, message: result.error ?? null });
      broadcastScheduleChanged(orca, { ...result, notice });
    } catch (err) {
      if (disposed || gen !== authGeneration) return;
      const message = err instanceof Error ? err.message : String(err);
      emitLog(orca, 'warn', 'runtimes.scheduledRelease.error', { id, error: message });
      broadcastScheduleChanged(orca, { notice: makeScheduleNotice('release-failed', { runtimeId: id, runtimeName, message }) });
    } finally {
      if (gen === authGeneration) releasingScheduledIds.delete(id);
      if (!disposed && activeOrca === orca) armScheduleTimer(orca);
    }
  }

  type AutoApplyResult = ProvisionResult | { ok: false; outcome: 'error'; error: string; fatal?: boolean };

  function finishAutoApplyAttempt(
    orca: OrcaWorkerApi, task: AutoApplyTask, result: AutoApplyResult
  ): void {
    const { job } = task;
    const { attempt, maxAttempts } = job;
    let notice: ScheduleNotice | undefined;
    const fatal = !result.ok && (AUTO_APPLY_STOP_OUTCOMES.has(result.outcome)
      || ('shouldPromptRecaptcha' in result && result.shouldPromptRecaptcha) || ('fatal' in result && result.fatal));
    if (!result.ok && !fatal && hasAttemptsLeft(job)) {
      job.phase = 'waiting';
      job.nextAttemptAt = Math.round(nowFn() + job.intervalSec * 1000);
      job.attemptDeadlineAt = null;
    } else {
      autoApply = null;
      if (result.ok) {
        notice = makeScheduleNotice('auto-apply-ok', { attempt, maxAttempts, runtimeId: result.runtime.id });
      } else {
        notice = makeScheduleNotice(fatal ? 'auto-apply-fatal' : 'auto-apply-exhausted', {
          attempt, maxAttempts, outcome: result.outcome, message: result.error,
          ...('released' in result ? { released: result.released } : {}),
        });
      }
    }
    void saveAutoApplyState(orca).catch(() => stopUnsavedApply(orca, task));
    broadcastScheduleChanged(orca, {
      ...('runtimes' in result && result.runtimes ? { runtimes: lastRuntimes ?? result.runtimes } : {}),
      ...('account' in result && result.account ? { account: result.account } : {}),
      ...('hardwareProfiles' in result ? { hardwareProfiles: result.hardwareProfiles, runtimeAliases: result.runtimeAliases } : {}),
      notice,
    });
    armScheduleTimer(orca);
  }

  async function executeAutoApplyAttempt(orca: OrcaWorkerApi, task: AutoApplyTask): Promise<void> {
    const { job } = task;
    const gen = authGeneration;
    const current = () => !disposed && gen === authGeneration && autoApply === task;
    let result: AutoApplyResult;
    try {
      if (!current()) return;
      const auth = await ensureValidTokens(orca);
      if (!current()) return;
      if (!auth.tokens) {
        result = { ok: false, outcome: 'error', fatal: true, error: auth.error ?? t('login-required') };
      } else {
        result = await provisionRuntime({
          orca, source: 'start', accessToken: auth.tokens.accessToken,
          requestedHw: job.targets[(job.attempt - 1) % job.targets.length],
          requestedHighRam: job.highRam, usedSettingsDefaultHighRam: false,
          accountInfo: lastAccountInfo, task,
        });
      }
    } catch (err) {
      // A refresh failure after allocation must never trigger a second allocation.
      result = { ok: false, outcome: 'error', fatal: task.confirmed !== undefined,
        error: err instanceof Error ? err.message : String(err) };
    }
    if (current()) finishAutoApplyAttempt(orca, task, result);
  }

  function stopUnsavedApply(orca: OrcaWorkerApi, task: AutoApplyTask) {
    if (autoApply !== task || disposed) return;
    abortAutoApply();
    armScheduleTimer(orca);
    const notice = makeScheduleNotice('auto-apply-fatal', { outcome: 'error', message: saveFailure(true).error });
    broadcastScheduleChanged(orca, { notice });
  }

  async function startDueAutoApply(orca: OrcaWorkerApi, task: AutoApplyTask, now: number): Promise<void> {
    const { job } = task;
    const due = applyDueAt(job);
    if (due > now) return;
    if (now - due > AUTO_APPLY_LATE_GRACE_MS) {
      emitLog(orca, 'warn', 'autoApply.expired', { missedMs: now - due });
      autoApply = null;
      await saveAutoApplyState(orca);
      if (!disposed && !autoApply) broadcastScheduleChanged(orca, { notice: makeScheduleNotice('auto-apply-expired') });
      return;
    }
    job.phase = 'requesting';
    job.attempt += 1;
    job.startAt = null;
    job.nextAttemptAt = null;
    job.attemptDeadlineAt = Math.round(now + ASSIGN_RUNTIME_TIMEOUT_MS);
    // Do not issue a POST unless its in-flight state survived the write.
    await saveAutoApplyState(orca);
    if (disposed || autoApply !== task) return;
    broadcastScheduleChanged(orca);
    void executeAutoApplyAttempt(orca, task);
  }

  function runScheduleTick(orca: OrcaWorkerApi): void {
    if (disposed || activeOrca !== orca) return;
    const now = nowFn();
    const gen = authGeneration;
    if (retrySavesAt !== null && retrySavesAt <= now) {
      retrySavesAt = null;
      for (const save of retrySaves) void save(orca).catch(() => {});
      retrySaves.clear();
    }

    for (const [id, releaseAt] of Object.entries(scheduledReleasesCache)) {
      if (releaseAt <= now && !releasingScheduledIds.has(id)) {
        releasingScheduledIds.add(id);
        void executeScheduledRelease(orca, id, gen);
      }
    }

    for (const [key, ticket] of terminalTickets) {
      if (ticket.ticketExpiresAt <= now) expireTerminalTicket(orca, key, ticket);
    }
    for (const task of scriptTasks.values()) {
      if (task.phase !== 'scheduled' || task.startAt === null || preparingScripts.has(task.id) || task.startAt > now) continue;
      if (now - task.startAt > AUTO_APPLY_LATE_GRACE_MS || releasingScheduledIds.has(task.runtimeId)) {
        task.phase = 'expired';
        cleanUpload(orca, task, gen);
        publishScriptState(orca);
      } else {
        void launchScript(orca, task, gen);
      }
    }

    const task = autoApply;
    if (task && task !== schedulingApply && applyDueAt(task.job) <= now) {
      void startDueAutoApply(orca, task, now).catch(() => stopUnsavedApply(orca, task));
    }

    for (const [id, proxy] of proxyCache.entries()) {
      if (!refreshingProxyIds.has(id) && proxy.refreshAt <= now) {
        void refreshRuntimeProxyProactively(orca, id, gen);
      }
    }

    armScheduleTimer(orca);
  }

  async function restoreSchedulesIfSignedIn(orca: OrcaWorkerApi): Promise<void> {
    await ensureSchedulesLoaded(orca);
    if (disposed || activeOrca !== orca) return;
    if (scriptTasks.size === 0 && Object.keys(scheduledReleasesCache).length === 0 && !autoApply) return;
    const [tokens, profile] = await Promise.all([
      loadTokens(orca),
      loadProfile(orca),
    ]);
    if (disposed || activeOrca !== orca) return;
    if (hasLogin(tokens) && profile?.email) armScheduleTimer(orca);
  }

  function hasLogin(tokens: TokenPayload | null) {
    return Boolean(tokens && (nowFn() < tokens.expiresAt || tokens.refreshToken));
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
        cacheProxy(assignment.endpoint, assignment.proxy, nowMs);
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

    // A runtime can lose its proxy one poll before it disappears from the list.
    for (const id of new Set([...firstSeenAtMap.keys(), ...proxyCache.keys()])) {
      if (!activeIds.has(id)) clearRuntimeState(id);
    }
    if (activeOrca && !disposed) armScheduleTimer(activeOrca);

    return summaries;
  }

  async function loadSettings(orca: OrcaWorkerApi): Promise<StoredSettings> {
    const raw = await orca.storage.get(STORAGE_SETTINGS_KEY).catch(() => null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ...DEFAULT_SETTINGS, lang: language.code };
    }
    const obj = raw as Record<string, unknown>;
    return {
      authMode: obj.authMode === 'custom' ? 'custom' : 'builtin',
      customClientId: typeof obj.customClientId === 'string' ? obj.customClientId : '',
      mountDrive: typeof obj.mountDrive === 'boolean' ? obj.mountDrive : DEFAULT_SETTINGS.mountDrive,
      highRam: typeof obj.highRam === 'boolean' ? obj.highRam : DEFAULT_SETTINGS.highRam,
      ...(hardwareSelection(obj) ?? { hw: DEFAULT_SETTINGS.hw, targets: DEFAULT_SETTINGS.targets }),
      lang: language.code,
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

  async function rememberSession(orca: OrcaWorkerApi, session: Session | null) {
    // Session identity only. Credentials belong exclusively in orca.secrets.
    const marker = session?.sessionId ?? '';
    await orca.storage.set(STORAGE_SESSION_KEY, marker);
    activeSessionId = marker;
  }

  async function syncSession(orca: OrcaWorkerApi): Promise<Session | null> {
    if (activeSessionId === undefined) {
      const marker = await orca.storage.get(STORAGE_SESSION_KEY);
      if (typeof marker !== 'string') {
        // Only migrate an existing Orca secret. Never read the standalone CLI's vault.
        const legacy = parseSession(await orca.secrets.get(SECRET_TOKENS_KEY), t);
        const secret = legacy?.authMode === 'custom'
          ? await orca.secrets.get(SECRET_CUSTOM_SECRET_KEY) : undefined;
        const session = await sessions.migrate(legacy, secret ?? undefined, nowFn());
        if (!session && !legacy && await orca.storage.get(PREVIOUS_SESSION_KEY)) {
          // Keep the old account's settings dormant until the same user signs in.
          pendingOrcaLoginEmail = (await loadProfile(orca))?.email;
          activeSessionId = '';
          return null;
        }
        if (!legacy || session?.accessToken !== legacy.accessToken) {
          await clearLocalAuth(orca);
        }
        await rememberSession(orca, session);
        if (legacy) await orca.secrets.delete(SECRET_TOKENS_KEY);
        return session;
      }
      activeSessionId = marker;
    }
    const session = await sessions.read();
    if ((session?.sessionId ?? '') !== activeSessionId) {
      // Do not reuse settings or timers from a different Orca login.
      await clearLocalAuth(orca);
      await rememberSession(orca, session);
    }
    return session;
  }

  function loadTokens(orca: OrcaWorkerApi): Promise<Session | null> {
    readingSession ??= syncSession(orca).finally(() => { readingSession = undefined; });
    return readingSession;
  }

  async function clearLocalAuth(orca: OrcaWorkerApi): Promise<void> {
    authGeneration += 1;
    sessionAbort.abort();
    sessionAbort = new AbortController();
    abortAutoApply();
    pendingOrcaLoginEmail = undefined;
    lastAccountInfo = null;
    refreshPromise = null;
    clearRuntimeCaches();
    closeTerminalBridgeServer();
    refreshingProxyIds.clear();
    updateStatusBar(orca, 0);
    runtimeAliasesCache = null;
    lastSavedTrackingJson = '';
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

  async function ensureValidTokens(orca: OrcaWorkerApi): Promise<{ tokens: TokenPayload | null; error?: string }> {
    const tokens = await loadTokens(orca);
    if (!tokens) return { tokens: null };
    if (!refreshPromise) {
      const gen = authGeneration;
      const pending = sessions.valid(tokens, fetchFn, nowFn).then(fresh => ({
        tokens: gen === authGeneration ? fresh : null,
      })).catch(async (error: Error & { invalidGrant?: boolean }) => {
        if (gen !== authGeneration) return { tokens: null };
        if (error.invalidGrant) await loadTokens(orca);
        return { tokens: null, error: error.message };
      }).finally(() => {
        if (refreshPromise === pending) refreshPromise = null;
      });
      refreshPromise = pending;
    }
    return refreshPromise;
  }

  async function loadAccountInfoSafe(accessToken: string, signal?: AbortSignal): Promise<ColabAccountInfo> {
    const gen = authGeneration, request = ++accountRequest;
    const info = await fetchColabAccountInfo({ fetchFn: cancellableFetch(fetchFn, signal), accessToken })
      .catch((err): ColabAccountInfo => ({
        cuBalance: null, eligibleModels: null, consumptionRateHourly: null, assignmentsCount: null,
        error: err instanceof Error ? err.message : String(err),
      }));
    signal?.throwIfAborted();
    if (request < accountRevision && gen === authGeneration && lastAccountInfo) return lastAccountInfo;
    const fallback = info.error && gen === authGeneration ? lastAccountInfo : null;
    const account = {
      cuBalance: info.cuBalance ?? fallback?.cuBalance ?? null,
      eligibleModels: info.eligibleModels ?? fallback?.eligibleModels ?? null,
      consumptionRateHourly: info.consumptionRateHourly ?? fallback?.consumptionRateHourly ?? null,
      assignmentsCount: info.assignmentsCount ?? fallback?.assignmentsCount ?? null,
      ...(info.error ? { error: info.error } : {}),
    };
    if (!info.error && gen === authGeneration && !disposed) {
      accountRevision = request;
      lastAccountInfo = account;
    }
    return account;
  }

  async function loadRuntimesSafe(
    accessToken: string,
    orca: OrcaWorkerApi,
    task?: AutoApplyTask
  ): Promise<{ ok: boolean; runtimes: RuntimeSummary[]; error: string | null }> {
    const gen = authGeneration, request = ++runtimeRequest;
    const signal = task?.controller.signal;
    const res = await listAssignments({ fetchFn: cancellableFetch(fetchFn, signal), accessToken, nowFn });
    signal?.throwIfAborted();
    if (disposed || gen !== authGeneration) return { ok: false, runtimes: [], error: null };
    const latest = () => ({ ok: true, runtimes: lastRuntimes ?? [], error: null });
    if (request < runtimeRevision) return latest();
    if (!res.ok) {
      const error = res.error ?? 'Failed to list runtimes';
      emitLog(orca, 'warn', 'runtimes.list.failed', {
        ...(res.status !== undefined ? { status: res.status } : {}),
        error,
      });
      return { ok: false, runtimes: [], error };
    }
    // Finish all reads before applying one snapshot. No old response may prune newer state.
    const [aliases] = await Promise.all([loadRuntimeAliases(orca), ensureRuntimeTrackingLoaded(orca), ensureSchedulesLoaded(orca)]);
    signal?.throwIfAborted();
    if (disposed || gen !== authGeneration) return { ok: false, runtimes: [], error: null };
    if (request < runtimeRevision) return latest();
    runtimeRevision = request;
    const confirmed = task?.confirmed;
    if (confirmed && !res.assignments.some(item => item.endpoint === confirmed.endpoint)) {
      res.assignments.push(confirmed);
    }
    const summaries = syncAssignmentsIntoCaches(res.assignments, nowFn());
    setLastRuntimes(summaries);
    const active = new Set(summaries.map(item => item.id));
    const writes = [persistRuntimeTracking(orca)];
    const oldAliases = Object.keys(aliases).filter(id => !active.has(id));
    const oldTimers = Object.keys(scheduledReleasesCache).filter(id => !active.has(id) && !releasingScheduledIds.has(id));
    if (oldAliases.length) {
      for (const id of oldAliases) delete aliases[id];
      writes.push(saveRuntimeAliases(orca, aliases));
    }
    if (oldTimers.length) {
      for (const id of oldTimers) delete scheduledReleasesCache[id];
      writes.push(saveScheduledReleases(orca).catch(() => {}));
      armScheduleTimer(orca);
    }
    await Promise.all(writes);
    return latest();
  }

  async function loadRuntimeView(orca: OrcaWorkerApi, accessToken: string, task?: AutoApplyTask) {
    const gen = authGeneration;
    const [runtimeRes, account] = await Promise.all([
      loadRuntimesSafe(accessToken, orca, task),
      loadAccountInfoSafe(accessToken, task?.controller.signal),
    ]);
    task?.controller.signal.throwIfAborted();
    const hardwareProfiles = runtimeRes.ok && runtimeRes.runtimes === lastRuntimes
      ? await recordBurnRateObservation(orca, gen, runtimeRes.runtimes, account)
      : cloneHardwareProfiles(await loadHardwareProfiles(orca));
    const runtimeAliases = { ...await loadRuntimeAliases(orca) };
    if (runtimeRes.ok && lastRuntimes) runtimeRes.runtimes = lastRuntimes;
    return { runtimeRes, account, hardwareProfiles, runtimeAliases };
  }

  function cacheProxy(id: string, proxy: RuntimeProxyCredentials, now = nowFn()) {
    // Fix this deadline at receipt. Polling must not keep moving it forward.
    const ttl = proxy.expiresAt - now;
    const refreshAt = now + Math.max(10_000, ttl / 2, ttl - PROXY_REFRESH_WINDOW_MS);
    proxyCache.set(id, { ...proxy, refreshAt });
  }

  function deferProxyRefresh(proxy: CachedProxy) {
    proxy.retrying = true;
    proxy.refreshAt = nowFn() + PROXY_REFRESH_RETRY_MS;
    if (activeOrca && !disposed) armScheduleTimer(activeOrca);
  }

  async function refreshProxyCache(id: string, accessToken: string): Promise<{ ok: boolean; error?: string }> {
    const cached = proxyCache.get(id);
    if (cached?.retrying && cached.refreshAt > nowFn()) {
      return { ok: false, error: t('proxy-refresh') };
    }
    if (!proxyRefreshPromise) {
      const orca = activeOrca;
      if (!orca || disposed) return { ok: false, error: 'Worker unavailable' };
      const pending = loadRuntimesSafe(accessToken, orca)
        .then(({ ok, error }) => ({ ok, ...(error ? { error } : {}) }))
        .finally(() => { if (proxyRefreshPromise === pending) proxyRefreshPromise = null; });
      proxyRefreshPromise = pending;
    }
    const result = await proxyRefreshPromise;
    if (!result.ok && cached && proxyCache.get(id) === cached) deferProxyRefresh(cached);
    return result;
  }

  async function ensureProxyCredentials(
    id: string,
    accessToken: string
  ): Promise<{ proxy: RuntimeProxyCredentials } | { error: string }> {
    let proxy = proxyCache.get(id);
    if (!proxy || proxy.refreshAt <= nowFn()) {
      const refreshed = await refreshProxyCache(id, accessToken);
      proxy = proxyCache.get(id);
      if (!proxy) {
        return { error: refreshed.ok ? t('runtime-gone') : (refreshed.error ?? t('runtime-gone')) };
      }
    }
    return proxy.expiresAt > nowFn() ? { proxy } : { error: t('proxy-expired') };
  }

  async function loadPanelAuth(orca: OrcaWorkerApi, fast: boolean) {
    const { tokens, error } = fast ? { tokens: await loadTokens(orca), error: null } : await ensureValidTokens(orca);
    const signal = sessionSignal();
    const empty = { profile: null, accessToken: null, error: error ?? null, stale: false, signal };
    if (!tokens || (fast && !hasLogin(tokens))) return empty;
    let profile = await loadProfile(orca);
    if (signal.aborted) return empty;
    // The first paint must never wait for a network call.
    if (fast) return { ...empty, profile, stale: true };
    const tokenScopes = parseScopes(tokens.scope);
    if (!profile) {
      try {
        const info = await fetchUserProfile({ fetchFn: cancellableFetch(fetchFn, signal), accessToken: tokens.accessToken });
        signal.throwIfAborted();
        profile = {
          email: info.email,
          authMode: tokens.authMode,
          scopes: tokenScopes,
          updatedAt: nowFn(),
        };
        await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
      } catch (err) {
        // Keep tokens active on transient userinfo failure, but surface the error explicitly.
        return { ...empty, error: loginErrorText('profile', loginFailureReason(err), t) };
      }
    } else if (tokenScopes.length > 0 && !scopesEqual(profile.scopes, tokenScopes)) {
      profile = {
        ...profile,
        authMode: tokens.authMode,
        scopes: tokenScopes,
        updatedAt: nowFn(),
      };
      await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue).catch(() => {});
    }
    return { ...empty, profile, accessToken: tokens.accessToken };
  }

  type ProvisionParams = {
    orca: OrcaWorkerApi;
    source: 'start' | 'restartContainer';
    accessToken: string;
    requestedHw: unknown;
    fallbackVariant?: unknown;
    requestedHighRam: boolean;
    usedSettingsDefaultHighRam: boolean;
    accountInfo: ColabAccountInfo | null;
    task?: AutoApplyTask;
  };

  type ProvisionResult =
    | {
        ok: true;
        runtime: RuntimeSummary;
        runtimes: RuntimeSummary[];
        account: ColabAccountInfo;
        hardwareProfiles: HardwareProfilesMap;
        runtimeAliases: RuntimeAliasesMap;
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
        account: ColabAccountInfo;
        hardwareProfiles: HardwareProfilesMap;
        runtimeAliases: RuntimeAliasesMap;
        error: string;
      };

  async function provisionRuntime(params: ProvisionParams): Promise<ProvisionResult> {
    const gen = authGeneration;
    const { task } = params;
    const signal = sessionSignal(task?.controller.signal);
    const request = cancellableFetch(fetchFn, signal);
    const knownBeforeRequest = new Set([...firstSeenAtMap.keys(), ...proxyCache.keys()]);
    function checkSession() {
      signal?.throwIfAborted();
      if (disposed || gen !== authGeneration) throw new Error(t('auth-changed'));
    }
    const accelerator = normalizeTargetAccelerator(params.requestedHw);
    const variant = resolveVariantForAccelerator(accelerator, params.fallbackVariant);
    const preferHighRam = Boolean(params.requestedHighRam)
      && !(params.usedSettingsDefaultHighRam && isFreeZeroCuAccount(params.accountInfo));
    const effectiveHighRam = HIGH_MEM_MACHINES.has(accelerator) && preferHighRam;

    emitLog(params.orca, 'info', 'runtimes.provision.start', {
      source: params.source,
      accelerator,
      variant,
      highRam: effectiveHighRam,
    });

    async function failed(details: Omit<Extract<ProvisionResult, { ok: false }>,
      'ok' | 'account' | 'hardwareProfiles' | 'runtimeAliases' | 'runtimes'>): Promise<ProvisionResult> {
      const { runtimeRes, ...view } = await loadRuntimeView(params.orca, params.accessToken, task);
      checkSession();
      const spec = details.actualSpec;
      emitLog(params.orca, 'warn', spec ? 'runtimes.provision.mismatch' : 'runtimes.provision.failed', {
        source: params.source, accelerator, variant, highRam: effectiveHighRam,
        outcome: details.outcome, error: details.error, syncedRuntimeCount: runtimeRes.ok ? runtimeRes.runtimes.length : null,
        ...(details.status !== undefined ? { status: details.status } : {}),
        ...(details.shouldPromptRecaptcha ? { shouldPromptRecaptcha: true } : {}),
        ...(spec ? { released: details.released, actualAccelerator: spec.accelerator,
          actualVariant: spec.variant, actualHighRam: spec.highRam } : {}),
      });
      return { ok: false, ...details, ...view, ...(runtimeRes.ok ? { runtimes: runtimeRes.runtimes } : {}) };
    }

    const assignRes = await assignRuntime({
      fetchFn,
      signal,
      nbh: task?.job.nbh,
      accessToken: params.accessToken,
      accelerator,
      variant,
      highRam: effectiveHighRam,
      timeoutMs: ASSIGN_RUNTIME_TIMEOUT_MS,
      nowFn,
    });
    checkSession();
    if (!assignRes.ok) {
      return failed({
        outcome: assignRes.outcome, error: assignRes.error,
        ...(assignRes.status !== undefined ? { status: assignRes.status } : {}),
        ...(assignRes.shouldPromptRecaptcha ? { shouldPromptRecaptcha: true } : {}),
      });
    }

    const endpoint = assignRes.assignment.endpoint;
    if (task) task.confirmed = null;
    // An ambiguous assignment can refer to a runtime the user already owns.
    // Recheck at every release attempt and after its XSRF preflight.
    const canRelease = () => !assignRes.reused && !disposed && gen === authGeneration
      && !knownBeforeRequest.has(endpoint) && !runtimeMetaCache.has(endpoint) && !proxyCache.has(endpoint)
      && !releasingScheduledIds.has(endpoint) && !scheduledReleasesCache[endpoint] && !mounts.has(endpoint)
      && ![...scriptTasks, ...preparingScripts.values()].some(task => task.runtimeId === endpoint);
    const verifyRes = await verifyOrReleaseAssignment({
      signal, canRelease,
      requested: {
        accelerator,
        variant,
        highRam: preferHighRam,
        ...(task ? { targets: task.job.targets } : {}),
      },
      assigned: assignRes.rawSpec,
      listAssignments: async () => (await listAssignments({ fetchFn: request, accessToken: params.accessToken, nowFn })).assignments,
      releaseRuntime: endpoint => unassignRuntime({ fetchFn: request, accessToken: params.accessToken, endpoint, canRelease }),
    });
    checkSession();
    if (!verifyRes.matched) {
      return failed({
        outcome: 'mismatch', released: verifyRes.released, actualSpec: verifyRes.actual,
        mismatchReason: verifyRes.reason, error: verifyRes.reason,
      });
    }

    const confirmed = {
      ...assignRes.assignment,
      accelerator: verifyRes.actual.accelerator ?? assignRes.assignment.accelerator,
      variant: verifyRes.actual.variant ?? assignRes.assignment.variant,
      highRam: verifyRes.actual.highRam ?? assignRes.assignment.highRam,
    };
    if (task) task.confirmed = confirmed;
    runtimeRevision = ++runtimeRequest;
    const assignedAt = nowFn();
    const [runtimeRes, account] = await Promise.all([
      loadRuntimesSafe(params.accessToken, params.orca, task),
      loadAccountInfoSafe(params.accessToken, signal),
    ]);
    checkSession();
    let runtimes = lastRuntimes ?? runtimeRes.runtimes;
    let runtime = runtimes.find(item => item.id === endpoint);
    if (!runtime) {
      if (task && !task.confirmed) throw new Error(t('runtime-gone'));
      const firstSeenAt = firstSeenAtMap.get(endpoint) ?? assignedAt;
      firstSeenAtMap.set(endpoint, firstSeenAt);
      runtime = {
        id: endpoint, accelerator: confirmed.accelerator, variant: confirmed.variant,
        highRam: confirmed.highRam, firstSeenAt, colabUrl: buildColabUrl(endpoint),
      };
      runtimeMetaCache.set(endpoint, { accelerator: normalizeTargetAccelerator(runtime.accelerator), highRam: runtime.highRam });
      runtimes = [runtime, ...runtimes];
      runtimeRevision = ++runtimeRequest;
      setLastRuntimes(runtimes);
    }
    if (confirmed.proxy && confirmed.proxy.expiresAt > (proxyCache.get(endpoint)?.expiresAt ?? 0)) {
      cacheProxy(endpoint, confirmed.proxy);
      armScheduleTimer(params.orca);
    }
    await persistRuntimeTracking(params.orca);
    checkSession();
    const hardwareProfiles = await recordBurnRateObservation(params.orca, gen, runtimes, account);

    emitLog(params.orca, 'info', 'runtimes.provision.ok', {
      source: params.source,
      id: runtime.id,
      accelerator: runtime.accelerator,
      variant: runtime.variant,
      highRam: runtime.highRam,
      outcome: 'ok',
      ...(assignRes.reused ? { reused: true } : {}),
      syncedRuntimeCount: runtimes.length,
    });

    const runtimeAliases = { ...await loadRuntimeAliases(params.orca) };
    return {
      ok: true,
      runtime,
      runtimes,
      account,
      hardwareProfiles,
      runtimeAliases,
    };
  }

  async function mountDriveForRuntime(orca: OrcaWorkerApi, id: string, skipDryRun: boolean, caller?: AbortSignal) {
    if (!isValidEndpoint(id)) return { ok: false, error: t('runtime-id') };
    if (mounts.has(id)) return { ok: false, error: t('drive-busy') };
    const mount = new AbortController();
    mounts.set(id, mount);
    const signal = AbortSignal.any([mount.signal, sessionSignal(caller)]);
    const request = cancellableFetch(fetchFn, signal);
    const cancelled = { ok: false, code: 'cancelled', error: t('drive-cancelled') };
    let runtimeName = id;
    function post(status: string, fields: Record<string, JsonValue>) {
      if (signal.aborted || disposed) return;
      try { orca.panels.post('colab.drive.status', { runtimeId: id, runtimeName, status, ...fields }); }
      catch { /* Panel closed. */ }
    }
    function failed(step: string, error: string, code?: string) {
      if (signal.aborted || disposed) return cancelled;
      const detail: Record<string, string> = code ? { code } : {};
      emitLog(orca, 'warn', 'runtimes.drive.failed', { id, step, error });
      post('error', { message: error, ...detail });
      return { ok: false, error, ...detail };
    }
    function consent(redirectUri: string) {
      emitLog(orca, 'info', 'runtimes.drive.consent_required', { id });
      post('consent_required', { redirectUri });
      return { ok: false, consentRequired: true, redirectUri };
    }
    try {
      if (signal.aborted) return cancelled;
      const aliases = await loadRuntimeAliases(orca);
      runtimeName = aliases[id] || id;
      const auth = await ensureValidTokens(orca);
      if (!auth.tokens) return { ok: false, error: auth.error ?? t('login-required') };
      if (signal.aborted) return cancelled;
      const accessToken = auth.tokens.accessToken;
      const proxy = await ensureProxyCredentials(id, accessToken);
      if (signal.aborted) return cancelled;
      if ('error' in proxy) return { ok: false, error: proxy.error };
      const credentials = { proxyUrl: proxy.proxy.url, proxyToken: proxy.proxy.token };
      const propagate = (authType: ColabCredentialAuthType, dryRun: boolean) =>
        propagateColabCredentials({ fetchFn: request, accessToken, endpoint: id, authType, dryRun });
      if (!skipDryRun) {
        const dry = await propagate('dfs_ephemeral', true);
        if (signal.aborted) return cancelled;
        if (!dry.ok) return dry.consentRequired ? consent(dry.redirectUri) : failed('dryRun', dry.error);
      }
      const kernel = await ensureKernel({ fetchFn: request, ...credentials });
      if (signal.aborted) return cancelled;
      if (!kernel.ok) return failed('kernel', kernel.error);
      let redirect: string | undefined;
      const exec = await executeKernelCode({
        ...credentials, WebSocketImpl: deps.WebSocketImpl, kernelId: kernel.kernelId,
        code: driveMountCode(), timeoutMs: 90_000, signal,
        onAuthRequest: async authType => {
          const prop = await propagate(authType, false);
          if (prop.ok) return;
          if (!prop.consentRequired) throw new Error(prop.error);
          redirect = prop.redirectUri;
          throw new Error('OAUTH_CONSENT_REQUIRED');
        },
      });
      if (signal.aborted) return cancelled;
      if (redirect) {
        if (!skipDryRun) return consent(redirect);
        const message = t('drive-consent');
        return failed('consent', message, 'consent_incomplete');
      }
      if (!exec.ok) return failed('mount', exec.error ?? 'Failed to mount Google Drive');
      const alreadyMounted = exec.stdout.includes('__ORCA_DRV__:already_mounted');
      emitLog(orca, 'info', 'runtimes.drive.mounted', { id, alreadyMounted });
      post('mounted', { alreadyMounted, message: null });
      return { ok: true, mounted: true, alreadyMounted };
    } finally {
      if (mounts.get(id) === mount) mounts.delete(id);
    }
  }

  const fileKey = (id: string, path: string) => 'file:' + id + ':' + path;

  // A rejected proxy credential can be refreshed once. Never repeat a partial
  // restart or issue requests from an old account after a sign-out.
  async function requestWithProxy<T extends { ok: boolean; status?: number; error?: string }>(
    id: string, tokens: TokenPayload, signal: AbortSignal,
    request: (proxy: RuntimeProxyCredentials) => Promise<T>,
    canRetry: (result: T) => boolean = () => true,
  ): Promise<T | ColabFileFailure> {
    const cancelled = { ok: false, code: 'cancelled', error: t('request-cancelled') } as const;
    if (signal.aborted) return cancelled;
    if (!isValidEndpoint(id)) return { ok: false, code: 'invalid_path', error: t('runtime-id') };
    const { accessToken, refreshToken } = tokens;
    const secrets = refreshToken ? [accessToken, refreshToken] : [accessToken];
    const creds = await ensureProxyCredentials(id, accessToken);
    if (signal.aborted) return cancelled;
    if ('error' in creds) return { ok: false, error: redactSensitiveText(creds.error, secrets) };

    secrets.push(creds.proxy.token);
    let result = await request(creds.proxy);
    if (signal.aborted) return cancelled;
    if (!result.ok && (result.status === 401 || result.status === 403) && canRetry(result)) {
      const refreshed = await refreshProxyCache(id, accessToken);
      if (signal.aborted) return cancelled;
      const next = refreshed.ok && proxyCache.get(id);
      if (!next) {
        const error = refreshed.ok ? t('runtime-gone') : refreshed.error ?? result.error ?? t('runtime-gone');
        return { ok: false, error: redactSensitiveText(error, secrets) };
      }
      secrets.push(next.token);
      result = await request(next);
      if (signal.aborted) return cancelled;
    }
    return result.error ? { ...result, error: redactSensitiveText(result.error, secrets) } : result;
  }

  async function runFileRequest<T extends { ok: true }>(
    orca: OrcaWorkerApi, id: string,
    op: (proxy: RuntimeProxyCredentials) => Promise<T | ColabFileFailure>,
    signal: AbortSignal,
  ): Promise<T | ColabFileFailure> {
    const cancelled = { ok: false, code: 'cancelled', error: t('files-read-cancelled') } as const;
    if (signal.aborted) return cancelled;
    const auth = await ensureValidTokens(orca);
    if (!auth.tokens) {
      return { ok: false, code: 'not_signed_in', error: redactSensitiveText(auth.error ?? t('login-required')) };
    }
    const result = await requestWithProxy(id, auth.tokens, signal, op);
    if (result.ok) return result;
    if (result.code === 'cancelled') return cancelled;
    return { ok: false, ...(result.code ? { code: result.code } : {}), error: result.error };
  }

  // Serialize number assignments only. Terminal creation and execution remain independent.
  let numbering = Promise.resolve();
  async function scriptTerminalTitle(orca: OrcaWorkerApi, id: string) {
    const assign = numbering.then(async () => {
      const stored = await orca.storage.get(STORAGE_SCRIPT_TERMINALS_KEY);
      const ids = Array.isArray(stored) ? stored : [];
      const index = ids.indexOf(id);
      if (index >= 0) return index + 1;
      await orca.storage.set(STORAGE_SCRIPT_TERMINALS_KEY, [...ids, id]);
      return ids.length + 1;
    });
    numbering = assign.then(() => {}, () => {});
    return TERMINAL_TITLE + '-' + await assign;
  }

  type TerminalLink = { workspaceId: string; terminalId: string; clientEnded?: boolean; exitMarker?: string };

  async function detachRuntimeClient(orca: OrcaWorkerApi, secret: string) {
    const session = terminalSessions.get(secret);
    terminalSessions.delete(secret);
    if (!session) return;
    const link = terminalLinks.get(session.linkKey);
    if (link?.exitMarker !== session.exitMarker) return;
    // A live Orca tab may have returned to its shell. Reconnect in the same
    // tab only after the original client confirms it relinquished stdin.
    await rememberTerminal(orca, session.linkKey, { workspaceId: link.workspaceId, terminalId: link.terminalId, clientEnded: true });
  }

  async function findTerminal(
    orca: OrcaWorkerApi, key: string, workspaceIds: string[], scriptTitle?: string
  ): Promise<TerminalLink | undefined> {
    if (!orca.host?.has('terminal.list')) return;
    const local = new Set(workspaceIds);
    const cached = terminalLinks.get(key) ?? asRecord(await orca.storage.get(key).catch(() => null));
    const workspaceId = typeof cached.workspaceId === 'string' ? cached.workspaceId : '';
    const terminalId = typeof cached.terminalId === 'string' ? cached.terminalId : '';
    let ended = cached.clientEnded === true;
    // An old client cannot notify a reloaded worker. Only its own single-use
    // marker proves it stopped reading stdin. Missing or legacy markers fail closed.
    const marker = cached.exitMarker;
    if (!scriptTitle && typeof marker === 'string' && /^[\w-]{32}$/.test(marker)) {
      const path = resolve(deps.terminalExitDir ?? tmpdir(), 'orca-colab-plugin-' + marker + '.exit');
      ended = await unlink(path).then(() => true, () => false);
      if (ended) terminalLinks.set(key, { workspaceId, terminalId, clientEnded: true });
    }
    let titleMatch: TerminalLink | undefined;
    if (workspaceId && terminalId && local.has(workspaceId)) {
      const link = { workspaceId, terminalId, clientEnded: ended };
      const list = await orca.host.call('terminal.list', { workspaceId });
      // Even when the list is truncated, only reuse a tab Orca actually listed.
      if (list.terminals.some(t => t.id === terminalId)) return link;
      const match = scriptTitle && list.terminals.find(t => t.title === scriptTitle);
      if (match) titleMatch = { workspaceId, terminalId: match.id };
      local.delete(workspaceId);
    }
    if (terminalId) {
      terminalLinks.delete(key);
      await orca.storage.delete(key).catch(() => {});
    }
    // Only a numbered script title can identify a tab. All interactive tabs share a name.
    if (!scriptTitle || titleMatch) return titleMatch;
    for (const id of local) {
      const listed = await orca.host.call('terminal.list', { workspaceId: id });
      const match = listed.terminals.find(t => t.title === scriptTitle);
      if (match) return { workspaceId: id, terminalId: match.id };
    }
  }

  async function rememberTerminal(orca: OrcaWorkerApi, key: string, link: TerminalLink) {
    terminalLinks.set(key, link);
    await orca.storage.set(key, link).catch(() => orca.log('Colab: could not persist terminal reference'));
  }

  async function openRuntimeTerminal(orca: OrcaWorkerApi, input: unknown, task?: ScriptTask, signal?: AbortSignal) {
    const obj = asRecord(input);
    const id = typeof obj.id === 'string' ? obj.id.trim() : '';
    if (!id || !isValidEndpoint(id)) {
      return { ok: false, error: t('runtime-id') };
    }
    if (!orca.host || !orca.host.has('terminal.create') || !orca.host.has('workspace.list')) {
      return { ok: false, error: t('terminal-unsupported') };
    }

    const gen = authGeneration;
    const auth = await ensureValidTokens(orca);
    if (!auth.tokens) {
      return { ok: false, error: auth.error ?? t('login-required') };
    }

    const proxyRes = await ensureProxyCredentials(id, auth.tokens.accessToken);
    if (disposed || gen !== authGeneration || signal?.aborted) return { ok: false, error: t('job-stale') };
    if ('error' in proxyRes) {
      return { ok: false, error: proxyRes.error };
    }
    const wsUrl = buildTerminalWsUrl(proxyRes.proxy.url);
    if (!wsUrl) {
      return { ok: false, error: t('runtime-invalid') };
    }

    const linkKey = task ? 'colab.terminal.script.' + task.id : 'colab.terminal.runtime.' + activeSessionId + '.' + id;
    // Always pick a local workspace so the Node client runs on this machine (never on an SSH host).
    const workspaces = await localWorkspaces(orca);
    if (workspaces.length === 0) {
      return { ok: false, code: 'no_local_workspace', error: t('err-no-local-workspace') };
    }
    let targetWorkspaceId = workspaces[0].id;

    const aliases = await loadRuntimeAliases(orca);
    const label = aliases[id] || id;
    const title = task ? await scriptTerminalTitle(orca, task.id) : TERMINAL_TITLE;
    const found = await findTerminal(orca, linkKey, workspaces.map(w => w.id), task ? title : undefined);
    if (disposed || gen !== authGeneration) return { ok: false, error: t('auth-changed') };
    if (found) {
      targetWorkspaceId = found.workspaceId;
      if (!task && !found.clientEnded) {
        if (orca.host.has('terminal.focus')) await orca.host.call('terminal.focus', { terminalId: found.terminalId });
        return { ok: true, reused: true, workspaceId: found.workspaceId, terminalId: found.terminalId };
      }
    }
    const bridge = await ensureTerminalBridgeServer(orca).catch(() => null);
    if (!bridge) return { ok: false, error: t('terminal-service') };
    const { port } = bridge;
    if (disposed || gen !== authGeneration || activeOrca !== orca) return { ok: false, error: t('auth-changed') };
    const ticket = randomBytes(24).toString('base64url');
    const refreshSecret = randomBytes(32).toString('base64url');
    if (task && (signal?.aborted || disposed || !scriptTasks.has(task) || task.phase !== 'running' || releasingScheduledIds.has(id))) {
      return { ok: false, error: t('job-release') };
    }
    const active = task && scriptDisplays.get(task.id);
    if (task && active && found && active.terminalId === found.terminalId && active.workspaceId === targetWorkspaceId
      && !active.response?.destroyed && !active.response?.writableEnded) {
      // The Node client still owns stdin. Multiplex output instead of typing
      // another command into a busy terminal or waiting for its shell prompt.
      const run = ++active.sequence;
      active.runs.set(task, run);
      if (active.response) void streamScript(orca, task, active, run);
      if (orca.host.has('terminal.focus')) {
        await orca.host.call('terminal.focus', { terminalId: found.terminalId }).catch(() => {});
      }
      return { ok: true, reused: true, ...found };
    }
    const display: ScriptDisplay | undefined = task ? {
      id: task.id, workspaceId: targetWorkspaceId, terminalId: found?.terminalId, sequence: 1, runs: new Map([[task, 1]]),
    } : undefined;
    if (display) scriptDisplays.set(display.id, display);
    terminalTickets.set(ticket, {
      display,
      runtimeId: id,
      wsUrl,
      proxyToken: proxyRes.proxy.token,
      expiresAt: proxyRes.proxy.expiresAt,
      refreshSecret,
      label,
      ticketExpiresAt: nowFn() + TERMINAL_TICKET_TTL_MS,
    });
    const exitMarker = task ? undefined : randomBytes(24).toString('base64url');
    if (exitMarker) terminalSessions.set(refreshSecret, { linkKey, runtimeId: id, exitMarker });

    const scriptPath = deps.terminalClientPath ?? fileURLToPath(new URL('./terminal-client.mjs', import.meta.url));
    const escapedPath = scriptPath.replace(/"/g, '\\"');
    const command = `node "${escapedPath}" --port ${port} --ticket ${ticket} --lang ${language.code}`;

    try {
      let terminalId = found?.terminalId;
      if (terminalId) {
        // Consume the old "ended" state before sending. A reload while sendText
        // is in flight must never dispatch another command into the new TTY.
        if (exitMarker) {
          const link = { workspaceId: targetWorkspaceId, terminalId, exitMarker };
          await orca.storage.set(linkKey, link);
          if (!terminalSessions.has(refreshSecret)) throw new Error(t('terminal-expired'));
          terminalLinks.set(linkKey, link);
        }
        const sent = await orca.host.call('terminal.sendText', { terminalId, text: command, enter: true });
        if (!sent.accepted) {
          if (exitMarker) await detachRuntimeClient(orca, refreshSecret);
          throw new Error(t('terminal-send'));
        }
      } else {
        const created = await orca.host.call('terminal.create', { workspaceId: targetWorkspaceId, title, command });
        terminalId = created.terminalId;
      }
      if (display) display.terminalId = terminalId;
      if (disposed || gen !== authGeneration) return { ok: false, error: t('auth-changed') };
      if (!found || !exitMarker) {
        const link: TerminalLink = { workspaceId: targetWorkspaceId, terminalId };
        if (exitMarker && terminalSessions.has(refreshSecret)) link.exitMarker = exitMarker;
        else if (exitMarker) link.clientEnded = true;
        await rememberTerminal(orca, linkKey, link);
      }
      if (orca.host.has('terminal.focus')) {
        await orca.host.call('terminal.focus', { terminalId }).catch(() => {});
      }
      armScheduleTimer(orca);
      emitLog(orca, 'info', 'runtimes.terminal.open', { id, workspaceId: targetWorkspaceId, terminalId });
      return { ok: true, reused: Boolean(found), terminalId, workspaceId: targetWorkspaceId };
    } catch (err) {
      if (display) detachScriptDisplay(display);
      terminalTickets.delete(ticket);
      terminalSessions.delete(refreshSecret);
      const error = err instanceof Error ? err.message : String(err);
      emitLog(orca, 'warn', 'runtimes.terminal.failed', { id, error });
      return { ok: false, error };
    }
  }

  return async function activate(orca: OrcaWorkerApi) {
    language = await createLocalePreferences(orca.storage);
    // A cold panel pulls the last command after bootstrap. An already mounted
    // panel uses the same one-shot read when notified, so it never runs twice.
    let pending: { command: string; expiresAt: number } | null = null;
    let commandSeq = 0;
    orca.panels.handle('colab.command.take', (_, { panel }) => {
      if (panel.contributionId !== 'colab' || !pending) return null;
      const request = pending;
      pending = null;
      return request.expiresAt > nowFn() ? request.command : null;
    });
    for (const command of PANEL_COMMANDS) {
      orca.commands.register(command, async (_, { signal }) => {
        const seq = ++commandSeq;
        pending = null;
        let message = '';
        try { await (deps.openPanel ?? openColabPanel)(signal); }
        catch { message = t('open-colab-panel'); }
        if (disposed || signal.aborted || seq !== commandSeq) return;
        pending = { command, expiresAt: nowFn() + 30_000 };
        orca.panels.post('colab.command.ready');
        return message;
      });
    }
    orca.panels.handle('colab.locale', input => {
      const { code } = asRecord(input);
      if (code === undefined) return language.response(true);
      return language.select(code, () => updateStatusBar(orca, lastRuntimes?.length ?? 0));
    });
    disposed = false;
    activeOrca = orca;
    sessions = deps.sessionStore?.(orca) ?? createSessionStore((action, value) => {
      if (action === 'get') return orca.secrets.get(SECRET_SESSION_KEY);
      if (action === 'delete') return orca.secrets.delete(SECRET_SESSION_KEY);
      if (!value) throw new Error(t('empty-login'));
      return orca.secrets.set(SECRET_SESSION_KEY, value);
    }, undefined, t);
    const cleanup = () => {
      disposed = true;
      abortAutoApply();
      sessionAbort.abort();
      activeFileReads.clear();
      clearScheduleTimer();
      closeTerminalBridgeServer();
      refreshingProxyIds.clear();
      if (activeOrca === orca) activeOrca = null;
    };
    activeScheduleCleanups.add(cleanup);
    void ensureHarnessSkill(orca).catch(() => orca.log('Colab: Harness skill setup failed, will retry on demand'));
    updateStatusBar(orca, 0);
    void loadTokens(orca).then(() => restoreSchedulesIfSignedIn(orca))
      .catch(() => orca.log('Colab: could not restore the Orca login or schedules'));

    orca.panels.handle('colab.bootstrap', async input => {
      await ensureSchedulesLoaded(orca);
      const [auth, settings, storedSecret] = await Promise.all([
        loadPanelAuth(orca, asRecord(input).fast === true),
        loadSettings(orca), readSecret(orca, SECRET_CUSTOM_SECRET_KEY),
      ]);
      const view = auth.accessToken && !auth.signal.aborted ? await loadRuntimeView(orca, auth.accessToken) : null;
      const [hardwareProfiles, runtimeAliases] = await Promise.all([
        view?.hardwareProfiles ?? loadHardwareProfiles(orca),
        view?.runtimeAliases ?? loadRuntimeAliases(orca),
      ]);
      // A sign-out can finish while a profile, account or listing request is still in flight.
      const signedIn = !auth.signal.aborted && Boolean(auth.profile?.email);
      if (signedIn && scheduleTimer === null) armScheduleTimer(orca);
      return {
        signedIn,
        profile: signedIn ? auth.profile : null,
        account: signedIn ? view?.account ?? lastAccountInfo : null,
        runtimes: signedIn ? (view?.runtimeRes.runtimes ?? lastRuntimes ?? []).map(rt => ({ ...rt })) : [],
        resources: signedIn ? cloneLastResources() : {},
        runtimesError: signedIn ? view?.runtimeRes.error ?? null : null,
        hardwareProfiles: cloneHardwareProfiles(hardwareProfiles),
        runtimeAliases: signedIn ? { ...runtimeAliases } : {},
        ...taskState(signedIn),
        scheduleNotice: signedIn ? lastScheduleNotice : null,
        authError: auth.signal.aborted ? null : auth.error,
        pendingAuthUrl: pendingAuth?.progress.stage === 'callback' ? pendingAuth.authUrl : null,
        pendingAuthProgress: pendingAuth?.progress ?? null,
        settings: { ...settings, hasCustomSecret: Boolean(storedSecret || memoryCustomSecret) },
        lastConnectivity,
        stale: !auth.signal.aborted && auth.stale,
      };
    });

    orca.panels.handle('colab.runtimes.list', async () => {
      const fetchedAt = nowFn();
      const auth = await ensureValidTokens(orca);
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
      const { runtimeRes, account, hardwareProfiles, runtimeAliases } = await loadRuntimeView(orca, auth.tokens.accessToken);
      if (disposed || gen !== authGeneration) return { signedIn: false, runtimes: [], account: null, fetchedAt };
      await ensureSchedulesLoaded(orca);
      return {
        signedIn: true,
        runtimes: runtimeRes.runtimes,
        account,
        hardwareProfiles,
        runtimeAliases,
        ...taskState(),
        fetchedAt,
        ...(runtimeRes.error ? { error: runtimeRes.error } : {}),
      };
    });

    orca.panels.handle('colab.runtimes.driveStatus', async input => {
      const { ids } = asRecord(input);
      const requested = new Set(Array.isArray(ids) ? ids : []);
      const gen = authGeneration;
      const statuses: Record<string, boolean> = {};
      // The regular resource poll manages proxy renewal. Never trigger sign-in or
      // start a kernel just to check Drive. Missing results mean "no update".
      await Promise.all(Array.from(proxyCache, async ([id, proxy]) => {
        if (!requested.has(id) || mounts.has(id) || proxy.expiresAt <= nowFn()) return;
        const mounted = await fetchDriveMountStatus({
          fetchFn, proxyUrl: proxy.url, proxyToken: proxy.token,
        });
        if (mounted !== null && proxyCache.get(id) === proxy && !mounts.has(id)) {
          statuses[id] = mounted;
        }
      }));
      return disposed || gen !== authGeneration ? {} : statuses;
    });

    orca.panels.handle('colab.runtimes.resources', async (input, ctx) => {
      const fetchedAt = nowFn();
      const obj = asRecord(input);
      const requestedIds = Array.isArray(obj.ids)
        ? Array.from(new Set(obj.ids.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map(x => x.trim())))
        : Array.from(proxyCache.keys());

      const auth = await ensureValidTokens(orca);
      const empty = { resources: {}, account: null, fetchedAt };
      if (!auth.tokens) return empty;
      const tokens = auth.tokens;
      const signal = sessionSignal(ctx?.signal);
      const request = cancellableFetch(fetchFn, signal);
      const entries = await Promise.all(requestedIds.map(async id => {
        const result = await requestWithProxy(id, tokens, signal, proxy => fetchRuntimeResourceSnapshot({
          fetchFn: request, proxyUrl: proxy.url, proxyToken: proxy.token, accessToken: tokens.accessToken,
        }));
        const value = result.ok ? result.snapshot : { error: result.error };
        return [id, value] as [string, typeof value];
      }));
      if (signal.aborted) return empty;
      const hardwareProfiles = await recordSpecObservations(orca, entries);
      if (signal.aborted) return empty;
      for (const [id, value] of entries) {
        if (!('error' in value) && runtimeMetaCache.has(id)) lastResources.set(id, value);
      }
      return { resources: Object.fromEntries(entries), account: lastAccountInfo, hardwareProfiles, fetchedAt };
    });

    orca.panels.handle('colab.runtimes.restart', async (input, ctx) => {
      const { id: rawId } = asRecord(input);
      const id = typeof rawId === 'string' ? rawId.trim() : '';
      const failed = (error: string) => ({ ok: false, restartedCount: 0, failedCount: 0, message: error, error });
      if (!id) return failed('Missing runtime ID');
      const auth = await ensureValidTokens(orca);
      if (!auth.tokens) return failed(auth.error ?? t('login-required'));
      const signal = sessionSignal(ctx?.signal);
      const res = await requestWithProxy(id, auth.tokens, signal, proxy => restartRuntimeKernels({
        fetchFn: cancellableFetch(fetchFn, signal), proxyUrl: proxy.url, proxyToken: proxy.token,
      }), result => result.restartedCount === 0);
      if (!('restartedCount' in res)) return failed(res.error);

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
      const auth = await ensureValidTokens(orca);
      if (!auth.tokens) {
        const error = auth.error ?? t('login-required');
        emitLog(orca, 'warn', 'runtimes.start.rejected', { reason: 'not_signed_in', error });
        return {
          ok: false,
          outcome: 'error',
          error,
        };
      }
      const signal = sessionSignal();
      const accessToken = auth.tokens.accessToken;
      const accountInfo = lastAccountInfo ?? await loadAccountInfoSafe(accessToken);
      signal.throwIfAborted();

      const requestedHw = typeof obj.hw === 'string' && obj.hw.trim() ? obj.hw.trim() : settings.hw;
      const hasExplicitHighRam = typeof obj.highRam === 'boolean';
      const requestedHighRam = hasExplicitHighRam ? (obj.highRam as boolean) : settings.highRam;

      return await provisionRuntime({
        orca,
        source: 'start',
        accessToken,
        requestedHw,
        requestedHighRam,
        usedSettingsDefaultHighRam: !hasExplicitHighRam,
        accountInfo,
      });
    });

    orca.panels.handle('colab.runtimes.restartContainer', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        emitLog(orca, 'warn', 'runtimes.restartContainer.rejected', { reason: 'invalid_id' });
        return { ok: false, error: t('runtime-id') };
      }

      const settings = await loadSettings(orca);
      const auth = await ensureValidTokens(orca);
      if (!auth.tokens) {
        const error = auth.error ?? t('login-required');
        emitLog(orca, 'warn', 'runtimes.restartContainer.rejected', { oldId: id, reason: 'not_signed_in', error });
        return {
          ok: false,
          outcome: 'error',
          error,
        };
      }
      const accessToken = auth.tokens.accessToken;
      const signal = sessionSignal();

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

      emitLog(orca, 'info', 'runtimes.restartContainer.start', {
        oldId: id,
        step: 'release',
        accelerator: normalizeTargetAccelerator(requestedHw),
        highRam: requestedHighRam,
      });

      const existingAliases = await loadRuntimeAliases(orca);
      const inheritedAlias = existingAliases[id] ?? '';
      const releaseRes = await unassignRuntime({ fetchFn: cancellableFetch(fetchFn, signal), accessToken, endpoint: id });
      signal.throwIfAborted();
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

      await forgetRuntime(orca, id);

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
      signal.throwIfAborted();

      const prov = await provisionRuntime({
        orca,
        source: 'restartContainer',
        accessToken,
        requestedHw,
        fallbackVariant,
        requestedHighRam,
        usedSettingsDefaultHighRam,
        accountInfo,
      });

      if (!prov.ok) {
        const { runtimes } = prov;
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
          ...prov, releasedOld: true, oldId: id, scheduledReleases: { ...scheduledReleasesCache },
        };
      }

      if (inheritedAlias && prov.runtime.id !== id) {
        const aliases = await loadRuntimeAliases(orca);
        aliases[prov.runtime.id] = inheritedAlias;
        delete aliases[id];
        await saveRuntimeAliases(orca, aliases);
      }
      await persistRuntimeTracking(orca);
      const finalAliases = { ...await loadRuntimeAliases(orca) };

      emitLog(orca, 'info', 'runtimes.restartContainer.ok', {
        oldId: id,
        newId: prov.runtime.id,
        step: 'assign',
        releasedOld: true,
        outcome: 'ok',
        syncedRuntimeCount: prov.runtimes.length,
      });

      return {
        ...prov, oldId: id, runtimeAliases: finalAliases,
        scheduledReleases: { ...scheduledReleasesCache },
      };
    });

    orca.panels.handle('colab.runtimes.release', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        emitLog(orca, 'warn', 'runtimes.release.rejected', { reason: 'invalid_id' });
        return { ok: false, error: t('runtime-id') };
      }

      if (releasingScheduledIds.has(id)) return { ok: false, error: t('runtime-releasing') };
      const gen = authGeneration;
      releasingScheduledIds.add(id);
      try {
        return await releaseRuntime(orca, id, gen, false);
      } finally {
        if (gen === authGeneration) releasingScheduledIds.delete(id);
        armScheduleTimer(orca);
      }
    });

    orca.panels.handle('colab.runtimes.rename', async input => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!id || !isValidEndpoint(id)) {
        return { ok: false, error: t('runtime-id') };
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
        runtimeAliases: { ...aliases },
      };
    });

    orca.panels.handle('colab.harness.prompt', async input => {
      const { id, lang, cwd } = asRecord(input);
      if (typeof id !== 'string' || !isValidEndpoint(id)) return { ok: false, code: 'invalid_id' };
      const dir = normalizeWorkdir(cwd);
      if (dir === null) return { ok: false, code: 'invalid_cwd' };
      if (!await loadTokens(orca)) return { ok: false, code: 'unavailable' };
      const gen = authGeneration;
      // Use the actual endpoint, never a user-editable alias or a proxy credential.
      if (!lastRuntimes?.some(rt => rt.id === id)) return { ok: false, code: 'unavailable' };
      try {
        await ensureHarnessSkill(orca);
      } catch {
        return { ok: false, code: 'install_failed' };
      }
      if (disposed || gen !== authGeneration || !lastRuntimes?.some(rt => rt.id === id)) {
        return { ok: false, code: 'unavailable' };
      }
      // CWD is a JSON string, never a shell command or a piece of Markdown.
      const value = JSON.stringify(dir).replaceAll('`', '\\u0060').replaceAll('$', '\\u0024');
      const text = translateFor(lang);
      const prompt = [
        text('harness-read', SKILL_PATH, '`' + id + '`'),
        text('harness-directory') + ' CWD = ' + value,
        text('harness-task', '--cwd "$CWD"'),
      ].join('\n');
      return { ok: true, prompt };
    });

    orca.panels.handle('colab.runtimes.openTerminal', async input => {
      const id = String(asRecord(input).id ?? '').trim();
      const existing = openingRuntimeTerminals.get(id);
      if (existing) return existing;
      const opening = openRuntimeTerminal(orca, input);
      openingRuntimeTerminals.set(id, opening);
      try {
        return await opening;
      } finally {
        if (openingRuntimeTerminals.get(id) === opening) openingRuntimeTerminals.delete(id);
      }
    });
    orca.panels.handle('colab.scripts.pickLocal', (input, ctx) => requestLocalScript(orca, input, ctx.panel.id));
    orca.panels.handle('colab.scripts.schedule', (input, ctx) => scheduleScript(orca, input, sessionSignal(ctx?.signal)));
    orca.panels.handle('colab.scripts.cancel', input => cancelScript(orca, input));

    async function editRelease(input: unknown, clear: boolean) {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      if (!isValidEndpoint(id)) return { ok: false, error: t('runtime-id') };
      const gen = authGeneration;
      if (!clear && !hasLogin(await loadTokens(orca))) return { ok: false, error: t('login-required') };
      const at = clear ? undefined : Math.round(readPositiveFinite(obj.releaseAt) ?? 0);
      if (at !== undefined && at <= nowFn()) return { ok: false, code: 'past_time', error: t('release-future') };
      if (disposed || gen !== authGeneration) return { ok: false, error: t('auth-changed') };
      if (releasingScheduledIds.has(id)) return { ok: false, error: t('runtime-releasing') };
      try {
        if (!await changeRelease(orca, id, at)) return { ok: false, error: t('release-stale') };
      } catch {
        armScheduleTimer(orca);
        if (clear) broadcastScheduleChanged(orca);
        return saveFailure(clear);
      }
      if (disposed || gen !== authGeneration) return { ok: false, error: t('auth-changed') };
      emitLog(orca, 'info', clear ? 'schedule.release.clear' : 'schedule.release.set', { id, releaseAt: at });
      broadcastScheduleChanged(orca);
      return { ok: true, ...scheduleState() };
    }
    orca.panels.handle('colab.schedule.release.set', input => editRelease(input, false));
    orca.panels.handle('colab.schedule.release.clear', input => editRelease(input, true));

    orca.panels.handle('colab.schedule.autoApply.start', async input => {
      const obj = asRecord(input);
      const gen = authGeneration;
      if (!hasLogin(await loadTokens(orca))) return { ok: false, error: t('login-required') };
      await ensureSchedulesLoaded(orca);
      const settings = await loadSettings(orca);
      if (disposed || gen !== authGeneration) return { ok: false, error: t('auth-changed') };
      if (autoApply) return { ok: false, code: 'already_active', error: t('request-active'), ...scheduleState() };
      const now = nowFn();
      let startAt: number | null = null;
      if (obj.startAt !== null && obj.startAt !== undefined) {
        const parsed = readPositiveFinite(obj.startAt);
        if (parsed === undefined || Math.round(parsed) <= now) {
          return { ok: false, code: 'past_time', error: t('time-future') };
        }
        startAt = Math.round(parsed);
      }
      const task = startAutoApply(obj, settings, startAt ?? nowFn());
      if (!task) return { ok: false, error: t('unavailable-hardware') };
      const { hw, targets, highRam, intervalSec, maxAttempts } = task.job;
      autoApply = task;
      try {
        if (startAt !== null) {
          schedulingApply = task;
          await saveAutoApplyState(orca);
          if (autoApply !== task) return { ok: false, error: t('request-cancelled') };
          schedulingApply = null;
          armScheduleTimer(orca);
          broadcastScheduleChanged(orca);
        } else {
          await startDueAutoApply(orca, task, nowFn());
        }
      } catch {
        stopUnsavedApply(orca, task);
        return saveFailure();
      } finally {
        if (schedulingApply === task) schedulingApply = null;
      }
      emitLog(orca, 'info', startAt === null ? 'schedule.autoApply.started' : 'schedule.autoApply.scheduled',
        { hw, targets, highRam, intervalSec, maxAttempts, startAt });
      return { ok: true, ...scheduleState() };
    });

    orca.panels.handle('colab.schedule.autoApply.stop', async () => {
      await ensureSchedulesLoaded(orca);
      abortAutoApply();
      armScheduleTimer(orca);
      broadcastScheduleChanged(orca);
      try { await saveAutoApplyState(orca); }
      catch { return saveFailure(true); }
      emitLog(orca, 'info', 'schedule.autoApply.stopped');
      return { ok: true, stoppedImmediately: true, ...scheduleState() };
    });

    orca.panels.handle('colab.runtimes.mountDrive', (input, ctx) => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      return mountDriveForRuntime(orca, id, obj.skipDryRun === true, ctx?.signal);
    });

    orca.panels.handle('colab.files.list', async (input, ctx) => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      const path = sanitizeColabFilePath(obj.path === undefined ? '' : obj.path);
      if (path === null) return { ok: false, code: 'invalid_path', error: t('invalid-path') };
      const signal = sessionSignal(ctx?.signal);
      return runFileRequest(orca, id, proxy => listColabFiles({
        fetchFn: cancellableFetch(fetchFn, signal), proxyUrl: proxy.url, proxyToken: proxy.token, path,
      }), signal);
    });

    orca.panels.handle('colab.files.read', async (input, ctx) => {
      const obj = asRecord(input);
      const id = typeof obj.id === 'string' ? obj.id.trim() : '';
      const cleanPath = sanitizeColabFilePath(obj.path);
      if (!cleanPath) {
        return { ok: false, code: 'invalid_path', error: t('invalid-path') };
      }
      const mode = obj.mode === undefined ? 'text' : obj.mode;
      if (mode !== 'text' && mode !== 'base64') {
        return { ok: false, code: 'invalid_content', error: t('invalid-mode') };
      }
      const requestId = fileRequestId(obj.requestId);
      const controller = new AbortController();
      const signal = AbortSignal.any([controller.signal, sessionSignal(ctx?.signal)]);
      if (requestId) {
        activeFileReads.get(requestId)?.abort();
        activeFileReads.set(requestId, controller);
      }
      try {
        return await runFileRequest(orca, id, proxy => readColabFile({
          fetchFn, proxyUrl: proxy.url, proxyToken: proxy.token, path: cleanPath, mode, signal,
          onProgress: ({ loaded, total }) => {
            if (!requestId || signal.aborted || disposed) return;
            try {
              orca.panels.post('colab.files.progress', {
                requestId, id, path: cleanPath, loaded, total: Number.isFinite(total) ? total : null,
              });
            } catch { /* Panel closed. */ }
          },
        }), signal);
      } finally {
        if (requestId && activeFileReads.get(requestId) === controller) activeFileReads.delete(requestId);
      }
    });

    function fileRequestId(value: unknown) {
      const id = typeof value === 'string' ? value.trim() : '';
      return id.length <= 128 ? id : '';
    }

    orca.panels.handle('colab.files.cancel', input => {
      const key = fileRequestId(asRecord(input).requestId);
      const controller = activeFileReads.get(key);
      controller?.abort();
      activeFileReads.delete(key);
      return { ok: true, cancelled: !!controller };
    });

    for (const method of ['write', 'mkdir', 'rename', 'delete'] as const) {
      orca.panels.handle('colab.files.' + method, async (input, ctx) => {
        const obj = asRecord(input);
        const id = typeof obj.id === 'string' ? obj.id.trim() : '';
        const path = sanitizeColabFilePath(obj.path);
        const newPath = method === 'rename' ? sanitizeColabFilePath(obj.newPath) : path;
        if (!path || !newPath) return { ok: false, code: 'invalid_path', error: t('invalid-path') };
        const createOnly = obj.createOnly === true;
        const format = obj.format === undefined ? 'text' : obj.format;
        if (method === 'write' && format !== 'text' && format !== 'base64') {
          return { ok: false, code: 'invalid_content', error: t('invalid-format') };
        }
        const signal = sessionSignal(ctx?.signal);
        const paths = path === newPath ? [path] : [path, newPath];
        return withLocks(paths.map(p => fileKey(id, p)), () => {
          const prepared = method === 'write' ? prepareColabFileWrite({
            path, format: format === 'base64' ? 'base64' : 'text', content: obj.content, isNotebook: obj.isNotebook === true,
          }) : null;
          if (prepared && !prepared.ok) return Promise.resolve(prepared);
          return runFileRequest(orca, id, proxy => {
            const target = { fetchFn: cancellableFetch(fetchFn, signal), proxyUrl: proxy.url, proxyToken: proxy.token, path };
            if (prepared) return putPreparedFile(target, prepared, createOnly);
            if (method === 'mkdir') return mkdirColab({ ...target, createOnly });
            if (method === 'rename') return renameColabFile({ ...target, newPath });
            return deleteColabFile(target);
          }, signal);
        });
      });
    }

    orca.panels.handle('colab.connectivity.check', async () => {
      lastConnectivity = await probeColabConnectivity({ fetchFn });
      for (const check of lastConnectivity.checks) {
        if (!check.ok) orca.log(`Connectivity failed host=${check.host} reason=${check.error}`);
      }
      return lastConnectivity;
    });

    orca.panels.handle('colab.settings.save', async input => {
      const obj = asRecord(input);
      if (localeCode(obj.lang)) await language.select(obj.lang);
      const prev = await loadSettings(orca);
      const selection = hardwareSelection(obj, prev);
      if (!selection) return { ok: false, error: t('unavailable-hardware') };
      const next: StoredSettings = {
        authMode: obj.authMode === 'custom' ? 'custom' : (obj.authMode === 'builtin' ? 'builtin' : prev.authMode),
        customClientId: typeof obj.customClientId === 'string' ? obj.customClientId.trim() : prev.customClientId,
        mountDrive: typeof obj.mountDrive === 'boolean' ? obj.mountDrive : prev.mountDrive,
        highRam: typeof obj.highRam === 'boolean' ? obj.highRam : prev.highRam,
        ...selection,
        lang: language.code,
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
      const attempt = await cancelPendingAuth();
      const stale = () => disposed || authAttempt !== attempt;
      const cancelled = { ok: false, code: 'cancelled' };
      const settings = await loadSettings(orca);
      const { authMode, config } = await resolveOAuthConfig(orca, settings, obj);
      const includeDrive = typeof obj.includeDrive === 'boolean' ? obj.includeDrive : settings.mountDrive;
      if (typeof obj.includeDrive === 'boolean' && obj.includeDrive !== settings.mountDrive) {
        await saveSettings(orca, { ...settings, mountDrive: includeDrive });
      }
      const lang = localeCode(obj.lang) ?? language.code;

      if (stale()) return cancelled;
      const pkce = generatePkcePair();
      const server = await startLoopback({ expectedState: pkce.state, lang, translate: translator(lang) });
      let began = nowFn();
      if (stale()) {
        void server.waitForCallback.catch(() => {});
        await server.close().catch(() => {});
        return cancelled;
      }
      const scopes = getRequestedScopes(includeDrive);
      const authUrl = buildGoogleAuthUrl({
        clientId: config.clientId,
        redirectUri: server.redirectUri,
        state: pkce.state,
        codeChallenge: pkce.codeChallenge,
        scopes,
      });

      const currentSession = {
        server, authUrl, controller: new AbortController(),
        progress: loginProgress(attempt, 'callback', began),
      };
      pendingAuth = currentSession;
      const current = () => !disposed && pendingAuth === currentSession;
      const authFetch = cancellableFetch(fetchFn, currentSession.controller.signal);
      const logStage = (result: string) => {
        orca.log(`OAuth stage=${currentSession.progress.stage} result=${result} elapsedMs=${Math.max(0, nowFn() - began)}`);
      };
      const advance = (next: LoginStage) => {
        logStage('ok');
        began = nowFn();
        currentSession.progress = loginProgress(attempt, next, began);
        postLoginProgress(currentSession.progress);
        logStage('started');
      };
      logStage('started');

      void server.waitForCallback
        .then(async ({ code }) => {
          if (!current()) return;
          advance('token');
          const tokens = await exchangeCodeForTokens({
            fetchFn: authFetch,
            config,
            authMode,
            code,
            codeVerifier: pkce.codeVerifier,
            redirectUri: server.redirectUri,
            nowFn,
          });
          if (!current()) return;
          advance('profile');
          const userInfo = await fetchUserProfile({ fetchFn: authFetch, accessToken: tokens.accessToken });
          const profile: StoredProfile = {
            email: userInfo.email,
            authMode,
            scopes: tokens.scope ? parseScopes(tokens.scope) : scopes,
            updatedAt: nowFn(),
          };
          if (!current()) return;
          advance('save');
          const session = await sessions.signIn(tokens, authMode === 'custom' ? config.clientSecret : undefined);
          if (!current()) return;
          const resume = Boolean(pendingOrcaLoginEmail && pendingOrcaLoginEmail === profile.email);
          pendingOrcaLoginEmail = undefined;
          if (!resume) await clearLocalAuth(orca);
          if (!current()) return;
          await rememberSession(orca, session);
          if (!current()) return;
          await orca.storage.set(STORAGE_PROFILE_KEY, profile as unknown as JsonValue);
          if (!current()) return;
          advance('sync');
          if (resume) await restoreSchedulesIfSignedIn(orca);
          if (!current()) return;
          const gen = authGeneration;
          const { account, runtimeRes, hardwareProfiles, runtimeAliases } = await loadRuntimeView(orca, tokens.accessToken);
          if (!current() || gen !== authGeneration) return;
          logStage('ok');
          pendingAuth = null;
          orca.panels.post('colab.auth.changed', {
            signedIn: true,
            profile,
            persisted: true,
            account: account as unknown as JsonValue,
            runtimes: runtimeRes.runtimes as unknown as JsonValue,
            runtimesError: runtimeRes.error,
            hardwareProfiles: hardwareProfiles as unknown as JsonValue,
            runtimeAliases: runtimeAliases as unknown as JsonValue,
            ...taskState(),
          });
        })
        .catch(async err => {
          if (!current()) return;
          const reason = loginFailureReason(err);
          logStage('failed reason=' + reason);
          const existing = await loadTokens(orca).catch(() => null);
          if (!current()) return;
          pendingAuth = null;
          if (err?.message === 'OAuth sign-in cancelled' || hasLogin(existing)) {
            postLoginProgress(currentSession.progress, true);
            return;
          }
          orca.panels.post('colab.auth.changed', {
            signedIn: false,
            profile: null,
            error: loginErrorText(currentSession.progress.stage, reason, translator(lang)),
          });
        });

      return { authUrl, redirectUri: server.redirectUri, pendingAuthProgress: currentSession.progress };
    });

    orca.panels.handle('colab.auth.cancel', async () => {
      await cancelPendingAuth();
      return { ok: true };
    });

    orca.panels.handle('colab.auth.signout', async () => {
      await cancelPendingAuth();
      await loadTokens(orca);
      await sessions.signOut();
      await clearLocalAuth(orca);
      await rememberSession(orca, null);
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

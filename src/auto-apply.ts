import {
  generateNotebookHash, isTpuAccelerator, normalizeTargetAccelerator, type ListedAssignment,
} from './colab-runtime.ts';

export const DEFAULT_RUNTIME = { hw: 'T4', highRam: false, targets: ['T4'] };
type HardwareSelection = Pick<typeof DEFAULT_RUNTIME, 'hw' | 'targets'>;

// Keep the first model as "hw" for older clients and single-runtime commands.
export function hardwareSelection(raw: Record<string, unknown>, defaults = DEFAULT_RUNTIME): HardwareSelection | null {
  const models = raw.targets !== undefined ? raw.targets
    : typeof raw.hw === 'string' && raw.hw.trim() ? [raw.hw] : defaults.targets;
  if (!Array.isArray(models) || !models.length ||
      models.some(id => typeof id !== 'string' || !id.trim())) return null;
  const targets = [...new Set(models.map(normalizeTargetAccelerator))];
  if (targets.length > 1 && targets.some(id => id === 'NONE' || isTpuAccelerator(id))) return null;
  return { hw: targets[0], targets };
}

export type AutoApplyPhase = 'idle' | 'scheduled' | 'requesting' | 'waiting';
export type AutoApplyState = {
  active: boolean;
  phase: AutoApplyPhase;
  hw: string;
  highRam: boolean;
  targets: string[];
  intervalSec: number;
  maxAttempts: number; // 0 means unlimited, including when persisted as JSON.
  attempt: number;
  startAt: number | null;
  nextAttemptAt: number | null;
  attemptDeadlineAt: number | null;
};

type AutoApplyJob = AutoApplyState & { nbh: string };
export type AutoApplyTask = {
  job: AutoApplyJob;
  controller: AbortController;
  // Undefined until allocation. Null if the runtime is unverified or gone.
  confirmed?: ListedAssignment | null;
};

function createTask(job: AutoApplyJob): AutoApplyTask {
  return { job, controller: new AbortController() };
}

function clampScheduleInt(raw: unknown, min: number, max: number, fallback: number): number {
  const n = typeof raw === 'number' ? raw : Number.parseInt(String(raw ?? '').trim(), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

// Only an explicit zero opts into unlimited retries. Invalid values must not do so.
function attemptLimit(raw: unknown): number {
  const value = typeof raw === 'string' && raw.trim() ? Number(raw) : raw;
  if (value === 0) return 0;
  return typeof value === 'number' && Number.isSafeInteger(value) ? Math.max(1, value) : 10;
}

export function hasAttemptsLeft(job: AutoApplyState): boolean {
  return job.maxAttempts === 0 || job.attempt < job.maxAttempts;
}

function initialState(raw: Record<string, unknown>, selected: HardwareSelection, highRam = false): AutoApplyState {
  return {
    active: false, phase: 'idle', attempt: 0,
    startAt: null, nextAttemptAt: null, attemptDeadlineAt: null,
    ...selected,
    highRam: typeof raw.highRam === 'boolean' ? raw.highRam : highRam,
    intervalSec: clampScheduleInt(raw.intervalSec, 1, 3600, 60),
    maxAttempts: attemptLimit(raw.maxAttempts),
  };
}

export function startAutoApply(input: Record<string, unknown>, defaults: typeof DEFAULT_RUNTIME, startAt: number) {
  const selected = hardwareSelection(input, defaults);
  if (!selected) return null;
  return createTask({
    ...initialState(input, selected, defaults.highRam),
    active: true, phase: 'scheduled', startAt, nbh: generateNotebookHash(),
  });
}

export function applyDueAt(job: AutoApplyJob): number {
  return job.startAt ?? job.nextAttemptAt ?? Infinity;
}

export function autoApplySnapshot(active: AutoApplyTask | null): AutoApplyState {
  if (!active) return initialState({}, DEFAULT_RUNTIME);
  const { nbh: _private, ...state } = active.job;
  return state;
}

export function restoreAutoApply(raw: unknown): AutoApplyTask | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const stored = raw as Record<string, unknown>;
  // A legacy pair may already have allocated a runtime. Never replay an
  // interrupted POST or resume its sibling after a successful assignment.
  if (Array.isArray(stored.claimed) && stored.claimed.length) return null;
  const rows: unknown[] = Array.isArray(stored.jobs) ? stored.jobs : [raw];
  let next: AutoApplyJob | null = null;
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const obj = row as Record<string, unknown>;
    const phase = obj.phase;
    if (phase === 'requesting') return null;
    if (obj.active !== true || (phase !== 'scheduled' && phase !== 'waiting')) continue;
    const at = phase === 'scheduled' ? obj.startAt : obj.nextAttemptAt;
    if (typeof at !== 'number' || !Number.isFinite(at) || at <= 0) continue;
    const selected = hardwareSelection(obj);
    if (!selected) continue;
    const state = initialState(obj, selected);
    if (phase === 'scheduled') state.startAt = Math.round(at);
    else {
      state.attempt = clampScheduleInt(obj.attempt, 0, Number.MAX_SAFE_INTEGER, 0);
      if (!state.attempt || !hasAttemptsLeft(state)) continue;
      state.nextAttemptAt = Math.round(at);
    }
    if (next && applyDueAt(next) <= at) continue;
    const id = obj.nbh;
    const nbh = typeof id === 'string' && /^[\w.-]{44}$/.test(id) ? id : generateNotebookHash();
    next = { ...state, active: true, phase, nbh };
  }
  return next ? createTask(next) : null;
}

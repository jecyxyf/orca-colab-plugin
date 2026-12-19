import {
  generateNotebookHash, normalizeTargetAccelerator, type ListedAssignment,
} from './colab-runtime.ts';

export const DEFAULT_RUNTIME = { hw: 'T4', highRam: true, allowSpecMismatch: false };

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

function initialState(raw: Record<string, unknown>, defaults = DEFAULT_RUNTIME): AutoApplyState {
  return {
    active: false, phase: 'idle', attempt: 0,
    startAt: null, nextAttemptAt: null, attemptDeadlineAt: null,
    hw: normalizeTargetAccelerator(typeof raw.hw === 'string' && raw.hw.trim() ? raw.hw.trim() : defaults.hw),
    highRam: typeof raw.highRam === 'boolean' ? raw.highRam : defaults.highRam,
    allowSpecMismatch: typeof raw.allowSpecMismatch === 'boolean' ? raw.allowSpecMismatch : defaults.allowSpecMismatch,
    intervalSec: clampScheduleInt(raw.intervalSec, 10, 3600, 180),
    maxAttempts: clampScheduleInt(raw.maxAttempts, 1, 100, 10),
  };
}

export function startAutoApply(input: Record<string, unknown>, defaults: typeof DEFAULT_RUNTIME, startAt: number) {
  return createTask({
    ...initialState(input, defaults), active: true, phase: 'scheduled', startAt, nbh: generateNotebookHash(),
  });
}

export function applyDueAt(job: AutoApplyJob): number {
  return job.startAt ?? job.nextAttemptAt ?? Infinity;
}

export function autoApplySnapshot(active: AutoApplyTask | null): AutoApplyState {
  if (!active) return initialState({});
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
    const state = initialState(obj, { ...DEFAULT_RUNTIME, highRam: false });
    if (phase === 'scheduled') state.startAt = Math.round(at);
    else {
      state.attempt = clampScheduleInt(obj.attempt, 0, state.maxAttempts, 0);
      if (!state.attempt || state.attempt >= state.maxAttempts) continue;
      state.nextAttemptAt = Math.round(at);
    }
    if (next && applyDueAt(next) <= at) continue;
    const id = obj.nbh;
    const nbh = typeof id === 'string' && /^[\w.-]{44}$/.test(id) ? id : generateNotebookHash();
    next = { ...state, active: true, phase, nbh };
  }
  return next ? createTask(next) : null;
}

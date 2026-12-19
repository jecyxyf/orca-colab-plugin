import {
  generateNotebookHash, isValidEndpoint, normalizeTargetAccelerator, type ListedAssignment,
} from './colab-runtime.ts';

export const DEFAULT_RUNTIME = { hw: 'T4', highRam: true, allowSpecMismatch: false };
const PARALLEL_REQUESTS = 2;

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

export type AutoApplyJob = AutoApplyState & { nbh: string };
export type AutoApplyBatch = {
  jobs: AutoApplyJob[];
  controller: AbortController;
  claimed: Set<string>;
  confirmed: Map<string, ListedAssignment>;
};

function batch(jobs: AutoApplyJob[], claimed: string[] = []): AutoApplyBatch {
  return { jobs, controller: new AbortController(), claimed: new Set(claimed), confirmed: new Map() };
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
  const state = initialState(input, defaults);
  return batch(Array.from({ length: PARALLEL_REQUESTS }, () => ({
    ...state, active: true, phase: 'scheduled', startAt, nbh: generateNotebookHash(),
  })));
}

export function applyDueAt(job: AutoApplyJob): number {
  return job.startAt ?? job.nextAttemptAt ?? Infinity;
}

// The single panel button shows the in-flight request or the earliest countdown.
export function autoApplySnapshot(active: AutoApplyBatch | null): AutoApplyState {
  const jobs = active?.jobs;
  if (!jobs?.length) return initialState({});
  const current = jobs.find(job => job.phase === 'requesting')
    ?? jobs.reduce((a, b) => applyDueAt(a) <= applyDueAt(b) ? a : b);
  const { nbh: _private, ...state } = current;
  return state;
}

export function restoreAutoApply(raw: unknown): AutoApplyBatch | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const stored = raw as Record<string, unknown>;
  // Older versions authorized one job. An interrupted POST is never replayed.
  const rows: unknown[] = Array.isArray(stored.jobs) ? stored.jobs.slice(0, PARALLEL_REQUESTS) : [raw];
  const jobs: AutoApplyJob[] = [];
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const obj = row as Record<string, unknown>;
    const phase = obj.phase;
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
    const id = obj.nbh;
    const nbh = typeof id === 'string' && /^[\w.-]{44}$/.test(id) && !jobs.some(job => job.nbh === id)
      ? id : generateNotebookHash();
    jobs.push({ ...state, active: true, phase, nbh });
  }
  const claimed = Array.isArray(stored.claimed)
    ? stored.claimed.filter(id => typeof id === 'string' && isValidEndpoint(id)).slice(0, PARALLEL_REQUESTS) : [];
  return jobs.length ? batch(jobs, claimed) : null;
}

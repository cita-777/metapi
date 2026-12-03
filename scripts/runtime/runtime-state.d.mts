export type PendingState = {
  schemaVersion: number; taskId: string; targetVersion: string; previousVersion: string | null;
  phase: 'downloading' | 'staging' | 'switching' | 'restarting' | 'health-check';
  rollbackBudget: number; createdAt: string; updatedAt: string;
  reason: 'install' | 'manual-rollback' | 'bootstrap'; rollbackApplied?: boolean;
};
export function writeJsonAtomic(path: string, value: unknown): void;
export function withRuntimeFileLock<T>(runtime: string, name: string, callback: () => T & (T extends PromiseLike<unknown> ? never : unknown), timeoutMs?: number): T;
export function readRuntimeJson(path: string, normalize?: (value: unknown) => unknown): unknown;
export function normalizePending(value: unknown): PendingState | null;
export function readPending(runtime: string): PendingState | null;
export function writePending(runtime: string, value: PendingState): PendingState;
export function removePending(runtime: string): void;
export function patchRuntimeState(runtime: string, patch: Record<string, unknown>): unknown;
export function processIdentity(pid: number): string | null;
export function acquireRuntimeUpdateLock(runtime: string, taskId: string): () => void;

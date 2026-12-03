import type { PendingState } from './runtime-state.mjs';
export function writeJsonAtomicAsync(path: string, value: unknown): Promise<void>;
export function withRuntimeFileLockAsync<T>(runtime: string, name: string, callback: () => T | Promise<T>, timeoutMs?: number): Promise<T>;
export function readRuntimeJsonAsync(path: string, normalize?: (value: unknown) => unknown, cleanup?: boolean): Promise<unknown>;
export function readPendingAsync(runtime: string): Promise<PendingState | null>;
export function writePendingAsync(runtime: string, value: PendingState): Promise<PendingState>;
export function removePendingAsync(runtime: string): Promise<void>;
export function patchRuntimeStateAsync(runtime: string, patch: Record<string, unknown>): Promise<unknown>;
export function acquireRuntimeUpdateLockAsync(runtime: string, taskId: string): Promise<() => Promise<void>>;

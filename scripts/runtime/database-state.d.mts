import type { DatabaseCompatibility } from './update-contract.mjs';
export function databaseDialect(env: NodeJS.ProcessEnv): 'sqlite' | 'mysql' | 'postgres';
export function databaseFloorPath(env?: NodeJS.ProcessEnv, cwd?: string): string | null;
export function readDatabaseHighWater(runtime: string, env?: NodeJS.ProcessEnv): DatabaseCompatibility | null;
export function recordDatabaseAttempt(runtime: string, manifest: { version: string; databaseCompatibility: DatabaseCompatibility | null }, phase: string, env?: NodeJS.ProcessEnv): void;

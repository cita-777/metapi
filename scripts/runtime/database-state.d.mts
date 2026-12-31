import type { DatabaseCompatibility } from './update-contract.mjs';
export function databaseDialect(env: NodeJS.ProcessEnv): 'sqlite' | 'mysql' | 'postgres';
export function externalDatabaseIdentity(dialect: 'postgres' | 'mysql', url: string, ssl?: boolean, env?: NodeJS.ProcessEnv): string;
export function databaseFloorPath(env?: NodeJS.ProcessEnv, cwd?: string): string | null;
export function readDatabaseHighWater(runtime: string, env?: NodeJS.ProcessEnv): DatabaseCompatibility | null;
export function recordDatabaseAttempt(runtime: string, manifest: { version: string; databaseCompatibility: DatabaseCompatibility | null }, phase: string, env?: NodeJS.ProcessEnv): void;

export function normalizeSqliteTarget(value: string): string;
export function resolveRuntimeSqlitePath(url: string, dataDir: string, cwd?: string): string;
export function readDatabaseHighWaterAsync(runtime: string, env?: NodeJS.ProcessEnv): Promise<DatabaseCompatibility | null>;
export function recordDatabaseAttemptAsync(runtime: string, manifest: { version: string; databaseCompatibility: DatabaseCompatibility | null }, phase: string, env?: NodeJS.ProcessEnv): Promise<void>;

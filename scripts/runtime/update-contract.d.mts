export type ReleaseChannel = 'stable' | 'development';
export type ReleaseVersion = { raw: string; normalized: string; major: number; minor: number; patch: number; development: number | null; channel: ReleaseChannel };
export type DatabaseCompatibility = { schemaFingerprint: string; migrations: Array<{ id: string; hash: string }> };
export function isUpdateTaskId(value: unknown): value is string;
export function parseReleaseVersion(input: unknown): ReleaseVersion | null;
export function compareReleaseVersions(left: string | ReleaseVersion | null | undefined, right: string | ReleaseVersion | null | undefined): number | null;
export function releaseChannel(version: unknown): ReleaseChannel | null;
export function normalizeDatabaseCompatibility(value: unknown): DatabaseCompatibility | null;
export function canRunDatabaseContract(target: unknown, highWater: unknown, allowForward?: boolean): boolean;

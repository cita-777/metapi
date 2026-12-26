import type { ManagementSite } from '../server/shared/managementResources.js';

export declare const modelKeyRebuildWarning: string;
export declare function usesManagementKey(platform: unknown): boolean;
export declare function getSiteConnectionModes(platform: string, providerSite: boolean): NonNullable<ManagementSite['connectionModes']>;

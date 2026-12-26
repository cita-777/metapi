import type { ManagementSite } from '../server/shared/managementResources.js';

export declare function getSiteConnectionModes(platform: string, providerSite: boolean): NonNullable<ManagementSite['connectionModes']>;

export declare const PLATFORM_ALIASES: Record<string, string>;
export declare function normalizePlatformAlias(platform: unknown): string;
export declare function detectPlatformByUrlHint(url: string, options?: { allowRemoteCliProxyPort?: boolean }): string | undefined;

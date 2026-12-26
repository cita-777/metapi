export declare const OPENROUTER_URL: string;
export declare function normalizeOpenRouterUrl(url: string): string;
export declare const PLATFORM_ALIASES: Record<string, string>;
export declare function isRetiredPlatform(value: unknown): boolean;
export declare function hasRetiredPlatformBrand(value: unknown): boolean;
export declare function shouldSkipPlatformProbe(url: string): boolean;
export declare function normalizePlatformAlias(platform: unknown): string;
export declare function detectPlatformByUrlHint(url: string, options?: { allowRemoteCliProxyPort?: boolean }): string | undefined;

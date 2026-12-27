export type OfficialBalanceProvider = Readonly<{
  origin: string;
  path: string;
  currency: 'multi' | 'CNY' | 'USD';
}>;

export declare const OFFICIAL_BALANCE_PROVIDERS: Readonly<Record<'deepseek' | 'moonshot' | 'moonshotIntl', OfficialBalanceProvider>>;
export declare function resolveOfficialBalanceProvider(platform: string, baseUrl: string): OfficialBalanceProvider | null;
export declare const BALANCE_CNY_PER_USD: Readonly<{ default: number; min: number; max: number }>;

export type BalanceConversion = {
  cny: number;
  usd?: number;
  cnyPerUsd: number;
};

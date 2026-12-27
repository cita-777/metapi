export type SiteInitializationPresetId =
  | 'codingplan-openai'
  | 'codingplan-claude'
  | 'zhipu-coding-plan-openai'
  | 'zhipu-coding-plan-claude'
  | 'deepseek-openai'
  | 'deepseek-claude'
  | 'moonshot-openai'
  | 'moonshot-claude'
  | 'moonshot-intl-openai'
  | 'moonshot-intl-claude'
  | 'minimax-openai'
  | 'minimax-claude'
  | 'modelscope-openai'
  | 'modelscope-claude'
  | 'doubao-coding-openai'
  | 'openrouter'
  | 'orcarouter-openai'
  | 'infistar-openai'
  | 'cheaperinference-openai'
  | 'nodecode-openai';
export type SiteInitializationPreset = {
  id: SiteInitializationPresetId;
  label: string;
  providerLabel: string;
  description: string;
  platform: string;
  defaultUrl?: string;
  initialSegment: 'session' | 'apikey';
  recommendedSkipModelFetch: boolean;
  skipModelValidationOnKeyChange?: boolean;
  recommendedModels: string[];
  docsUrl?: string;
};

export declare function listSiteInitializationPresets(): SiteInitializationPreset[];
export declare function getSiteInitializationPreset(id: string | null | undefined): SiteInitializationPreset | null;
export declare function detectSiteInitializationPreset(url: string, platform?: string | null): SiteInitializationPreset | null;

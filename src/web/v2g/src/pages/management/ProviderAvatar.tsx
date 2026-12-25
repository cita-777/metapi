import { BrandAvatar } from '@/components/shared/BrandAvatar';

/** 图标按提供商取，不按连接名称猜。 */
const PROVIDER_BRAND: Record<string, string> = {
  codex: 'gpt',
  claude: 'claude',
  'gemini-cli': 'gemini',
  antigravity: 'gemini',
};

export function ProviderAvatar({ provider, size = 32 }: { provider: string | null; size?: number }) {
  return <BrandAvatar model={PROVIDER_BRAND[provider ?? ''] ?? provider ?? '?'} size={size} />;
}

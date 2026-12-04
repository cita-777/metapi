import { computed } from 'vue';
import { useData, withBase } from 'vitepress';
import english from './locales/en.json';
import chinese from './locales/zh-CN.json';
import { resolveDocLink } from '../localeLinks';

export type HomeMessageKey = keyof typeof chinese;
export const homeMessages: Record<'en' | 'zh-CN', Record<HomeMessageKey, string>> = {
  en: english,
  'zh-CN': chinese,
};

export function useSiteLocale() {
  const { lang, theme } = useData();
  const locale = computed(() => lang.value.startsWith('zh') ? 'zh-CN' : 'en');
  const t = (key: HomeMessageKey) => homeMessages[locale.value][key];
  const docLink = (path: string) => {
    return withBase(resolveDocLink(path, locale.value === 'en' ? 'en' : 'zh', theme.value.englishPages ?? []));
  };
  return { locale, t, docLink };
}

import DefaultTheme, { type DefaultTheme as ThemeTypes } from 'vitepress/theme';
import { dataSymbol, useData } from 'vitepress';
import { computed, defineComponent, h, provide } from 'vue';
import { hasLocaleCounterpart } from '../localeLinks';
import HomePage from './HomePage.vue';
import './style.css';
import './landingMotion.css';

export default {
  extends: DefaultTheme,
  Layout: defineComponent({
    setup() {
      const data = useData<ThemeTypes.Config & { englishPages?: string[] }>();
      const theme = computed(() => ({
        ...data.theme.value,
        // 没有对应译文时，原生语言菜单切换到英文首页。
        i18nRouting: hasLocaleCounterpart(data.page.value.relativePath, data.theme.value.englishPages ?? []),
      }));
      provide(dataSymbol, { ...data, theme });
      return () => h(DefaultTheme.Layout, null, {
        'home-hero-before': () => h(HomePage),
      });
    },
  }),
};

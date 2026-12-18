import { STORYBOOK_TEST_INITIAL_GLOBALS_PROVIDE_KEY, STORYBOOK_TEST_PROVIDE_KEY } from '@storybook/addon-vitest/constants';
import { storybookTest } from '@storybook/addon-vitest/vitest-plugin';
import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';
import webConfig from '../vite.config';
import { DEFAULT_PALETTE, THEME_PALETTES } from '../src/state/theme';
import { viewports } from './viewports';
import { layoutReporter } from './reporter';

const configDir = import.meta.dirname;
const palette = process.env.STORYBOOK_PALETTE ?? DEFAULT_PALETTE;
if (!THEME_PALETTES.some(item => item.id === palette)) throw new Error('未知配色 ' + palette);

const matrix = (['desktop', 'phone'] as const).flatMap(viewport =>
  ['light', 'dark'].map(mode => ({
    viewport, mode, palette,
    size: [viewports[viewport].styles.width, viewports[viewport].styles.height].map(parseFloat).join('x'),
  })),
);

export default defineConfig({
  resolve: webConfig.resolve,
  plugins: [...webConfig.plugins!, storybookTest({ configDir })],
  test: {
    reporters: ['default', layoutReporter(matrix)],
    setupFiles: [configDir + '/measure.ts'],
    fileParallelism: false,
    browser: {
      enabled: true,
      headless: true,
      // 使用 Liquid Charts 内置平面渲染，避免无头 Chromium 的 SwiftShader 阻塞绘制。
      provider: playwright({
        launchOptions: { args: ['--disable-webgl'] },
        contextOptions: { reducedMotion: 'reduce' },
      }),
      instances: matrix.map(({ viewport, mode, palette }) => ({
        name: [viewport, mode, palette].join('-'),
        browser: 'chromium',
        provide: {
          [STORYBOOK_TEST_PROVIDE_KEY]: { a11y: false },
          [STORYBOOK_TEST_INITIAL_GLOBALS_PROVIDE_KEY]: { mode, palette, viewport: { value: viewport } },
        },
      })),
    },
  },
});

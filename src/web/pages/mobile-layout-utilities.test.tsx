// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';
import MobileDrawer from '../components/MobileDrawer.js';
import { installStylesheet, renderDom } from '../test-utils/renderer.js';
import { MOBILE_MEDIA_QUERY } from '../components/mobileLayout.js';

const stylesheet = readFileSync('src/web/index.css', 'utf8');

describe('Mobile layout utilities', () => {
  it('allows page actions and pagination controls to wrap on narrow screens', () => {
    const sheet = installStylesheet(stylesheet);
    const rules = Array.from(sheet.cssRules);
    const mobileRules = rules.flatMap((rule) =>
      rule instanceof CSSMediaRule && rule.conditionText === MOBILE_MEDIA_QUERY ? Array.from(rule.cssRules) : [],
    );
    const styleRule = (selectorText: string, style: Record<string, string>) =>
      expect.objectContaining({ selectorText, style: expect.objectContaining(style) });

    expect(mobileRules).toContainEqual(styleRule('.page-actions', { width: '100%', flexWrap: 'wrap' }));
    expect(mobileRules).toContainEqual(styleRule('.pagination', { flexWrap: 'wrap' }));
    expect(rules).toContainEqual(styleRule('.pagination-size', { flexWrap: 'wrap' }));
  });
});

it('右侧抽屉从右边移入，关闭时向右移出', async () => {
  const sheet = installStylesheet(stylesheet);
  await renderDom(<MobileDrawer open side="right" onClose={vi.fn()} title="详情">抽屉内容</MobileDrawer>);
  const panel = document.querySelector<HTMLElement>('[role="dialog"]')!;
  const transforms = () => {
    const animation = getComputedStyle(panel).animation.split(/\s+/);
    const frames = Array.from(sheet.cssRules).find((rule): rule is CSSKeyframesRule => (
      rule instanceof CSSKeyframesRule && animation.includes(rule.name)
    ));
    return ['0%', '100%'].map((key) => frames?.findRule(key)?.style.transform);
  };
  expect(transforms()).toEqual(['translateX(100%)', 'translateX(0)']);
  await act(async () => panel.querySelector('button')!.click());
  expect(transforms()).toEqual(['translateX(0)', 'translateX(100%)']);
});

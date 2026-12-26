import assert from 'node:assert/strict';
import { test } from 'node:test';
import { JSDOM } from 'jsdom';
import { checkLayout, type Layout, type TextBox } from '../../../src/web/v2g/.storybook/invariants';
import { alternatives } from '../../../src/web/v2g/.storybook/layout';
import { compare, type Entry } from '../../../src/web/v2g/.storybook/ratchet';
import { evaluateStoryReadiness } from '../../../src/web/v2g/.storybook/readiness';

const layout: Layout = { mobile: true, viewportWidth: 375, pageWidth: 375, texts: [], boxes: [] };
const text: TextBox = {
  path: 'p', text: '模型 123', scrollWidth: 102, clientWidth: 100, ellipsis: true, alternatives: [],
};

test('文本容差 1px，只有省略号和完整替代文本同时存在才豁免', () => {
  const errors = (changes: Partial<TextBox>) => checkLayout({ ...layout, texts: [{ ...text, ...changes }] });
  assert.deepEqual(errors({ scrollWidth: 101 }), []);
  assert.equal(errors({})[0].rule, 'text-overflow');
  assert.equal(errors({ alternatives: ['模型 12'] }).length, 1);
  assert.equal(errors({ alternatives: [text.text], ellipsis: false }).length, 1);
  assert.deepEqual(errors({ alternatives: ['模型   123'] }), []);
});

test('读取标题、控件无障碍名称与关联 tooltip，排除弹窗反向引用的标题', () => {
  const { document } = new JSDOM(`
    <div role="dialog" aria-labelledby="heading"><h2 id="heading">模型 123</h2></div>
    <span title="完整标题"></span>
    <button aria-label="完整名称"><span></span></button>
    <div aria-describedby="tip"></div><div role="tooltip" id="tip">提示内容</div>
    <div aria-labelledby="label"></div><div id="label">型号</div>
  `).window;
  const values = (selector: string) => alternatives(document.querySelector(selector)!);
  assert.deepEqual(values('h2'), []);
  assert.deepEqual(values('span[title]'), ['完整标题']);
  assert.deepEqual(values('button span'), ['完整名称']);
  assert.deepEqual(values('[aria-describedby]'), ['提示内容']);
  assert.deepEqual(values('[aria-labelledby=label]'), ['型号']);
});

test('两轴均超过 1px 才算遮挡，控件与自己的标签不冲突，多行只报一对', () => {
  const button = { path: 'button', control: true, rect: { left: 0, right: 10, top: 0, bottom: 10 } };
  const label = { path: 'button > span', rect: { left: 1, right: 5, top: 1, bottom: 8 } };
  const errors = (left: number, top: number) => {
    const other = { path: 'p', rect: { left, top, right: 20, bottom: 20 } };
    return checkLayout({ ...layout, boxes: [button, label, other, other] });
  };
  assert.deepEqual(errors(9, 3), []);
  assert.deepEqual(errors(7, 9), []);
  assert.deepEqual(errors(7, 8), [{ rule: 'overlap', path: 'button ↔ p', measurements: { width: 3, height: 2 } }]);
});

test('页面级横滚仅检查移动端，不放过 1px', () => {
  assert.deepEqual(checkLayout(layout), []);
  assert.equal(checkLayout({ ...layout, pageWidth: 376 })[0].rule, 'page-overflow');
  assert.deepEqual(checkLayout({ ...layout, mobile: false, pageWidth: 376 }), []);
});

test('同一 story 中一处修复和一处新增不能抵消，收紧结果只保留交集', () => {
  const item: Entry = { storyId: 'sample', viewport: '375x812', theme: 'light', rule: 'text-overflow', path: 'p' };
  const old = { ...item, path: 'h1' };
  const current = { ...item, palette: 'mono', measurements: { scrollWidth: 200, clientWidth: 90 } };
  const added = { ...current, theme: 'dark' };
  assert.deepEqual(compare([item, old], [current, added]), { retained: [item], removed: [old], added: [added] });
  assert.throws(() => compare([item, item], []), /重复/);
});

test('普通场景请求失败渲染 [role=alert] 时立即判定失败，空态和错误态按各自标志判定', () => {
  const failedNormal = new JSDOM('<main><p role="alert">读取失败</p></main>').window.document;
  assert.equal(evaluateStoryReadiness('v2g-日志--normal', failedNormal).status, 'failed');

  const readyNormal = new JSDOM('<main><table><tbody><tr><td>row</td></tr></tbody></table></main>').window.document;
  assert.equal(evaluateStoryReadiness('v2g-日志--normal', readyNormal).status, 'ready');

  const readyEmpty = new JSDOM('<main><p>暂无日志</p></main>').window.document;
  assert.equal(evaluateStoryReadiness('v2g-日志--empty', readyEmpty).status, 'ready');
  assert.equal(evaluateStoryReadiness('v2g-日志--empty', failedNormal).status, 'failed');

  assert.equal(evaluateStoryReadiness('v2g-日志--error', failedNormal).status, 'ready');
  assert.equal(evaluateStoryReadiness('v2g-日志--error', readyEmpty).status, 'pending');

  const loadingMainDoc = new JSDOM('<main><div>加载中</div></main>').window.document;
  const routeLoading = evaluateStoryReadiness('v2g-路由详情--loading', loadingMainDoc);
  assert.equal(routeLoading.status, 'ready');
  if (routeLoading.status === 'ready') {
    assert.equal(routeLoading.root, loadingMainDoc.querySelector('main'));
  }
  assert.equal(evaluateStoryReadiness('v2g-路由详情--loading', failedNormal).status, 'failed');
});

test('路由详情弹窗仍透明时继续等待，显示后才算就绪', () => {
  const { document } = new JSDOM('<main><p>路由</p></main><div data-workbench-modal style="opacity: 0"><h2>编辑路由</h2></div>').window;
  assert.equal(evaluateStoryReadiness('v2g-路由详情--normal', document).status, 'pending');

  const modal = document.querySelector<HTMLElement>('[data-workbench-modal]')!;
  modal.style.opacity = '1';
  assert.deepEqual(evaluateStoryReadiness('v2g-路由详情--normal', document), { status: 'ready', root: modal });
});

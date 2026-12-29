// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  chooseOption,
  confirmWith,
  copied,
  renderPage,
  reply,
  server,
  setupPageTests,
} from '@/testing/page';
import type { RuntimeSettingsView } from '../../../domain/operationsContracts';
import { settings as base } from '../demo/fixtures/settings';
import SettingsPage from './SettingsPage';

setupPageTests();

const RUNTIME = 'POST /api/trpc/settings.save';
let stored: RuntimeSettingsView;

/** 保存后再读取时返回新值，和真实的服务器一样。 */
function serve(change: Partial<RuntimeSettingsView> = {}) {
  stored = {
    ...base,
    checkinCron: '0 8 * * *',
    balanceRefreshCron: '0 * * * *',
    logCleanupCron: '0 3 * * *',
    tokenRouterFailureCooldownMaxSec: 2592000,
    routingWeights: {
      baseWeightFactor: 0.5,
      valueScoreFactor: 0.5,
      costWeight: 0.4,
      balanceWeight: 0.3,
      usageWeight: 0.3,
    },
    currentAdminIp: '192.0.2.10',
    proxyTokenMasked: 'sk-1****abcd',
    ...change,
  };
  server.on({
    'GET /api/trpc/settings.read': () => stored,
    'GET /api/trpc/credentials.info': { masked: 'test****oken' },
    'GET /api/trpc/catalog.models': { models: [] },
    [RUNTIME]: ({ body }: { body: Partial<RuntimeSettingsView> }) => {
      stored = { ...stored, ...body };
      const fields = Object.keys(body).filter(key => key !== 'clearSecrets');
      return {
        success: true, message: '设置已保存', persistedFields: fields,
        application: { state: 'applied', appliedFields: fields, pendingFields: [], restartRequired: false },
      };
    },
  });
}

const open = (section: string, width?: number) =>
  renderPage(<SettingsPage />, { path: `/settings#${section}`, width });
const dock = () => screen.queryByRole('toolbar', { name: '未保存的设置' });
const save = () => fireEvent.click(within(dock()!).getByRole('button', { name: '保存' }));
const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const saved = () => server.requests(RUNTIME).map(({ body }) => body);

beforeEach(() => serve());

describe('保存设置', () => {
  it('手机上兼容缺少协议选路的旧设置，保存后回显且不改端点回退开关', async () => {
    serve({ protocolRoutingMode: undefined, disableCrossProtocolFallback: true });
    open('request', 375);
    const group = within(await screen.findByRole('group', { name: '协议选路' }));
    expect(group.getByRole('button', { pressed: true }).textContent).toBe('沿用现状');
    fireEvent.click(group.getByRole('button', { name: '优先同协议' }));
    expect(screen.getByText(/先用支持请求协议的通道/)).toBeTruthy();
    fireEvent.click(group.getByRole('button', { name: '仅同协议' }));
    expect(screen.getByText(/未知.*模型详情/)).toBeTruthy();
    save();
    await waitFor(() => expect(dock()).toBeNull());
    expect(saved()).toEqual([{ protocolRoutingMode: 'strict' }]);
    expect(group.getByRole('button', { pressed: true }).textContent).toBe('仅同协议');
    fireEvent.click(await screen.findByRole('button', { name: '高级设置' }));
    expect(await screen.findByRole('switch', { name: '失败时不换用其他协议', checked: true })).toBeTruthy();
  });

  it('协议选路保存失败会提示并保留草稿，放弃可恢复', async () => {
    serve({ protocolRoutingMode: 'prefer' });
    server.on({ [RUNTIME]: reply(400, { message: '协议选路保存失败' }) });
    open('request');
    const group = within(await screen.findByRole('group', { name: '协议选路' }));
    fireEvent.click(group.getByRole('button', { name: '仅同协议' }));
    save();
    expect((await screen.findByRole('alert')).textContent).toContain('协议选路保存失败');
    expect(group.getByRole('button', { pressed: true }).textContent).toBe('仅同协议');
    fireEvent.click(within(dock()!).getByRole('button', { name: '放弃' }));
    expect(group.getByRole('button', { pressed: true }).textContent).toBe('优先同协议');
  });

  it('改动后才出现保存条，只提交改过的字段，保存后收起', async () => {
    open('general');
    await screen.findByLabelText('工作区名称');
    expect(dock()).toBeNull();
    type('工作区名称', ' 家里的服务器 ');
    expect(within(dock()!).getByText('1 项改动')).toBeTruthy();
    save();
    await waitFor(() => expect(dock()).toBeNull());
    expect(saved()).toEqual([{ workspaceName: '家里的服务器' }]);
    expect(screen.getByLabelText('工作区名称')).toHaveProperty('value', '家里的服务器');
  });

  it('放弃后恢复成服务器上的值，不发请求', async () => {
    open('general');
    await screen.findByLabelText('工作区名称');
    type('工作区名称', '临时');
    fireEvent.click(within(dock()!).getByRole('button', { name: '放弃' }));
    expect(dock()).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('tabpanel', { name: /通用/ }));
    expect(screen.getByLabelText('工作区名称')).toHaveProperty('value', '示例');
    expect(server.writes()).toEqual([]);
  });

  it('改回原来的值就不再算改动', async () => {
    open('general');
    await screen.findByLabelText('工作区名称');
    type('工作区名称', '临时');
    type('工作区名称', '示例');
    expect(dock()).toBeNull();
  });

  it('服务器拒绝时说明原因，填写的内容还在', async () => {
    server.on({ [RUNTIME]: reply(400, { message: '名称已被使用' }) });
    open('general');
    await screen.findByLabelText('工作区名称');
    type('工作区名称', '新名称');
    save();
    expect((await screen.findByRole('alert')).textContent).toContain('名称已被使用');
    expect(screen.getByLabelText('工作区名称')).toHaveProperty('value', '新名称');
    expect(dock()).toBeTruthy();
  });

  it('别的分区里有填错的内容时，保存会跳过去并停在那一项上', async () => {
    const view = open('general');
    await screen.findByLabelText('工作区名称');
    type('工作区名称', '');
    fireEvent.click(screen.getByRole('tab', { name: /定时任务/ }));
    expect(view.address()).toBe('/settings#schedule');
    save();
    await waitFor(() => expect(view.address()).toBe('/settings#general'));
    const input = await screen.findByLabelText('工作区名称');
    expect(screen.getByRole('alert').textContent).toBe('不能为空');
    await waitFor(() => expect(document.activeElement).toBe(input));
    expect(server.writes()).toEqual([]);
  });

  it('切换分区不会丢掉没保存的改动', async () => {
    open('general');
    await screen.findByLabelText('工作区名称');
    type('工作区名称', '新名称');
    fireEvent.click(screen.getByRole('tab', { name: /定时任务/ }));
    fireEvent.click(await screen.findByRole('tab', { name: /通用/ }));
    expect(await screen.findByLabelText('工作区名称')).toHaveProperty('value', '新名称');
  });

  it('旧版的地址仍然打开对应的分区', async () => {
    open('admin');
    expect(await screen.findByText('管理员令牌')).toBeTruthy();
    expect(screen.getByRole('tab', { name: /访问与安全/ }).getAttribute('aria-selected')).toBe('true');
  });

  it('保存已提交但调度未生效时清掉草稿，重试只重新应用', async () => {
    serve({ checkinEnabled: true });
    const apply = 'POST /api/trpc/settings.applyPending';
    server.on({
      [RUNTIME]: () => {
        stored = { ...stored, checkinEnabled: false, pendingFields: ['checkinEnabled'], restartRequired: true };
        return {
          success: false, persistedFields: ['checkinEnabled'], message: '设置已保存，调度待生效',
          application: { state: 'pending', pendingFields: ['checkinEnabled'], appliedFields: [], restartRequired: true },
        };
      },
      [apply]: () => {
        stored = { ...stored, pendingFields: [], restartRequired: false };
        return { success: true, message: '运行设置已生效', pendingFields: [], restartRequired: false };
      },
    });
    open('schedule');
    fireEvent.click(await screen.findByRole('switch', { name: '自动签到', checked: true }));
    save();
    const retry = await screen.findByRole('button', { name: '重新应用' });
    await waitFor(() => expect(dock()).toBeNull());
    expect(screen.getByRole('switch', { name: '自动签到', checked: false })).toBeTruthy();
    fireEvent.click(retry);
    await waitFor(() => expect(screen.queryByText('有设置还没有生效')).toBeNull());
    expect(server.writes()).toEqual([RUNTIME, apply]);
    expect(saved()).toEqual([{ checkinEnabled: false }]);
  });

  it('没有生效的设置写明是哪几项，可以重新应用', async () => {
    serve({ pendingFields: ['checkinCron'] });
    server.on({
      'POST /api/trpc/settings.applyPending': () => {
        stored = { ...stored, pendingFields: [] };
        return { success: true, message: '运行设置已生效', pendingFields: [], restartRequired: false };
      },
    });
    open('general');
    expect(await screen.findByText('签到时间')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '重新应用' }));
    await waitFor(() => expect(screen.queryByText('有设置还没有生效')).toBeNull());
  });
});

describe('路由与请求', () => {
  const advanced = async () => {
    fireEvent.click(await screen.findByRole('button', { name: '高级设置' }));
  };

  it('0 显示成“不限”，留空保存时提交 0', async () => {
    open('request');
    const limit = await screen.findByLabelText('全局并发上限');
    expect(limit).toHaveProperty('value', '');
    expect(limit.getAttribute('placeholder')).toBe('不限');
    type(/^请求总超时/, '');
    save();
    await waitFor(() => expect(saved()).toEqual([{ proxyRequestTimeoutSec: 0 }]));
  });

  it('很大的秒数按天显示，换单位后按新单位保存', async () => {
    open('request');
    await advanced();
    const input = await screen.findByLabelText('失败冷却上限');
    expect(input).toHaveProperty('value', '30');
    await chooseOption('失败冷却上限的单位', '小时');
    fireEvent.change(input, { target: { value: '1.5' } });
    expect(input).toHaveProperty('value', '1.5');
    save();
    await waitFor(() => expect(saved()).toEqual([{ tokenRouterFailureCooldownMaxSec: 5400 }]));
  });

  it('选一种偏好，五项权重一起换掉', async () => {
    open('request');
    await advanced();
    const group = await screen.findByRole('group', { name: '全局路由权重' });
    expect(within(group).getByRole('button', { pressed: true }).textContent).toBe('均衡');
    fireEvent.click(within(group).getByRole('button', { name: '成本优先' }));
    expect(screen.getByLabelText('成本')).toHaveProperty('value', '0.75');
    save();
    await waitFor(() =>
      expect(saved()).toEqual([
        {
          routingWeights: {
            baseWeightFactor: 0.35,
            valueScoreFactor: 0.65,
            costWeight: 0.75,
            balanceWeight: 0.15,
            usageWeight: 0.1,
          },
        },
      ]),
    );
  });

  it('自己改过权重以后，不再算作任何一种偏好', async () => {
    open('request');
    await advanced();
    fireEvent.change(await screen.findByLabelText('成本'), { target: { value: '0.9' } });
    const group = screen.getByRole('group', { name: '全局路由权重' });
    expect(within(group).queryByRole('button', { pressed: true })).toBeNull();
  });

  it('权重填错时，保存会停在填错的那一项，并念出原因', async () => {
    open('request');
    await advanced();
    fireEvent.change(await screen.findByLabelText('成本'), { target: { value: '-1' } });
    save();
    const input = screen.getByLabelText('成本');
    await waitFor(() => expect(document.activeElement).toBe(input));
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(input.getAttribute('aria-describedby')!)?.textContent).toBe(
      '每一项都要填不小于 0 的数字',
    );
    expect(screen.getByLabelText('余额').getAttribute('aria-invalid')).toBeNull();
    expect(server.writes()).toEqual([]);
  });
});

describe('Payload 规则', () => {
  const openRules = async () => {
    open('request');
    fireEvent.click(await screen.findByRole('button', { name: '高级设置' }));
    fireEvent.click(await screen.findByRole('button', { name: '编辑Payload 规则' }));
    return within(await screen.findByRole('dialog', { name: 'Payload 规则' }));
  };
  const fill = (rule: HTMLElement, label: string, value: string) =>
    fireEvent.change(within(rule).getByLabelText(label), { target: { value } });

  it('逐条填写，保存时换成服务器要的格式', async () => {
    const editor = await openRules();
    fireEvent.click(editor.getByRole('button', { name: '添加规则' }));
    const rule = editor.getByRole('listitem', { name: '第 1 条' });
    fill(rule, '模型', 'demo-*');
    fill(rule, '字段', 'top_p');
    await chooseOption('动作', '强制覆盖');
    await chooseOption('值的类型', 'JSON');
    fill(rule, '值', '0.7');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Payload 规则' })).toBeNull());
    expect(saved()).toEqual([
      {
        payloadRules: {
          default: [],
          'default-raw': [],
          override: [{ models: [{ name: 'demo-*' }], params: { top_p: 0.7 } }],
          'override-raw': [],
          filter: [],
        },
      },
    ]);
    expect(await screen.findByText('1 条')).toBeTruthy();
  });

  it('旧平台规则保留原范围，编辑后仍按原标识保存', async () => {
    serve({ payloadRules: { filter: [{ models: [{ name: 'demo-a', protocol: 'anyrouter' }], params: ['user'] }] } });
    const editor = await openRules();
    const rule = editor.getByRole('listitem', { name: '第 1 条' });
    expect(within(rule).getByText('AnyRouter')).toBeTruthy();
    fill(rule, '模型', 'demo-b');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await waitFor(() => expect(saved()[0]).toMatchObject({
      payloadRules: { filter: [{ models: [{ name: 'demo-b', protocol: 'anyrouter' }], params: ['user'] }] },
    }));
  });

  it('可以直接用 Codex 高推理的预设', async () => {
    const editor = await openRules();
    fireEvent.click(editor.getByRole('button', { name: 'Codex 默认高推理' }));
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await waitFor(() => expect(saved()).toHaveLength(1));
    expect(saved()[0]).toMatchObject({
      payloadRules: {
        default: [
          { models: [{ name: 'gpt-*', protocol: 'codex' }], params: { 'reasoning.effort': 'high' } },
        ],
      },
    });
  });

  it('没填完时说明是第几条，不保存', async () => {
    const editor = await openRules();
    fireEvent.click(editor.getByRole('button', { name: '添加规则' }));
    fill(editor.getByRole('listitem', { name: '第 1 条' }), '模型', 'demo-*');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    expect(editor.getByRole('alert').textContent).toBe('第 1 条规则缺少字段路径');
    expect(server.writes()).toEqual([]);
  });

  it('两种编辑方式互相切换，内容一致；JSON 写错时留在原处', async () => {
    serve({
      payloadRules: {
        'override-raw': [{ models: [{ name: 'demo-a' }], params: { stop: '["x"]' } }],
        filter: [{ models: [{ name: 'demo-b' }], params: ['user'] }],
      },
    });
    const editor = await openRules();
    expect(editor.getAllByRole('listitem')).toHaveLength(2);
    fireEvent.click(editor.getByRole('button', { name: 'JSON' }));
    const text = editor.getByRole('textbox', { name: 'Payload 规则' });
    expect(JSON.parse((text as HTMLTextAreaElement).value)).toEqual(stored.payloadRules);
    fireEvent.change(text, { target: { value: '{' } });
    fireEvent.click(editor.getByRole('button', { name: '逐条填写' }));
    expect(editor.getByRole('alert').textContent).toContain('不是有效的 JSON');
    fireEvent.change(text, { target: { value: '' } });
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await waitFor(() => expect(saved()).toEqual([{ payloadRules: null }]));
  });

  it('没有改过规则时，JSON 和保存的内容都和原来一样', async () => {
    const payloadRules = {
      override: [
        { models: [{ name: 'demo-*' }, { name: 'demo-a' }], params: { temperature: 0.1, top_p: 0.5 } },
        { models: [{ name: 'demo-a' }], params: { temperature: 0.5 } },
        { models: [{ name: 'demo-*' }], params: { temperature: 0.9 } },
      ],
    };
    serve({ payloadRules });
    const editor = await openRules();
    fireEvent.click(editor.getByRole('button', { name: 'JSON' }));
    const text = editor.getByRole<HTMLTextAreaElement>('textbox', { name: 'Payload 规则' });
    expect(JSON.parse(text.value)).toEqual(payloadRules);
    fireEvent.click(editor.getByRole('button', { name: '逐条填写' }));
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await waitFor(() => expect(saved()).toEqual([{ payloadRules }]));
  });

  it('只切换编辑方式不算改动，关闭时不用确认', async () => {
    serve({ payloadRules: { filter: [{ models: [{ name: 'demo-b' }], params: ['user'] }] } });
    const editor = await openRules();
    fireEvent.click(editor.getByRole('button', { name: 'JSON' }));
    fireEvent.click(editor.getByRole('button', { name: '关闭Payload 规则' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });
});

describe('定时任务', () => {
  it('关掉自动签到时不显示签到时间，隐藏的字段不会提交', async () => {
    serve({ checkinEnabled: true, checkinScheduleMode: 'interval' });
    open('schedule');
    await screen.findByLabelText(/^签到间隔/);
    type(/^签到间隔/, '6');
    fireEvent.click(screen.getByRole('switch', { name: '自动签到' }));
    expect(screen.queryByLabelText(/^签到间隔/)).toBeNull();
    save();
    await waitFor(() => expect(saved()).toEqual([{ checkinEnabled: false }]));
  });

  it('开启后台检测要先确认影响，取消就不算改动', async () => {
    open('schedule');
    const toggle = await screen.findByRole('switch', { name: '后台检测模型是否可用' });
    fireEvent.click(toggle);
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(dock()).toBeNull();
    fireEvent.click(toggle);
    await confirmWith('我已确认，开启');
    save();
    await waitFor(() => expect(saved()).toEqual([{ modelAvailabilityProbeEnabled: true }]));
  });
});

describe('系统代理', () => {
  it('测试输入框里的地址，不用先保存', async () => {
    server.on({ 'POST /api/trpc/settings.testProxy': { ok: true, reachable: true, statusCode: 204, latencyMs: 120 } });
    open('general');
    await screen.findByLabelText('系统代理');
    type('系统代理', 'http://127.0.0.1:7890');
    fireEvent.click(screen.getByRole('button', { name: '测试' }));
    expect(await screen.findByText(/^代理可以使用/)).toBeTruthy();
    expect(server.requests('POST /api/trpc/settings.testProxy')[0]!.body).toEqual({
      proxyUrl: 'http://127.0.0.1:7890',
    });
    expect(server.writes()).toEqual(['POST /api/trpc/settings.testProxy']);
  });

  it('连不上时把原因写在这一行，改了地址就不再显示', async () => {
    serve({ systemProxyUrl: 'http://127.0.0.1:7890' });
    server.on({ 'POST /api/trpc/settings.testProxy': reply(502, { message: '代理没有响应' }) });
    open('general');
    await screen.findByLabelText('系统代理');
    fireEvent.click(screen.getByRole('button', { name: '测试' }));
    expect((await screen.findByRole('alert')).textContent).toBe('代理没有响应');
    type('系统代理', 'http://127.0.0.1:7891');
    expect(screen.queryByText('代理没有响应')).toBeNull();
  });
});

describe('访问与安全', () => {
  it('一键把当前 IP 加入白名单；已经列出时不再提示', async () => {
    serve({ adminIpAllowlist: ['198.51.100.0/24'] });
    open('access');
    fireEvent.click(await screen.findByRole('button', { name: '加入' }));
    expect(screen.getByLabelText('管理端 IP 白名单')).toHaveProperty(
      'value',
      '198.51.100.0/24\n192.0.2.10',
    );
    expect(screen.queryByRole('button', { name: '加入' })).toBeNull();
    save();
    await waitFor(() =>
      expect(saved()).toEqual([{ adminIpAllowlist: ['198.51.100.0/24', '192.0.2.10'] }]),
    );
  });

  it('名单为空时也能看到当前 IP', async () => {
    open('access');
    expect(await screen.findByText('192.0.2.10')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '加入' }));
    expect(screen.getByLabelText('管理端 IP 白名单')).toHaveProperty('value', '192.0.2.10');
  });

  it('全局访问令牌可以随机生成并复制，但不能清除', async () => {
    open('access');
    const input = await screen.findByLabelText('全局访问令牌');
    expect(input.getAttribute('placeholder')).toBe('sk-1****abcd');
    expect(screen.queryByRole('button', { name: '清除全局访问令牌' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '生成' }));
    const made = (input as HTMLInputElement).value;
    expect(made).toMatch(/^sk-[0-9a-f]{64}$/);
    fireEvent.click(screen.getByRole('button', { name: '复制全局访问令牌' }));
    await waitFor(() => expect(copied()).toEqual([made]));
    save();
    await waitFor(() => expect(saved()).toEqual([{ proxyToken: made }]));
  });
});

describe('修改管理员令牌', () => {
  const CHANGE = 'POST /api/trpc/credentials.rotate';
  const openEditor = async () => {
    open('access');
    expect(await screen.findByText('test****oken')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '修改管理员令牌' }));
    return within(await screen.findByRole('dialog', { name: '修改管理员令牌' }));
  };
  const fill = (current: string, next: string, repeated: string) => {
    type('当前令牌', current);
    type('新令牌', next);
    type('再输入一次新令牌', repeated);
  };

  it('两次输入不一样时不提交', async () => {
    const editor = await openEditor();
    fill('test-admin-token', 'new-token-1', 'new-token-2');
    fireEvent.click(editor.getByRole('button', { name: '更新令牌' }));
    expect(editor.getByRole('alert').textContent).toBe('两次输入的新令牌不一样');
    expect(server.writes()).toEqual([]);
  });

  it('当前令牌填错时在这里说明，不会因此退出登录', async () => {
    const editor = await openEditor();
    fill('wrong-token', 'new-token-1', 'new-token-1');
    fireEvent.click(editor.getByRole('button', { name: '更新令牌' }));
    expect(editor.getByRole('alert').textContent).toBe('当前令牌不对');
    expect(server.writes()).toEqual([]);
  });

  it('更新成功后关闭', async () => {
    server.on({ [CHANGE]: { success: true, session: 'refresh' } });
    const editor = await openEditor();
    fill('test-admin-token', 'new-token-1', 'new-token-1');
    fireEvent.click(editor.getByRole('button', { name: '更新令牌' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.requests(CHANGE)[0]!.body).toEqual({
      oldToken: 'test-admin-token',
      newToken: 'new-token-1',
    });
  });
});

describe('维护', () => {
  it.each([
    ['重置', '重置全部路由', '删除并重新生成', 'clear-cache'],
    ['清空', '清空使用数据', '清空使用数据', 'clear-usage'],
  ])('“%s”先说明后果，取消不执行，确认后才执行', async (button, title, confirm, action) => {
    const route = 'POST /api/trpc/settings.maintain';
    server.on({ [route]: action === 'clear-cache'
      ? { action, deletedTokenRoutes: 1, deletedRouteChannels: 2, deletedModelAvailability: 3, rebuild: null }
      : { action, deletedProxyLogs: 3 } });
    open('maintenance');
    fireEvent.click(await screen.findByRole('button', { name: button }));
    let dialog = await screen.findByRole('dialog', { name: title });
    expect(dialog.textContent).toContain('无法恢复');
    fireEvent.click(within(dialog).getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.writes()).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: button }));
    dialog = await screen.findByRole('dialog', { name: title });
    fireEvent.click(within(dialog).getByRole('button', { name: confirm }));
    await waitFor(() => expect(server.writes()).toEqual([route]));
    expect(server.requests(route)[0]!.body).toEqual({ action, confirmed: true });
    if (action === 'clear-cache') expect(await screen.findByText(/路由已删除，重建未启动/)).toBeTruthy();
    else expect(await screen.findByText('使用数据已清空')).toBeTruthy();
  });

  it('恢复出厂设置失败时说明原因，留在当前页面', async () => {
    server.on({ 'POST /api/trpc/settings.maintain': reply(500, { message: '数据库正忙' }) });
    open('maintenance');
    fireEvent.click(await screen.findByRole('button', { name: '恢复' }));
    const dialog = await screen.findByRole('dialog', { name: '恢复出厂设置' });
    expect(dialog.textContent).toContain('管理员令牌、全局访问令牌和系统代理会保留');
    fireEvent.click(within(dialog).getByRole('button', { name: '全部删除' }));
    expect((await screen.findByRole('alert')).textContent).toContain('数据库正忙');
  });
});

it('手机上分区改成横排，仍然可以切换', async () => {
  const view = open('general', 390);
  fireEvent.click(await screen.findByRole('tab', { name: /路由与请求/ }));
  expect(await screen.findByLabelText('全局并发上限')).toBeTruthy();
  expect(view.address()).toBe('/settings#request');
});

it('按每美元人民币填写汇率，校验边界并只保存改动的值', async () => {
  open('schedule');
  const field = await screen.findByLabelText<HTMLInputElement>('每 1 美元兑换人民币');
  expect(field.value).toBe('7');
  expect(screen.getByText(/下次刷新余额后生效/)).toBeTruthy();
  type('每 1 美元兑换人民币', '101');
  save();
  expect(saved()).toEqual([]);
  type('每 1 美元兑换人民币', '7.25');
  save();
  await waitFor(() => expect(saved()).toEqual([{ balanceCnyPerUsd: 7.25 }]));
});

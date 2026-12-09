import { enumLabels, enumLabelText, resolveEnumLabel, type EnumKind } from '../../domain/enumLabels';
import { enumTranslations } from '../../domain/enumTranslations';
import { formatEntityCount } from '../../domain/displayText';
import { describe, expect, it } from 'vitest';
import { formatMessage, translateText } from './i18n';

describe('V2 显示文案回归', () => {
  const en = (text: string) => translateText(text, 'en');
  it('片段和独立文本节点中的中文标点也能转换', () => {
    expect(en('重试失败项（0）')).toBe('Retry failed accounts (0)');
    expect(en('清除所选路由冷却（0）')).toBe('Clear selected route cooldowns (0)');
    expect(en('）')).toBe(')');
    expect(en('跳过')).toBe('Skipped');
    expect(en('筛选条件')).toBe('Filters');
    expect(en('命中')).toBe('Matches');
    expect(formatEntityCount(1, 'connection', en)).toBe('1 connection');
    expect(formatEntityCount(0, 'account', en)).toBe('0 accounts');
    expect(formatEntityCount(440, 'model', en)).toBe('440 models');
    expect(formatEntityCount(1, 'site', en)).toBe('1 site');
    expect(en('其他厂商')).toBe('Other providers');
    expect(en('通义千问')).toBe('Tongyi Qianwen');
    expect(en('正在加载页面…')).toBe('Loading page…');
    expect(en('早上好')).toBe('Good morning');
    expect(en('中午好')).toBe('Good afternoon');
  });
  it('整句模板保留空格，并在翻译后插入原样参数', () => {
    expect(formatMessage('展开按 {groups} 快速筛选', { groups: ['品牌', '站点', '接入'].map(en).join(', ') }, en)).toBe('Expand to filter by Brands, Sites, Connections');
    expect(formatMessage('Top {count} 模型 · 按消耗金额降序', { count: 7 }, en)).toBe('Top 7 models · Sorted by spend descending');
    expect(formatMessage('部分覆盖：{reasons}。', { reasons: 'Collection began after this window started' }, en)).toBe('Partial coverage: Collection began after this window started.');
    expect(formatMessage('成功率权重 60%，响应速度 20%，连接启用率 20%。当前 {count} 条尝试；{coverage}。', { count: '15,916', coverage: en('窗口覆盖不完整') }, en)).toContain('15,916 attempts; incomplete window coverage.');
    expect(formatMessage('账号：{accounts} · 模型：{models}', { accounts: 1, models: 440 }, en)).toBe('Accounts: 1 · Models: 440');
    expect(formatMessage('{name}', { name: '我的自定义站点' }, en)).toBe('我的自定义站点');
  });
  it('模型目录的通道、模型、连接和条目数量区分零、单数和复数', () => {
    for (const [entity, noun] of [['channel', 'channel'], ['model', 'model'], ['connection', 'connection'], ['site', 'site'], ['item', 'item']] as const) {
      expect(formatEntityCount(0, entity, en)).toBe(`0 ${noun}s`);
      expect(formatEntityCount(1, entity, en)).toBe(`1 ${noun}`);
      expect(formatEntityCount(2, entity, en)).toBe(`2 ${noun}s`);
    }
    expect(formatEntityCount(1, 'channel', (text) => translateText(text, 'zh'))).toBe('1 通道');
    expect(formatEntityCount(2, 'channel', (text) => translateText(text, 'zh'))).toBe('2 通道');
    expect(formatMessage('{connections}在线', { connections: formatEntityCount(1, 'connection', en) }, en)).toBe('1 connection online');
    expect(formatMessage('已收录 {models}', { models: formatEntityCount(1, 'model', en) }, en)).toBe('Cataloged 1 model');
    expect(formatMessage('{connections} · {sites}（{count} 条已启用）', { connections: '1 connection', sites: '1 site', count: 1 }, en)).toBe('1 connection · 1 site (1 enabled)');
  });
});


describe('后端枚举与参数文案本地化', () => {
  it.each(['zh', 'en'] as const)('%s 模式的全部已知枚举均有标签且不泄露原始代码', (language) => {
    for (const kind of Object.keys(enumLabels) as EnumKind[]) {
      for (const value of Object.keys(enumLabels[kind])) {
        const label = enumLabelText(resolveEnumLabel(kind, value), (source, context) => translateText(source, language, context));
        expect(label, `${kind}.${value}`).not.toBe(value);
        expect(label, `${kind}.${value}`).not.toContain('Untranslated');
        if (language === 'en') expect(label, `${kind}.${value}`).not.toMatch(/[\u3400-\u9fff]/);
      }
    }
  });
  it('新文案有完整英文映射，协议和用户提供的标识符保持原样', () => {
    expect(translateText('签到', 'en')).toBe('Check-in');
    expect(translateText('错误', 'en')).toBe('Error');
    const sources = ['最大输出 Token 数', '系统提示词', '采样温度', '核采样概率', '随机种子（可选）', '频率惩罚（可选）', '存在惩罚（可选）', '项目 ID', '刷新令牌（可选）', '任务编号', '正在加载图表', '由 Liquid Charts 绘制', '放大图表', '缩小图表', '当前层级'];
    for (const source of sources) {
      expect(translateText(source, 'zh')).toBe(source);
      expect(translateText(source, 'en')).toBe(enumTranslations[source]);
    }
    expect(enumLabelText(resolveEnumLabel('eventType', '新事件_v3'), (source) => translateText(source, 'en'))).toBe('新事件_v3');
    expect(translateText('OpenAI Chat', 'zh')).toBe('OpenAI Chat');
    expect(translateText('Webhook URL', 'en')).toBe('Webhook URL');
  });
});

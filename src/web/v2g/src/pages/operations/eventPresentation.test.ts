// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import type { EventItem } from '../../../../domain/operationsContracts';
import { eventLamp, eventMessage, eventTarget, eventTitle } from './eventPresentation';

const event = (value: Partial<EventItem>) =>
  ({ id: 1, type: 'status', relatedId: null, relatedType: null, title: '', message: null, level: 'info', read: false, createdAt: null, ...value }) as EventItem;

describe('程序日志的文字和去处', () => {
  it('签到事件的英文标题换成中文，其他标题原样显示', () => {
    expect(eventTitle(event({ title: 'checkin success' }))).toBe('签到成功');
    expect(eventTitle(event({ title: '余额不足' }))).toBe('余额不足');
    expect(eventTitle(event({ title: 'constructor' }))).toBe('constructor');
  });

  it('公告只留文字，代理失败的说明以模型名开头', () => {
    expect(eventMessage(event({ type: 'site_notice', message: '<p>维护<b>通知</b></p><script>x()</script>' }))).toBe('维护通知');
    expect(eventMessage(event({ message: '模型=gpt-test, 原因=上游超时' }))).toBe('gpt-test：上游超时');
    expect(eventMessage(event({ message: null }))).toBe('');
  });

  it('普通事件读过就暗下去，警告和错误始终按级别显示', () => {
    expect(eventLamp(event({}))).toBe('on');
    expect(eventLamp(event({ read: true }))).toBe('off');
    expect(eventLamp(event({ level: 'warning', read: true }))).toBe('warn');
    expect(eventLamp(event({ level: 'error', read: true }))).toBe('error');
  });

  it('有对应页面的事件给出去处，没有时为空', () => {
    expect(eventTarget(event({ relatedType: 'account', relatedId: 4 }))?.label).toBe('查看连接');
    expect(eventTarget(event({ relatedType: 'site_announcement', relatedId: 4 }))?.label).toBe('查看公告');
    expect(eventTarget(event({ relatedType: 'update_center' }))).toEqual({ label: '更新中心', to: '/settings#update-center' });
    expect(eventTarget(event({ type: 'proxy' }))).toEqual({ label: '使用日志', to: '/logs' });
    expect(eventTarget(event({}))).toBeNull();
  });
});

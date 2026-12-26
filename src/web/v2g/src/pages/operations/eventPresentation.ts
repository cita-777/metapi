import type { LampState } from '@/components/shared/Lamps';
import { announcementPreview } from '../../../../domain/announcementText';
import { buildEventNavigationPath } from '../../../../domain/navigationFocus';
import type { EventItem } from '../../../../domain/operationsContracts';
import { CHECKIN_EVENT_TITLES } from '../../../../../shared/checkinEventTitles.js';

export function eventTitle(event: Pick<EventItem, 'title'>): string {
  return Object.hasOwn(CHECKIN_EVENT_TITLES, event.title) ? CHECKIN_EVENT_TITLES[event.title]! : event.title;
}

/** 说明写的是不是失败或跳过的原因。跳过签到也按普通级别记录，只能看标题。 */
export function isProblemEvent(event: Pick<EventItem, 'level' | 'title'>): boolean {
  return event.level !== 'info' || eventTitle(event) === CHECKIN_EVENT_TITLES['checkin skipped'];
}

export function eventMessage(event: Pick<EventItem, 'message' | 'relatedType' | 'type'>): string {
  if (event.relatedType === 'site_announcement' || event.type === 'site_notice') return announcementPreview(event.message);
  // “模型=gpt-4o, 原因=……”写成“gpt-4o：……”。
  return (event.message ?? '').replace(/^模型=(.+?), 原因=/, '$1：');
}

/** 警告和错误始终按级别显示；普通事件没读时亮着，读过就暗下去。 */
export function eventLamp(event: Pick<EventItem, 'level' | 'read'>): LampState {
  if (event.level === 'error') return 'error';
  if (event.level === 'warning') return 'warn';
  return event.read ? 'off' : 'on';
}

/** 事件指向哪里。没有对应的页面时为空。 */
export function eventTarget(event: EventItem): { label: string; to: string } | null {
  if (event.relatedType === 'update_center') return { label: '更新中心', to: '/settings#update-center' };
  const to = buildEventNavigationPath(event);
  if (to === '/events') return null;
  const page = to.split('?')[0];
  if (page === '/accounts') return { label: '查看连接', to };
  if (page === '/sites') return { label: '查看站点', to };
  if (page === '/site-announcements') return { label: '查看公告', to };
  if (page === '/routes') return { label: '查看路由', to };
  if (page === '/checkin') return { label: '签到记录', to };
  return { label: '使用日志', to };
}

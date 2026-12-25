import type { LampState } from '@/components/shared/Lamps';
import { announcementPreview } from '../../../../domain/announcementText';
import { buildEventNavigationPath } from '../../../../domain/navigationFocus';
import type { EventItem } from '../../../../domain/operationsContracts';

/** 签到事件在数据库里的标题是英文。 */
const TITLES: Record<string, string> = {
  'checkin success': '签到成功',
  'checkin failed': '签到失败',
  'checkin failed (cloudflare challenge)': '签到失败，被 Cloudflare 验证拦下',
  'checkin skipped': '跳过签到',
  'checkin summary': '签到汇总',
};

export function eventTitle(event: Pick<EventItem, 'title'>): string {
  return Object.hasOwn(TITLES, event.title) ? TITLES[event.title]! : event.title;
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

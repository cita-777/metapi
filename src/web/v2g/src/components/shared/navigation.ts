import {
  LayoutDashboard,
  Globe,
  Megaphone,
  Users,
  ShieldCheck,
  KeyRound,
  Ticket,
  CalendarCheck2,
  GitBranch,
  ScrollText,
  Activity,
  Settings,
  Terminal,
  Download,
  Bell,
  Layers3,
  FlaskConical,
  Info,
  type LucideIcon,
} from 'lucide-react';
export interface NavigationItem {
  path: string;
  title: string;
  icon: LucideIcon;
  group: string;
}
export const NAVIGATION: NavigationItem[] = [
  { path: '/', title: '仪表盘', icon: LayoutDashboard, group: '工作区' },
  { path: '/models', title: '模型广场', icon: Layers3, group: '工作区' },
  { path: '/routes', title: '路由调度', icon: GitBranch, group: '工作区' },
  {
    path: '/playground',
    title: '模型操练场',
    icon: FlaskConical,
    group: '工作区',
  },
  { path: '/sites', title: '站点管理', icon: Globe, group: '接入管理' },
  { path: '/accounts', title: '连接管理', icon: Users, group: '接入管理' },
  { path: '/oauth', title: 'OAuth 管理', icon: ShieldCheck, group: '接入管理' },
  { path: '/tokens', title: '账号令牌', icon: Ticket, group: '接入管理' },
  {
    path: '/downstream-keys',
    title: '下游密钥',
    icon: KeyRound,
    group: '接入管理',
  },
  { path: '/logs', title: '使用日志', icon: ScrollText, group: '观测与任务' },
  {
    path: '/checkin',
    title: '签到记录',
    icon: CalendarCheck2,
    group: '观测与任务',
  },
  {
    path: '/site-announcements',
    title: '站点公告',
    icon: Megaphone,
    group: '观测与任务',
  },
  {
    path: '/monitor',
    title: '可用性监控',
    icon: Activity,
    group: '观测与任务',
  },
  { path: '/events', title: '程序日志', icon: Terminal, group: '系统' },
  { path: '/settings', title: '系统设置', icon: Settings, group: '系统' },
  { path: '/settings/notify', title: '通知设置', icon: Bell, group: '系统' },
  {
    path: '/settings/import-export',
    title: '导入 / 导出',
    icon: Download,
    group: '系统',
  },
  { path: '/about', title: '关于', icon: Info, group: '系统' },
];

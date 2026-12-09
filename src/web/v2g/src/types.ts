export type Status = 'ok' | 'warn' | 'off' | 'error';
export type Kind = 'connection' | 'model' | 'route' | 'key' | 'log' | 'site' | 'announcement' | 'token' | 'checkin' | 'event' | 'create-site' | 'create-connection' | 'create-key' | 'create-token' | 'oauth';

export interface Connection { id: string; name: string; site: string; siteId?: string; platform?: string; oauthProvider?: string; url: string; type: 'API Key' | '账号' | 'OAuth'; status: Status; models: string[]; latency: number; balance: number; checkin: boolean; note: string }
export interface Model { id: string; name: string; provider: string; input: number | null; output: number | null; ctx: string; tags: string[] }
export interface RouteRule { id: string; modelId: string; name?: string; enabled?: boolean; strategy: 'weighted' | 'priority' | 'latency'; channels: { id?: string; connId: string; weight: number; priority?: number; on: boolean }[] }
export interface AccessKey { id: string; name: string; prefix: string; created: string; lastUsed: string; limit: number; used: number; scope: string[]; on: boolean }
export interface LogEntry { id: string; time: string; modelId: string; connId: string | null; ok: boolean; ms: number; tin: number; tout: number; cost: number; error?: string }
export interface Site { id: string; name: string; url: string; platform: string; status: Status; weight: number; maxConcurrency: number; useSystemProxy: boolean; checkinUrl: string; apiEndpoints: string[]; disabledModels: string[] }
export interface Announcement { id: string; siteId: string; title: string; content: string; time: string; read: boolean; level: string }
export interface UpstreamToken { id: string; connId: string; name: string; group: string; source: string; enabled: boolean; isDefault: boolean; prefix: string; models: string[] }
export interface CheckinEntry { id: string; connId: string; status: 'success' | 'failed' | 'skipped'; reward: string; message: string; time: string }
export interface ProgramEvent { id: string; type: string; title: string; message: string; level: 'info' | 'warning' | 'error'; time: string; read: boolean }
export type PreviewSettings = Record<string, string | number | boolean>;

export interface Snapshot {
  metadata: {
    source: string;
    importedAt: string;
    simulatedLogs: boolean;
    restoredDisabled: boolean;
    counts: { sites: number; accounts: number; tokens: number; models: number; routes: number; channels: number; keys: number; logs: number; announcements?: number; checkins?: number; events?: number };
  };
  connections: Connection[];
  models: Model[];
  routes: RouteRule[];
  keys: AccessKey[];
  logs: LogEntry[];
  sites?: Site[];
  announcements?: Announcement[];
  tokens?: UpstreamToken[];
  checkins?: CheckinEntry[];
  events?: ProgramEvent[];
}

export const STATUS_META: Record<
  Status,
  {
    label: string;
    dotClass: string;
    badgeVariant: 'tinted' | 'secondary' | 'destructive' | 'outline';
  }
> = {
  ok: { label: '已启用', dotClass: 'bg-success', badgeVariant: 'tinted' },
  warn: { label: '需留意', dotClass: 'bg-warning', badgeVariant: 'outline' },
  off: {
    label: '已停用',
    dotClass: 'bg-muted-foreground/45',
    badgeVariant: 'secondary',
  },
  error: {
    label: '异常',
    dotClass: 'bg-destructive',
    badgeVariant: 'destructive',
  },
};

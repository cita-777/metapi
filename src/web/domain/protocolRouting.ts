import { conversationProtocols, type ProtocolRoutingMode } from '../../shared/tokenRouteContract.js';
import { protocolLabels } from './proxyProtocolPresentation.js';

export const protocolRoutingOptions = [
  { value: 'default', label: '沿用现状', hint: '默认按现有优先级选通道，协议不同时自动转换' },
  { value: 'prefer', label: '优先同协议', hint: '先用支持请求协议的通道，没有可用的再转换' },
  {
    value: 'strict', label: '仅同协议',
    hint: '只用确认支持请求协议的通道，没有可用通道时请求失败，不转换协议。状态为“未知”的通道也不会使用，可在新版管理端的模型详情查看各协议的通道数',
  },
] satisfies Array<{ value: ProtocolRoutingMode; label: string; hint: string }>;

export const crossProtocolFallbackHint = '只限制失败后的端点切换。选“仅同协议”时，此开关没有额外作用';

export const previewProtocolOptions = [
  { value: '', label: '不指定协议' },
  ...conversationProtocols.map((value) => ({ value, label: protocolLabels[value] })),
];

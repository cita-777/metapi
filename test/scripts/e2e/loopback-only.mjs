import { Socket } from 'node:net';

// 仅预加载到 E2E 服务端。后台任务也必须在域名解析前拒绝外部连接。
const connect = Socket.prototype.connect;
Socket.prototype.connect = function (...args) {
  const [options, host] = Array.isArray(args[0]) ? args[0] : args;
  const target = typeof options === 'object' ? options.host : host;
  if (target !== '127.0.0.1' && target !== '::1') {
    throw new Error('proxy E2E server only accepts loopback connections');
  }
  return connect.apply(this, args);
};

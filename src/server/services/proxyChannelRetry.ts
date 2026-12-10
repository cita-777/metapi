import { config } from '../config.js';
import { getCurrentRequestLifecycle, requestCanRetry } from '../proxy-core/logicalRequestLifecycle.js';

export function getProxyMaxChannelAttempts(): number {
  const attempts = Math.trunc(getCurrentRequestLifecycle()?.maxChannelAttempts ?? config.proxyMaxChannelAttempts);
  return attempts > 0 ? attempts : 1;
}

export function getProxyMaxChannelRetries(): number {
  return Math.max(0, getProxyMaxChannelAttempts() - 1);
}

export function canRetryProxyChannel(retryCount: number): boolean {
  return requestCanRetry() && retryCount < getProxyMaxChannelRetries();
}

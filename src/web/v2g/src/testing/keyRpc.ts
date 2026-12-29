import { reply } from './page';

export function keyError(status: number, message: string, reason = 'conflict') {
  return reply(status, { error: { message, data: { httpStatus: status, reason } } });
}

export function keyReceipt(updated: number[], failed: { id: number; message: string }[] = []) {
  return { outcomes: [
    ...updated.map(id => ({ id, status: 'updated' })),
    ...failed.map(item => ({ ...item, status: 'failed', code: 'conflict' })),
  ] };
}

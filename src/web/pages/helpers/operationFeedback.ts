import type { useToast } from '../../components/Toast.js';

export function showOperationResult(
  toast: Pick<ReturnType<typeof useToast>, 'success' | 'error'>,
  result: { success: boolean; message?: string },
  successMessage: string,
): void {
  if (result.success) toast.success(successMessage);
  else toast.error(result.message || '操作失败');
}

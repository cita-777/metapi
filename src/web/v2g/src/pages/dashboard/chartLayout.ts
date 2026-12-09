/** 仅缩短移动端阶段标题；图表路径、顺序、数值和类别身份不变。 */
export function compactAlluvialStages(stages: readonly string[], narrow: boolean, t: (text: string) => string): string[] {
  const short: Record<string, string> = { '上游平台': '平台', '模型厂商': '厂商', '请求结果': '结果', '热门站点': '站点', '历史站点': '站点' };
  return stages.map((stage) => t(narrow ? short[stage] ?? stage : stage));
}

export function compactHierarchyLabel(name: string, narrow: boolean, t: (text: string) => string): string {
  if (narrow && name === '通义千问') return 'Qwen';
  if (narrow && name === '其他厂商') return t('其他');
  return t(name);
}

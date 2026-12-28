/** 上游名称或回执也可能回显当前凭据。只在展示边界替换，不改变身份、匹配或原始计费输入。 */
export function hideCredentialEchoes(...credentials: Array<string | null | undefined>) {
  const values = credentials.filter((value): value is string => !!value).sort((a, b) => b.length - a.length);
  return (text: string) => {
    for (const value of values) text = text.replaceAll(value, '***');
    return text;
  };
}

/** 签到事件的标题。旧版本写入数据库的是英文，两种写法都要能显示和搜索。 */
export const CHECKIN_EVENT_TITLES = {
  'checkin success': '签到成功',
  'checkin failed': '签到失败',
  'checkin failed (cloudflare challenge)': '签到失败，被 Cloudflare 验证拦下',
  'checkin skipped': '跳过签到',
  'checkin summary': '签到汇总',
};

/** 搜索词命中其中一种写法时，返回这个标题的全部写法。 */
export function matchCheckinEventTitles(query) {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  return Object.entries(CHECKIN_EVENT_TITLES)
    .filter((titles) => titles.some((title) => title.toLowerCase().includes(needle)))
    .flat();
}

/** 站点的 /api/notice 没有标题，用这个代替。 */
export const NOTICE_TITLE = { zh: '站点公告', en: 'Site notice' };

/**
 * 站点没有给公告标题时，适配器会自动起一个。按来源标识和写法核对，对不上的返回 null。
 * 旧版本写入数据库的是英文，两种写法都认。数据库没有记录标题是谁写的，
 * 站点自己写的标题若恰好和自动起的一样（编号也相同），会按同义的标题处理。
 */
export function generatedAnnouncementTitle({ sourceKey, title }) {
  const id = /^announcement:(\d+)$/.exec(sourceKey ?? '')?.[1];
  const generated = id
    ? { zh: `公告 ${id}`, en: `Announcement ${id}` }
    : sourceKey?.startsWith('notice:') ? NOTICE_TITLE : null;
  return generated && Object.values(generated).includes(title.trim()) ? generated : null;
}

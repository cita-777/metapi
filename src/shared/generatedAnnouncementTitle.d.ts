export const NOTICE_TITLE: { zh: string; en: string };
export function generatedAnnouncementTitle(
  announcement: { sourceKey?: string | null; title: string },
): { zh: string; en: string } | null;

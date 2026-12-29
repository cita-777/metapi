import '../test-fixtures/isolatedDb.js';
import { expect, it } from 'vitest';
import { getSiteAnnouncementListSelectFields } from './siteAnnouncementStore.js';

it('公告查询不读取上游原始正文', () => {
  expect(getSiteAnnouncementListSelectFields()).not.toHaveProperty('rawPayload');
});

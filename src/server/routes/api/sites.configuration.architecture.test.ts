import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

it('keeps site configuration rules and writes behind the service interface', () => {
  const routes = readFileSync(new URL('./sites.ts', import.meta.url), 'utf8');
  expect(routes).toMatch(/\bcreateSiteConfiguration\(parsed\.data\)/);
  expect(routes).toMatch(/\bupdateSiteConfiguration\(id, parsed\.data\)/);
  expect(routes).not.toMatch(/\b(analyzePrimarySiteUrl|validateCheckinPresetEdit|checkinDetection)\b/);
  expect(routes).not.toMatch(/\bdb\.(?:transaction\(|(?:insert|update)\(schema\.siteApiEndpoints\)|(?:insert|update|delete)\(schema\.sites\))/);
});

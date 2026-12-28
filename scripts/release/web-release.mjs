import { parseReleaseVersion } from '../runtime/update-contract.mjs';

export const webVersionMetaName = 'metapi-release-version';

export function resolveWebRelease(packageVersion) {
  const parsed = parseReleaseVersion(packageVersion);
  if (!parsed || packageVersion !== parsed.normalized) throw new Error(`Invalid package.json release version: ${packageVersion}`);
  if (parsed.major !== 2) throw new Error(`No web entry for Metapi ${packageVersion} (supported release majors: 2)`);
  return { ...parsed, root: 'src/web/v2g' };
}

export function assertBuiltWebVersion(html, expected) {
  resolveWebRelease(expected);
  if (!html.includes(`<meta name="${webVersionMetaName}" content="${expected}">`)) {
    throw new Error(`dist/web/index.html does not match package.json version ${expected}. Run npm run build:web.`);
  }
}
